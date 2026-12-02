//! Cross-platform multi-node compute client, dual-transport manager (USB ADB forward +
//! persistent SSH tunnel), and fail-closed heterogeneous overflow router.
//!
//! Enforces COS adversarial review invariants:
//! - INV-01 / INV-10: Verifies persistent `node_id` across transports; auth/node_id/integrity
//!   errors NEVER degrade into generic failover.
//! - INV-02 / INV-03 / P0-04: Overflow occurs ONLY pre-submit or on explicit pre-execution
//!   admission rejection (`429 F-GATE-CONCURRENCY`, `503 F-GATE-RAM/DISK/THERMAL/QUARANTINE`).
//!   Transport drop after `POST /v1/jobs/submit` returns `F-UNKNOWN` (exit 3) and NEVER double-submits.
//! - INV-07: Legacy `/v1/health` missing `os`/`arch`/`shells`/`tools` stays `unknown` unless
//!   explicitly configured via `legacy_profile` in `nodes.json`.
//! - P1: Uses `adb -s <serial> forward --no-rebind`, `ssh -o ExitOnForwardFailure=yes`,
//!   case-collision check before Windows upload, and per-node isolated sync state.

use crate::json::{parse_json, J};
use crate::proto::{
    manifest_to_json, merge_hash_cache_entries, pack_files_to_vec, scan_manifest,
    send_http_request, unpack_slice, DEFAULT_EXCLUDES, DEFAULT_SCAN_MEM_BUDGET_BYTES,
    MAX_UPLOAD_BODY_BYTES,
};
use crate::sha256::hex_of;
use crate::vsm::{
    find_case_collision, is_pre_exec_admission_rejection, node_matches_requirements, valid_ident,
    JobPhase, NodeHealthCaps,
};
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CLIENT_IDLE_RECONNECT_SECS: u64 = 10;

#[derive(Debug, Clone)]
pub struct LegacyProfile {
    pub os: String,
    pub arch: String,
    pub shells: Vec<String>,
    pub tools: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub name: String,
    pub node_id: Option<String>,
    pub priority: u32,
    pub overflow_ram_mb: u64,
    pub local_port: u16,
    pub remote_port: u16,
    pub token_file: PathBuf,
    pub adb_serial: Option<String>,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,
    pub ssh_user: Option<String>,
    pub direct_host: Option<String>,
    pub legacy_profile: Option<LegacyProfile>,
}

#[derive(Debug, Clone)]
pub struct FleetConfig {
    pub nodes: Vec<NodeConfig>,
    #[allow(dead_code)]
    pub state_dir: PathBuf,
}

pub fn default_state_dir() -> PathBuf {
    #[cfg(windows)]
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
    #[cfg(not(windows))]
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".pocket-compute")
}

pub fn default_config_path() -> PathBuf {
    default_state_dir().join("nodes.json")
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        #[cfg(windows)]
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
        #[cfg(not(windows))]
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(rest)
    } else {
        PathBuf::from(raw)
    }
}

fn str_array(v: &J, key: &str) -> Vec<String> {
    v.arr_of(key)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| match x {
                    J::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn load_fleet_config(path: &Path) -> Result<FleetConfig, String> {
    let text = fs::read_to_string(path).map_err(|e| {
        format!(
            "F-CONFIG: cannot read {}: {e} (copy examples/nodes.example.json to {})",
            path.display(),
            path.display()
        )
    })?;
    let clean = text.trim_start_matches('\u{feff}');
    let root = parse_json(clean).map_err(|e| format!("F-CONFIG: invalid JSON: {e}"))?;
    let arr = root
        .arr_of("nodes")
        .ok_or("F-CONFIG: missing top-level 'nodes' array")?;
    let mut nodes = Vec::new();
    for item in arr {
        let name = item
            .str_of("name")
            .ok_or("F-CONFIG: node missing 'name'")?
            .to_string();
        if !valid_ident(&name) {
            return Err(format!("F-CONFIG: invalid node name '{name}'"));
        }
        let local_port = item.u64_of("local_port").unwrap_or(19421) as u16;
        let remote_port = item.u64_of("remote_port").unwrap_or(local_port as u64) as u16;
        let token_file = expand_tilde(
            item.str_of("token_file")
                .ok_or_else(|| format!("F-CONFIG: node '{name}' missing 'token_file'"))?,
        );
        let legacy_profile = item.get("legacy_profile").map(|lp| LegacyProfile {
            os: lp.str_of("os").unwrap_or("unknown").to_string(),
            arch: lp.str_of("arch").unwrap_or("unknown").to_string(),
            shells: str_array(lp, "shells"),
            tools: str_array(lp, "tools"),
        });
        nodes.push(NodeConfig {
            name,
            node_id: item
                .str_of("node_id")
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            priority: item.u64_of("priority").unwrap_or(50) as u32,
            overflow_ram_mb: item.u64_of("overflow_ram_mb").unwrap_or(3072),
            local_port,
            remote_port,
            token_file,
            adb_serial: item
                .str_of("adb_serial")
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            ssh_host: item
                .str_of("ssh_host")
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            ssh_port: item.u64_of("ssh_port").map(|p| p as u16),
            ssh_user: item
                .str_of("ssh_user")
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            direct_host: item
                .str_of("direct_host")
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            legacy_profile,
        });
    }
    nodes.sort_by_key(|n| n.priority);
    Ok(FleetConfig {
        nodes,
        state_dir: path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(default_state_dir),
    })
}

impl NodeConfig {
    pub fn load_token(&self) -> Result<String, String> {
        let tok = fs::read_to_string(&self.token_file)
            .map_err(|e| {
                format!(
                    "F-AUTH: token missing for node '{}' at {}: {e}",
                    self.name,
                    self.token_file.display()
                )
            })?
            .trim_start_matches('\u{feff}')
            .trim()
            .to_string();
        if tok.len() < 32 {
            return Err(format!(
                "F-AUTH: token for node '{}' corrupted (<32 chars)",
                self.name
            ));
        }
        Ok(tok)
    }
}

pub struct ClientConn {
    addr: SocketAddr,
    token: String,
    writer: TcpStream,
    reader: BufReader<TcpStream>,
    poisoned: bool,
    last_used: Instant,
}

impl ClientConn {
    fn connect_raw(
        host: &str,
        port: u16,
        token: String,
        timeout: Duration,
    ) -> Result<Self, String> {
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| format!("F-NET: bad addr {host}:{port}: {e}"))?;
        let stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| format!("F-NET: connect {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
        let r_clone = stream
            .try_clone()
            .map_err(|e| format!("F-NET: clone socket: {e}"))?;
        Ok(Self {
            addr,
            token,
            writer: stream,
            reader: BufReader::with_capacity(64 * 1024, r_clone),
            poisoned: false,
            last_used: Instant::now(),
        })
    }

    fn reconnect(&mut self, read_timeout: Duration) -> Result<(), String> {
        let fresh = TcpStream::connect_timeout(&self.addr, Duration::from_secs(2))
            .map_err(|e| format!("F-NET: reconnect {}: {e}", self.addr))?;
        let _ = fresh.set_nodelay(true);
        let _ = fresh.set_read_timeout(Some(read_timeout));
        let _ = fresh.set_write_timeout(Some(Duration::from_secs(300)));
        let r_clone = fresh
            .try_clone()
            .map_err(|e| format!("F-NET: clone socket: {e}"))?;
        self.writer = fresh;
        self.reader = BufReader::with_capacity(64 * 1024, r_clone);
        self.poisoned = false;
        self.last_used = Instant::now();
        Ok(())
    }

    pub fn request(
        &mut self,
        method: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
        read_timeout: Duration,
    ) -> Result<(u16, Vec<u8>), String> {
        if self.poisoned
            || self.last_used.elapsed() >= Duration::from_secs(CLIENT_IDLE_RECONNECT_SECS)
        {
            self.reconnect(read_timeout)?;
        }
        let _ = self.reader.get_ref().set_read_timeout(Some(read_timeout));
        let first = send_http_request(
            &mut self.writer,
            &mut self.reader,
            method,
            path,
            &self.token,
            content_type,
            body,
        );
        match first {
            Ok(resp) => {
                let wants_close = resp
                    .headers
                    .get("connection")
                    .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
                self.poisoned = wants_close;
                self.last_used = Instant::now();
                Ok((resp.status, resp.body))
            }
            Err(e) => {
                self.poisoned = true;
                // Strictly retry idempotent GET only; NEVER auto-retry POST!
                if method == "GET" {
                    self.reconnect(read_timeout)?;
                    let resp = send_http_request(
                        &mut self.writer,
                        &mut self.reader,
                        method,
                        path,
                        &self.token,
                        content_type,
                        body,
                    )
                    .map_err(|e2| format!("F-NET: HTTP retry failed: {e2}"))?;
                    let wants_close = resp
                        .headers
                        .get("connection")
                        .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
                    self.poisoned = wants_close;
                    self.last_used = Instant::now();
                    Ok((resp.status, resp.body))
                } else {
                    Err(format!("F-NET: HTTP {method} failed: {e}"))
                }
            }
        }
    }
}

fn find_adb_exe() -> Option<String> {
    if let Ok(p) = std::env::var("PCOMPUTE_ADB") {
        if Path::new(&p).is_file() {
            return Some(p);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(la) = std::env::var("LOCALAPPDATA") {
            let p = PathBuf::from(la).join(r"Android\Sdk\platform-tools\adb.exe");
            if p.is_file() {
                return Some(p.to_string_lossy().into_owned());
            }
        }
        Some("adb.exe".into())
    }
    #[cfg(not(windows))]
    {
        Some("adb".into())
    }
}

/// Direct local ADB server TCP protocol (`127.0.0.1:5037`, <0.5ms vs ~25ms spawning `adb.exe`).
/// Returns `None` if local ADB daemon is not running; `Some(Ok(payload))` on `OKAY`, `Some(Err(msg))` on `FAIL`.
fn adb_read_exact_deadline(s: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> bool {
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    if rem.is_zero() {
        return false;
    }
    let _ = s.set_read_timeout(Some(rem));
    s.read_exact(buf).is_ok()
}

fn adb_read_fail_msg(s: &mut TcpStream, deadline: Instant, fallback: &str) -> String {
    let mut lbuf = [0u8; 4];
    if adb_read_exact_deadline(s, &mut lbuf, deadline) {
        if let Ok(len) = usize::from_str_radix(std::str::from_utf8(&lbuf).unwrap_or("0"), 16) {
            let mut msg = vec![0u8; len.min(4096)];
            if adb_read_exact_deadline(s, &mut msg, deadline) {
                return String::from_utf8_lossy(&msg).into_owned();
            }
        }
    }
    fallback.into()
}

fn adb_socket_query(cmd: &str, expect_len_prefix: bool) -> Option<Result<String, String>> {
    let addr: SocketAddr = "127.0.0.1:5037".parse().ok()?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(120)).ok()?;
    let _ = s.set_nodelay(true);
    let deadline = Instant::now() + Duration::from_millis(400);
    let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
    let req = format!("{:04x}{cmd}", cmd.len());
    s.write_all(req.as_bytes()).ok()?;
    let mut status = [0u8; 4];
    if !adb_read_exact_deadline(&mut s, &mut status, deadline) {
        return None;
    }
    if &status == b"FAIL" {
        return Some(Err(adb_read_fail_msg(&mut s, deadline, "adb FAIL")));
    }
    if &status != b"OKAY" {
        return None;
    }
    if !expect_len_prefix {
        // Commands like `host-serial:<s1>:forward:...` return a second 4-byte status (`OKAY` / `FAIL`).
        // Fail closed unless the second status explicitly confirms `OKAY` (COS R2-P1).
        let mut status2 = [0u8; 4];
        if !adb_read_exact_deadline(&mut s, &mut status2, deadline) {
            return None;
        }
        if &status2 == b"OKAY" {
            return Some(Ok(String::new()));
        }
        if &status2 == b"FAIL" {
            return Some(Err(adb_read_fail_msg(&mut s, deadline, "forward failed")));
        }
        return None;
    }
    let mut lbuf = [0u8; 4];
    if !adb_read_exact_deadline(&mut s, &mut lbuf, deadline) {
        return None;
    }
    let len = usize::from_str_radix(std::str::from_utf8(&lbuf).ok()?, 16).ok()?;
    if len > 256 * 1024 {
        return Some(Err("adb response too large".into()));
    }
    let mut body = vec![0u8; len];
    if !adb_read_exact_deadline(&mut s, &mut body, deadline) {
        return None;
    }
    Some(Ok(String::from_utf8_lossy(&body).into_owned()))
}

fn adb_device_online_fast(serial: &str) -> Option<bool> {
    let txt = adb_socket_query("host:devices", true)?.ok()?;
    for line in txt.lines() {
        let mut sp = line.split_whitespace();
        if let (Some(dev), Some(state)) = (sp.next(), sp.next()) {
            if dev == serial && state == "device" {
                return Some(true);
            }
        }
    }
    Some(false)
}

fn ensure_adb_forward_fast(
    serial: &str,
    local_port: u16,
    remote_port: u16,
) -> Option<Result<(), String>> {
    let want_local = format!("tcp:{local_port}");
    let want_remote = format!("tcp:{remote_port}");
    if let Some(Ok(txt)) = adb_socket_query("host:list-forward", true) {
        for line in txt.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[0] == serial && parts[1] == want_local {
                if parts[2] == want_remote {
                    return Some(Ok(()));
                } else {
                    return Some(Err(format!(
                        "F-PORT-CONFLICT: {want_local} already forwarded to {} on {serial}",
                        parts[2]
                    )));
                }
            }
        }
    }
    let cmd = format!("host-serial:{serial}:forward:norebind:{want_local};{want_remote}");
    match adb_socket_query(&cmd, false)? {
        Ok(_) => Some(Ok(())),
        Err(e) => Some(Err(format!("F-ADB: forward failed: {e}"))),
    }
}

fn adb_device_online(adb: &str, serial: &str) -> bool {
    Command::new(adb)
        .args(["-s", serial, "get-state"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "device")
}

fn ensure_adb_forward(
    adb: &str,
    serial: &str,
    local_port: u16,
    remote_port: u16,
) -> Result<(), String> {
    // Check existing forward list first so we never clobber another app's port (P1)
    let want_local = format!("tcp:{local_port}");
    let want_remote = format!("tcp:{remote_port}");
    if let Ok(out) = Command::new(adb)
        .args(["-s", serial, "forward", "--list"])
        .stdin(Stdio::null())
        .output()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        for line in txt.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[0] == serial && parts[1] == want_local {
                if parts[2] == want_remote {
                    return Ok(());
                } else {
                    return Err(format!(
                        "F-PORT-CONFLICT: {want_local} already forwarded to {} on {serial}",
                        parts[2]
                    ));
                }
            }
        }
    }
    let out = Command::new(adb)
        .args([
            "-s",
            serial,
            "forward",
            "--no-rebind",
            &want_local,
            &want_remote,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("F-ADB: forward spawn failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "F-ADB: forward failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn spawn_ssh_tunnel(node: &NodeConfig) -> Result<(), String> {
    let Some(ref host) = node.ssh_host else {
        return Err("F-NET: no ssh_host configured".into());
    };
    #[cfg(windows)]
    let ssh_bin_owned: String = {
        let candidate = std::env::var("SYSTEMROOT")
            .ok()
            .filter(|r| !r.is_empty())
            .map(|r| {
                Path::new(&r)
                    .join("System32")
                    .join("OpenSSH")
                    .join("ssh.exe")
            })
            .filter(|p| p.is_file());
        candidate
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| r"C:\Windows\System32\OpenSSH\ssh.exe".into())
    };
    #[cfg(windows)]
    let ssh_bin = ssh_bin_owned.as_str();
    #[cfg(not(windows))]
    let ssh_bin = "ssh";

    let mut args: Vec<String> = vec![
        "-N".into(),
        "-T".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "Compression=no".into(),
        "-o".into(),
        "TCPKeepAlive=yes".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "ServerAliveInterval=15".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "ConnectTimeout=8".into(),
        "-c".into(),
        "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com".into(),
    ];
    if let Some(p) = node.ssh_port {
        args.push("-p".into());
        args.push(p.to_string());
    }
    if let Some(ref u) = node.ssh_user {
        args.push("-l".into());
        args.push(u.clone());
    }
    args.push("-L".into());
    args.push(format!(
        "127.0.0.1:{}:127.0.0.1:{}",
        node.local_port, node.remote_port
    ));
    args.push(host.clone());

    #[cfg(windows)]
    {
        use crate::platform::{
            spawn_detached_isolated, CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, DETACHED_PROCESS,
        };
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        match spawn_detached_isolated(
            ssh_bin,
            &refs,
            CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB,
        ) {
            Ok(_) => Ok(()),
            Err(e) if e.starts_with("F-SPAWN: CreateProcessW") => {
                spawn_detached_isolated(ssh_bin, &refs, CREATE_NO_WINDOW | DETACHED_PROCESS)
                    .map(|_| ())
                    .map_err(|e2| format!("F-SSH: spawn tunnel failed: {e2}"))
            }
            Err(e) => Err(format!("F-SSH: spawn tunnel failed: {e}")),
        }
    }
    #[cfg(not(windows))]
    {
        let mut child = Command::new(ssh_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("F-SSH: spawn tunnel failed: {e}"))?;
        // Reap early-exiting SSH tunnels in a background thread so long-lived `pcompute wait`
        // sessions never accumulate zombies while still letting healthy tunnels outlive CLI exit.
        let _ = std::thread::Builder::new()
            .name("ssh-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            });
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct NodeProbeResult {
    pub transport: String,
    pub health: J,
    pub caps: NodeHealthCaps,
    pub rtt_ms: u128,
}

fn extract_caps(node: &NodeConfig, health: &J) -> NodeHealthCaps {
    let mut os = health.str_of("os").unwrap_or("unknown").to_string();
    let mut arch = health.str_of("arch").unwrap_or("unknown").to_string();
    let mut shells = str_array(health, "shells");
    let mut tools = str_array(health, "tools");

    // INV-07: Only apply explicit operator-configured legacy_profile for legacy daemons (e.g. oldlapd v1.10.1)
    if let Some(ref lp) = node.legacy_profile {
        if os == "unknown" {
            os = lp.os.clone();
        }
        if arch == "unknown" {
            arch = lp.arch.clone();
        }
        if shells.is_empty() {
            shells = lp.shells.clone();
        }
        if tools.is_empty() {
            tools = lp.tools.clone();
        }
    }

    NodeHealthCaps {
        os,
        arch,
        shells,
        tools,
        ram_free_mb: health.u64_of("ram_free_mb"),
        disk_free_mb: health.u64_of("disk_free_mb"),
        active_jobs: health.u64_of("active_jobs"),
        max_concurrent: health.u64_of("max_concurrent"),
        thermal_throttled: health.bool_of("thermal_throttled").unwrap_or(false),
        quarantined: health.bool_of("quarantined").unwrap_or(false),
    }
}

fn verify_node_id(node: &NodeConfig, health: &J) -> Result<(), String> {
    if let Some(ref want_id) = node.node_id {
        let got = health.str_of("node_id").unwrap_or("");
        if got != want_id {
            return Err(format!(
                "F-NODE-ID-MISMATCH: node '{}' expected node_id='{}' but got '{}'",
                node.name, want_id, got
            ));
        }
    }
    Ok(())
}

/// Connects to a node preferring USB ADB forward (if online), then existing/new SSH tunnel, then direct.
/// Strictly distinguishes auth/node_id errors (fail fast, INV-10) from transport unavailability.
pub fn connect_node(node: &NodeConfig) -> Result<(ClientConn, NodeProbeResult), String> {
    let token = node.load_token()?;
    let host = node.direct_host.as_deref().unwrap_or("127.0.0.1");

    // 1. Ultra-fast (<0.5ms) local ADB server socket check — zero `adb.exe` spawn!
    let mut preferred_transport: Option<String> = None;
    let mut adb_daemon_checked = false;
    if let Some(ref serial) = node.adb_serial {
        if let Some(online) = adb_device_online_fast(serial) {
            adb_daemon_checked = true;
            if online {
                if let Some(Ok(())) =
                    ensure_adb_forward_fast(serial, node.local_port, node.remote_port)
                {
                    preferred_transport = Some("usb-adb".into());
                } else if let Some(adb) = find_adb_exe() {
                    if ensure_adb_forward(&adb, serial, node.local_port, node.remote_port).is_ok() {
                        preferred_transport = Some("usb-adb".into());
                    }
                }
            }
        }
    }

    // 2. Fast probe existing local_port (works for active USB forward, existing SSH tunnel, or direct)
    let try_probe = |transport_label: &str| -> Result<(ClientConn, NodeProbeResult), String> {
        let t0 = Instant::now();
        let mut conn = ClientConn::connect_raw(
            host,
            node.local_port,
            token.clone(),
            Duration::from_millis(800),
        )?;
        let (st, body) = conn.request("GET", "/v1/health", "", &[], Duration::from_secs(5))?;
        let rtt = t0.elapsed().as_millis();
        if st == 401 || st == 403 {
            return Err(format!(
                "F-AUTH: node '{}' rejected bearer token (HTTP {st})",
                node.name
            ));
        }
        if st != 200 {
            return Err(format!(
                "F-HEALTH: node '{}' returned HTTP {st}: {}",
                node.name,
                String::from_utf8_lossy(&body)
            ));
        }
        let j = parse_json(&String::from_utf8_lossy(&body))
            .map_err(|e| format!("F-HEALTH: invalid JSON from '{}': {e}", node.name))?;
        verify_node_id(node, &j)?;
        let caps = extract_caps(node, &j);
        Ok((
            conn,
            NodeProbeResult {
                transport: transport_label.to_string(),
                health: j,
                caps,
                rtt_ms: rtt,
            },
        ))
    };

    let initial_label = preferred_transport
        .as_deref()
        .unwrap_or(if node.ssh_host.is_some() {
            "ssh-tunnel"
        } else {
            "direct"
        });

    match try_probe(initial_label) {
        Ok(res) => return Ok(res),
        Err(e) if e.starts_with("F-AUTH:") || e.starts_with("F-NODE-ID-MISMATCH:") => {
            // INV-10: Never mask auth or identity mismatch as transport failure!
            return Err(e);
        }
        Err(_) => {}
    }

    // 2b. If local ADB server wasn't running at all, try bootstrapping via `adb.exe` once before SSH
    if !adb_daemon_checked {
        if let Some(ref serial) = node.adb_serial {
            if let Some(adb) = find_adb_exe() {
                if adb_device_online(&adb, serial)
                    && ensure_adb_forward(&adb, serial, node.local_port, node.remote_port).is_ok()
                {
                    match try_probe("usb-adb") {
                        Ok(res) => return Ok(res),
                        Err(e)
                            if e.starts_with("F-AUTH:") || e.starts_with("F-NODE-ID-MISMATCH:") =>
                        {
                            return Err(e);
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    }

    // 3. Bring up persistent SSH tunnel if configured (fast exponential poll backoff: 40->80->150ms)
    if node.ssh_host.is_some() {
        spawn_ssh_tunnel(node)?;
        let deadline = Instant::now() + Duration::from_secs(9);
        let mut last_err = String::new();
        let mut sleep_ms = 40u64;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(sleep_ms));
            sleep_ms = (sleep_ms * 2).min(150);
            match try_probe("ssh-tunnel") {
                Ok(res) => return Ok(res),
                Err(e) if e.starts_with("F-AUTH:") || e.starts_with("F-NODE-ID-MISMATCH:") => {
                    return Err(e);
                }
                Err(e) => last_err = e,
            }
        }
        return Err(format!(
            "F-NET: SSH tunnel to '{}' ({}) did not become healthy: {last_err}",
            node.name,
            node.ssh_host.as_deref().unwrap_or("")
        ));
    }

    Err(format!(
        "F-NET: node '{}' unreachable on {host}:{}",
        node.name, node.local_port
    ))
}

pub fn default_excludes() -> Vec<String> {
    DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect()
}

fn local_hash_cache_path(local_dir: &Path) -> PathBuf {
    let canon = fs::canonicalize(local_dir).unwrap_or_else(|_| local_dir.to_path_buf());
    let key = hex_of(canon.to_string_lossy().as_bytes());
    default_state_dir()
        .join("cache")
        .join(format!("ws_{}.json", &key[..16]))
}

pub fn sync_push_conn(
    conn: &mut ClientConn,
    target_os: &str,
    ws: &str,
    local_dir: &Path,
    excludes: &[String],
    force_hash: bool,
) -> Result<(usize, u64, usize), String> {
    let cache_path = local_hash_cache_path(local_dir);
    let manifest = scan_manifest(local_dir, excludes, Some(&cache_path), force_hash)?;
    if target_os == "windows" {
        let keys: Vec<String> = manifest.keys().cloned().collect();
        if let Some((a, b)) = find_case_collision(&keys) {
            return Err(format!(
                "F-CASE-COLLISION: '{}' and '{}' collide on case-insensitive Windows NTFS",
                a, b
            ));
        }
    }
    let excl_j = J::Arr(excludes.iter().map(J::s).collect());
    let diff_req = J::obj()
        .with("manifest", manifest_to_json(&manifest))
        .with("excludes", excl_j)
        .with("force_hash", J::b(force_hash))
        .to_json();
    let (st, body) = conn.request(
        "POST",
        &format!("/v1/ws/{ws}/diff"),
        "application/json",
        diff_req.as_bytes(),
        Duration::from_secs(120),
    )?;
    if st != 200 {
        return Err(format!(
            "F-SYNC: diff HTTP {st}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    let rep = parse_json(&String::from_utf8_lossy(&body))?;
    let need = str_array(&rep, "need");
    if need.is_empty() {
        return Ok((0, 0, manifest.len()));
    }
    let (pack, stats) = pack_files_to_vec(local_dir, &need, &manifest, MAX_UPLOAD_BODY_BYTES)?;
    let wire_bytes = stats.wire_bytes;
    let (ust, ubody) = conn.request(
        "POST",
        &format!("/v1/ws/{ws}/upload"),
        "application/octet-stream",
        &pack,
        Duration::from_secs(300),
    )?;
    if ust != 200 {
        return Err(format!(
            "F-SYNC: upload HTTP {ust}: {}",
            String::from_utf8_lossy(&ubody)
        ));
    }
    Ok((need.len(), wire_bytes, manifest.len()))
}

pub fn sync_pull_conn(
    conn: &mut ClientConn,
    ws: &str,
    subpath: &str,
    local_dst: &Path,
) -> Result<(usize, u64), String> {
    fs::create_dir_all(local_dst)
        .map_err(|e| format!("F-IO: mkdir {}: {e}", local_dst.display()))?;
    let cache_path = local_hash_cache_path(local_dst);
    let local_manifest = scan_manifest(local_dst, &[], Some(&cache_path), false)?;
    let req = J::obj()
        .with("subpath", J::s(subpath))
        .with("local_manifest", manifest_to_json(&local_manifest))
        .to_json();
    let (st, body) = conn.request(
        "POST",
        &format!("/v1/ws/{ws}/pull"),
        "application/json",
        req.as_bytes(),
        Duration::from_secs(300),
    )?;
    if st != 200 {
        return Err(format!(
            "F-PULL: HTTP {st}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    let wire_bytes = body.len() as u64;
    if body.is_empty() {
        return Ok((0, 0));
    }
    let stats = unpack_slice(&body, local_dst)?;
    if !stats.unpacked.is_empty() {
        merge_hash_cache_entries(&cache_path, &stats.unpacked, DEFAULT_SCAN_MEM_BUDGET_BYTES);
    }
    Ok((stats.files, wire_bytes))
}

pub struct SubmitOpts {
    pub id: String,
    pub workspace: String,
    pub cmd: String,
    pub shell: Option<String>,
    pub subdir: String,
    pub priority: String,
    pub threads: Option<u32>,
    pub timeout_secs: u64,
    pub log_cap_mb: u64,
    pub force_rerun: bool,
    pub min_ram_mb: Option<u64>,
    pub min_disk_mb: Option<u64>,
    pub env: Vec<(String, String)>,
    pub require_tools: Vec<String>,
    pub require_arch: Option<String>,
    pub overflow_ram_override: Option<u64>,
}

pub fn gen_job_id(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("{prefix}_{ts:x}_{}", std::process::id())
}

pub enum SubmitOutcome {
    Accepted(J),
    /// Explicit pre-execution rejection (429 concurrency / 503 RAM/disk/thermal/quarantine): safe to overflow!
    PreExecRejected(u16, String),
    /// HTTP 409 duplicate / 400 bad input / 401 auth: hard client error, do NOT overflow!
    HardError(String),
    /// Transport failure after POST sent: job execution status is UNKNOWN, NEVER auto-overflow (P0-04)!
    UnknownAmbiguous(String),
}

pub fn submit_on_conn(conn: &mut ClientConn, opts: &SubmitOpts, shell: &str) -> SubmitOutcome {
    let mut env_obj = J::obj();
    for (k, v) in &opts.env {
        env_obj = env_obj.with(k, J::s(v));
    }
    let mut req = J::obj()
        .with("id", J::s(&opts.id))
        .with("workspace", J::s(&opts.workspace))
        .with("cmd", J::s(&opts.cmd))
        .with("shell", J::s(shell))
        .with("priority", J::s(&opts.priority))
        .with("timeout_secs", J::n(opts.timeout_secs))
        .with("log_cap_mb", J::n(opts.log_cap_mb))
        .with("force_rerun", J::b(opts.force_rerun))
        .with("env", env_obj);
    if !opts.subdir.is_empty() {
        req = req.with("subdir", J::s(&opts.subdir));
    }
    if let Some(t) = opts.threads {
        req = req.with("threads", J::n(t as u64));
    }
    if let Some(r) = opts.min_ram_mb {
        req = req.with("min_ram_mb", J::n(r));
    }
    if let Some(d) = opts.min_disk_mb {
        req = req.with("min_disk_mb", J::n(d));
    }
    let payload = req.to_json();
    match conn.request(
        "POST",
        "/v1/jobs/submit",
        "application/json",
        payload.as_bytes(),
        Duration::from_secs(30),
    ) {
        Ok((201, body)) | Ok((200, body)) => match parse_json(&String::from_utf8_lossy(&body)) {
            Ok(j) => SubmitOutcome::Accepted(j),
            Err(e) => SubmitOutcome::UnknownAmbiguous(format!(
                "F-UNKNOWN: job submitted (HTTP 201) but reply JSON unreadable: {e}"
            )),
        },
        Ok((st, body)) => {
            let txt = String::from_utf8_lossy(&body).to_string();
            if is_pre_exec_admission_rejection(st, &txt) {
                SubmitOutcome::PreExecRejected(st, txt)
            } else {
                SubmitOutcome::HardError(format!("F-SUBMIT: HTTP {st}: {txt}"))
            }
        }
        Err(e) => SubmitOutcome::UnknownAmbiguous(format!(
            "F-UNKNOWN: transport failed after POST /v1/jobs/submit ({e}); check `pcompute status {}` before retrying — auto-overflow blocked (INV-02)",
            opts.id
        )),
    }
}

/// Routes a job across `fleet` (`--node auto`) or a named node, syncing to the chosen node
/// and overflowing ONLY on pre-flight saturation or explicit pre-exec admission rejection!
pub fn route_sync_and_submit(
    fleet: &FleetConfig,
    node_selector: &str,
    sync_dir: Option<&Path>,
    excludes: &[String],
    force_hash: bool,
    opts: &SubmitOpts,
) -> Result<(NodeConfig, ClientConn, NodeProbeResult, J), (i32, String)> {
    let candidates: Vec<NodeConfig> = if node_selector == "auto" {
        fleet.nodes.clone()
    } else {
        match fleet.nodes.iter().find(|n| n.name == node_selector) {
            Some(n) => vec![n.clone()],
            None => {
                return Err((
                    2,
                    format!("F-CONFIG: node '{node_selector}' not found in nodes.json"),
                ))
            }
        }
    };

    let auto_mode = node_selector == "auto";
    let mut skip_reasons: Vec<String> = Vec::new();

    for node in candidates {
        let (mut conn, probe) = match connect_node(&node) {
            Ok(pair) => pair,
            Err(e) => {
                if !auto_mode || e.starts_with("F-AUTH:") || e.starts_with("F-NODE-ID-MISMATCH:") {
                    return Err((3, e));
                }
                skip_reasons.push(format!("{}: unreachable ({e})", node.name));
                continue;
            }
        };

        let resolved_shell = match &opts.shell {
            Some(s) => s.clone(),
            None => {
                if probe.caps.os == "windows" {
                    "cmd".into()
                } else {
                    "sh".into()
                }
            }
        };

        if let Err(reason) = node_matches_requirements(
            &probe.caps,
            &resolved_shell,
            &opts.require_tools,
            opts.require_arch.as_deref(),
        ) {
            if !auto_mode {
                return Err((2, format!("F-CAPABILITY: node '{}': {reason}", node.name)));
            }
            skip_reasons.push(format!("{}: {reason}", node.name));
            continue;
        }

        if auto_mode {
            let ram_floor = opts.overflow_ram_override.unwrap_or(node.overflow_ram_mb);
            if let Some(free_ram) = probe.caps.ram_free_mb {
                if free_ram < ram_floor {
                    let msg = format!(
                        "{}: ram_free={}MB < overflow_ram={}MB -> overflowing",
                        node.name, free_ram, ram_floor
                    );
                    eprintln!("[pcompute] {msg}");
                    skip_reasons.push(msg);
                    continue;
                }
            }
            if let (Some(act), Some(max_c)) = (probe.caps.active_jobs, probe.caps.max_concurrent) {
                if act >= max_c {
                    let msg = format!(
                        "{}: slots saturated ({act}/{max_c}) -> overflowing",
                        node.name
                    );
                    eprintln!("[pcompute] {msg}");
                    skip_reasons.push(msg);
                    continue;
                }
            }
        }

        if let Some(dir) = sync_dir {
            let t_sync = Instant::now();
            let (uploaded, wire_b, total_f) = sync_push_conn(
                &mut conn,
                &probe.caps.os,
                &opts.workspace,
                dir,
                excludes,
                force_hash,
            )
            .map_err(|e| (3, e))?;
            eprintln!(
                "[pcompute] node={} ({}) sync ws={} files={}/{} wire={}B ({}ms)",
                node.name,
                probe.transport,
                opts.workspace,
                uploaded,
                total_f,
                wire_b,
                t_sync.elapsed().as_millis()
            );
        }

        match submit_on_conn(&mut conn, opts, &resolved_shell) {
            SubmitOutcome::Accepted(j) => {
                eprintln!(
                    "[pcompute] dispatched job={} -> node={} ({} {}/{})",
                    opts.id, node.name, probe.transport, probe.caps.os, probe.caps.arch
                );
                return Ok((node, conn, probe, j));
            }
            SubmitOutcome::PreExecRejected(st, txt) => {
                if !auto_mode {
                    return Err((3, format!("F-GATE: node '{}' HTTP {st}: {txt}", node.name)));
                }
                let msg = format!(
                    "{}: pre-exec rejected (HTTP {st}) -> overflowing",
                    node.name
                );
                eprintln!("[pcompute] {msg}");
                skip_reasons.push(msg);
                continue;
            }
            SubmitOutcome::HardError(e) => return Err((2, e)),
            SubmitOutcome::UnknownAmbiguous(e) => return Err((3, e)),
        }
    }

    Err((
        3,
        format!(
            "F-NO-NODE: no eligible node accepted job (checked: {})",
            skip_reasons.join(" | ")
        ),
    ))
}

pub fn wait_job(conn: &mut ClientConn, id: &str, max_wait_secs: u64) -> Result<J, String> {
    let deadline = Instant::now() + Duration::from_secs(max_wait_secs);
    loop {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .map(|d| d.as_secs().min(25))
            .unwrap_or(0);
        let path = format!("/v1/jobs/{id}/wait?timeout={}", rem.max(1));
        let (st, body) = conn.request("GET", &path, "", &[], Duration::from_secs(rem + 15))?;
        if st != 200 {
            return Err(format!(
                "F-WAIT: HTTP {st}: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        let j = parse_json(&String::from_utf8_lossy(&body))?;
        let job = j.get("job").unwrap_or(&j);
        if job.bool_of("terminal").unwrap_or(false) {
            return Ok(job.clone());
        }
        if Instant::now() >= deadline {
            return Ok(job.clone());
        }
    }
}

pub fn fetch_logs(conn: &mut ClientConn, id: &str, tail: u64) -> Result<(String, String), String> {
    let path = format!("/v1/jobs/{id}/logs?tail={tail}");
    let (st, body) = conn.request("GET", &path, "", &[], Duration::from_secs(30))?;
    if st != 200 {
        return Err(format!(
            "F-LOGS: HTTP {st}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    let txt = String::from_utf8_lossy(&body);
    let j = parse_json(&txt)?;
    let out = j.str_of("stdout").unwrap_or("").to_string();
    let err = j.str_of("stderr").unwrap_or("").to_string();
    Ok((out, err))
}

pub fn print_nodes_table(fleet: &FleetConfig) {
    println!(
        "{:<12} {:<10} {:<15} {:<14} {:<10} {:<12} {:<8} {:<10} STATUS",
        "NODE", "TRANSPORT", "OS/ARCH", "RAM(FREE/TOT)", "DISK_FREE", "TEMP(C/B)", "SLOTS", "CPUS"
    );
    let results: Vec<Result<NodeProbeResult, String>> = thread::scope(|s| {
        let handles: Vec<_> = fleet
            .nodes
            .iter()
            .map(|n| s.spawn(move || connect_node(n).map(|(_c, p)| p)))
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("F-INTERNAL: probe thread panicked".into()))
            })
            .collect()
    });
    for (n, res) in fleet.nodes.iter().zip(results) {
        match res {
            Ok(p) => {
                let ram = format!(
                    "{}/{}MB",
                    p.caps.ram_free_mb.unwrap_or(0),
                    p.health.u64_of("ram_total_mb").unwrap_or(0)
                );
                let disk = format!("{}GB", p.caps.disk_free_mb.unwrap_or(0) / 1024);
                let ct = p
                    .health
                    .get("cpu_temp_c")
                    .and_then(|v| match v {
                        J::Num(x) => Some(format!("{x:.0}")),
                        _ => None,
                    })
                    .unwrap_or_else(|| "-".into());
                let bt = p
                    .health
                    .get("batt_temp_c")
                    .and_then(|v| match v {
                        J::Num(x) => Some(format!("{x:.0}")),
                        _ => None,
                    })
                    .unwrap_or_else(|| "-".into());
                let slots = format!(
                    "{}/{}",
                    p.caps.active_jobs.unwrap_or(0),
                    p.caps.max_concurrent.unwrap_or(0)
                );
                let cpus = p.health.str_of("cpus_allowed").unwrap_or("-");
                let status = if p.caps.quarantined {
                    "QUARANTINED"
                } else if p.caps.thermal_throttled {
                    "THERMAL_HOLD"
                } else {
                    "READY"
                };
                println!(
                    "{:<12} {:<10} {:<15} {:<14} {:<10} {:<12} {:<8} {:<10} {} ({}ms)",
                    n.name,
                    p.transport,
                    format!("{}/{}", p.caps.os, p.caps.arch),
                    ram,
                    disk,
                    format!("{ct}/{bt}C"),
                    slots,
                    cpus,
                    status,
                    p.rtt_ms
                );
            }
            Err(e) => {
                println!(
                    "{:<12} {:<10} {:<15} {:<14} {:<10} {:<12} {:<8} {:<10} DOWN ({})",
                    n.name, "-", "-", "-", "-", "-", "-", "-", e
                );
            }
        }
    }
}

pub fn print_doctor(node: &NodeConfig) -> i32 {
    println!("=== pocket-compute doctor: {} ===", node.name);
    match connect_node(node) {
        Ok((_c, p)) => {
            println!("  transport      : {} (rtt={}ms)", p.transport, p.rtt_ms);
            println!(
                "  version        : {}",
                p.health.str_of("version").unwrap_or("?")
            );
            println!(
                "  node_id        : {}",
                p.health.str_of("node_id").unwrap_or("(legacy)")
            );
            println!("  os / arch      : {} / {}", p.caps.os, p.caps.arch);
            println!("  shells         : {:?}", p.caps.shells);
            println!("  tools          : {:?}", p.caps.tools);
            let cpus = p.health.str_of("cpus_allowed").unwrap_or("unknown");
            println!("  cpus_allowed   : {cpus}");
            if p.caps.os == "android" && (cpus == "0-2" || cpus == "0-3") {
                println!("  [WARN] Android cpuset trapped on little cores ({cpus})! Ensure Termux Foreground Service / wake-lock is active.");
            }
            println!(
                "  ram            : free={}MB / total={}MB (overflow_ram={}MB)",
                p.caps.ram_free_mb.unwrap_or(0),
                p.health.u64_of("ram_total_mb").unwrap_or(0),
                node.overflow_ram_mb
            );
            println!(
                "  disk           : free={}GB / total={}GB",
                p.caps.disk_free_mb.unwrap_or(0) / 1024,
                p.health.u64_of("disk_total_mb").unwrap_or(0) / 1024
            );
            let fmt_t = |k: &str| {
                p.health
                    .get(k)
                    .and_then(|v| match v {
                        J::Num(x) => Some(format!("{x:.1}C")),
                        _ => None,
                    })
                    .unwrap_or_else(|| "-".into())
            };
            println!(
                "  thermal        : cpu={} batt={} throttled={}",
                fmt_t("cpu_temp_c"),
                fmt_t("batt_temp_c"),
                p.caps.thermal_throttled
            );
            println!(
                "  jobs           : active={}/{} dirty={} quarantined={}",
                p.caps.active_jobs.unwrap_or(0),
                p.caps.max_concurrent.unwrap_or(0),
                p.health.u64_of("dirty_jobs").unwrap_or(0),
                p.caps.quarantined
            );
            if p.caps.quarantined {
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("  [FAIL] {e}");
            3
        }
    }
}

pub fn print_job_summary(job: &J) -> i32 {
    let id = job.str_of("id").unwrap_or("?");
    let phase_s = job.str_of("phase").unwrap_or("failed");
    let phase = JobPhase::parse(phase_s).unwrap_or(JobPhase::Failed);
    let elapsed = job.u64_of("elapsed_ms").unwrap_or(0);
    let code_s = match job.i64_of("exit_code") {
        Some(c) => c.to_string(),
        None => "-".into(),
    };
    let detail = job.str_of("error_detail").unwrap_or("");
    if detail.is_empty() {
        eprintln!("[pcompute] job={id} phase={phase_s} exit={code_s} elapsed={elapsed}ms");
    } else {
        eprintln!(
            "[pcompute] job={id} phase={phase_s} exit={code_s} elapsed={elapsed}ms ({detail})"
        );
    }
    phase.cli_exit_code()
}
