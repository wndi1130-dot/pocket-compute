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
//! - W7: secret-like names are dropped from every push whatever the excludes say, and a job
//!   waiting for a busy slot keeps the same failure message it had before it could wait.

use crate::json::{parse_json, J};
use crate::proto::{
    manifest_to_json, merge_hash_cache_entries, pack_files_to_vec, scan_manifest,
    send_http_request, unpack_slice, FileEntry, Manifest, DEFAULT_EXCLUDES,
    DEFAULT_SCAN_MEM_BUDGET_BYTES, MAX_CONTROL_BODY_BYTES, MAX_UPLOAD_BODY_BYTES,
};
use crate::queue::{self, Next, Verdict, WaitPolicy};
use crate::secret::is_secret_rel;
use crate::sha256::hex_of;
use crate::shq::quote_argv;
use crate::vsm::{
    find_case_collision, gate_outlasts_a_wait, is_pre_exec_admission_rejection,
    node_matches_requirements, valid_ident, JobPhase, NodeHealthCaps, MAX_CMD_BYTES,
};
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CLIENT_IDLE_RECONNECT_SECS: u64 = 10;
/// Hard limit for one `adb.exe` call. `connect_node` runs these, and the sync retry loop calls
/// `connect_node` to reconnect, so a wedged adb must not be able to hang either.
const ADB_CMD_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a sync waits for another local `pcompute` that is syncing the same (node, ws).
const SYNC_LOCK_WAIT: Duration = Duration::from_secs(30 * 60);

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
    pub(crate) fn connect_raw(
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
        let t0 = Instant::now();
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
                    .map_err(|e2| format!("F-NET: HTTP GET {path} retry failed: {e2}"))?;
                    let wants_close = resp
                        .headers
                        .get("connection")
                        .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
                    self.poisoned = wants_close;
                    self.last_used = Instant::now();
                    Ok((resp.status, resp.body))
                } else {
                    Err(format!(
                        "F-NET: HTTP {method} {path} failed after {}ms (body={}B): {e}",
                        t0.elapsed().as_millis(),
                        body.len()
                    ))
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

/// After a child exits, its pipes are read until EOF or the call's deadline, but for at least
/// this long. Its own writes are already in the pipes by then, so EOF comes at once unless a
/// descendant inherited a pipe; the floor keeps a child that exits just before its deadline
/// from losing output to reader threads that a loaded machine schedules late.
const PIPE_DRAIN_MIN: Duration = Duration::from_secs(2);

type PipeSink = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;

/// Reads a child pipe into a shared buffer as bytes arrive (not `read_to_end`), so what the
/// child wrote stays available even when EOF never comes. An interrupted read is retried, as
/// `read_to_end` does; any other error ends the pipe. The receiver reports the end.
fn collect_pipe<R: Read + Send + 'static>(pipe: Option<R>) -> (PipeSink, mpsc::Receiver<()>) {
    let sink = PipeSink::default();
    let (eof_tx, eof_rx) = mpsc::channel();
    if let Some(mut p) = pipe {
        let buf = sink.clone();
        thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match p.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = eof_tx.send(());
        });
    }
    (sink, eof_rx)
}

/// Kills a child that outlived its deadline and gives it 2 s to be reaped. One that cannot be
/// reaped by then is left behind (its handle closes on drop) rather than waited on forever.
fn kill_and_reap(child: &mut std::process::Child) {
    let _ = child.kill();
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        match child.try_wait() {
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Ok(Some(_)) | Err(_) => return,
        }
    }
}

/// `Command::output()` with a deadline: the child is killed once `timeout` passes. Once it has
/// exited, its pipes are read until EOF, which comes at once unless a descendant inherited one
/// (an adb client that forks its server can hand its pipes to a process that outlives it).
/// Then whatever arrived by the deadline, and at least `PIPE_DRAIN_MIN` after the exit, is
/// returned, and that pipe's reader thread lingers until EOF. A short fixed grace is not used:
/// it dropped the output of children that had exited normally whenever the reader threads
/// were scheduled late.
fn output_with_deadline(cmd: &mut Command, timeout: Duration) -> Result<Output, String> {
    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn failed: {e}"))?;
    let (out_buf, out_eof) = collect_pipe(child.stdout.take());
    let (err_buf, err_eof) = collect_pipe(child.stderr.take());
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                kill_and_reap(&mut child);
                return Err(format!(
                    "timed out after {}ms (killed)",
                    timeout.as_millis()
                ));
            }
            Err(e) => {
                kill_and_reap(&mut child);
                return Err(format!("wait failed: {e}"));
            }
        }
    };
    let drained_by = deadline.max(Instant::now() + PIPE_DRAIN_MIN);
    let _ = out_eof.recv_timeout(drained_by.saturating_duration_since(Instant::now()));
    let _ = err_eof.recv_timeout(drained_by.saturating_duration_since(Instant::now()));
    let take = |b: &PipeSink| std::mem::take(&mut *b.lock().unwrap_or_else(|e| e.into_inner()));
    Ok(Output {
        status,
        stdout: take(&out_buf),
        stderr: take(&err_buf),
    })
}

fn adb_device_online(adb: &str, serial: &str) -> bool {
    output_with_deadline(
        Command::new(adb).args(["-s", serial, "get-state"]),
        ADB_CMD_TIMEOUT,
    )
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
    if let Ok(out) = output_with_deadline(
        Command::new(adb).args(["-s", serial, "forward", "--list"]),
        ADB_CMD_TIMEOUT,
    ) {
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
    let out = output_with_deadline(
        Command::new(adb).args([
            "-s",
            serial,
            "forward",
            "--no-rebind",
            &want_local,
            &want_remote,
        ]),
        ADB_CMD_TIMEOUT,
    )
    .map_err(|e| format!("F-ADB: forward {e}"))?;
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
    hash_cache_path_in(&default_state_dir(), local_dir)
}

pub fn hash_cache_path_in(state_dir: &Path, local_dir: &Path) -> PathBuf {
    let canon = fs::canonicalize(local_dir).unwrap_or_else(|_| local_dir.to_path_buf());
    let key = hex_of(canon.to_string_lossy().as_bytes());
    state_dir
        .join("cache")
        .join(format!("ws_{}.json", &key[..16]))
}

/// Bounds that keep every upload request short and small, so one tunnel hiccup costs at most
/// one bounded batch instead of the whole delta. Defaults come from the 2026-12-03 oldlap
/// incident: a single 30 MB upload POST over the SSH tunnel died with os error 10054 when the
/// main PC <-> oldlap link stalled for 13-29 s, and nothing resumed it.
#[derive(Debug, Clone)]
pub struct SyncTuning {
    /// Max raw (pre-LZ4) bytes per upload POST. A single larger file still travels alone and,
    /// after a drop, is resent whole: OCPK1 has no partial-file resume.
    pub batch_max_raw_bytes: u64,
    /// Max files per upload POST.
    pub batch_max_files: usize,
    /// Max manifest entries per diff POST.
    pub diff_max_entries: usize,
    /// Max serialized diff body. Both daemons answer control bodies over 4 MiB
    /// (`MAX_CONTROL_BODY_BYTES`) with 413 and close the socket mid-body, which the client
    /// sees as a bare connection reset.
    pub diff_max_body_bytes: usize,
    /// Total tries of the diff -> upload round, failed reconnects included (1 = never retry).
    pub max_attempts: u32,
    /// No new try starts once this much time has passed since the first failure (or would have
    /// passed by the end of the next backoff). A try already running is not cut short: each of
    /// its I/O calls is bounded by the socket timeouts, but a link that keeps trickling bytes
    /// can stretch it, so this is not an absolute deadline.
    pub retry_window: Duration,
    /// Wait before retry n (1-based); the last value repeats.
    pub backoff: Vec<Duration>,
}

impl Default for SyncTuning {
    fn default() -> Self {
        Self {
            batch_max_raw_bytes: 8 * 1024 * 1024,
            batch_max_files: 1000,
            // One diff for ordinary trees (12k Unity paths is one body), as before batching:
            // oldlapd rescans the whole remote tree for every diff request, so smaller pieces
            // would multiply scans. What binds a piece is the daemons' 24 MiB JSON parse
            // budget, about 816 B per entry: short keys hit it at 30,836 entries while still
            // under 3 MiB (measured, `measure_diff_parse_capacity`). At 20,000 entries and 3 MiB
            // the charge stays under about 19.4 MB (816 B plus 2 B per key byte) whatever the
            // mix of key lengths, over 20% below the budget with the default excludes.
            diff_max_entries: 20_000,
            diff_max_body_bytes: 3 * 1024 * 1024,
            // 1+2+4+8+15+15+15 s of backoff (plus up to ~20 s per reconnect) outlasts the 29 s
            // outage observed on 2026-12-03 with room to spare.
            max_attempts: 8,
            retry_window: Duration::from_secs(10 * 60),
            backoff: [1u64, 2, 4, 8, 15]
                .iter()
                .map(|s| Duration::from_secs(*s))
                .collect(),
        }
    }
}

/// What to push, and where on the node.
pub struct SyncSpec<'a> {
    /// Remote OS (`windows` turns on the case-collision guard).
    pub target_os: &'a str,
    pub ws: &'a str,
    pub local_dir: &'a Path,
    pub excludes: &'a [String],
    pub force_hash: bool,
    /// Local hash cache file; `None` uses the per-user cache under `~/.pocket-compute/cache`.
    pub cache_path: Option<PathBuf>,
    /// Already scanned tree; `Some` pushes it as is, so files created since the scan stay behind.
    pub manifest: Option<&'a Manifest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncStats {
    /// Local files scanned.
    pub total_files: usize,
    /// Files the node lacked at the first successful diff (the delta).
    pub needed_files: usize,
    /// Files carried by upload POSTs the node acknowledged. Not always `needed_files`: it is
    /// lower when an acknowledgement was lost after the node had applied the batch (the next
    /// diff no longer lists those files), and higher if the node lost acknowledged files
    /// between rounds.
    pub files_sent: usize,
    /// Body bytes of acknowledged upload POSTs (same basis as `files_sent`).
    pub wire_bytes: u64,
    /// Acknowledged upload POSTs (same basis as `files_sent`).
    pub batches: usize,
    /// Reconnect-and-resume rounds taken.
    pub retries: u32,
}

/// Why one sync round stopped.
#[derive(Debug)]
enum SyncFault {
    /// Transport drop or explicit back-pressure: reconnect, re-diff, resume.
    Retryable(String),
    /// Nothing a retry can fix (auth, limits, bad input, local I/O).
    Fatal(String),
}

/// Pure: may this non-200 reply be retried after a reconnect? Explicit back-pressure, and a
/// daemon going away (usually to restart): mid-upload that same `F-SHUTTING-DOWN` 503 reads as
/// a reset, which is retried, so a 503 read in full is retried too.
fn reply_is_retryable(status: u16, body: &str) -> bool {
    status == 429
        || (status == 503 && (body.contains("F-BUSY") || body.contains("F-SHUTTING-DOWN")))
}

/// Pure: errors from re-establishing the node that make further retries pointless.
fn reconnect_error_is_fatal(e: &str) -> bool {
    [
        "F-AUTH:",
        "F-NODE-ID-MISMATCH:",
        "F-CONFIG:",
        "F-INPUT:",
        "F-DEPLOY-PENDING:",
    ]
    .iter()
    .any(|p| e.starts_with(p))
}

/// Pure: a daemon awaiting a deploy commit refuses every upload with `503 F-DEPLOY-PENDING`,
/// and both daemons send it before reading the body, so a large batch sees only a reset.
/// Health still answers 200 but flags `deploy_pending` (oldlapd 1.10.1 too), which is how a
/// reconnect tells this apart from a network drop.
fn refuse_deploy_pending(node: &str, health: &J) -> Result<(), String> {
    if health.bool_of("deploy_pending") == Some(true) {
        Err(format!(
            "F-DEPLOY-PENDING: node '{node}' is awaiting a deploy commit and refuses uploads"
        ))
    } else {
        Ok(())
    }
}

/// Pure: wait before retry `n` (1-based); the last configured value repeats, none = no wait.
fn backoff_before_retry(backoff: &[Duration], n: u32) -> Duration {
    let idx = (n.max(1) as usize - 1).min(backoff.len().saturating_sub(1));
    backoff.get(idx).copied().unwrap_or(Duration::ZERO)
}

/// Pure: splits `need` (kept in order) into upload batches of at most `max_files` files and
/// `max_raw` raw bytes; a single file larger than `max_raw` forms a batch of its own.
fn plan_upload_batches(
    need: &[String],
    man: &Manifest,
    max_raw: u64,
    max_files: usize,
) -> Vec<Vec<String>> {
    let max_files = max_files.max(1);
    let mut batches = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut cur_raw = 0u64;
    for rel in need {
        let size = man.get(rel).map(|e| e.size).unwrap_or(0);
        if !cur.is_empty() && (cur.len() >= max_files || cur_raw.saturating_add(size) > max_raw) {
            batches.push(std::mem::take(&mut cur));
            cur_raw = 0;
        }
        cur_raw = cur_raw.saturating_add(size);
        cur.push(rel.clone());
    }
    if !cur.is_empty() {
        batches.push(cur);
    }
    batches
}

fn diff_body(entries: &[(&String, &FileEntry)], excludes: &[String], force_hash: bool) -> String {
    let chunk: Manifest = entries
        .iter()
        .map(|(k, e)| ((*k).clone(), (*e).clone()))
        .collect();
    J::obj()
        .with("manifest", manifest_to_json(&chunk))
        .with("excludes", J::Arr(excludes.iter().map(J::s).collect()))
        .with("force_hash", J::b(force_hash))
        .to_json()
}

/// Most JSON an exclude list may take, since every diff body repeats it in full.
const MAX_EXCLUDES_JSON_BYTES: usize = 64 * 1024;

/// Pure: `(json_len, cap)` when the exclude list is too long to repeat in every diff body. The
/// cap is a quarter of the size at which bodies split, and 64 KiB at most: a list near the split
/// size would make the planner split the tree into one-entry bodies that each repeat it (a
/// 4.5 MB list over 20,000 files would be some 90 GB of bodies), so it is refused before any
/// body is built.
fn excludes_too_long(excludes: &[String], max_body_bytes: usize) -> Option<(usize, usize)> {
    let len = J::Arr(excludes.iter().map(J::s).collect()).to_json().len();
    let cap = (max_body_bytes / 4).min(MAX_EXCLUDES_JSON_BYTES);
    (len > cap).then_some((len, cap))
}

/// Pure: serialized diff bodies covering `man` in order. Each holds at most `max_entries`
/// entries and, unless it is a single entry, at most `max_bytes` bytes (measured on the real
/// serializer, which writes non-ASCII paths as `\uXXXX`). An empty tree still yields one body
/// so the node sees a diff round-trip exactly as before.
fn plan_diff_bodies(
    man: &Manifest,
    excludes: &[String],
    force_hash: bool,
    max_entries: usize,
    max_bytes: usize,
) -> Vec<String> {
    let entries: Vec<(&String, &FileEntry)> = man.iter().collect();
    if entries.is_empty() {
        return vec![diff_body(&[], excludes, force_hash)];
    }
    let mut bodies = Vec::new();
    let mut stack: Vec<&[(&String, &FileEntry)]> =
        entries.chunks(max_entries.max(1)).rev().collect();
    while let Some(slice) = stack.pop() {
        let body = diff_body(slice, excludes, force_hash);
        if body.len() > max_bytes && slice.len() > 1 {
            let (head, tail) = slice.split_at(slice.len() / 2);
            stack.push(tail);
            stack.push(head);
        } else {
            bodies.push(body);
        }
    }
    bodies
}

/// Strict read of a 200 diff reply: `need` must be an array of paths from the local manifest.
/// A reply without it, or with anything else in it, is a protocol error and never "nothing
/// needed", which would report success without sending a byte.
fn need_from_diff_reply(rep: &J, man: &Manifest) -> Result<Vec<String>, String> {
    let Some(arr) = rep.arr_of("need") else {
        return Err("reply has no \"need\" array".into());
    };
    arr.iter()
        .map(|x| match x {
            J::Str(s) if man.contains_key(s) => Ok(s.clone()),
            J::Str(s) => Err(format!(
                "reply needs '{s}', which is not in the local manifest"
            )),
            other => Err(format!(
                "reply \"need\" holds a non-path value: {}",
                other.to_json()
            )),
        })
        .collect()
}

fn check_sync_reply(status: u16, body: &[u8], label: &str) -> Result<(), SyncFault> {
    if status == 200 {
        return Ok(());
    }
    let txt = String::from_utf8_lossy(body);
    let msg = format!("F-SYNC: {label} HTTP {status}: {txt}");
    if reply_is_retryable(status, &txt) {
        Err(SyncFault::Retryable(msg))
    } else {
        Err(SyncFault::Fatal(msg))
    }
}

/// One diff -> upload round over `conn`. Progress persists on the node: every acknowledged
/// batch is already unpacked there, so the next round's diff lists only what is still missing.
fn sync_round(
    conn: &mut ClientConn,
    man: &Manifest,
    spec: &SyncSpec,
    tuning: &SyncTuning,
    stats: &mut SyncStats,
    first_diff_done: &mut bool,
) -> Result<(), SyncFault> {
    let diff_path = format!("/v1/ws/{}/diff", spec.ws);
    if let Some((len, cap)) = excludes_too_long(spec.excludes, tuning.diff_max_body_bytes) {
        return Err(SyncFault::Fatal(format!(
            "F-INPUT: the exclude list for ws={} is {len} bytes as JSON, over the {cap} bytes every diff request may repeat (shorten the --exclude list)",
            spec.ws
        )));
    }
    let bodies = plan_diff_bodies(
        man,
        spec.excludes,
        spec.force_hash,
        tuning.diff_max_entries,
        tuning.diff_max_body_bytes,
    );
    // Pieces are capped, but every piece repeats the exclude list and a lone entry is never
    // split: whatever still exceeds the daemons' control cap would only earn a 413 and a reset.
    if let Some(b) = bodies.iter().find(|b| b.len() > MAX_CONTROL_BODY_BYTES) {
        return Err(SyncFault::Fatal(format!(
            "F-INPUT: a diff request for ws={} would be {} bytes, over the node's {} byte control cap (shorten the --exclude list)",
            spec.ws,
            b.len(),
            MAX_CONTROL_BODY_BYTES
        )));
    }
    let n_diff = bodies.len();
    let mut need = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let label = format!("diff {}/{n_diff}", i + 1);
        let (st, rbody) = conn
            .request(
                "POST",
                &diff_path,
                "application/json",
                body.as_bytes(),
                Duration::from_secs(120),
            )
            .map_err(|e| SyncFault::Retryable(format!("{e} [{label}]")))?;
        check_sync_reply(st, &rbody, &label)?;
        let rep = parse_json(&String::from_utf8_lossy(&rbody))
            .map_err(|e| SyncFault::Fatal(format!("F-SYNC: {label} reply: {e}")))?;
        need.extend(
            need_from_diff_reply(&rep, man)
                .map_err(|e| SyncFault::Fatal(format!("F-SYNC: {label} {e}")))?,
        );
    }
    if !*first_diff_done {
        stats.needed_files = need.len();
        *first_diff_done = true;
    }

    let batches = plan_upload_batches(
        &need,
        man,
        tuning.batch_max_raw_bytes,
        tuning.batch_max_files,
    );
    let n_up = batches.len();
    if n_up > 1 {
        eprintln!(
            "[pcompute] sync ws={}: sending {} file(s) in {n_up} batches",
            spec.ws,
            need.len()
        );
    }
    let upload_path = format!("/v1/ws/{}/upload", spec.ws);
    for (i, batch) in batches.iter().enumerate() {
        let label = format!("upload batch {}/{n_up} ({} files)", i + 1, batch.len());
        let (pack, pstats) = pack_files_to_vec(spec.local_dir, batch, man, MAX_UPLOAD_BODY_BYTES)
            .map_err(SyncFault::Fatal)?;
        let (st, rbody) = conn
            .request(
                "POST",
                &upload_path,
                "application/octet-stream",
                &pack,
                Duration::from_secs(300),
            )
            .map_err(|e| SyncFault::Retryable(format!("{e} [{label}]")))?;
        check_sync_reply(st, &rbody, &label)?;
        stats.batches += 1;
        stats.files_sent += batch.len();
        stats.wire_bytes += pstats.wire_bytes;
    }
    Ok(())
}

/// The error a sync ends with once it stops retrying: the last failure, how far it got, and
/// that rerunning resumes.
fn sync_gave_up(
    last_err: &str,
    ws: &str,
    attempts: u32,
    spent: Duration,
    stats: &SyncStats,
) -> String {
    format!(
        "{last_err} (sync ws={ws} gave up after {attempts} attempt(s) and {}s of retrying; node acknowledged {}/{} needed file(s); rerunning resumes from the diff)",
        spent.as_secs(),
        stats.files_sent.min(stats.needed_files),
        stats.needed_files
    )
}

/// Names in `manifest` that must stay here, judged by the whole path: below `~/.aws` the relative
/// name is only `credentials`.
fn secret_names(local_dir: &Path, manifest: &Manifest) -> Vec<String> {
    let full = fs::canonicalize(local_dir).unwrap_or_else(|_| local_dir.to_path_buf());
    let base = if full.is_file() {
        full.parent().unwrap_or(&full)
    } else {
        &full
    };
    let base = base.to_string_lossy().replace('\\', "/");
    let secret = |k: &&String| is_secret_rel(&format!("{base}/{k}"));
    manifest.keys().filter(secret).cloned().collect()
}

/// Scans `local_dir` for a push and drops every secret-like name from what may be sent, whatever
/// the exclude list says: those names never leave this machine. Returns the pushed manifest and
/// the blocked names, sorted.
pub fn scan_for_push(
    local_dir: &Path,
    excludes: &[String],
    cache_path: Option<&Path>,
    force_hash: bool,
) -> Result<(Manifest, Vec<String>), String> {
    let default_cache;
    let path: &Path = match cache_path {
        Some(p) => p,
        None => {
            default_cache = local_hash_cache_path(local_dir);
            &default_cache
        }
    };
    let mut manifest = scan_manifest(local_dir, excludes, Some(path), force_hash)?;
    let blocked = secret_names(local_dir, &manifest);
    for rel in &blocked {
        manifest.remove(rel);
    }
    Ok((manifest, blocked))
}

/// Names `scan_for_push` blocked, at most 10, with a count of the rest.
pub fn report_blocked_secrets(blocked: &[String]) {
    if blocked.is_empty() {
        return;
    }
    let shown: Vec<&str> = blocked.iter().take(10).map(String::as_str).collect();
    let rest = blocked.len() - shown.len();
    let more = if rest > 0 {
        format!(" (+{rest} more)")
    } else {
        String::new()
    };
    eprintln!(
        "[pcompute] not sent (secret-like name): {}{more}",
        shown.join(", ")
    );
}

/// Pushes `spec.local_dir` to the node behind `conn` in bounded diff/upload requests. On a
/// transport drop (or explicit back-pressure) it swaps in a fresh connection from `reconnect`,
/// re-diffs, and sends only what the node still lacks. It stops after `tuning.max_attempts`
/// tries, and starts no new try once `tuning.retry_window` has passed since the first failure.
/// `ClientConn::request` itself still never retries a POST: resuming here is safe because diff
/// is read-only and the node unpacks each upload into place file by file (`.ocpart` + rename).
pub fn sync_push_conn(
    conn: &mut ClientConn,
    reconnect: &mut dyn FnMut() -> Result<ClientConn, String>,
    spec: &SyncSpec,
    tuning: &SyncTuning,
) -> Result<SyncStats, String> {
    let scanned;
    let manifest = match spec.manifest {
        Some(m) => {
            let secret = secret_names(spec.local_dir, m);
            if !secret.is_empty() {
                return Err(format!("F-SECRET: not sent: {}", secret.join(", ")));
            }
            m
        }
        None => {
            let cache_path = spec
                .cache_path
                .clone()
                .unwrap_or_else(|| local_hash_cache_path(spec.local_dir));
            let (found, blocked) = scan_for_push(
                spec.local_dir,
                spec.excludes,
                Some(&cache_path),
                spec.force_hash,
            )?;
            report_blocked_secrets(&blocked);
            scanned = found;
            &scanned
        }
    };
    if spec.target_os == "windows" {
        let keys: Vec<String> = manifest.keys().cloned().collect();
        if let Some((a, b)) = find_case_collision(&keys) {
            return Err(format!(
                "F-CASE-COLLISION: '{}' and '{}' collide on case-insensitive Windows NTFS",
                a, b
            ));
        }
    }
    let mut stats = SyncStats {
        total_files: manifest.len(),
        ..SyncStats::default()
    };
    let max_attempts = tuning.max_attempts.max(1);
    let mut attempt = 1u32;
    let mut first_failure: Option<Instant> = None;
    let mut first_diff_done = false;
    loop {
        let mut last_err = match sync_round(
            conn,
            manifest,
            spec,
            tuning,
            &mut stats,
            &mut first_diff_done,
        ) {
            Ok(()) => return Ok(stats),
            Err(SyncFault::Fatal(e)) => return Err(e),
            Err(SyncFault::Retryable(e)) => e,
        };
        let since = *first_failure.get_or_insert_with(Instant::now);
        loop {
            let spent = since.elapsed();
            let wait = backoff_before_retry(&tuning.backoff, attempt);
            // A try may start only inside the window, so one whose backoff would end at or past
            // it is never started (rather than slept toward and begun late).
            if attempt >= max_attempts || spent.saturating_add(wait) >= tuning.retry_window {
                return Err(sync_gave_up(&last_err, spec.ws, attempt, spent, &stats));
            }
            eprintln!(
                "[pcompute] sync ws={}: {last_err}; reconnecting in {}ms (attempt {}/{max_attempts})",
                spec.ws,
                wait.as_millis(),
                attempt + 1
            );
            thread::sleep(wait);
            // A sleep (or a slow stderr) can overrun the window, so it is checked again right
            // before the reconnect.
            let spent = since.elapsed();
            if spent >= tuning.retry_window {
                return Err(sync_gave_up(&last_err, spec.ws, attempt, spent, &stats));
            }
            attempt += 1;
            match reconnect() {
                Ok(fresh) => {
                    *conn = fresh;
                    stats.retries += 1;
                    break;
                }
                Err(e) if reconnect_error_is_fatal(&e) => return Err(e),
                Err(e) => last_err = e,
            }
        }
    }
}

/// Pure: lock file for one (node, ws) pair. Both parts are reduced to `[A-Za-z0-9_-]`, so a
/// name can never point outside `<state_dir>/locks`, and joined by '.', which that never
/// produces, so two different pairs never share a file.
fn sync_lock_path(state_dir: &Path, node: &str, ws: &str) -> PathBuf {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    state_dir
        .join("locks")
        .join(format!("sync_{}.{}.lock", clean(node), clean(ws)))
}

/// Takes the OS file lock that lets only one local `pcompute` sync a given (node, ws) at a time.
/// Upload batches are separate requests and the node's workspace mutex spans one request only,
/// so two concurrent syncs could otherwise interleave batches and leave a mix of both trees.
/// The OS drops the lock with the handle (crash included), so it never goes stale. The key is
/// the node's name in `nodes.json`: two names for one daemon are not ordered, and neither are
/// syncs from other machines. Nothing is written into the file: Windows locks are mandatory,
/// so other processes could not read a holder PID from it anyway.
fn lock_sync_slot(path: &Path, wait: Duration, what: &str) -> Result<fs::File, String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("F-IO: mkdir {}: {e}", dir.display()))?;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| format!("F-IO: open {}: {e}", path.display()))?;
    let t0 = Instant::now();
    let mut announced = false;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) => {}
            Err(fs::TryLockError::Error(e)) => {
                return Err(format!("F-IO: lock {}: {e}", path.display()));
            }
        }
        let waited = t0.elapsed();
        if waited >= wait {
            return Err(format!(
                "F-SYNC-LOCK: another local pcompute is still syncing {what} after {}s (lock {})",
                waited.as_secs(),
                path.display()
            ));
        }
        if !announced {
            announced = true;
            eprintln!(
                "[pcompute] sync {what}: another local pcompute is syncing the same workspace; waiting up to {}s",
                wait.as_secs()
            );
        }
        thread::sleep(wait.saturating_sub(waited).min(Duration::from_millis(200)));
    }
}

/// How a sync re-establishes its node after a drop: `connect_node` (tunnel respawn, node-id
/// check included), then a node that now refuses uploads ends the sync.
fn reconnect_node_for_sync(node: &NodeConfig) -> Result<(ClientConn, NodeProbeResult), String> {
    let (conn, probe) = connect_node(node)?;
    refuse_deploy_pending(&node.name, &probe.health)?;
    Ok((conn, probe))
}

/// Production entry: `sync_push_conn` with default tuning under the local (node, ws) sync lock,
/// re-establishing the node (SSH tunnel respawn and node-id check included) through
/// `connect_node`. Returns the fresh probe when the connection was replaced, so callers can
/// report the transport actually used.
pub fn sync_push_node(
    node: &NodeConfig,
    conn: &mut ClientConn,
    spec: &SyncSpec,
) -> Result<(SyncStats, Option<NodeProbeResult>), String> {
    sync_push_node_in(&default_state_dir(), node, conn, spec)
}

/// `sync_push_node` with the state directory (home of the sync lock) given by the caller.
pub fn sync_push_node_in(
    state_dir: &Path,
    node: &NodeConfig,
    conn: &mut ClientConn,
    spec: &SyncSpec,
) -> Result<(SyncStats, Option<NodeProbeResult>), String> {
    let what = format!("ws={} to node '{}'", spec.ws, node.name);
    let _slot = lock_sync_slot(
        &sync_lock_path(state_dir, &node.name, spec.ws),
        SYNC_LOCK_WAIT,
        &what,
    )?;
    let mut fresh_probe: Option<NodeProbeResult> = None;
    let stats = {
        let mut reconnect = || {
            reconnect_node_for_sync(node).map(|(c, p)| {
                fresh_probe = Some(p);
                c
            })
        };
        sync_push_conn(conn, &mut reconnect, spec, &SyncTuning::default())?
    };
    Ok((stats, fresh_probe))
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
    /// Program and arguments; when set, the command sent is `quote_argv` of them for the
    /// resolved shell of the node that takes the job.
    pub argv: Option<Vec<String>>,
    /// `--id` came from the user, so it is kept across wait rounds (auto ids are renewed).
    pub id_is_user_supplied: bool,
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
/// A round that accepts nothing asks `queue::next_step` whether to sleep and try again, so a
/// busy slot is waited for instead of failing at once. `UnknownAmbiguous` never reaches that
/// decision: the job may exist on the node, so the error is final.
pub fn route_sync_and_submit(
    fleet: &FleetConfig,
    node_selector: &str,
    sync_dir: Option<&Path>,
    excludes: &[String],
    force_hash: bool,
    opts: &mut SubmitOpts,
    wait: &WaitPolicy,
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
    let mut alive = candidates;
    let started = Instant::now();
    let mut round = 0u32;
    let mut announced = false;
    // A named node's latest gate rejection, kept for the `F-GATE` it still ends with.
    let mut gate: Option<String> = None;

    loop {
        let mut skip_reasons: Vec<String> = Vec::new();
        let mut verdicts: Vec<Verdict> = Vec::new();
        let mut ineligible: Vec<String> = Vec::new();

        for node in &alive {
            let (mut conn, mut probe) = match connect_node(node) {
                Ok(pair) => pair,
                Err(e) => {
                    if !auto_mode
                        || e.starts_with("F-AUTH:")
                        || e.starts_with("F-NODE-ID-MISMATCH:")
                    {
                        return Err((3, e));
                    }
                    let msg = format!("{}: unreachable ({e})", node.name);
                    verdicts.push(Verdict::Ineligible(msg.clone()));
                    skip_reasons.push(msg);
                    ineligible.push(node.name.clone());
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
                let msg = format!("{}: {reason}", node.name);
                verdicts.push(Verdict::Ineligible(msg.clone()));
                skip_reasons.push(msg);
                ineligible.push(node.name.clone());
                continue;
            }
            if let Some(argv) = opts.argv.as_deref() {
                // The length cap applies to the quoted command: quoting only makes it longer.
                let quoted = match quote_argv(argv, &resolved_shell) {
                    Ok(cmd) if cmd.len() <= MAX_CMD_BYTES => Ok(cmd),
                    Ok(cmd) => Err(format!(
                        "F-INPUT: quoted command is {} bytes, over the {MAX_CMD_BYTES} byte cap",
                        cmd.len()
                    )),
                    Err(e) => Err(e),
                };
                match quoted {
                    Ok(cmd) => opts.cmd = cmd,
                    Err(e) => {
                        if !auto_mode {
                            return Err((2, e));
                        }
                        let msg = format!("{}: {e}", node.name);
                        verdicts.push(Verdict::Ineligible(msg.clone()));
                        skip_reasons.push(msg);
                        ineligible.push(node.name.clone());
                        continue;
                    }
                }
            }

            if auto_mode {
                let ram_floor = opts.overflow_ram_override.unwrap_or(node.overflow_ram_mb);
                if let Some(free_ram) = probe.caps.ram_free_mb {
                    if free_ram < ram_floor {
                        let msg = format!(
                            "{}: ram_free={}MB < overflow_ram={}MB -> overflowing",
                            node.name, free_ram, ram_floor
                        );
                        if round == 0 {
                            eprintln!("[pcompute] {msg}");
                        }
                        verdicts.push(Verdict::Busy(msg.clone()));
                        skip_reasons.push(msg);
                        continue;
                    }
                }
                if let (Some(act), Some(max_c)) =
                    (probe.caps.active_jobs, probe.caps.max_concurrent)
                {
                    if act >= max_c {
                        let msg = format!(
                            "{}: slots saturated ({act}/{max_c}) -> overflowing",
                            node.name
                        );
                        if round == 0 {
                            eprintln!("[pcompute] {msg}");
                        }
                        verdicts.push(Verdict::Busy(msg.clone()));
                        skip_reasons.push(msg);
                        continue;
                    }
                }
            }

            if !auto_mode {
                if let (Some(act), Some(max_c)) =
                    (probe.caps.active_jobs, probe.caps.max_concurrent)
                {
                    // Full: the submit would be refused, and the job holding the slot may be
                    // using the workspace this push would change.
                    if act >= max_c {
                        verdicts.push(Verdict::Busy(format!("{}: {act}/{max_c}", node.name)));
                        gate = Some(format!(
                            "F-GATE: node '{}' HTTP 429 F-GATE-CONCURRENCY: slots full ({act}/{max_c})",
                            node.name
                        ));
                        continue;
                    }
                }
            }

            if let Some(dir) = sync_dir {
                let t_sync = Instant::now();
                let target_os = probe.caps.os.clone();
                let spec = SyncSpec {
                    target_os: &target_os,
                    ws: &opts.workspace,
                    local_dir: dir,
                    excludes,
                    force_hash,
                    cache_path: None,
                    manifest: None,
                };
                // Sync stays pre-submit, so a resumed sync can never double-run the job (INV-02).
                let (st, fresh) = sync_push_node(node, &mut conn, &spec).map_err(|e| (3, e))?;
                if let Some(p) = fresh {
                    probe = p;
                }
                eprintln!(
                    "[pcompute] node={} ({}) sync ws={} files={}/{} wire={}B batches={} retries={} ({}ms)",
                    node.name,
                    probe.transport,
                    opts.workspace,
                    st.needed_files,
                    st.total_files,
                    st.wire_bytes,
                    st.batches,
                    st.retries,
                    t_sync.elapsed().as_millis()
                );
            }

            match submit_on_conn(&mut conn, opts, &resolved_shell) {
                SubmitOutcome::Accepted(j) => {
                    eprintln!(
                        "[pcompute] dispatched job={} -> node={} ({} {}/{})",
                        opts.id, node.name, probe.transport, probe.caps.os, probe.caps.arch
                    );
                    return Ok((node.clone(), conn, probe, j));
                }
                SubmitOutcome::PreExecRejected(st, txt) => {
                    let lasting = gate_outlasts_a_wait(&txt);
                    if !auto_mode {
                        let msg = format!("F-GATE: node '{}' HTTP {st}: {txt}", node.name);
                        if lasting {
                            return Err((3, msg));
                        }
                        verdicts.push(Verdict::Busy(msg.clone()));
                        gate = Some(msg);
                        continue;
                    }
                    let msg = format!(
                        "{}: pre-exec rejected (HTTP {st}) -> overflowing",
                        node.name
                    );
                    if round == 0 {
                        eprintln!("[pcompute] {msg}");
                    }
                    if lasting {
                        verdicts.push(Verdict::Ineligible(msg.clone()));
                        ineligible.push(node.name.clone());
                    } else {
                        verdicts.push(Verdict::Busy(msg.clone()));
                    }
                    skip_reasons.push(msg);
                    continue;
                }
                SubmitOutcome::HardError(e) => return Err((2, e)),
                SubmitOutcome::UnknownAmbiguous(e) => return Err((3, e)),
            }
        }

        // Nodes that cannot take the job stay out of every later round, so a dead node is not
        // dialled again each backoff.
        alive.retain(|n| !ineligible.contains(&n.name));
        match queue::next_step(
            wait,
            started.elapsed(),
            round,
            std::process::id(),
            &verdicts,
        ) {
            Next::GiveUp => {
                if let Some(msg) = gate {
                    return Err((3, msg));
                }
                return Err((
                    3,
                    format!(
                        "F-NO-NODE: no eligible node accepted job (checked: {})",
                        skip_reasons.join(" | ")
                    ),
                ));
            }
            Next::Sleep(d) => {
                if !announced {
                    announced = true;
                    eprintln!(
                        "[pcompute] all eligible slots are busy; waiting up to {}s (--no-wait to fail at once)",
                        wait.max_wait.as_secs()
                    );
                }
                thread::sleep(d);
                round += 1;
                // The id was rejected by the gate, not accepted, so a new auto id cannot run the
                // job twice; a user-given id is kept and its 409 stays a hard error.
                if !opts.id_is_user_supplied {
                    opts.id = gen_job_id("pc");
                }
            }
        }
    }
}

/// One job's record, `Ok(None)` when the node does not know the id (HTTP 404).
pub fn job_status(conn: &mut ClientConn, id: &str) -> Result<Option<J>, String> {
    let (st, body) = conn.request(
        "GET",
        &format!("/v1/jobs/{id}"),
        "",
        &[],
        Duration::from_secs(10),
    )?;
    if st == 404 {
        return Ok(None);
    }
    if st != 200 {
        return Err(format!(
            "F-STATUS: HTTP {st}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    let j =
        parse_json(&String::from_utf8_lossy(&body)).map_err(|e| format!("F-STATUS: reply: {e}"))?;
    Ok(Some(j.get("job").cloned().unwrap_or(j)))
}

pub fn cancel_job(conn: &mut ClientConn, id: &str) -> Result<(), String> {
    let (st, body) = conn.request(
        "POST",
        &format!("/v1/jobs/{id}/cancel"),
        "application/json",
        b"{}",
        Duration::from_secs(15),
    )?;
    if st != 200 {
        return Err(format!(
            "F-CANCEL: HTTP {st}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(())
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::daemon::test_support::TestDaemon;
    use std::io::BufRead;
    use std::net::{Shutdown, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    /// Deterministic xorshift64* so every run builds a byte-identical tree.
    struct Rng(u64);

    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn fill(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "pcompute_client_test_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// `text` compressible source-like files spread over nested dirs, plus `bins`
    /// incompressible blobs of `bin_size` bytes (a Unity-project-shaped tree).
    fn write_tree(root: &Path, text: usize, bins: usize, bin_size: usize, seed: u64) {
        let mut rng = Rng(seed | 1);
        for i in 0..text {
            let dir = root.join(format!("src/mod_{:02}/sub_{}", i % 37, i % 5));
            fs::create_dir_all(&dir).unwrap();
            let lines = 8 + (rng.next_u64() % 120) as usize;
            let mut s = String::new();
            for l in 0..lines {
                let v = rng.next_u64() % 1000;
                s.push_str(&format!(
                    "    public int Method_{i}_{l}() {{ return Value{v}; }}\n"
                ));
            }
            fs::write(dir.join(format!("File{i:05}.cs")), s).unwrap();
        }
        let bdir = root.join("assets/bin");
        fs::create_dir_all(&bdir).unwrap();
        let mut buf = vec![0u8; bin_size];
        for i in 0..bins {
            rng.fill(&mut buf);
            fs::write(bdir.join(format!("blob{i:04}.dat")), &buf).unwrap();
        }
    }

    fn manifest_pairs(root: &Path) -> Vec<(String, u64, String)> {
        scan_manifest(root, &default_excludes(), None, true)
            .unwrap()
            .into_iter()
            .map(|(k, e)| (k, e.size, e.sha256))
            .collect()
    }

    #[derive(Clone, Copy)]
    pub(crate) enum Cut {
        Never,
        /// Sever the connection once, when cumulative upload body bytes reach N.
        OnceAtUploadBytes(usize),
        /// Sever every upload as soon as its body starts (an outage that never ends).
        EveryUpload,
        /// Sever every job submit as soon as its body starts, so every reply is lost.
        EverySubmit,
        /// Answer the first job submit with the gate's 429, as when the last slot was taken
        /// between the health probe and the submit.
        RefuseFirstSubmit,
    }

    #[derive(Default)]
    struct ProxyLog {
        /// (method, path, content_length) of every request, in arrival order.
        reqs: Vec<(String, String, usize)>,
        upload_bytes: usize,
        cuts: usize,
    }

    /// Loopback TCP proxy standing in for the SSH tunnel: parses HTTP/1.1 request framing so it
    /// can log every request and sever both directions mid-body like a dying tunnel.
    pub(crate) struct FaultProxy {
        pub(crate) addr: SocketAddr,
        log: Arc<Mutex<ProxyLog>>,
        stop: Arc<AtomicBool>,
        accept_thread: Option<thread::JoinHandle<()>>,
    }

    impl FaultProxy {
        pub(crate) fn start(upstream: SocketAddr, cut: Cut) -> FaultProxy {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let log = Arc::new(Mutex::new(ProxyLog::default()));
            let plan = Arc::new(Mutex::new(cut));
            let stop = Arc::new(AtomicBool::new(false));
            let (log_acc, stop_acc) = (log.clone(), stop.clone());
            let accept_thread = thread::spawn(move || {
                for incoming in listener.incoming() {
                    if stop_acc.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(client) = incoming else { continue };
                    let Ok(up) = TcpStream::connect(upstream) else {
                        continue;
                    };
                    let (Ok(mut client_w), Ok(mut up_r)) = (client.try_clone(), up.try_clone())
                    else {
                        continue;
                    };
                    thread::spawn(move || {
                        let _ = std::io::copy(&mut up_r, &mut client_w);
                        let _ = client_w.shutdown(Shutdown::Write);
                    });
                    let (log_c, plan_c) = (log_acc.clone(), plan.clone());
                    thread::spawn(move || forward_requests(client, up, &log_c, &plan_c));
                }
            });
            FaultProxy {
                addr,
                log,
                stop,
                accept_thread: Some(accept_thread),
            }
        }

        pub(crate) fn post_lengths(&self, suffix: &str) -> Vec<usize> {
            self.log
                .lock()
                .unwrap()
                .reqs
                .iter()
                .filter(|(m, p, _)| m == "POST" && p.ends_with(suffix))
                .map(|(_, _, cl)| *cl)
                .collect()
        }

        fn cuts(&self) -> usize {
            self.log.lock().unwrap().cuts
        }

        /// Connects and sends `GET /v1/health` at once, as `connect_node` does. A connection
        /// left without a first request is closed by the daemon's 3 s pre-auth deadline, so a
        /// slow manifest scan on a loaded machine would otherwise cost an unplanned reconnect.
        fn try_connect(&self, token: &str) -> Result<ClientConn, String> {
            let mut conn = ClientConn::connect_raw(
                "127.0.0.1",
                self.addr.port(),
                token.to_string(),
                Duration::from_secs(2),
            )?;
            conn.request("GET", "/v1/health", "", &[], Duration::from_secs(5))?;
            Ok(conn)
        }

        fn connect(&self, token: &str) -> ClientConn {
            self.try_connect(token).unwrap()
        }
    }

    impl Drop for FaultProxy {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.addr);
            if let Some(h) = self.accept_thread.take() {
                let _ = h.join();
            }
        }
    }

    fn forward_requests(
        client: TcpStream,
        up: TcpStream,
        log: &Mutex<ProxyLog>,
        plan: &Mutex<Cut>,
    ) {
        let (Ok(rd_stream), Ok(mut up_w)) = (client.try_clone(), up.try_clone()) else {
            return;
        };
        let mut rd = BufReader::new(rd_stream);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut head = Vec::new();
            loop {
                let mut line = Vec::new();
                match rd.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => {
                        let _ = up.shutdown(Shutdown::Write);
                        return;
                    }
                    Ok(_) => {}
                }
                let end = line == b"\r\n";
                head.extend_from_slice(&line);
                if end {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).to_string();
            let mut first = text.lines().next().unwrap_or("").split_whitespace();
            let method = first.next().unwrap_or("").to_string();
            let path = first.next().unwrap_or("").to_string();
            let cl = text
                .lines()
                .filter_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .next()
                .unwrap_or(0);
            let is_upload = method == "POST" && path.ends_with("/upload");
            let is_submit = method == "POST" && path.ends_with("/v1/jobs/submit");
            log.lock().unwrap().reqs.push((method, path, cl));
            if is_submit && matches!(*plan.lock().unwrap(), Cut::RefuseFirstSubmit) {
                *plan.lock().unwrap() = Cut::Never;
                let mut body = vec![0u8; cl];
                let reply = "HTTP/1.1 429 Too Many Requests\r\ncontent-length: 18\r\n\r\nF-GATE-CONCURRENCY";
                if rd.read_exact(&mut body).is_err()
                    || (&client).write_all(reply.as_bytes()).is_err()
                {
                    return;
                }
                continue;
            }
            if up_w.write_all(&head).is_err() {
                return;
            }
            let mut remaining = cl;
            while remaining > 0 {
                let want = remaining.min(buf.len());
                let n = match rd.read(&mut buf[..want]) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let cut_submit = is_submit && matches!(*plan.lock().unwrap(), Cut::EverySubmit);
                if cut_submit {
                    log.lock().unwrap().cuts += 1;
                    let _ = client.shutdown(Shutdown::Both);
                    let _ = up.shutdown(Shutdown::Both);
                    return;
                }
                if is_upload {
                    let mut lg = log.lock().unwrap();
                    lg.upload_bytes += n;
                    let mut p = plan.lock().unwrap();
                    let cut_now = match *p {
                        Cut::Never | Cut::EverySubmit | Cut::RefuseFirstSubmit => false,
                        Cut::EveryUpload => true,
                        Cut::OnceAtUploadBytes(at) => lg.upload_bytes >= at,
                    };
                    if cut_now {
                        if let Cut::OnceAtUploadBytes(_) = *p {
                            *p = Cut::Never;
                        }
                        lg.cuts += 1;
                        drop(p);
                        drop(lg);
                        let _ = client.shutdown(Shutdown::Both);
                        let _ = up.shutdown(Shutdown::Both);
                        return;
                    }
                }
                if up_w.write_all(&buf[..n]).is_err() {
                    return;
                }
                remaining -= n;
            }
        }
    }

    /// Source tree plus a private hash-cache file, so tests never touch ~/.pocket-compute.
    struct Fixture {
        src: PathBuf,
        cache_dir: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Fixture {
            Fixture {
                src: scratch_dir(&format!("{tag}_src")),
                cache_dir: scratch_dir(&format!("{tag}_cache")),
            }
        }

        fn spec<'a>(&'a self, ws: &'a str) -> SyncSpec<'a> {
            SyncSpec {
                target_os: "windows",
                ws,
                local_dir: &self.src,
                excludes: &[],
                force_hash: false,
                cache_path: Some(self.cache_dir.join("hash_cache.json")),
                manifest: None,
            }
        }

        /// A `nodes.json` entry that reaches `daemon` directly, so `connect_node` runs for real.
        fn node_for(&self, daemon: &TestDaemon, name: &str) -> NodeConfig {
            let token_file = self.cache_dir.join(format!("{name}.token"));
            fs::write(&token_file, daemon.token()).unwrap();
            NodeConfig {
                name: name.into(),
                node_id: None,
                priority: 0,
                overflow_ram_mb: 0,
                local_port: daemon.addr.port(),
                remote_port: daemon.addr.port(),
                token_file,
                adb_serial: None,
                ssh_host: None,
                ssh_port: None,
                ssh_user: None,
                direct_host: Some("127.0.0.1".into()),
                legacy_profile: None,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.src);
            let _ = fs::remove_dir_all(&self.cache_dir);
        }
    }

    fn no_wait_tuning() -> SyncTuning {
        SyncTuning {
            backoff: vec![Duration::ZERO],
            ..SyncTuning::default()
        }
    }

    /// Regression (2026-12-03 oldlap os error 10054): a tunnel drop while the delta is in flight
    /// must not fail the sync; it reconnects, re-diffs, and sends only what the node still lacks.
    /// Before the fix the whole 1210-file delta went out as one POST and this failed with
    /// `F-NET: HTTP POST failed: ... (os error 10054)`.
    #[test]
    fn sync_resumes_after_tunnel_drop_mid_upload() {
        let daemon = TestDaemon::start("sync_drop_resume");
        let proxy = FaultProxy::start(daemon.addr, Cut::OnceAtUploadBytes(9 * 1024 * 1024));
        let fx = Fixture::new("drop_resume");
        write_tree(&fx.src, 1100, 110, 96 * 1024, 0x5EED);
        let token = daemon.token();
        let mut conn = proxy.connect(&token);
        let reconnects = std::cell::Cell::new(0u32);
        let mut reconnect = || {
            reconnects.set(reconnects.get() + 1);
            proxy.try_connect(&token)
        };

        let res = sync_push_conn(
            &mut conn,
            &mut reconnect,
            &fx.spec("drop_resume"),
            &no_wait_tuning(),
        );

        let st = res.expect("sync must survive a mid-upload tunnel drop");
        assert_eq!(proxy.cuts(), 1, "fault was not injected");
        assert_eq!(reconnects.get(), 1);
        assert_eq!(st.retries, 1);
        assert_eq!((st.total_files, st.needed_files), (1210, 1210));
        assert_eq!(
            st.files_sent, st.needed_files,
            "batches acknowledged before the drop must not be sent again: {st:?}"
        );
        assert!(st.batches >= 3, "delta was not split: {st:?}");
        let ups = proxy.post_lengths("/upload");
        assert_eq!(
            ups.len(),
            st.batches + 1,
            "acknowledged batches + the severed one"
        );
        assert!(
            ups.iter().all(|&cl| cl <= 8 * 1024 * 1024 + 256 * 1024),
            "upload POST over the batch cap: {ups:?}"
        );
        assert_eq!(proxy.post_lengths("/diff").len(), 2, "one diff per round");
        assert_eq!(
            manifest_pairs(&fx.src),
            manifest_pairs(&daemon.ws_root("drop_resume"))
        );
    }

    #[test]
    fn sync_splits_many_files_into_bounded_diff_and_upload_requests() {
        let daemon = TestDaemon::start("sync_many_files");
        let proxy = FaultProxy::start(daemon.addr, Cut::Never);
        let fx = Fixture::new("many_files");
        write_tree(&fx.src, 1500, 0, 0, 0xF11E5);
        let tuning = SyncTuning {
            batch_max_raw_bytes: 512 * 1024,
            batch_max_files: 200,
            diff_max_entries: 400,
            diff_max_body_bytes: 32 * 1024,
            max_attempts: 1,
            retry_window: Duration::ZERO,
            backoff: Vec::new(),
        };
        let mut conn = proxy.connect(&daemon.token());
        let mut no_reconnect =
            || -> Result<ClientConn, String> { Err("F-TEST: reconnect not expected".into()) };

        let st = sync_push_conn(
            &mut conn,
            &mut no_reconnect,
            &fx.spec("many_files"),
            &tuning,
        )
        .unwrap();

        assert_eq!(
            (st.total_files, st.needed_files, st.files_sent),
            (1500, 1500, 1500)
        );
        assert_eq!(st.retries, 0);
        let diffs = proxy.post_lengths("/diff");
        assert!(diffs.len() >= 4, "manifest was not chunked: {diffs:?}");
        assert!(
            diffs.iter().all(|&cl| cl <= 32 * 1024),
            "diff body over cap: {diffs:?}"
        );
        let ups = proxy.post_lengths("/upload");
        assert!(ups.len() >= 8, "delta was not split: {ups:?}");
        assert_eq!(ups.len(), st.batches);
        assert!(
            ups.iter().all(|&cl| cl <= 512 * 1024 + 64 * 1024),
            "upload POST over cap: {ups:?}"
        );
        assert_eq!(
            manifest_pairs(&fx.src),
            manifest_pairs(&daemon.ws_root("many_files"))
        );

        // An unchanged tree re-syncs with diffs only.
        let again = sync_push_conn(
            &mut conn,
            &mut no_reconnect,
            &fx.spec("many_files"),
            &tuning,
        )
        .unwrap();
        assert_eq!((again.needed_files, again.batches), (0, 0));
    }

    #[test]
    fn sync_gives_up_with_resume_hint_when_outage_outlasts_attempts() {
        let daemon = TestDaemon::start("sync_endless_outage");
        let proxy = FaultProxy::start(daemon.addr, Cut::EveryUpload);
        let fx = Fixture::new("endless_outage");
        write_tree(&fx.src, 20, 2, 64 * 1024, 3);
        let tuning = SyncTuning {
            max_attempts: 3,
            ..no_wait_tuning()
        };
        let token = daemon.token();
        let mut conn = proxy.connect(&token);
        let calls = std::cell::Cell::new(0u32);
        let mut reconnect = || {
            calls.set(calls.get() + 1);
            proxy.try_connect(&token)
        };

        let err = sync_push_conn(
            &mut conn,
            &mut reconnect,
            &fx.spec("endless_outage"),
            &tuning,
        )
        .unwrap_err();

        assert!(err.starts_with("F-NET:"), "{err}");
        assert!(err.contains("/v1/ws/endless_outage/upload"), "{err}");
        assert!(err.contains("upload batch 1/1"), "{err}");
        assert!(err.contains("gave up after 3 attempt(s)"), "{err}");
        assert_eq!(calls.get(), 2);
        assert_eq!(proxy.cuts(), 3);
    }

    /// An outage that outlasts the retry window ends the sync even with tries left, so the
    /// socket timeouts of many tries cannot add up to tens of minutes.
    #[test]
    fn sync_starts_no_new_try_once_the_retry_window_has_passed() {
        let daemon = TestDaemon::start("sync_window");
        let proxy = FaultProxy::start(daemon.addr, Cut::EveryUpload);
        let fx = Fixture::new("window");
        write_tree(&fx.src, 10, 1, 64 * 1024, 5);
        let tuning = SyncTuning {
            max_attempts: 100,
            retry_window: Duration::ZERO,
            ..no_wait_tuning()
        };
        let token = daemon.token();
        let mut conn = proxy.connect(&token);
        let calls = std::cell::Cell::new(0u32);
        let mut reconnect = || {
            calls.set(calls.get() + 1);
            proxy.try_connect(&token)
        };

        let err =
            sync_push_conn(&mut conn, &mut reconnect, &fx.spec("window"), &tuning).unwrap_err();

        assert!(err.starts_with("F-NET:"), "{err}");
        assert!(err.contains("gave up after 1 attempt(s)"), "{err}");
        assert_eq!(calls.get(), 0, "no reconnect once the window has closed");
        assert_eq!(proxy.cuts(), 1);
    }

    /// A backoff that would end past the window means no try can start inside it: give up at
    /// once instead of sleeping into the closed window and reconnecting after it.
    #[test]
    fn sync_gives_up_at_once_when_the_next_backoff_would_end_past_the_window() {
        let daemon = TestDaemon::start("sync_window_backoff");
        let proxy = FaultProxy::start(daemon.addr, Cut::EveryUpload);
        let fx = Fixture::new("window_backoff");
        write_tree(&fx.src, 10, 1, 64 * 1024, 6);
        // The time bound below sits far under this backoff, not near the length of one try,
        // so a loaded machine cannot fail the test while a sleep still would.
        let tuning = SyncTuning {
            max_attempts: 100,
            retry_window: Duration::from_millis(50),
            backoff: vec![Duration::from_secs(60)],
            ..SyncTuning::default()
        };
        let token = daemon.token();
        let mut conn = proxy.connect(&token);
        let calls = std::cell::Cell::new(0u32);
        let mut reconnect = || {
            calls.set(calls.get() + 1);
            proxy.try_connect(&token)
        };

        let t0 = Instant::now();
        let err = sync_push_conn(
            &mut conn,
            &mut reconnect,
            &fx.spec("window_backoff"),
            &tuning,
        )
        .unwrap_err();

        assert!(err.contains("gave up after 1 attempt(s)"), "{err}");
        assert_eq!(
            calls.get(),
            0,
            "a reconnect started after the window closed"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "slept into a closed window: {:?}",
            t0.elapsed()
        );
    }

    /// A node awaiting a deploy commit refuses uploads with 503 before reading the body, so a
    /// large batch sees only a reset; its health still answers 200. The reconnect must notice
    /// `deploy_pending` and end the sync instead of retrying until the attempts run out.
    #[test]
    fn sync_stops_when_a_reconnect_finds_the_node_awaiting_a_deploy_commit() {
        let daemon = TestDaemon::start("sync_deploy_pending");
        let fx = Fixture::new("deploy_pending");
        write_tree(&fx.src, 6, 1, 64 * 1024, 21);
        // The proxy severs the first upload as soon as its body starts (the reset a large batch
        // meets; loopback buffers swallow a small one, whose 503 is then simply read), and the
        // node goes into deploy-pending while the link is down, as a deploy restart would. So
        // the reconnect path always runs. Going pending before the upload would race: the node
        // answers the upload's head with 503 at once, and that can beat the proxy's cut.
        let proxy = FaultProxy::start(daemon.addr, Cut::EveryUpload);
        let mut conn = proxy.connect(&daemon.token());
        let node = fx.node_for(&daemon, "tdaemon");
        let calls = std::cell::Cell::new(0u32);
        let mut reconnect = || {
            calls.set(calls.get() + 1);
            daemon.set_deploy_pending(true);
            reconnect_node_for_sync(&node).map(|(c, _)| c)
        };
        let tuning = SyncTuning {
            max_attempts: 4,
            ..no_wait_tuning()
        };

        let err = sync_push_conn(
            &mut conn,
            &mut reconnect,
            &fx.spec("deploy_pending"),
            &tuning,
        )
        .unwrap_err();

        // The reconnect itself ends the sync. Without its health check it would succeed, and
        // the next upload would end the sync with the daemon's 503 as an upload error instead.
        assert!(err.starts_with("F-DEPLOY-PENDING:"), "{err}");
        assert_eq!(calls.get(), 1, "{err}");
        assert_eq!(proxy.cuts(), 1);
    }

    /// Every diff body repeats the exclude list, so a huge one would push bodies past the
    /// daemons' 4 MiB control cap: the sync must refuse it here, before anything is sent.
    #[test]
    fn diff_requests_over_the_control_cap_fail_before_anything_is_sent() {
        let daemon = TestDaemon::start("sync_huge_excludes");
        let proxy = FaultProxy::start(daemon.addr, Cut::Never);
        let fx = Fixture::new("huge_excludes");
        write_tree(&fx.src, 3, 0, 0, 8);
        let excludes: Vec<String> = (0..5000)
            .map(|i| format!("{i:04}{}", "x".repeat(996)))
            .collect();
        let spec = SyncSpec {
            excludes: &excludes,
            ..fx.spec("huge_excludes")
        };
        let mut conn = proxy.connect(&daemon.token());
        let mut no_reconnect =
            || -> Result<ClientConn, String> { Err("F-TEST: reconnect not expected".into()) };

        let err =
            sync_push_conn(&mut conn, &mut no_reconnect, &spec, &no_wait_tuning()).unwrap_err();

        assert!(err.starts_with("F-INPUT:"), "{err}");
        assert!(
            proxy.post_lengths("/diff").is_empty(),
            "an oversized diff was sent"
        );
    }

    /// A list near the split size would make the planner build one-entry bodies that each
    /// repeat it, so it is refused before planning: past a quarter of the split size, and past
    /// 64 KiB at most. The default list is far below that.
    #[test]
    fn exclude_lists_too_long_to_repeat_are_refused_before_planning() {
        let split = SyncTuning::default().diff_max_body_bytes;
        let defaults: Vec<String> = DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect();
        assert_eq!(excludes_too_long(&defaults, split), None);

        let huge: Vec<String> = (0..4500)
            .map(|i| format!("{i:04}{}", "x".repeat(996)))
            .collect();
        let (len, cap) = excludes_too_long(&huge, split).unwrap();
        assert!(
            len > 4_500_000 && cap == MAX_EXCLUDES_JSON_BYTES,
            "{len} {cap}"
        );

        // About 10 KB: fine under the default split size, too long for 32 KiB bodies (8 KiB).
        let medium: Vec<String> = (0..20)
            .map(|i| format!("{i:02}{}", "y".repeat(498)))
            .collect();
        assert_eq!(excludes_too_long(&medium, split), None);
        assert!(excludes_too_long(&medium, 32 * 1024).is_some());
    }

    #[test]
    fn sync_stops_at_fatal_errors_without_retrying() {
        let daemon = TestDaemon::start("sync_fatal");
        let fx = Fixture::new("fatal");
        write_tree(&fx.src, 5, 1, 4096, 9);

        // A node that rejects the token is final: no second diff. The daemon answers 401 before
        // it reads the request body and then closes, so the client gets either the 401 itself
        // or a reset (closing with the body unread sends RST, which can drop the reply). In the
        // second case the reconnect probe meets the same 401 and stops with F-AUTH, exactly as
        // `connect_node` does in production.
        let bad = "b".repeat(64);
        let proxy = FaultProxy::start(daemon.addr, Cut::Never);
        let mut conn = proxy.connect(&bad);
        let calls = std::cell::Cell::new(0u32);
        let mut reconnect = || -> Result<ClientConn, String> {
            calls.set(calls.get() + 1);
            let mut c = ClientConn::connect_raw(
                "127.0.0.1",
                proxy.addr.port(),
                bad.clone(),
                Duration::from_secs(2),
            )?;
            match c.request("GET", "/v1/health", "", &[], Duration::from_secs(5))? {
                (401 | 403, _) => Err("F-AUTH: node rejected bearer token (HTTP 401)".into()),
                _ => Ok(c),
            }
        };
        let err = sync_push_conn(
            &mut conn,
            &mut reconnect,
            &fx.spec("fatal"),
            &no_wait_tuning(),
        )
        .unwrap_err();
        assert!(err.contains("HTTP 401"), "{err}");
        assert!(calls.get() <= 1, "retried past the auth failure: {err}");
        assert_eq!(proxy.post_lengths("/diff").len(), 1);

        // Losing auth/identity while reconnecting ends the retry loop at once (INV-10).
        let cutting = FaultProxy::start(daemon.addr, Cut::EveryUpload);
        let mut conn = cutting.connect(&daemon.token());
        let calls = std::cell::Cell::new(0u32);
        let mut reconnect = || -> Result<ClientConn, String> {
            calls.set(calls.get() + 1);
            Err("F-AUTH: node 'oldlap' rejected bearer token (HTTP 401)".into())
        };
        let err = sync_push_conn(
            &mut conn,
            &mut reconnect,
            &fx.spec("fatal"),
            &no_wait_tuning(),
        )
        .unwrap_err();
        assert!(err.starts_with("F-AUTH:"), "{err}");
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn sync_retries_explicit_backpressure_then_completes() {
        let daemon = TestDaemon::start("sync_busy");
        let proxy = FaultProxy::start(daemon.addr, Cut::Never);
        let fx = Fixture::new("busy");
        write_tree(&fx.src, 30, 2, 32 * 1024, 11);
        // The node's in-flight body budget is saturated: it answers 503 F-BUSY and closes.
        daemon.set_body_budget_saturated(true);
        let token = daemon.token();
        let mut conn = proxy.connect(&token);
        let mut reconnect = || {
            daemon.set_body_budget_saturated(false);
            proxy.try_connect(&token)
        };

        let st = sync_push_conn(
            &mut conn,
            &mut reconnect,
            &fx.spec("busy"),
            &no_wait_tuning(),
        )
        .unwrap();

        assert_eq!(st.retries, 1);
        assert_eq!(st.files_sent, 32);
        assert_eq!(
            manifest_pairs(&fx.src),
            manifest_pairs(&daemon.ws_root("busy"))
        );
    }

    #[test]
    fn upload_batches_respect_caps_and_keep_order() {
        let mut man = Manifest::new();
        let sizes = [10u64, 20, 30, 1000, 5, 5, 5, 5, 5];
        let need: Vec<String> = sizes
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let k = format!("f{i}");
                man.insert(
                    k.clone(),
                    FileEntry {
                        size: *s,
                        mtime_ns: 0,
                        sha256: String::new(),
                    },
                );
                k
            })
            .collect();

        let got = plan_upload_batches(&need, &man, 60, 3);

        let want: Vec<Vec<String>> = [
            &["f0", "f1", "f2"][..],
            &["f3"],
            &["f4", "f5", "f6"],
            &["f7", "f8"],
        ]
        .iter()
        .map(|b| b.iter().map(|s| s.to_string()).collect())
        .collect();
        assert_eq!(
            got, want,
            "oversized f3 travels alone; caps hold; order kept"
        );
        assert!(plan_upload_batches(&[], &man, 60, 3).is_empty());
        assert_eq!(plan_upload_batches(&need[..2], &man, 1000, 0).len(), 2);
    }

    fn entry(size: u64, hash_byte: &str) -> FileEntry {
        FileEntry {
            size,
            mtime_ns: 0,
            sha256: hash_byte.repeat(32),
        }
    }

    /// The parse budget both daemons give a control body (`json_scratch` in daemon.rs;
    /// oldlapd 1.10.1 computes it the same way, with the same 24 MiB cap and JSON parser).
    fn daemon_parse_budget(body_len: usize) -> usize {
        body_len
            .saturating_mul(16)
            .clamp(64 * 1024, 24 * 1024 * 1024)
    }

    /// Manifest of `n` entries with zero-padded hex keys `key_len` long (size 0: the smallest
    /// entry for a given key, so the most entries per body byte).
    fn hex_tree(n: usize, key_len: usize) -> Manifest {
        (0..n)
            .map(|i| (format!("{i:0key_len$x}"), entry(0, "ab")))
            .collect()
    }

    fn chunk_len(body: &str) -> usize {
        let j = parse_json(body).unwrap();
        crate::proto::manifest_from_json(j.get("manifest").unwrap())
            .unwrap()
            .len()
    }

    /// What binds a diff body is the daemons' 24 MiB JSON parse budget, not the 4 MiB body
    /// cap: an entry costs about 816 B of it, so short keys hit the budget at 30,836 entries
    /// (`measure_diff_parse_capacity`) while their body is still under 3 MiB. Bodies at the
    /// default caps must parse there with margin; ordinary trees must stay one body (the old
    /// daemon rescans the whole remote tree per diff); every piece must parse.
    #[test]
    fn default_diff_caps_fit_the_daemon_parse_budget() {
        let t = SyncTuning::default();
        assert!(t.diff_max_body_bytes + 512 * 1024 <= crate::proto::MAX_CONTROL_BODY_BYTES);
        let parses =
            |b: &str| crate::json::parse_json_bounded(b, daemon_parse_budget(b.len())).is_ok();
        let plan = |m: &Manifest| {
            plan_diff_bodies(
                m,
                &default_excludes(),
                false,
                t.diff_max_entries,
                t.diff_max_body_bytes,
            )
        };

        // Exactly at the entry cap with the shortest keys.
        let short = plan(&hex_tree(t.diff_max_entries, 5));
        assert_eq!(short.len(), 1);
        assert_eq!(
            chunk_len(&short[0]),
            t.diff_max_entries,
            "not at the entry cap"
        );
        assert!(
            parses(&short[0]),
            "short keys at the entry cap overrun the budget"
        );

        // At the entry cap and just under the byte cap together: the largest body sent.
        let key_len = (t.diff_max_body_bytes / t.diff_max_entries).saturating_sub(84);
        let full = plan(&hex_tree(t.diff_max_entries, key_len));
        assert_eq!(full.len(), 1);
        assert_eq!(
            chunk_len(&full[0]),
            t.diff_max_entries,
            "not at the entry cap"
        );
        assert!(
            full[0].len() > t.diff_max_body_bytes * 9 / 10,
            "body {}B is not near the byte cap",
            full[0].len()
        );
        assert!(parses(&full[0]), "a body at both caps overruns the budget");

        // 35,000 short names: 3.08 MB fits the byte cap, but as one body it overruns the
        // budget (`f00000`..`f34999`, COS round 2). It must split, and every piece must parse.
        let many: Manifest = (0..35_000usize)
            .map(|i| (format!("f{i:05}"), entry(0, "ab")))
            .collect();
        let bodies = plan(&many);
        assert!(bodies.len() >= 2, "35k short names went out as one body");
        assert!(bodies.iter().all(|b| parses(b)));

        // 12,000 Unity-shaped paths: one body, so one remote scan.
        let mut typical = Manifest::new();
        for i in 0..12_000u32 {
            typical.insert(
                format!(
                    "Assets/Scripts/Module_{:02}/Systems/Component_{i:05}.cs",
                    i % 40
                ),
                entry(u64::from(i) * 97, "ab"),
            );
        }
        assert_eq!(plan(&typical).len(), 1);

        // Long Korean paths (each char written as a 6-byte `\uXXXX`) split on bytes and still
        // cover every entry in order.
        let mut korean = Manifest::new();
        for i in 0..9000u32 {
            korean.insert(
                format!(
                    "Assets/한글 폴더/아주 긴 경로 이름_{i:05}/{}/파일_{i:05}.cs",
                    "깊은폴더".repeat(8)
                ),
                entry(u64::from(i), "ab"),
            );
        }
        let bodies = plan_diff_bodies(
            &korean,
            &default_excludes(),
            false,
            t.diff_max_entries,
            t.diff_max_body_bytes,
        );
        assert!(bodies.len() >= 2, "byte cap did not split");
        let mut covered = Vec::new();
        for b in &bodies {
            assert!(b.len() <= t.diff_max_body_bytes);
            let j = parse_json(b).unwrap();
            let chunk = crate::proto::manifest_from_json(j.get("manifest").unwrap()).unwrap();
            covered.extend(chunk.into_keys());
        }
        assert_eq!(covered, korean.keys().cloned().collect::<Vec<_>>());

        // An empty tree still sends exactly one (empty) diff.
        assert_eq!(
            plan_diff_bodies(&Manifest::new(), &[], false, 10, 10).len(),
            1
        );
    }

    /// The 35,000-short-name tree through the real daemon request path (body cap, in-flight
    /// budget, JSON parse budget): every default diff piece is answered, and the union of the
    /// `need` lists is exactly the manifest, each path once.
    #[test]
    fn daemon_answers_every_default_diff_piece_of_a_35k_short_name_tree() {
        let daemon = TestDaemon::start("diff_35k");
        let t = SyncTuning::default();
        let man: Manifest = (0..35_000usize)
            .map(|i| (format!("f{i:05}"), entry(0, "ef")))
            .collect();
        let bodies = plan_diff_bodies(
            &man,
            &default_excludes(),
            false,
            t.diff_max_entries,
            t.diff_max_body_bytes,
        );
        let mut conn = ClientConn::connect_raw(
            "127.0.0.1",
            daemon.addr.port(),
            daemon.token(),
            Duration::from_secs(2),
        )
        .unwrap();

        let mut need = std::collections::BTreeSet::new();
        for b in &bodies {
            let (st, body) = conn
                .request(
                    "POST",
                    "/v1/ws/diff_35k/diff",
                    "application/json",
                    b.as_bytes(),
                    Duration::from_secs(120),
                )
                .unwrap();
            assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
            let rep = parse_json(&String::from_utf8_lossy(&body)).unwrap();
            for p in need_from_diff_reply(&rep, &man).unwrap() {
                assert!(need.insert(p), "a path was listed twice");
            }
        }

        assert!(need.iter().eq(man.keys()), "need differs from the manifest");
    }

    /// Measurement aid (run with `--ignored --nocapture`): the most manifest entries one diff
    /// body can carry before the daemons' JSON parse budget refuses it, per key length.
    #[test]
    #[ignore]
    fn measure_diff_parse_capacity() {
        for key_len in [5usize, 12, 24, 48, 96, 160] {
            let body_for = |n: usize| -> String {
                let mut m = Manifest::new();
                for i in 0..n {
                    m.insert(format!("{i:0key_len$x}"), entry(0, "ab"));
                }
                let all: Vec<(&String, &FileEntry)> = m.iter().collect();
                diff_body(&all, &default_excludes(), false)
            };
            let fits = |n: usize| {
                let b = body_for(n);
                crate::json::parse_json_bounded(&b, daemon_parse_budget(b.len())).is_ok()
            };
            let (mut lo, mut hi) = (1000usize, 80_000usize);
            while lo + 1 < hi {
                let mid = (lo + hi) / 2;
                if fits(mid) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            println!(
                "key_len={key_len:>3} max_entries={lo:>6} body_at_max={:>8}B per_entry={}B",
                body_for(lo).len(),
                body_for(lo).len() / lo
            );
        }
    }

    #[test]
    fn diff_reply_without_a_proper_need_list_is_an_error() {
        let mut man = Manifest::new();
        man.insert("a.cs".into(), entry(1, "00"));
        let ok = parse_json(r#"{"ok":true,"need":["a.cs"]}"#).unwrap();
        assert_eq!(need_from_diff_reply(&ok, &man).unwrap(), vec!["a.cs"]);
        let none = parse_json(r#"{"ok":true,"need":[]}"#).unwrap();
        assert!(need_from_diff_reply(&none, &man).unwrap().is_empty());
        for bad in [
            r#"{"ok":true}"#,
            r#"{"ok":true,"need":"a.cs"}"#,
            r#"{"ok":true,"need":[1]}"#,
            r#"{"ok":true,"need":["b.cs"]}"#,
        ] {
            let j = parse_json(bad).unwrap();
            assert!(need_from_diff_reply(&j, &man).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn sync_lock_lets_one_local_sync_per_node_and_workspace() {
        let dir = scratch_dir("sync_lock");
        let path = sync_lock_path(&dir, "old lap/../x", "ws_a");
        assert_eq!(path, dir.join("locks").join("sync_old_lap____x.ws_a.lock"));
        // `clean()` never emits '.', so two different (node, ws) pairs never share a file.
        assert_ne!(
            sync_lock_path(&dir, "a__b", "c"),
            sync_lock_path(&dir, "a", "b__c")
        );

        let held = lock_sync_slot(&path, Duration::ZERO, "t").unwrap();
        let err = lock_sync_slot(&path, Duration::from_millis(300), "t").unwrap_err();
        assert!(err.starts_with("F-SYNC-LOCK:"), "{err}");
        // Another workspace on the same node is independent.
        let other = lock_sync_slot(
            &sync_lock_path(&dir, "old lap/../x", "ws_b"),
            Duration::ZERO,
            "t",
        )
        .unwrap();
        // A waiter gets the slot as soon as the holder lets go.
        let p = path.clone();
        let waiter =
            thread::spawn(move || lock_sync_slot(&p, Duration::from_secs(20), "t").map(|_| ()));
        thread::sleep(Duration::from_millis(300));
        drop(held);
        waiter.join().unwrap().unwrap();

        drop(other);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `cmd /C <script>` (verbatim) or `sh -c <script>`.
    fn shell(script: &str) -> Command {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let mut c = Command::new("cmd");
            c.arg("/C").raw_arg(script);
            c
        }
        #[cfg(not(windows))]
        {
            let mut c = Command::new("sh");
            c.args(["-c", script]);
            c
        }
    }

    #[test]
    fn child_commands_return_output_or_are_killed_at_the_deadline() {
        // Normal output and status.
        let out =
            output_with_deadline(&mut shell("echo pcompute-ok"), Duration::from_secs(20)).unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("pcompute-ok"));

        // stderr and a failing exit code come back as they are.
        #[cfg(windows)]
        let failing = "echo oops 1>&2 & exit /b 3";
        #[cfg(not(windows))]
        let failing = "echo oops >&2; exit 3";
        let out = output_with_deadline(&mut shell(failing), Duration::from_secs(20)).unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&out.stderr).contains("oops"));

        // Output that reaches the buffer well after the child has exited, but before EOF, is
        // kept: a loaded machine can run the reader threads that late, and a short fixed grace
        // once dropped such output. A grandchild that writes two seconds after its parent exits
        // stands in for the late reader.
        #[cfg(windows)]
        let late = "start /b cmd /C \"ping -n 3 127.0.0.1 >NUL & echo pcompute-late\"";
        #[cfg(not(windows))]
        let late = "(sleep 2; echo pcompute-late) & exit 0";
        let out = output_with_deadline(&mut shell(late), Duration::from_secs(20)).unwrap();
        assert!(out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("pcompute-late"),
            "{out:?}"
        );

        // A descendant that inherits stdout (as a forked adb server can) holds the pipe open
        // after the child exits: the child's output must still come back, by the deadline
        // rather than when the descendant lets go (15 s or more later).
        #[cfg(windows)]
        let forks = "echo pcompute-ok & start /b ping -n 16 127.0.0.1";
        #[cfg(not(windows))]
        let forks = "echo pcompute-ok; sleep 15 & exit 0";
        let t0 = Instant::now();
        let out = output_with_deadline(&mut shell(forks), Duration::from_secs(2)).unwrap();
        assert!(out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("pcompute-ok"),
            "{out:?}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "waited on a pipe a descendant holds: {:?}",
            t0.elapsed()
        );

        // A child past its deadline is killed: it never reaches its next step.
        let dir = scratch_dir("child_kill");
        let marker = dir.join("not_killed.txt");
        // Quoted, so a temp dir with spaces works; only a quote character in it would not.
        #[cfg(windows)]
        let slow = {
            assert!(!marker.display().to_string().contains('"'));
            format!(
                "ping -n 3 127.0.0.1 >NUL & echo done > \"{}\"",
                marker.display()
            )
        };
        #[cfg(not(windows))]
        let slow = {
            assert!(!marker.display().to_string().contains('\''));
            format!("sleep 2; echo done > '{}'", marker.display())
        };
        let t0 = Instant::now();
        let err = output_with_deadline(&mut shell(&slow), Duration::from_millis(300)).unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        assert!(t0.elapsed() < Duration::from_secs(5));
        thread::sleep(Duration::from_secs(3));
        assert!(!marker.exists(), "the timed-out child kept running");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retry_policy_only_retries_transport_and_backpressure() {
        assert!(reply_is_retryable(
            503,
            r#"{"error":"F-BUSY: server in-flight memory budget saturated"}"#
        ));
        assert!(reply_is_retryable(429, ""));
        assert!(reply_is_retryable(
            503,
            r#"{"ok":false,"error":"F-SHUTTING-DOWN: daemon is shutting down"}"#
        ));
        assert!(!reply_is_retryable(
            503,
            "F-DEPLOY-PENDING: daemon awaiting deploy commit"
        ));
        assert!(!reply_is_retryable(
            413,
            "F-LIMIT: body 5000000 exceeds endpoint cap 4194304"
        ));
        assert!(!reply_is_retryable(
            409,
            "F-WS-BUSY: workspace has 1 active job(s)"
        ));
        assert!(!reply_is_retryable(
            401,
            "F-AUTH: invalid or missing bearer token"
        ));
        assert!(reconnect_error_is_fatal(
            "F-AUTH: node 'oldlap' rejected bearer token (HTTP 401)"
        ));
        assert!(reconnect_error_is_fatal(
            "F-NODE-ID-MISMATCH: node 'note20u' expected node_id='a' but got 'b'"
        ));
        assert!(!reconnect_error_is_fatal(
            "F-NET: SSH tunnel to 'oldlap' (oldlap) did not become healthy: refused"
        ));
        let pending = parse_json(r#"{"ok":true,"deploy_pending":true}"#).unwrap();
        let refused = refuse_deploy_pending("oldlap", &pending).unwrap_err();
        assert!(reconnect_error_is_fatal(&refused), "{refused}");
        for fine in [r#"{"ok":true,"deploy_pending":false}"#, r#"{"ok":true}"#] {
            assert!(refuse_deploy_pending("oldlap", &parse_json(fine).unwrap()).is_ok());
        }
        let b = [Duration::from_secs(1), Duration::from_secs(2)];
        assert_eq!(backoff_before_retry(&b, 0), Duration::from_secs(1));
        assert_eq!(backoff_before_retry(&b, 1), Duration::from_secs(1));
        assert_eq!(backoff_before_retry(&b, 2), Duration::from_secs(2));
        assert_eq!(backoff_before_retry(&b, 9), Duration::from_secs(2));
        assert_eq!(backoff_before_retry(&[], 3), Duration::ZERO);
        let total: Duration = (1..SyncTuning::default().max_attempts)
            .map(|n| backoff_before_retry(&SyncTuning::default().backoff, n))
            .sum();
        assert!(
            total > Duration::from_secs(29),
            "default retry window must outlast the 29 s outage seen on 2026-12-03"
        );
        assert!(
            SyncTuning::default().retry_window > total * 4,
            "the time window must not cut the default tries short"
        );
    }

    /// The shell the in-process test daemon runs on this host.
    fn test_shell() -> &'static str {
        if cfg!(windows) {
            "cmd"
        } else {
            "sh"
        }
    }

    /// A command that keeps one daemon slot busy for about `secs` seconds.
    fn busy_cmd(secs: u64) -> String {
        if cfg!(windows) {
            format!("ping -n {} 127.0.0.1 >NUL", secs + 1)
        } else {
            format!("sleep {secs}")
        }
    }

    fn test_submit_opts(id: &str, ws: &str, cmd: &str) -> SubmitOpts {
        SubmitOpts {
            id: id.into(),
            workspace: ws.into(),
            cmd: cmd.into(),
            shell: None,
            subdir: String::new(),
            priority: "below-normal".into(),
            threads: None,
            timeout_secs: 60,
            log_cap_mb: 8,
            force_rerun: false,
            min_ram_mb: None,
            min_disk_mb: None,
            env: Vec::new(),
            require_tools: Vec::new(),
            require_arch: None,
            overflow_ram_override: None,
            argv: None,
            id_is_user_supplied: false,
        }
    }

    fn direct_conn(daemon: &TestDaemon) -> ClientConn {
        ClientConn::connect_raw(
            "127.0.0.1",
            daemon.addr.port(),
            daemon.token(),
            Duration::from_secs(2),
        )
        .unwrap()
    }

    /// Fills both slots of `daemon`'s test gate (max_concurrent 2) with jobs that run `secs`.
    fn occupy_slots(daemon: &TestDaemon, secs: u64) {
        let mut conn = direct_conn(daemon);
        let cmd = busy_cmd(secs);
        for i in 0..2 {
            let opts = test_submit_opts(&format!("filler{i}"), "filler", &cmd);
            let out = submit_on_conn(&mut conn, &opts, test_shell());
            assert!(matches!(out, SubmitOutcome::Accepted(_)), "filler {i}");
        }
    }

    /// Jobs the daemon holds for `ws`; every accepted submit creates exactly one.
    fn jobs_in_ws(daemon: &TestDaemon, ws: &str) -> usize {
        let mut conn = direct_conn(daemon);
        let (st, body) = conn
            .request("GET", "/v1/jobs", "", &[], Duration::from_secs(5))
            .unwrap();
        assert_eq!(st, 200);
        let j = parse_json(&String::from_utf8_lossy(&body)).unwrap();
        j.arr_of("jobs").map_or(0, |a| {
            a.iter()
                .filter(|x| x.str_of("workspace") == Some(ws))
                .count()
        })
    }

    fn fleet_of(fx: &Fixture, nodes: Vec<NodeConfig>) -> FleetConfig {
        FleetConfig {
            nodes,
            state_dir: fx.cache_dir.clone(),
        }
    }

    /// The same node, reached through `proxy` as a tunnel stand-in.
    fn node_via_proxy(fx: &Fixture, daemon: &TestDaemon, proxy: &FaultProxy) -> NodeConfig {
        let mut node = fx.node_for(daemon, "tdaemon");
        node.local_port = proxy.addr.port();
        node.remote_port = proxy.addr.port();
        node
    }

    /// `.env` and `k.pem` leave the machine under no option, even with an empty exclude list.
    #[test]
    fn secret_named_files_never_reach_the_node_even_with_no_excludes() {
        let daemon = TestDaemon::start("secret_names");
        let fx = Fixture::new("secret_names");
        fs::write(fx.src.join(".env"), "SECRET=1").unwrap();
        fs::write(fx.src.join("k.pem"), "-----BEGIN PRIVATE KEY-----").unwrap();
        fs::create_dir_all(fx.src.join("src")).unwrap();
        fs::write(fx.src.join("src/token.rs"), "pub fn t() {}\n").unwrap();
        let cache = fx.cache_dir.join("hash_cache.json");
        let (pushed, blocked) = scan_for_push(&fx.src, &[], Some(&cache), false).unwrap();
        assert_eq!(
            pushed.keys().cloned().collect::<Vec<_>>(),
            vec!["src/token.rs".to_string()]
        );
        assert!(blocked.contains(&".env".to_string()), "{blocked:?}");
        assert!(blocked.contains(&"k.pem".to_string()), "{blocked:?}");

        let mut conn = direct_conn(&daemon);
        let mut no_reconnect =
            || -> Result<ClientConn, String> { Err("F-TEST: reconnect not expected".into()) };
        let st = sync_push_conn(
            &mut conn,
            &mut no_reconnect,
            &fx.spec("secrets"),
            &no_wait_tuning(),
        )
        .unwrap();

        assert_eq!(st.total_files, 1, "{st:?}");
        let root = daemon.ws_root("secrets");
        assert!(!root.join(".env").exists(), ".env reached the node");
        assert!(!root.join("k.pem").exists(), "k.pem reached the node");
        assert!(
            root.join("src/token.rs").exists(),
            "ordinary file was dropped"
        );
    }

    /// Pointing the sync at the credential folder itself (or at one file in it) hides the folder
    /// name from the relative paths, and must not let the contents through.
    #[test]
    fn a_credential_folder_or_file_as_the_sync_root_is_still_blocked() {
        let fx = Fixture::new("secret_root");
        let cache = fx.cache_dir.join("hash_cache.json");
        for (dir, name) in [
            (".aws", "credentials"),
            (".ssh", "config"),
            (".cargo", "credentials.toml"),
        ] {
            let root = fx.src.join(dir);
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join(name), "secret").unwrap();
            for target in [root.clone(), root.join(name)] {
                let (pushed, blocked) = scan_for_push(&target, &[], Some(&cache), false).unwrap();
                assert!(
                    pushed.is_empty(),
                    "{} let {pushed:?} through",
                    target.display()
                );
                assert_eq!(blocked, vec![name.to_string()], "{}", target.display());
            }
        }
        let plain = fx.src.join("app");
        fs::create_dir_all(&plain).unwrap();
        fs::write(plain.join("config"), "x").unwrap();
        let (pushed, blocked) = scan_for_push(&plain, &[], Some(&cache), false).unwrap();
        assert_eq!((pushed.len(), blocked.len()), (1, 0));
    }

    /// The caller may hand over its own scan; a secret in it is refused, not sent.
    #[test]
    fn a_prescanned_manifest_with_a_secret_is_refused() {
        let daemon = TestDaemon::start("prescan_secret");
        let fx = Fixture::new("prescan_secret");
        fs::write(fx.src.join(".env"), "SECRET=1").unwrap();
        let cache = fx.cache_dir.join("hash_cache.json");
        let raw = scan_manifest(&fx.src, &[], Some(&cache), false).unwrap();
        assert!(raw.contains_key(".env"));
        let mut conn = direct_conn(&daemon);
        let mut no_reconnect =
            || -> Result<ClientConn, String> { Err("F-TEST: reconnect not expected".into()) };
        let spec = SyncSpec {
            manifest: Some(&raw),
            ..fx.spec("presecret")
        };
        let res = sync_push_conn(&mut conn, &mut no_reconnect, &spec, &no_wait_tuning());
        assert!(!daemon.ws_root("presecret").join(".env").exists());
        assert!(res.err().unwrap().starts_with("F-SECRET:"));
    }

    /// A full disk does not empty itself while we wait, so the default wait must not apply.
    #[test]
    fn a_disk_rejection_fails_at_once_even_with_the_default_wait() {
        let daemon = TestDaemon::start("disk_gate");
        let fx = Fixture::new("disk_gate");
        let fleet = fleet_of(&fx, vec![fx.node_for(&daemon, "tdaemon")]);
        let wait = WaitPolicy {
            max_wait: Duration::from_secs(20),
        };
        for (selector, want) in [
            ("tdaemon", "F-GATE: node 'tdaemon' HTTP 503"),
            ("auto", "F-NO-NODE"),
        ] {
            let mut opts = test_submit_opts(&gen_job_id("pc"), "diskgate", &busy_cmd(1));
            opts.min_disk_mb = Some(1 << 40);
            let t0 = Instant::now();
            let err = route_sync_and_submit(&fleet, selector, None, &[], false, &mut opts, &wait)
                .err()
                .unwrap();
            assert_eq!(err.0, 3, "{}", err.1);
            assert!(err.1.starts_with(want), "{selector}: {}", err.1);
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "{selector} waited {:?}",
                t0.elapsed()
            );
        }
    }

    /// While every slot is taken the tree is not pushed: the job that holds the slot may be using
    /// that very workspace.
    #[test]
    fn a_full_named_node_gets_no_upload_while_we_wait() {
        let daemon = TestDaemon::start("full_no_push");
        let fx = Fixture::new("full_no_push");
        fs::write(fx.src.join("a.txt"), "new").unwrap();
        occupy_slots(&daemon, 8);
        let fleet = fleet_of(&fx, vec![fx.node_for(&daemon, "tdaemon")]);
        for secs in [0, 2] {
            let mut opts = test_submit_opts(&gen_job_id("pc"), "fullpush", &busy_cmd(1));
            let wait = WaitPolicy {
                max_wait: Duration::from_secs(secs),
            };
            let src = Some(fx.src.as_path());
            let err = route_sync_and_submit(&fleet, "tdaemon", src, &[], false, &mut opts, &wait)
                .err()
                .unwrap();
            assert!(
                err.1.starts_with("F-GATE: node 'tdaemon' HTTP 429"),
                "{}",
                err.1
            );
        }
        assert!(
            !daemon.ws_root("fullpush").join("a.txt").exists(),
            "uploaded into a workspace while every slot was taken"
        );
    }

    /// A manifest supplied in the spec is pushed as is: a file created after that scan is not.
    #[test]
    fn a_prescanned_manifest_is_pushed_without_a_second_scan() {
        let daemon = TestDaemon::start("prescan");
        let fx = Fixture::new("prescan");
        fs::write(fx.src.join("a.txt"), "one").unwrap();
        let cache = fx.cache_dir.join("hash_cache.json");
        let (man, blocked) = scan_for_push(&fx.src, &[], Some(&cache), false).unwrap();
        assert!(blocked.is_empty(), "{blocked:?}");
        fs::write(fx.src.join("b.txt"), "two").unwrap();

        let mut conn = direct_conn(&daemon);
        let mut no_reconnect =
            || -> Result<ClientConn, String> { Err("F-TEST: reconnect not expected".into()) };
        let spec = SyncSpec {
            manifest: Some(&man),
            ..fx.spec("prescanned")
        };
        let st = sync_push_conn(&mut conn, &mut no_reconnect, &spec, &no_wait_tuning()).unwrap();

        assert_eq!(st.total_files, 1, "{st:?}");
        assert!(
            !daemon.ws_root("prescanned").join("b.txt").exists(),
            "a second scan uploaded a file created after the prescan"
        );
        assert_eq!(
            manifest_pairs(&daemon.ws_root("prescanned")),
            manifest_pairs(&fx.src)
                .into_iter()
                .filter(|(k, _, _)| k == "a.txt")
                .collect::<Vec<_>>()
        );
    }

    /// A named node whose slot opens up is waited for, and the job is accepted exactly once.
    #[test]
    fn a_saturated_named_node_is_waited_for_then_accepted() {
        let daemon = TestDaemon::start("wait_named");
        let proxy = FaultProxy::start(daemon.addr, Cut::Never);
        let fx = Fixture::new("wait_named");
        occupy_slots(&daemon, 2);
        let fleet = fleet_of(&fx, vec![node_via_proxy(&fx, &daemon, &proxy)]);
        let mut opts = test_submit_opts(&gen_job_id("pc"), "waitslot", &busy_cmd(1));
        let wait = WaitPolicy {
            max_wait: Duration::from_secs(120),
        };

        let t0 = Instant::now();
        let (chosen, _conn, _probe, _job) =
            route_sync_and_submit(&fleet, "tdaemon", None, &[], false, &mut opts, &wait).unwrap();

        assert_eq!(chosen.name, "tdaemon");
        assert!(
            t0.elapsed() >= Duration::from_secs(1),
            "accepted without waiting for the slot"
        );
        assert_eq!(
            proxy.post_lengths("/v1/jobs/submit").len(),
            1,
            "a submit was sent while every slot was taken"
        );
        assert_eq!(
            jobs_in_ws(&daemon, "waitslot"),
            1,
            "the job was accepted more than once"
        );
    }

    /// `--no-wait` keeps the immediate gate failure.
    #[test]
    fn no_wait_keeps_the_old_immediate_gate_failure() {
        let daemon = TestDaemon::start("no_wait_gate");
        let fx = Fixture::new("no_wait_gate");
        occupy_slots(&daemon, 5);
        let fleet = fleet_of(&fx, vec![fx.node_for(&daemon, "tdaemon")]);
        let mut opts = test_submit_opts(&gen_job_id("pc"), "nowait", &busy_cmd(1));
        let wait = WaitPolicy {
            max_wait: Duration::ZERO,
        };

        let t0 = Instant::now();
        let err = route_sync_and_submit(&fleet, "tdaemon", None, &[], false, &mut opts, &wait)
            .err()
            .unwrap();

        assert_eq!(err.0, 3, "{}", err.1);
        assert!(
            err.1.starts_with("F-GATE: node 'tdaemon' HTTP 429"),
            "{}",
            err.1
        );
        // The wait it must not take is 600 s by default; 5 s is a loaded-machine margin.
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    }

    /// Waiting ends at the deadline with the same message the gate gave before it could wait.
    #[test]
    fn waiting_ends_with_the_old_error_at_the_deadline() {
        let daemon = TestDaemon::start("wait_deadline");
        let fx = Fixture::new("wait_deadline");
        occupy_slots(&daemon, 8);
        let fleet = fleet_of(&fx, vec![fx.node_for(&daemon, "tdaemon")]);
        let mut opts = test_submit_opts(&gen_job_id("pc"), "deadline", &busy_cmd(1));
        let wait = WaitPolicy {
            max_wait: Duration::from_secs(2),
        };

        let t0 = Instant::now();
        let err = route_sync_and_submit(&fleet, "tdaemon", None, &[], false, &mut opts, &wait)
            .err()
            .unwrap();

        assert_eq!(err.0, 3, "{}", err.1);
        assert!(
            err.1.starts_with("F-GATE: node 'tdaemon' HTTP 429"),
            "{}",
            err.1
        );
        assert!(
            t0.elapsed() >= Duration::from_secs(2),
            "gave up before the deadline: {:?}",
            t0.elapsed()
        );
    }

    /// Only ineligible nodes: nothing to wait for, so the old `F-NO-NODE` comes at once even
    /// with the 600 s default wait.
    #[test]
    fn a_fleet_without_any_eligible_node_fails_without_waiting() {
        let daemon = TestDaemon::start("no_eligible");
        let fx = Fixture::new("no_eligible");
        let fleet = fleet_of(&fx, vec![fx.node_for(&daemon, "tdaemon")]);
        let mut opts = test_submit_opts(&gen_job_id("pc"), "noelig", &busy_cmd(1));
        opts.require_tools = vec!["pcompute-tool-no-node-advertises".into()];
        let wait = WaitPolicy {
            max_wait: Duration::from_secs(600),
        };

        let t0 = Instant::now();
        let err = route_sync_and_submit(&fleet, "auto", None, &[], false, &mut opts, &wait)
            .err()
            .unwrap();

        assert_eq!(err.0, 3, "{}", err.1);
        assert!(err.1.starts_with("F-NO-NODE:"), "{}", err.1);
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    }

    /// A submit whose reply never arrives is ambiguous: one POST, no retry, no waiting.
    #[test]
    fn an_ambiguous_submit_is_never_sent_twice() {
        let daemon = TestDaemon::start("ambiguous_submit");
        let proxy = FaultProxy::start(daemon.addr, Cut::EverySubmit);
        let fx = Fixture::new("ambiguous_submit");
        let fleet = fleet_of(&fx, vec![node_via_proxy(&fx, &daemon, &proxy)]);
        let mut opts = test_submit_opts(&gen_job_id("pc"), "ambiguous", &busy_cmd(1));
        let wait = WaitPolicy {
            max_wait: Duration::from_secs(600),
        };

        let t0 = Instant::now();
        let err = route_sync_and_submit(&fleet, "tdaemon", None, &[], false, &mut opts, &wait)
            .err()
            .unwrap();

        assert_eq!(err.0, 3, "{}", err.1);
        assert!(err.1.starts_with("F-UNKNOWN:"), "{}", err.1);
        assert_eq!(
            proxy.post_lengths("/v1/jobs/submit").len(),
            1,
            "the submit was sent again after an ambiguous reply"
        );
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    }

    /// An auto id is renewed before the retry after a gate rejection; a user's `--id` is kept.
    #[test]
    fn a_retry_after_an_explicit_rejection_uses_a_new_job_id() {
        let wait = WaitPolicy {
            max_wait: Duration::from_secs(120),
        };
        let daemon = TestDaemon::start("retry_id_auto");
        let proxy = FaultProxy::start(daemon.addr, Cut::RefuseFirstSubmit);
        let fx = Fixture::new("retry_id_auto");
        let fleet = fleet_of(&fx, vec![node_via_proxy(&fx, &daemon, &proxy)]);
        let rejected = gen_job_id("pc");
        let mut opts = test_submit_opts(&rejected, "retryid", &busy_cmd(1));

        route_sync_and_submit(&fleet, "tdaemon", None, &[], false, &mut opts, &wait).unwrap();

        assert_eq!(proxy.post_lengths("/v1/jobs/submit").len(), 2);
        assert_eq!(jobs_in_ws(&daemon, "retryid"), 1);
        assert_ne!(opts.id, rejected, "the retry reused the rejected id");

        let daemon2 = TestDaemon::start("retry_id_user");
        let proxy2 = FaultProxy::start(daemon2.addr, Cut::RefuseFirstSubmit);
        let fx2 = Fixture::new("retry_id_user");
        let fleet2 = fleet_of(&fx2, vec![node_via_proxy(&fx2, &daemon2, &proxy2)]);
        let mut opts2 = test_submit_opts("userjob1", "retryid2", &busy_cmd(1));
        opts2.id_is_user_supplied = true;

        route_sync_and_submit(&fleet2, "tdaemon", None, &[], false, &mut opts2, &wait).unwrap();

        assert_eq!(proxy2.post_lengths("/v1/jobs/submit").len(), 2);
        assert_eq!(opts2.id, "userjob1");
    }

    /// `-- <program> [args...]` is quoted for the shell of the node that takes the job.
    #[test]
    fn argv_is_quoted_for_the_shell_of_the_node_that_takes_the_job() {
        let daemon = TestDaemon::start("argv_quote");
        let fx = Fixture::new("argv_quote");
        let fleet = fleet_of(&fx, vec![fx.node_for(&daemon, "tdaemon")]);
        let argv = vec!["echo".to_string(), "a b".to_string()];
        let mut opts = test_submit_opts(&gen_job_id("pc"), "argvws", "");
        opts.argv = Some(argv.clone());
        let wait = WaitPolicy {
            max_wait: Duration::from_secs(60),
        };

        let (_chosen, mut conn, _probe, _job) =
            route_sync_and_submit(&fleet, "tdaemon", None, &[], false, &mut opts, &wait).unwrap();

        assert_eq!(
            opts.cmd,
            quote_argv(&argv, test_shell()).unwrap(),
            "the submit did not carry the quoted command"
        );
        let job = wait_job(&mut conn, &opts.id, 30).unwrap();
        assert_eq!(job.str_of("phase"), Some("succeeded"), "{job:?}");
        let (out, err) = fetch_logs(&mut conn, &opts.id, 65536).unwrap();
        // cmd's built-in echo prints its quotes; sh strips them before echo runs.
        let want = if cfg!(windows) { "\"a b\"" } else { "a b" };
        assert_eq!(out.trim(), want, "stdout={out:?} stderr={err:?}");
    }

    #[test]
    fn job_status_reports_unknown_ids_as_none() {
        let daemon = TestDaemon::start("job_status_none");
        let mut conn = direct_conn(&daemon);

        assert!(job_status(&mut conn, "no_such_job_id").unwrap().is_none());
    }
}
