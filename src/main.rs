//! `pcompute` (`pocket-compute`) — Zero-dependency cross-platform Rust compute node &
//! heterogeneous overflow mesh for repurposing non-root Android ARM64 phones alongside
//! Windows/Linux hosts.

mod auto;
mod cargo_run;
mod client;
mod daemon;
mod json;
mod ledger;
mod lz4;
mod platform;
mod proto;
mod queue;
mod rcache;
mod secret;
mod sha256;
mod shq;
mod vsm;
mod wsstate;

use client::{
    connect_node, default_config_path, default_excludes, default_state_dir, fetch_logs, gen_job_id,
    load_fleet_config, print_doctor, print_job_summary, print_nodes_table, route_sync_and_submit,
    sync_pull_conn, sync_push_node, wait_job, SubmitOpts, SyncSpec,
};
use daemon::{run_daemon, DEFAULT_PORT, DEFAULT_ROOT};
use json::{parse_json, J};
use queue::WaitPolicy;
use std::path::PathBuf;
use std::process;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vsm::{
    valid_ident, GateConfig, MAX_CMD_BYTES, MAX_LOG_CAP_MB, MAX_THREADS, MAX_TIMEOUT_SECS,
    MIN_LOG_CAP_MB, MIN_THREADS, MIN_TIMEOUT_SECS, PROTOCOL_VERSION,
};

struct Args(Vec<String>);

impl Args {
    fn opt(&self, flag: &str) -> Option<String> {
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i] == flag {
                return self.0.get(i + 1).cloned();
            }
            i += 1;
        }
        None
    }

    fn opts_all(&self, flag: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i] == flag {
                if let Some(v) = self.0.get(i + 1) {
                    out.push(v.clone());
                }
                i += 2;
            } else {
                i += 1;
            }
        }
        out
    }

    fn has(&self, flag: &str) -> bool {
        self.0.iter().any(|s| s == flag)
    }

    fn u64_opt(&self, flag: &str) -> Option<u64> {
        self.opt(flag).and_then(|s| s.parse().ok())
    }

    /// `None` when `flag` is absent. A value that is missing, unparsable or refused by `valid`
    /// is an error, so a typo never turns into a default. `want` completes the message.
    fn number<T: std::str::FromStr>(
        &self,
        flag: &str,
        want: &str,
        valid: impl Fn(&T) -> bool,
    ) -> Result<Option<T>, String> {
        if !self.has(flag) {
            return Ok(None);
        }
        let raw = self.opt(flag).unwrap_or_default();
        match raw.parse().ok().filter(valid) {
            Some(value) => Ok(Some(value)),
            None => Err(format!("F-INPUT: {flag} needs {want}, got '{raw}'")),
        }
    }

    fn first_positional(&self, val_flags: &[&str]) -> Option<String> {
        let mut i = 0;
        while i < self.0.len() {
            let a = self.0[i].as_str();
            if val_flags.contains(&a) {
                i += 2;
            } else if a.starts_with("--") {
                i += 1;
            } else {
                return Some(a.to_string());
            }
        }
        None
    }
}

fn usage() {
    eprintln!(
        "pocket-compute (pcompute) v{PROTOCOL_VERSION} — Zero-dep Rust ARM64/x86_64 compute node & overflow mesh

USAGE:
  pcompute daemon [--port {DEFAULT_PORT}] [--root <dir>] [--min-ram-mb N] [--min-disk-mb N]
                  [--max-concurrent N] [--max-cpu-temp C] [--max-batt-temp C] [--no-thermal-gate]
  pcompute nodes  [--config <nodes.json>]
  pcompute ping   [--node <name>] [--config <nodes.json>]
  pcompute doctor [--node <name>] [--config <nodes.json>]
  pcompute sync   --node <name> --ws <ws> --sync <dir> [--exclude <name>] [--force-hash]
  pcompute run    --node <name|auto> --ws <ws> [--sync <dir>] [--shell sh|bash|cmd|powershell]
                  [--require tool1,tool2] [--arch aarch64|x86_64] [--overflow-ram-mb N]
                  [--threads N] [--timeout N] [--id <id>] [--subdir <rel>] [--env K=V]
                  --cmd \"<command>\" [--pull <subpath> --to <dir>]
  pcompute submit --node <name|auto> --ws <ws> --cmd \"<command>\" [same flags as run]
  pcompute run|submit also take [--no-wait] [--slot-wait N] [-- <program> [args...]]
  pcompute status --node <name> <job_id>
  pcompute wait   --node <name> <job_id> [--wait-timeout N]
  pcompute logs   --node <name> <job_id> [--tail N]
  pcompute cancel --node <name> <job_id>
  pcompute prune  --node <name> [--days N]
  pcompute cargo  [cargo args...]
  pcompute stats  [--days N]"
    );
}

fn resolve_daemon_root(opt: Option<String>) -> PathBuf {
    if let Some(r) = opt {
        return PathBuf::from(r);
    }
    #[cfg(windows)]
    {
        PathBuf::from(DEFAULT_ROOT)
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(DEFAULT_ROOT)
    }
}

#[cfg(windows)]
fn is_valid_win_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

#[cfg(windows)]
fn ensure_windows_ssh_env() {
    // Win32 OpenSSH (`System32\OpenSSH\ssh.exe`) silently exits 255 without logging
    // if `PROGRAMDATA` is absent or empty in stripped/allowlisted supervisor environments.
    let needs_fix = std::env::var_os("PROGRAMDATA")
        .map(|v| v.is_empty())
        .unwrap_or(true);
    if needs_fix {
        let drive = std::env::var("SYSTEMDRIVE")
            .ok()
            .filter(|d| is_valid_win_drive(d))
            .or_else(|| {
                std::env::var("SYSTEMROOT")
                    .ok()
                    .and_then(|r| r.get(0..2).map(|s| s.to_string()))
                    .filter(|d| is_valid_win_drive(d))
            })
            .unwrap_or_else(|| "C:".into());
        std::env::set_var("PROGRAMDATA", format!("{drive}\\ProgramData"));
    }
}

/// Appends one `run`/`submit` row and leaves with `code`. The ledger never decides the exit.
fn exit_with_ledger(
    sub: &str,
    node: &str,
    ws: &str,
    outcome: &str,
    code: i32,
    waited: Duration,
    run: Duration,
) -> ! {
    let state_dir = default_state_dir();
    let ts_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let row = ledger::LedgerRow {
        ts_unix,
        sub,
        verb: "-",
        node,
        ws,
        key16: "-",
        outcome,
        exit: code,
        wait_ms: waited.as_millis() as u64,
        // Sync and waiting share one pre-dispatch span here, so it all goes to wait_ms.
        sync_ms: 0,
        run_ms: run.as_millis() as u64,
    };
    ledger::append(&ledger::ledger_path(&state_dir), &row);
    process::exit(code);
}

/// Port and resource limits for `pcompute daemon`.
fn daemon_limits(args: &Args) -> Result<(u16, GateConfig), String> {
    const WHOLE: &str = "a whole number";
    const CELSIUS: &str = "a number in Celsius such as 82.5";
    let port = args.number("--port", "a number from 1 to 65535", |v: &u16| *v != 0)?;
    let mut gate = GateConfig::default();
    if let Some(v) = args.number("--min-ram-mb", WHOLE, |_| true)? {
        gate.min_ram_mb = v;
    }
    if let Some(v) = args.number("--min-disk-mb", WHOLE, |_| true)? {
        gate.min_disk_mb = v;
    }
    if let Some(v) = args.number("--max-concurrent", WHOLE, |_| true)? {
        gate.max_concurrent = std::cmp::max(v, 1);
    }
    // NaN and infinity parse as f64 but would never trip the gate.
    if let Some(v) = args.number("--max-cpu-temp", CELSIUS, |v: &f64| v.is_finite())? {
        gate.max_cpu_temp_c = Some(v);
    }
    if let Some(v) = args.number("--max-batt-temp", CELSIUS, |v: &f64| v.is_finite())? {
        gate.max_batt_temp_c = Some(v);
    }
    if args.has("--no-thermal-gate") {
        gate.max_cpu_temp_c = None;
        gate.max_batt_temp_c = None;
        gate.require_thermal_sensors = false;
    }
    Ok((port.unwrap_or(DEFAULT_PORT), gate))
}

fn main() {
    #[cfg(windows)]
    ensure_windows_ssh_env();
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() || raw[0] == "--help" || raw[0] == "-h" || raw[0] == "help" {
        usage();
        process::exit(0);
    }
    let sub = raw[0].as_str();
    // On `run`/`submit` a lone `--` ends pcompute's own flags, `--config` included. What follows
    // is the program and its arguments, quoted later for the shell of the node that takes the job.
    let mut own: Vec<String> = raw[1..].to_vec();
    let mut argv: Option<Vec<String>> = None;
    if sub == "run" || sub == "submit" {
        if let Some(i) = own.iter().position(|a| a == "--") {
            argv = Some(own.split_off(i + 1));
            own.pop();
        }
    }
    let args = Args(own);

    let val_flags: &[&str] = &[
        "--config",
        "--node",
        "--port",
        "--root",
        "--ws",
        "--sync",
        "--cmd",
        "--shell",
        "--subdir",
        "--id",
        "--timeout",
        "--wait-timeout",
        "--priority",
        "--threads",
        "--log-cap-mb",
        "--pull",
        "--to",
        "--exclude",
        "--env",
        "--tail",
        "--days",
        "--min-ram-mb",
        "--min-disk-mb",
        "--max-concurrent",
        "--max-cpu-temp",
        "--max-batt-temp",
        "--require",
        "--arch",
        "--overflow-ram-mb",
        "--boot-nonce",
        "--slot-wait",
    ];

    if sub == "daemon" {
        let (port, gate) = match daemon_limits(&args) {
            Ok(limits) => limits,
            Err(e) => {
                eprintln!("{e}");
                process::exit(2);
            }
        };
        let root = resolve_daemon_root(args.opt("--root"));
        let boot_nonce = args.opt("--boot-nonce");
        if let Err(e) = run_daemon(root, port, gate, boot_nonce) {
            eprintln!("error: {e}");
            process::exit(1);
        }
        return;
    }

    // Before `--config` is read: a cargo line may carry its own `--config` for cargo itself.
    if sub == "cargo" {
        process::exit(cargo_run::cmd_cargo(&raw[1..]));
    }
    if sub == "stats" {
        let days = args.u64_opt("--days").unwrap_or(7);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let since = now.saturating_sub(days.saturating_mul(86_400));
        let text =
            std::fs::read_to_string(ledger::ledger_path(&default_state_dir())).unwrap_or_default();
        ledger::print_stats(&ledger::summarize(&text, since));
        process::exit(0);
    }

    let cfg_path = args
        .opt("--config")
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);
    let fleet = match load_fleet_config(&cfg_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            process::exit(2);
        }
    };

    match sub {
        "nodes" => {
            print_nodes_table(&fleet);
        }
        "ping" => {
            let target = args
                .opt("--node")
                .or_else(|| fleet.nodes.first().map(|n| n.name.clone()))
                .unwrap_or_default();
            let Some(node) = fleet.nodes.iter().find(|n| n.name == target) else {
                eprintln!("F-CONFIG: node '{target}' not found");
                process::exit(2);
            };
            match connect_node(node) {
                Ok((_c, p)) => {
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
                        "pong {} ({}) v{} rtt={}ms os={}/{} ram_free={}MB/{}MB disk_free={}GB cpu_temp={} batt_temp={} cpus={} active={}/{}",
                        node.name,
                        p.transport,
                        p.health.str_of("version").unwrap_or("?"),
                        p.rtt_ms,
                        p.caps.os,
                        p.caps.arch,
                        p.caps.ram_free_mb.unwrap_or(0),
                        p.health.u64_of("ram_total_mb").unwrap_or(0),
                        p.caps.disk_free_mb.unwrap_or(0) / 1024,
                        fmt_t("cpu_temp_c"),
                        fmt_t("batt_temp_c"),
                        p.health.str_of("cpus_allowed").unwrap_or("-"),
                        p.caps.active_jobs.unwrap_or(0),
                        p.caps.max_concurrent.unwrap_or(0),
                    );
                }
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(3);
                }
            }
        }
        "doctor" => {
            if let Some(name) = args.opt("--node") {
                let Some(node) = fleet.nodes.iter().find(|n| n.name == name) else {
                    eprintln!("F-CONFIG: node '{name}' not found");
                    process::exit(2);
                };
                process::exit(print_doctor(node));
            } else {
                let mut rc = 0;
                for n in &fleet.nodes {
                    let r = print_doctor(n);
                    if r != 0 {
                        rc = r;
                    }
                }
                process::exit(rc);
            }
        }
        "sync" => {
            let name = args.opt("--node").unwrap_or_default();
            let ws = args.opt("--ws").unwrap_or_else(|| "default".into());
            let sync_dir = args.opt("--sync").unwrap_or_default();
            if name.is_empty() || sync_dir.is_empty() || !valid_ident(&ws) {
                eprintln!("F-INPUT: sync requires --node <name> --ws <ws> --sync <dir>");
                process::exit(2);
            }
            let Some(node) = fleet.nodes.iter().find(|n| n.name == name) else {
                eprintln!("F-CONFIG: node '{name}' not found");
                process::exit(2);
            };
            let (mut conn, probe) = match connect_node(node) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(3);
                }
            };
            let mut excludes = if args.has("--include-all") {
                vec![]
            } else {
                default_excludes()
            };
            excludes.extend(args.opts_all("--exclude"));
            let t0 = std::time::Instant::now();
            let local_dir = PathBuf::from(&sync_dir);
            let spec = SyncSpec {
                target_os: &probe.caps.os,
                ws: &ws,
                local_dir: &local_dir,
                excludes: &excludes,
                force_hash: args.has("--force-hash"),
                cache_path: None,
                manifest: None,
            };
            match sync_push_node(node, &mut conn, &spec) {
                Ok((st, fresh)) => {
                    let transport = fresh.as_ref().unwrap_or(&probe).transport.clone();
                    println!(
                        "synced ws={ws} -> {} ({transport}) uploaded={}/{} wire={}B elapsed={}ms batches={} retries={}",
                        node.name,
                        st.needed_files,
                        st.total_files,
                        st.wire_bytes,
                        t0.elapsed().as_millis(),
                        st.batches,
                        st.retries
                    );
                }
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(3);
                }
            }
        }
        "run" | "submit" => {
            let node_sel = args.opt("--node").unwrap_or_else(|| "auto".into());
            let ws = args.opt("--ws").unwrap_or_else(|| "default".into());
            let cmd_flag = args.opt("--cmd");
            if cmd_flag.is_some() && argv.is_some() {
                eprintln!("F-INPUT: --cmd and -- <program> [args...] cannot be used together");
                process::exit(2);
            }
            let cmd = cmd_flag.unwrap_or_default();
            let ok = match &argv {
                Some(v) => !v.is_empty() && valid_ident(&ws),
                None => !cmd.trim().is_empty() && cmd.len() <= MAX_CMD_BYTES && valid_ident(&ws),
            };
            if !ok {
                eprintln!("F-INPUT: requires valid --ws and non-empty --cmd");
                process::exit(2);
            }
            let user_id = args.opt("--id");
            let id_is_user_supplied = user_id.is_some();
            let id = user_id.unwrap_or_else(|| gen_job_id("pc"));
            let mut req_tools: Vec<String> = Vec::new();
            for item in args.opts_all("--require") {
                for tok in item.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        req_tools.push(t.to_string());
                    }
                }
            }
            let mut env_pairs = Vec::new();
            for kv in args.opts_all("--env") {
                if let Some((k, v)) = kv.split_once('=') {
                    env_pairs.push((k.to_string(), v.to_string()));
                }
            }
            let mut opts = SubmitOpts {
                id,
                workspace: ws.clone(),
                cmd,
                shell: args.opt("--shell"),
                subdir: args.opt("--subdir").unwrap_or_default(),
                priority: args
                    .opt("--priority")
                    .unwrap_or_else(|| "below-normal".into()),
                threads: args
                    .u64_opt("--threads")
                    .map(|v| v.clamp(MIN_THREADS, MAX_THREADS) as u32),
                timeout_secs: args
                    .u64_opt("--timeout")
                    .unwrap_or(1800)
                    .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS),
                log_cap_mb: args
                    .u64_opt("--log-cap-mb")
                    .unwrap_or(32)
                    .clamp(MIN_LOG_CAP_MB, MAX_LOG_CAP_MB),
                force_rerun: args.has("--force-rerun"),
                min_ram_mb: args.u64_opt("--min-ram-mb"),
                min_disk_mb: args.u64_opt("--min-disk-mb"),
                env: env_pairs,
                require_tools: req_tools,
                require_arch: args.opt("--arch"),
                overflow_ram_override: args.u64_opt("--overflow-ram-mb"),
                argv,
                id_is_user_supplied,
            };
            let wait = WaitPolicy {
                max_wait: if args.has("--no-wait") {
                    Duration::ZERO
                } else {
                    Duration::from_secs(
                        args.u64_opt("--slot-wait")
                            .unwrap_or(queue::DEFAULT_SLOT_WAIT_SECS),
                    )
                },
            };
            let mut excludes = if args.has("--include-all") {
                vec![]
            } else {
                default_excludes()
            };
            excludes.extend(args.opts_all("--exclude"));
            let sync_dir = args.opt("--sync").map(PathBuf::from);

            let t0 = Instant::now();
            let (chosen, mut conn, _probe, _sub_resp) = match route_sync_and_submit(
                &fleet,
                &node_sel,
                sync_dir.as_deref(),
                &excludes,
                args.has("--force-hash"),
                &mut opts,
                &wait,
            ) {
                Ok(v) => v,
                Err((code, msg)) => {
                    eprintln!("{msg}");
                    let outcome = if code == 3
                        && (msg.starts_with("F-GATE") || msg.starts_with("F-NO-NODE"))
                    {
                        "gate"
                    } else if msg.starts_with("F-UNKNOWN") {
                        "ambiguous"
                    } else {
                        "error"
                    };
                    exit_with_ledger(
                        sub,
                        &node_sel,
                        &ws,
                        outcome,
                        code,
                        t0.elapsed(),
                        Duration::ZERO,
                    );
                }
            };
            let waited = t0.elapsed();
            let id = opts.id.clone();

            if sub == "submit" {
                println!("submitted id={id} node={}", chosen.name);
                exit_with_ledger(sub, &chosen.name, &ws, "ok", 0, waited, Duration::ZERO);
            }

            let wait_secs = args
                .u64_opt("--wait-timeout")
                .unwrap_or(opts.timeout_secs + 60);
            let t_run = Instant::now();
            let final_job = match wait_job(&mut conn, &id, wait_secs) {
                Ok(j) => j,
                Err(e) => {
                    eprintln!("{e}");
                    exit_with_ledger(sub, &chosen.name, &ws, "error", 3, waited, t_run.elapsed());
                }
            };
            let tail = args.u64_opt("--tail").unwrap_or(65536);
            if let Ok((out, err)) = fetch_logs(&mut conn, &id, tail) {
                if !out.is_empty() {
                    print!("{out}");
                }
                if !err.is_empty() {
                    eprint!("{err}");
                }
            }
            if let (Some(pull_sub), Some(to_dir)) = (args.opt("--pull"), args.opt("--to")) {
                match sync_pull_conn(&mut conn, &ws, &pull_sub, &PathBuf::from(&to_dir)) {
                    Ok((n, wb)) => {
                        eprintln!("[pcompute] pulled {n} files ({wb}B) from {}:{ws}/{pull_sub} -> {to_dir}", chosen.name);
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        exit_with_ledger(
                            sub,
                            &chosen.name,
                            &ws,
                            "error",
                            3,
                            waited,
                            t_run.elapsed(),
                        );
                    }
                }
            }
            let code = print_job_summary(&final_job);
            exit_with_ledger(
                sub,
                &chosen.name,
                &ws,
                ledger::outcome_of_phase(&final_job),
                code,
                waited,
                t_run.elapsed(),
            );
        }
        "status" | "wait" | "logs" | "cancel" => {
            let name = args.opt("--node").unwrap_or_default();
            let Some(id) = args.first_positional(val_flags) else {
                eprintln!("F-INPUT: {sub} requires --node <name> <job_id>");
                process::exit(2);
            };
            let Some(node) = fleet.nodes.iter().find(|n| n.name == name) else {
                eprintln!("F-CONFIG: node '{name}' not found");
                process::exit(2);
            };
            let (mut conn, _probe) = match connect_node(node) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(3);
                }
            };
            match sub {
                "status" => {
                    match conn.request(
                        "GET",
                        &format!("/v1/jobs/{id}"),
                        "",
                        &[],
                        Duration::from_secs(10),
                    ) {
                        Ok((200, body)) => {
                            let txt = String::from_utf8_lossy(&body);
                            println!("{txt}");
                            if let Ok(j) = parse_json(&txt) {
                                let job = j.get("job").unwrap_or(&j);
                                process::exit(print_job_summary(job));
                            }
                        }
                        Ok((st, body)) => {
                            eprintln!("HTTP {st}: {}", String::from_utf8_lossy(&body));
                            process::exit(1);
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            process::exit(3);
                        }
                    }
                }
                "wait" => {
                    let wt = args.u64_opt("--wait-timeout").unwrap_or(3600);
                    match wait_job(&mut conn, &id, wt) {
                        Ok(j) => process::exit(print_job_summary(&j)),
                        Err(e) => {
                            eprintln!("{e}");
                            process::exit(3);
                        }
                    }
                }
                "logs" => {
                    let tail = args.u64_opt("--tail").unwrap_or(65536);
                    match fetch_logs(&mut conn, &id, tail) {
                        Ok((out, err)) => {
                            if !out.is_empty() {
                                print!("{out}");
                            }
                            if !err.is_empty() {
                                eprint!("{err}");
                            }
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            process::exit(1);
                        }
                    }
                }
                "cancel" => {
                    match conn.request(
                        "POST",
                        &format!("/v1/jobs/{id}/cancel"),
                        "application/json",
                        b"{}",
                        Duration::from_secs(15),
                    ) {
                        Ok((200, body)) => println!("{}", String::from_utf8_lossy(&body)),
                        Ok((st, body)) => {
                            eprintln!("HTTP {st}: {}", String::from_utf8_lossy(&body));
                            process::exit(1);
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            process::exit(3);
                        }
                    }
                }
                _ => {}
            }
        }
        "prune" => {
            let name = args.opt("--node").unwrap_or_default();
            let days = args.u64_opt("--days").unwrap_or(7);
            let Some(node) = fleet.nodes.iter().find(|n| n.name == name) else {
                eprintln!("F-CONFIG: node '{name}' not found");
                process::exit(2);
            };
            let (mut conn, _probe) = match connect_node(node) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(3);
                }
            };
            let req = J::obj().with("days", J::n(days)).to_json();
            match conn.request(
                "POST",
                "/v1/admin/prune",
                "application/json",
                req.as_bytes(),
                Duration::from_secs(30),
            ) {
                Ok((200, body)) => println!("{}", String::from_utf8_lossy(&body)),
                Ok((st, body)) => {
                    eprintln!("HTTP {st}: {}", String::from_utf8_lossy(&body));
                    process::exit(1);
                }
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(3);
                }
            }
        }
        _ => {
            eprintln!("F-INPUT: unknown subcommand '{sub}'");
            usage();
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(line: &str) -> Result<(u16, GateConfig), String> {
        daemon_limits(&Args(line.split(' ').map(str::to_string).collect()))
    }

    #[test]
    fn daemon_numbers_are_used_as_given() {
        let (port, gate) = limits(
            "daemon --port 65535 --min-ram-mb 0 --min-disk-mb 5120 --max-concurrent 0 --max-cpu-temp 82.5",
        )
        .unwrap();
        let default = GateConfig::default();
        assert_eq!(port, 65535);
        assert_eq!((gate.min_ram_mb, gate.min_disk_mb), (0, 5120));
        assert_eq!(gate.max_concurrent, 1);
        assert_eq!(gate.max_cpu_temp_c, Some(82.5));
        assert_eq!(gate.max_batt_temp_c, default.max_batt_temp_c);

        let (port, gate) = limits("daemon").unwrap();
        assert_eq!(port, DEFAULT_PORT);
        assert_eq!(gate.min_ram_mb, default.min_ram_mb);
        assert_eq!(gate.max_concurrent, default.max_concurrent);
    }

    #[test]
    fn daemon_refuses_numbers_it_cannot_use() {
        for (line, flag, got) in [
            ("daemon --port 70000", "--port", "70000"),
            ("daemon --port 1942l", "--port", "1942l"),
            ("daemon --port 0", "--port", "0"),
            ("daemon --port", "--port", ""),
            ("daemon --port --root x", "--port", "--root"),
            ("daemon --min-ram-mb 2g", "--min-ram-mb", "2g"),
            ("daemon --min-disk-mb -1", "--min-disk-mb", "-1"),
            ("daemon --max-concurrent two", "--max-concurrent", "two"),
            ("daemon --max-cpu-temp 82,5", "--max-cpu-temp", "82,5"),
            ("daemon --max-cpu-temp NaN", "--max-cpu-temp", "NaN"),
            ("daemon --max-batt-temp inf", "--max-batt-temp", "inf"),
        ] {
            let err = limits(line).err().unwrap_or_default();
            assert!(
                err.starts_with(&format!("F-INPUT: {flag} needs ")),
                "{line}: {err}"
            );
            assert!(err.ends_with(&format!("got '{got}'")), "{line}: {err}");
        }
    }
}
