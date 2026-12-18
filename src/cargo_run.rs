//! `pcompute cargo`: wires planning, result reuse, slot locks and the job lifecycle together.
//!
//! Invariants:
//! - A run holds its (node, project, slot) lock from before its upload until it has recorded the
//!   end of its job, so no two local runs ever mix their trees in one workspace.
//! - The slot record names the job before the job is submitted. A later run that gets the lock
//!   therefore knows about a job whose owner died, and stops it before touching the workspace.
//! - A submit whose outcome is unknown is never repeated by the run that sent it.
//! - Nothing is slept on while a lock is held, except the bounded wait for such a leftover job.

use crate::auto::{self, CargoInvocation};
use crate::client::{
    cancel_job, connect_node, default_config_path, default_excludes, default_state_dir, fetch_logs,
    gen_job_id, hash_cache_path_in, job_status, load_fleet_config, print_job_summary,
    report_blocked_secrets, scan_for_push, submit_on_conn, sync_push_node_in, wait_job, ClientConn,
    FleetConfig, NodeConfig, NodeProbeResult, SubmitOpts, SubmitOutcome, SyncSpec,
};
use crate::json::J;
use crate::ledger::{self, LedgerRow};
use crate::platform::{arch_name, os_name, random_hex};
use crate::proto::Manifest;
use crate::queue::{self, Next, Verdict, WaitPolicy};
use crate::rcache::{self, Entry, FpInput, NodeFacts};
use crate::shq::{
    delete_lines, quote_argv, remove_empty_dir_lines, remove_workspace_line, scriptable_rel,
};
use crate::vsm::{
    gate_outlasts_a_wait, node_matches_requirements, MAX_CMD_BYTES, MAX_THREADS, MAX_TIMEOUT_SECS,
    MIN_THREADS, MIN_TIMEOUT_SECS,
};
use crate::wsstate::{self, StalePlan, WsState};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Large enough that the log of an ordinary check arrives whole, which storing it requires.
const DEFAULT_TAIL: u64 = 256 * 1024;
const MAX_LOCAL_SLOTS: u64 = 8;
const LEFTOVER_STOP_WAIT: Duration = Duration::from_secs(10);
const SWEEP_MAX: usize = 200;
/// Exit code of the generated script when a locally deleted file survives on the node.
const STALE_EXIT: i64 = 97;

/// Everything a run takes from its surroundings, so tests can supply their own.
struct Ctx<'a> {
    fleet: &'a FleetConfig,
    state_dir: &'a Path,
    cwd: &'a Path,
    /// `cargo`, except in tests.
    program: &'a str,
}

struct Plan {
    root: PathBuf,
    subdir: String,
    base: String,
    excludes: Vec<String>,
    hash_cache: PathBuf,
}

/// What the ledger row says about where the time went.
#[derive(Default)]
struct Tally {
    node: String,
    ws: String,
    key16: String,
    wait_ms: u64,
    sync_ms: u64,
    run_ms: u64,
}

struct Slot {
    node: NodeConfig,
    conn: ClientConn,
    probe: NodeProbeResult,
    shell: &'static str,
    k: u32,
    record: Option<WsState>,
    record_path: PathBuf,
    _lock: fs::File,
}

enum Take {
    Got(Box<Slot>),
    Skip(Verdict),
    Fatal(i32, String),
}

enum Step {
    Done(i32, &'static str),
    /// The node refused the job before running it: wait, or pass the node over.
    Rejected(Verdict),
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn cmd_cargo(raw_args: &[String]) -> i32 {
    let inv = match auto::parse_cargo_invocation(raw_args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let cfg_path = inv
        .config
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);
    let fleet = match load_fleet_config(&cfg_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("F-IO: current directory: {e}");
            return 2;
        }
    };
    let state_dir = default_state_dir();
    let ctx = Ctx {
        fleet: &fleet,
        state_dir: &state_dir,
        cwd: &cwd,
        program: "cargo",
    };
    run(&ctx, &inv, &mut std::io::stdout(), &mut std::io::stderr())
}

fn run(ctx: &Ctx, inv: &CargoInvocation, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut t = Tally::default();
    let (code, outcome) = drive(ctx, inv, out, err, &mut t);
    let _ = out.flush();
    ledger::append(
        &ledger::ledger_path(ctx.state_dir),
        &LedgerRow {
            ts_unix: now_unix(),
            sub: "cargo",
            verb: &inv.verb,
            node: &t.node,
            ws: &t.ws,
            key16: &t.key16,
            outcome,
            exit: code,
            wait_ms: t.wait_ms,
            sync_ms: t.sync_ms,
            run_ms: t.run_ms,
        },
    );
    code
}

fn make_plan(ctx: &Ctx) -> Result<Plan, String> {
    let root = auto::find_project_root(ctx.cwd)?;
    if let Some(home) = default_state_dir().parent() {
        auto::refuse_home_root(&root, home)?;
    }
    let subdir = auto::subdir_of(&root, ctx.cwd)?;
    // Canonical only for the name: two spellings of one folder must share one workspace.
    let canon = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let name = canon
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let base = auto::ws_base(&canon.to_string_lossy(), &name);
    let hash_cache = hash_cache_path_in(ctx.state_dir, &root);
    Ok(Plan {
        root,
        subdir,
        base,
        excludes: default_excludes(),
        hash_cache,
    })
}

impl Plan {
    fn scan(&self) -> Result<(Manifest, Vec<String>), String> {
        scan_for_push(&self.root, &self.excludes, Some(&self.hash_cache), false)
    }
}

fn drive(
    ctx: &Ctx,
    inv: &CargoInvocation,
    out: &mut dyn Write,
    err: &mut dyn Write,
    t: &mut Tally,
) -> (i32, &'static str) {
    let plan = match make_plan(ctx) {
        Ok(p) => p,
        Err(e) => return fail(err, 2, &e),
    };
    let mut alive: Vec<NodeConfig> = match &inv.node {
        None => ctx.fleet.nodes.clone(),
        Some(name) => match ctx.fleet.nodes.iter().find(|n| &n.name == name) {
            Some(n) => vec![n.clone()],
            None => {
                let msg = format!("F-CONFIG: node '{name}' not found in nodes.json");
                return fail(err, 2, &msg);
            }
        },
    };
    let (before, blocked) = match plan.scan() {
        Ok(v) => v,
        Err(e) => return fail(err, 3, &e),
    };
    report_blocked_secrets(&blocked);

    if let Some(e) = lookup(ctx, inv, &plan, &alive, &before) {
        let age = now_unix().saturating_sub(e.saved_unix) / 60;
        let _ = write!(out, "{}", e.stdout);
        let _ = write!(err, "{}", e.stderr);
        let _ = writeln!(
            err,
            "[pcompute] cached result: saved {} ({}h{}m ago) node={} job={} — not executed this time; --fresh reruns",
            rcache::utc_stamp(e.saved_unix),
            age / 60,
            age % 60,
            e.node,
            e.job_id
        );
        t.key16 = e.key.chars().take(16).collect();
        t.run_ms = e.elapsed_ms;
        t.node = e.node;
        t.ws = e.ws;
        return (0, "hit");
    }
    drop(before);

    let wait = WaitPolicy {
        max_wait: if inv.no_wait {
            Duration::ZERO
        } else {
            Duration::from_secs(inv.slot_wait_secs.unwrap_or(queue::DEFAULT_SLOT_WAIT_SECS))
        },
    };
    let started = Instant::now();
    let mut round = 0u32;
    loop {
        let mut verdicts: Vec<Verdict> = Vec::new();
        let mut dead: Vec<String> = Vec::new();
        for node in &alive {
            match take_slot(ctx, inv, &plan, node, err) {
                Take::Fatal(code, msg) => return fail(err, code, &msg),
                Take::Skip(v) => {
                    if matches!(v, Verdict::Ineligible(_)) {
                        dead.push(node.name.clone());
                    }
                    verdicts.push(v);
                }
                Take::Got(slot) => {
                    t.wait_ms = started.elapsed().as_millis() as u64;
                    match execute(ctx, inv, &plan, *slot, out, err, t) {
                        Step::Done(code, outcome) => return (code, outcome),
                        Step::Rejected(v) => {
                            if matches!(v, Verdict::Ineligible(_)) {
                                dead.push(node.name.clone());
                            }
                            verdicts.push(v);
                        }
                    }
                }
            }
        }
        // A node that cannot take the job is not dialled again on every retry.
        alive.retain(|n| !dead.contains(&n.name));
        let pid = std::process::id();
        match queue::next_step(&wait, started.elapsed(), round, pid, &verdicts) {
            Next::Sleep(d) => {
                if round == 0 {
                    let _ = writeln!(
                        err,
                        "[pcompute] all eligible slots are busy; waiting up to {}s (--no-wait to fail at once)",
                        wait.max_wait.as_secs()
                    );
                }
                thread::sleep(d);
                round += 1;
            }
            Next::GiveUp => {
                t.wait_ms = started.elapsed().as_millis() as u64;
                let busy = verdicts.iter().any(|v| matches!(v, Verdict::Busy(_)));
                let why: Vec<&str> = verdicts
                    .iter()
                    .map(|v| match v {
                        Verdict::Busy(m) | Verdict::Ineligible(m) => m.as_str(),
                    })
                    .collect();
                let why = why.join(" | ");
                let msg = if busy {
                    let secs = wait.max_wait.as_secs();
                    format!("F-GATE-WAIT: no slot within {secs}s (checked: {why})")
                } else {
                    format!("F-NO-NODE: no eligible node accepted job (checked: {why})")
                };
                let _ = writeln!(err, "{msg}");
                return (3, "gate");
            }
        }
    }
}

fn fail(err: &mut dyn Write, code: i32, msg: &str) -> (i32, &'static str) {
    let _ = writeln!(err, "{msg}");
    (code, "error")
}

/// The stored success for exactly this tree and command, if one of the candidate nodes has one.
/// Needs no connection: what the node looked like comes from its last real run.
fn lookup(
    ctx: &Ctx,
    inv: &CargoInvocation,
    plan: &Plan,
    nodes: &[NodeConfig],
    manifest: &Manifest,
) -> Option<Entry> {
    if inv.fresh || !inv.cacheable || !manifest.contains_key("Cargo.lock") {
        return None;
    }
    nodes.iter().find_map(|node| {
        let path = rcache::facts_path(ctx.state_dir, &node.name, &plan.base, &inv.verb);
        let facts = rcache::load_facts(&path)?;
        if inv.node.is_none() && (facts.os != os_name() || facts.arch != arch_name()) {
            return None;
        }
        let key = result_key(inv, plan, &node.name, &facts, manifest);
        rcache::load(ctx.state_dir, &key, now_unix())
    })
}

fn result_key(
    inv: &CargoInvocation,
    plan: &Plan,
    node: &str,
    facts: &NodeFacts,
    manifest: &Manifest,
) -> String {
    rcache::fingerprint_key(&FpInput {
        node,
        os: &facts.os,
        arch: &facts.arch,
        toolver: &facts.toolver,
        shell: &facts.shell,
        subdir: &plan.subdir,
        cargo_args: &inv.cargo_args,
        env: &inv.env,
        threads: inv.threads,
        manifest,
    })
}

/// Connects, checks that the node qualifies, and locks the first local slot whose leftovers (if
/// any) are gone.
fn take_slot(
    ctx: &Ctx,
    inv: &CargoInvocation,
    plan: &Plan,
    node: &NodeConfig,
    err: &mut dyn Write,
) -> Take {
    let named = inv.node.is_some();
    let (mut conn, probe) = match connect_node(node) {
        Ok(v) => v,
        Err(e) => {
            if named || e.starts_with("F-AUTH:") || e.starts_with("F-NODE-ID-MISMATCH:") {
                return Take::Fatal(3, e);
            }
            return Take::Skip(Verdict::Ineligible(format!(
                "{}: unreachable ({e})",
                node.name
            )));
        }
    };
    let caps = &probe.caps;
    // A check on another OS or CPU answers a different question, so that takes an explicit --node.
    if !named && (caps.os != os_name() || caps.arch != arch_name()) {
        return Take::Skip(Verdict::Ineligible(format!(
            "{}: {}/{} differs from this machine (use --node {})",
            node.name, caps.os, caps.arch, node.name
        )));
    }
    let shell = if caps.os == "windows" { "cmd" } else { "sh" };
    if let Err(reason) = node_matches_requirements(caps, shell, &["cargo".to_string()], None) {
        if named {
            let msg = format!("F-CAPABILITY: node '{}': {reason}", node.name);
            return Take::Fatal(2, msg);
        }
        return Take::Skip(Verdict::Ineligible(format!("{}: {reason}", node.name)));
    }

    let slots = caps.max_concurrent.unwrap_or(1).clamp(1, MAX_LOCAL_SLOTS) as u32;
    let mut full: Option<String> = None;
    for k in 0..slots {
        let lock_path = wsstate::run_lock_path(ctx.state_dir, &node.name, &plan.base, k);
        let lock = match wsstate::try_lock_slot(&lock_path) {
            Ok(Some(f)) => f,
            Ok(None) => continue,
            Err(e) => return Take::Fatal(3, e),
        };
        let record_path = wsstate::state_path(ctx.state_dir, &node.name, &plan.base, k);
        let mut record = wsstate::load(&record_path);
        // Before the saturation check: leftovers of killed runs may be what fills the node.
        let mut stopped_one = false;
        if let Some(id) = record.as_ref().and_then(|r| r.active_job.clone()) {
            match stop_leftover(&mut conn, &id) {
                Ok(stopped) => stopped_one = stopped,
                Err(e) => {
                    let _ = writeln!(err, "[pcompute] slot {k} on {} skipped: {e}", node.name);
                    continue;
                }
            }
        }
        if let Some(r) = record.as_mut() {
            r.active_job = None;
        }
        if !stopped_one {
            if let Some(why) = saturated(node, &probe, named) {
                // A later slot may hold the killed job that fills the node.
                full = Some(why);
                continue;
            }
        }
        return Take::Got(Box::new(Slot {
            node: node.clone(),
            conn,
            probe,
            shell,
            k,
            record,
            record_path,
            _lock: lock,
        }));
    }
    Take::Skip(Verdict::Busy(full.unwrap_or_else(|| {
        format!("{}: all local slots of {} are in use", node.name, plan.base)
    })))
}

fn saturated(node: &NodeConfig, probe: &NodeProbeResult, named: bool) -> Option<String> {
    if let (Some(act), Some(max)) = (probe.caps.active_jobs, probe.caps.max_concurrent) {
        if act >= max {
            return Some(format!("{}: slots saturated ({act}/{max})", node.name));
        }
    }
    let floor = node.overflow_ram_mb;
    match probe.caps.ram_free_mb {
        Some(free) if !named && free < floor => {
            Some(format!("{}: ram_free={free}MB < {floor}MB", node.name))
        }
        _ => None,
    }
}

/// Deals with the job a dead run left in this slot's record. `Ok(true)`: it was still running and
/// is now stopped. `Ok(false)`: the node never got it, or it had already ended. `Err`: its state
/// is unknown, so the workspace must not be touched.
fn stop_leftover(conn: &mut ClientConn, id: &str) -> Result<bool, String> {
    let running = |j: Option<J>| j.is_some_and(|j| !j.bool_of("terminal").unwrap_or(false));
    if !running(job_status(conn, id)?) {
        return Ok(false);
    }
    // It may end by itself right now, so only the status decides, not this reply.
    let asked = cancel_job(conn, id);
    let t0 = Instant::now();
    while t0.elapsed() < LEFTOVER_STOP_WAIT {
        if !running(job_status(conn, id)?) {
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(500));
    }
    Err(format!(
        "leftover job {id} is still running{}",
        asked.err().map(|e| format!(" ({e})")).unwrap_or_default()
    ))
}

/// Uploads, submits, waits and reports one run on a slot it owns.
fn execute(
    ctx: &Ctx,
    inv: &CargoInvocation,
    plan: &Plan,
    mut slot: Slot,
    out: &mut dyn Write,
    err: &mut dyn Write,
    t: &mut Tally,
) -> Step {
    let done = |(code, outcome): (i32, &'static str)| Step::Done(code, outcome);
    // Scanned again under the lock: this is the tree that gets uploaded, recorded and stored.
    let manifest = match plan.scan() {
        Ok((m, _)) => m,
        Err(e) => return done(fail(err, 3, &e)),
    };
    let job_id = gen_job_id("pc");
    let (mut record, script) = match plan_job(ctx, inv, plan, &slot, &manifest, &job_id, err) {
        Ok(v) => v,
        Err((code, e)) => return done(fail(err, code, &e)),
    };
    let ws = auto::ws_name(&plan.base, &record.epoch, slot.k);
    t.node = slot.node.name.clone();
    t.ws = ws.clone();
    if let Err(e) = wsstate::save(&slot.record_path, &record) {
        return done(fail(err, 3, &e));
    }

    let os = slot.probe.caps.os.clone();
    let arch = slot.probe.caps.arch.clone();
    let t_sync = Instant::now();
    let spec = SyncSpec {
        target_os: &os,
        ws: &ws,
        local_dir: &plan.root,
        excludes: &plan.excludes,
        force_hash: false,
        cache_path: None,
        manifest: Some(&manifest),
    };
    let stats = match sync_push_node_in(ctx.state_dir, &slot.node, &mut slot.conn, &spec) {
        Ok((st, _)) => st,
        Err(e) => {
            // The node could not write the tree there (a folder in the way of a file): the same
            // upload would fail every time, so the next run gets an empty workspace.
            if e.starts_with("F-SYNC: ") && e.contains(" HTTP 400:") {
                if let Ok(random4) = random_hex(2) {
                    record.retire(&random4);
                }
            }
            release(&slot.record_path, &mut record, err);
            return done(fail(err, 3, &e));
        }
    };
    t.sync_ms = t_sync.elapsed().as_millis() as u64;

    let timeout_secs = inv
        .timeout_secs
        .unwrap_or(1800)
        .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS);
    let opts = SubmitOpts {
        id: job_id.clone(),
        workspace: ws.clone(),
        cmd: script,
        shell: None,
        subdir: plan.subdir.clone(),
        priority: "below-normal".into(),
        threads: inv
            .threads
            .map(|n| u64::from(n).clamp(MIN_THREADS, MAX_THREADS) as u32),
        timeout_secs,
        log_cap_mb: 32,
        force_rerun: false,
        min_ram_mb: None,
        min_disk_mb: None,
        env: inv.env.clone(),
        require_tools: Vec::new(),
        require_arch: None,
        overflow_ram_override: None,
        argv: None,
        id_is_user_supplied: false,
    };
    match submit_on_conn(&mut slot.conn, &opts, slot.shell) {
        SubmitOutcome::Accepted(_) => {}
        SubmitOutcome::PreExecRejected(st, txt) => {
            release(&slot.record_path, &mut record, err);
            let why = format!("{}: HTTP {st}: {txt}", slot.node.name);
            return Step::Rejected(if gate_outlasts_a_wait(&txt) {
                Verdict::Ineligible(why)
            } else {
                Verdict::Busy(why)
            });
        }
        SubmitOutcome::HardError(e) => {
            release(&slot.record_path, &mut record, err);
            return done(fail(err, 2, &e));
        }
        SubmitOutcome::UnknownAmbiguous(e) => {
            // The job may be running. The record keeps its id, so the next run looks it up.
            let _ = writeln!(err, "{e}");
            return Step::Done(3, "ambiguous");
        }
    }
    let _ = writeln!(
        err,
        "[pcompute] dispatched job={job_id} -> node={} ws={ws} files={}/{} sync={}ms",
        slot.node.name, stats.needed_files, stats.total_files, t.sync_ms
    );

    let job = match wait_job(&mut slot.conn, &job_id, timeout_secs + 60) {
        Ok(j) => j,
        Err(e) => return done(fail(err, 3, &e)),
    };
    t.run_ms = job.u64_of("elapsed_ms").unwrap_or(0);
    if !job.bool_of("terminal").unwrap_or(false) {
        return Step::Done(print_job_summary(&job), "error");
    }

    let facts_file = rcache::facts_path(ctx.state_dir, &slot.node.name, &plan.base, &inv.verb);
    let succeeded = job.str_of("phase") == Some("succeeded");
    if !succeeded {
        // A flaky or environment-dependent check: the older success must not answer next time,
        // whether or not the log of this failure can be fetched.
        if let Some(facts) = rcache::load_facts(&facts_file) {
            let key = result_key(inv, plan, &slot.node.name, &facts, &manifest);
            rcache::forget(ctx.state_dir, &key);
        }
    }

    let tail = inv.tail.unwrap_or(DEFAULT_TAIL);
    let logs = fetch_logs(&mut slot.conn, &job_id, tail);
    let began = logs.as_ref().is_ok_and(|(o, _)| {
        let marker = format!("PCOMPUTE-PRE-BEGIN {job_id}");
        o.lines().any(|l| l == marker)
    });
    if began {
        // Every delete line ran before the marker, so the node now holds exactly this tree.
        record.files = manifest.keys().cloned().collect();
        record.retired.clear();
    }
    release(&slot.record_path, &mut record, err);
    let (stdout, stderr) = match logs {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return Step::Done(print_job_summary(&job), ledger::outcome_of_phase(&job));
        }
    };
    if !began && job.i64_of("exit_code") == Some(STALE_EXIT) {
        let _ = writeln!(
            err,
            "F-STALE: the node could not delete files that were removed locally; the next run retries"
        );
        return Step::Done(1, "fail");
    }

    let (toolver, stdout) = match rcache::split_preamble(&stdout, &job_id) {
        Some(p) => (p.toolver, p.rest),
        None => (String::new(), stdout),
    };
    let _ = write!(out, "{stdout}");
    let _ = write!(err, "{stderr}");
    let node = slot.node.name.as_str();
    let probed = !toolver.is_empty();
    let facts = if probed {
        let facts = NodeFacts {
            os,
            arch,
            shell: slot.shell.to_string(),
            toolver,
            recorded_unix: now_unix(),
        };
        rcache::forget_old_compiler(ctx.state_dir, node, &facts.toolver);
        let _ = rcache::save_facts(&facts_file, &facts);
        Some(facts)
    } else {
        // The log was cut before the version lines. A stored result is found through these.
        rcache::load_facts(&facts_file)
    };
    if let Some(facts) = facts {
        let key = result_key(inv, plan, node, &facts, &manifest);
        t.key16 = key.chars().take(16).collect();
        if !succeeded {
            rcache::forget(ctx.state_dir, &key);
        } else if probed
            && inv.cacheable
            && manifest.contains_key("Cargo.lock")
            && storable(&job, tail)
            // Edited while it ran: the result belongs to neither the old tree nor the new one.
            && plan.scan().is_ok_and(|(now, _)| rcache::manifests_equal(&manifest, &now))
        {
            let entry = Entry {
                key,
                saved_unix: now_unix(),
                node: node.to_string(),
                job_id,
                ws,
                elapsed_ms: t.run_ms,
                toolver: facts.toolver,
                stdout,
                stderr,
            };
            if rcache::store(ctx.state_dir, &entry).is_ok() {
                rcache::sweep(ctx.state_dir, now_unix(), SWEEP_MAX);
            }
        }
    }
    Step::Done(print_job_summary(&job), ledger::outcome_of_phase(&job))
}

/// Records that no job of this run is in flight. A failed save is safe: the record then still
/// names a finished job and a superset of the files, which the next run sorts out.
fn release(path: &Path, record: &mut WsState, err: &mut dyn Write) {
    record.active_job = None;
    if let Err(e) = wsstate::save(path, record) {
        let _ = writeln!(err, "[pcompute] slot record not updated: {e}");
    }
}

/// Pure: a success whose whole output we hold. A record without these fields counts as incomplete.
fn storable(job: &J, tail: u64) -> bool {
    job.str_of("phase") == Some("succeeded")
        && job.i64_of("exit_code") == Some(0)
        && ["stdout", "stderr"].iter().all(|s| {
            job.u64_of(&format!("{s}_bytes")).is_some_and(|n| n <= tail)
                && job.bool_of(&format!("{s}_truncated")) == Some(false)
        })
}

/// Decides which workspace the run uses and builds its script. The returned record already covers
/// everything the workspace may hold once the upload starts: what was there plus this tree.
fn plan_job(
    ctx: &Ctx,
    inv: &CargoInvocation,
    plan: &Plan,
    slot: &Slot,
    manifest: &Manifest,
    job_id: &str,
    err: &mut dyn Write,
) -> Result<(WsState, String), (i32, String)> {
    let mut argv = vec![ctx.program.to_string()];
    argv.extend(inv.cargo_args.iter().cloned());
    let line = quote_argv(&argv, slot.shell).map_err(|e| (2, e))?;
    let random4 = random_hex(2).map_err(|e| (3, e))?;
    let depth = auto::subdir_depth(&plan.subdir);
    let current: BTreeSet<String> = manifest.keys().cloned().collect();
    let script_of = |first: &[String]| auto::build_job_script(first, job_id, &inv.verb, &line);

    // Nothing on the node ever removes a workspace, and each holds a whole `target`.
    let drop_retired = |retired: &[String]| -> Vec<String> {
        let name = |e: &String| auto::ws_name(&plan.base, e, slot.k);
        retired
            .iter()
            .filter_map(|e| remove_workspace_line(&name(e), slot.shell, depth + 1))
            .collect()
    };

    let mut fresh_reason = "first run from this machine".to_string();
    if let Some(r) = &slot.record {
        let os = &slot.probe.caps.os;
        match wsstate::plan_stale(&r.files, &current, os, &scriptable_rel, MAX_CMD_BYTES) {
            StalePlan::Delete(gone) => {
                let emptied = wsstate::emptied_dirs(&gone, &current, &plan.subdir);
                let script = delete_lines(&gone, slot.shell, depth).and_then(|mut lines| {
                    lines.extend(remove_empty_dir_lines(&emptied, slot.shell, depth)?);
                    lines.extend(drop_retired(&r.retired));
                    Ok(script_of(&lines))
                });
                match script {
                    Ok(s) if s.len() <= MAX_CMD_BYTES => {
                        let record = WsState {
                            active_job: Some(job_id.to_string()),
                            files: r.files.union(&current).cloned().collect(),
                            ..r.clone()
                        };
                        return Ok((record, s));
                    }
                    Ok(_) => fresh_reason = "too many stale paths".into(),
                    Err(e) => fresh_reason = e,
                }
            }
            StalePlan::FreshEpoch(why) => fresh_reason = why,
        }
    }

    let mut record = match &slot.record {
        Some(r) => {
            let mut left = r.clone();
            left.retire(&random4);
            left
        }
        None => WsState {
            epoch: random4,
            active_job: None,
            files: BTreeSet::new(),
            retired: Vec::new(),
        },
    };
    record.active_job = Some(job_id.to_string());
    record.files = current;
    let name = auto::ws_name(&plan.base, &record.epoch, slot.k);
    let _ = writeln!(err, "[pcompute] fresh workspace {name} ({fresh_reason})");
    let script = script_of(&drop_retired(&record.retired));
    if script.len() > MAX_CMD_BYTES {
        let msg = format!("F-INPUT: the cargo command line is over {MAX_CMD_BYTES} bytes");
        return Err((2, msg));
    }
    Ok((record, script))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::{Cut, FaultProxy};
    use crate::daemon::test_support::TestDaemon;

    struct Fix {
        dir: PathBuf,
    }

    impl Fix {
        fn new(tag: &str) -> Fix {
            let dir =
                std::env::temp_dir().join(format!("pcompute_cargo_{tag}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            for d in ["state", "proj/src", "proj/sub"] {
                fs::create_dir_all(dir.join(d)).unwrap();
            }
            let f = Fix { dir };
            f.write(
                "Cargo.toml",
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
            );
            f.write("Cargo.lock", "version = 4\n");
            f.write("src/lib.rs", "pub fn f() {}\n");
            f
        }

        fn write(&self, rel: &str, text: &str) {
            fs::write(self.dir.join("proj").join(rel), text).unwrap();
        }

        fn state(&self) -> PathBuf {
            self.dir.join("state")
        }

        fn fleet(&self, daemon: &TestDaemon, port: u16) -> FleetConfig {
            let token_file = self.dir.join("t.token");
            fs::write(&token_file, daemon.token()).unwrap();
            FleetConfig {
                nodes: vec![NodeConfig {
                    name: "tnode".into(),
                    node_id: None,
                    priority: 0,
                    overflow_ram_mb: 0,
                    local_port: port,
                    remote_port: port,
                    token_file,
                    adb_serial: None,
                    ssh_host: None,
                    ssh_port: None,
                    ssh_user: None,
                    direct_host: Some("127.0.0.1".into()),
                    legacy_profile: None,
                }],
                state_dir: self.state(),
            }
        }

        fn base(&self) -> String {
            let root = fs::canonicalize(self.dir.join("proj")).unwrap();
            auto::ws_base(&root.to_string_lossy(), "proj")
        }

        fn record(&self, k: u32) -> Option<WsState> {
            wsstate::load(&wsstate::state_path(
                &self.state(),
                "tnode",
                &self.base(),
                k,
            ))
        }

        fn ws(&self, k: u32) -> String {
            auto::ws_name(&self.base(), &self.record(k).unwrap().epoch, k)
        }

        /// Runs `pcompute cargo <args>` from `proj/<sub>` with `program` in place of cargo.
        fn run(
            &self,
            fleet: &FleetConfig,
            program: &str,
            sub: &str,
            args: &[&str],
        ) -> (i32, String, String) {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let inv = auto::parse_cargo_invocation(&args).unwrap();
            let cwd = if sub.is_empty() {
                self.dir.join("proj")
            } else {
                self.dir.join("proj").join(sub)
            };
            let state = self.state();
            let ctx = Ctx {
                fleet,
                state_dir: &state,
                cwd: &cwd,
                program,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run(&ctx, &inv, &mut out, &mut err);
            (
                code,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        }

        fn stored(&self) -> usize {
            fs::read_dir(self.state().join("rcache")).map_or(0, |d| d.count())
        }
    }

    impl Drop for Fix {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn sleeper() -> &'static str {
        if cfg!(windows) {
            "ping -n 60 127.0.0.1 >nul"
        } else {
            "sleep 60"
        }
    }

    #[test]
    fn cargo_run_replays_a_stored_success_without_touching_the_network() {
        let daemon = TestDaemon::start("cr_replay");
        let f = Fix::new("replay");
        let fleet = f.fleet(&daemon, daemon.addr.port());

        let (code, out, err) = f.run(&fleet, "echo", "", &["check", "--all"]);
        assert_eq!((code, out.trim()), (0, "check --all"), "{err}");
        assert!(err.contains("dispatched job="), "{err}");
        assert_eq!(f.stored(), 1);

        // Any change to the tree or the command is a different question.
        let (code, _, err) = f.run(&fleet, "echo", "", &["check", "--lib"]);
        assert!(code == 0 && err.contains("dispatched job="), "{err}");
        f.write("src/lib.rs", "pub fn g() {}\n");
        let (code, _, err) = f.run(&fleet, "echo", "", &["check", "--all"]);
        assert!(code == 0 && err.contains("dispatched job="), "{err}");
        let (code, _, err) = f.run(&fleet, "echo", "", &["--fresh", "check", "--all"]);
        assert!(code == 0 && err.contains("dispatched job="), "{err}");

        drop(daemon);
        let (code, out, err) = f.run(&fleet, "echo", "", &["check", "--all"]);
        assert_eq!((code, out.trim()), (0, "check --all"), "{err}");
        assert!(err.contains("cached result: saved "), "{err}");
        assert!(err.trim_end().ends_with("--fresh reruns"), "{err}");

        // A failure of the very same check replaces the stored success, cut log or not.
        let daemon = TestDaemon::start("cr_replay2");
        let fleet = f.fleet(&daemon, daemon.addr.port());
        for extra in [&[][..], &["--tail", "40"][..]] {
            let count = f.stored();
            let mut args = vec!["--fresh"];
            args.extend_from_slice(extra);
            args.extend_from_slice(&["check", "--all"]);
            let (code, _, err) = f.run(&fleet, "no-such-program-here", "", &args);
            assert_eq!((code, f.stored()), (1, count - 1), "{err}");
            let (code, _, err) = f.run(&fleet, "echo", "", &["check", "--all"]);
            assert!(code == 0 && err.contains("dispatched job="), "{err}");
            assert_eq!(f.stored(), count, "{err}");
        }

        let text = fs::read_to_string(ledger::ledger_path(&f.state())).unwrap();
        let st = ledger::summarize(&text, 0);
        assert_eq!((st.rows, st.hits, st.ok, st.failed), (9, 1, 6, 2));
    }

    #[test]
    fn cargo_run_does_not_store_failures_truncated_logs_or_changed_trees() {
        let daemon = TestDaemon::start("cr_nostore");
        let f = Fix::new("nostore");
        let fleet = f.fleet(&daemon, daemon.addr.port());

        let (code, _, err) = f.run(&fleet, "no-such-program-here", "", &["check"]);
        assert_eq!(code, 1, "{err}");
        let (code, _, err) = f.run(&fleet, "echo", "", &["--tail", "40", "check"]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(f.stored(), 0);

        let job = |out: u64, cut: bool| {
            J::obj()
                .with("phase", J::s("succeeded"))
                .with("exit_code", J::i(0))
                .with("stdout_bytes", J::n(out))
                .with("stderr_bytes", J::n(0))
                .with("stdout_truncated", J::b(cut))
                .with("stderr_truncated", J::b(false))
        };
        assert!(storable(&job(100, false), 100));
        assert!(!storable(&job(101, false), 100));
        assert!(!storable(&job(10, true), 100));
        assert!(!storable(&J::obj().with("phase", J::s("succeeded")), 100));

        // The tree changes after the upload, while the job runs: the success is reported but
        // belongs to neither version, so it is not stored.
        f.write("src/extra.rs", "");
        let uploaded = daemon.ws_root(&f.ws(0)).join("src/extra.rs");
        let local = f.dir.join("proj/src/lib.rs");
        let editor = thread::spawn(move || {
            while !uploaded.exists() {
                thread::sleep(Duration::from_millis(1));
            }
            fs::write(&local, "pub fn edited() {}\n").unwrap();
        });
        let (code, _, err) = f.run(&fleet, "echo", "", &["check"]);
        editor.join().unwrap();
        assert_eq!((code, f.stored()), (0, 0), "{err}");
        let (code, _, err) = f.run(&fleet, "echo", "", &["check"]);
        assert_eq!((code, f.stored()), (0, 1), "{err}");
    }

    #[test]
    fn cargo_run_deletes_files_removed_locally_before_running() {
        for sub in ["", "sub"] {
            let daemon = TestDaemon::start(&format!("cr_del{sub}"));
            let f = Fix::new(&format!("del{sub}"));
            let fleet = f.fleet(&daemon, daemon.addr.port());
            f.write("sub/keep.txt", "k");
            f.write("src/t.txt", "x");
            let (code, _, err) = f.run(&fleet, "echo", sub, &["build"]);
            assert_eq!(code, 0, "{err}");
            let remote = daemon.ws_root(&f.ws(0));
            assert!(remote.join("src/t.txt").is_file());

            fs::remove_file(f.dir.join("proj/src/t.txt")).unwrap();
            let (code, _, err) = f.run(&fleet, "echo", sub, &["build"]);
            assert_eq!(code, 0, "{err}");
            assert!(!remote.join("src/t.txt").exists(), "sub={sub:?}: {err}");
            assert!(remote.join("src/lib.rs").is_file());
            let rec = f.record(0).unwrap();
            assert!(!rec.files.contains("src/t.txt") && rec.active_job.is_none());
            assert_eq!(daemon.ws_root(&f.ws(0)), remote, "the workspace is reused");
        }
    }

    /// A folder that lost its last file locally must be gone on the node too: a check may ask
    /// whether it exists, and a file of that name may follow.
    #[test]
    fn cargo_run_removes_folders_emptied_locally() {
        for sub in ["", "sub"] {
            let daemon = TestDaemon::start(&format!("cr_rd{sub}"));
            let f = Fix::new(&format!("rd{sub}"));
            let fleet = f.fleet(&daemon, daemon.addr.port());
            f.write("sub/keep.txt", "k");
            fs::create_dir_all(f.dir.join("proj/foo/deep er")).unwrap();
            f.write("foo/deep er/x.rs", "x");
            assert_eq!(f.run(&fleet, "echo", sub, &["build"]).0, 0);
            let remote = daemon.ws_root(&f.ws(0));
            assert!(remote.join("foo/deep er/x.rs").is_file());

            fs::remove_dir_all(f.dir.join("proj/foo")).unwrap();
            let (code, _, err) = f.run(&fleet, "echo", sub, &["build"]);
            assert_eq!(code, 0, "{err}");
            assert!(!remote.join("foo").exists(), "sub={sub:?}: {err}");
            assert!(remote.join("src/lib.rs").is_file() && remote.join("sub/keep.txt").is_file());

            f.write("foo", "now a file");
            let (code, _, err) = f.run(&fleet, "echo", sub, &["build"]);
            assert_eq!(code, 0, "{err}");
            assert!(daemon.ws_root(&f.ws(0)).join("foo").is_file());
        }
    }

    /// The node keeps a file its own job made, so the folder cannot go and a local file of that
    /// name cannot be written: the next run must leave that workspace instead of failing forever.
    #[test]
    fn cargo_run_leaves_a_workspace_that_refuses_the_upload() {
        let daemon = TestDaemon::start("cr_refused");
        let f = Fix::new("refused");
        let fleet = f.fleet(&daemon, daemon.addr.port());
        fs::create_dir_all(f.dir.join("proj/foo")).unwrap();
        f.write("foo/x.rs", "x");
        assert_eq!(f.run(&fleet, "echo", "", &["build"]).0, 0);
        let old = daemon.ws_root(&f.ws(0));
        fs::write(old.join("foo/made_by_job.txt"), "g").unwrap();
        fs::remove_dir_all(f.dir.join("proj/foo")).unwrap();
        assert_eq!(f.run(&fleet, "echo", "", &["build"]).0, 0);

        f.write("foo", "now a file");
        let (code, _, err) = f.run(&fleet, "echo", "", &["build"]);
        assert_eq!(code, 3, "{err}");
        let (code, _, err) = f.run(&fleet, "echo", "", &["build"]);
        assert_eq!(code, 0, "{err}");
        assert!(daemon.ws_root(&f.ws(0)).join("foo").is_file());
        assert!(!old.exists(), "the refused workspace stayed on the node");
    }

    /// The first run after the switch never reaches the node, so a later one has to remove the
    /// workspace left behind.
    #[test]
    fn cargo_run_drops_the_old_workspace_even_when_the_switching_run_was_cut() {
        let daemon = TestDaemon::start("cr_retired");
        let f = Fix::new("retired");
        let direct = f.fleet(&daemon, daemon.addr.port());
        f.write("src/a", "file");
        assert_eq!(f.run(&direct, "echo", "", &["build"]).0, 0);
        let old = daemon.ws_root(&f.ws(0));
        fs::remove_file(f.dir.join("proj/src/a")).unwrap();
        fs::create_dir(f.dir.join("proj/src/a")).unwrap();
        f.write("src/a/b.rs", "x");
        {
            let proxy = FaultProxy::start(daemon.addr, Cut::EverySubmit);
            let cut = f.fleet(&daemon, proxy.addr.port());
            assert_eq!(f.run(&cut, "echo", "", &["build"]).0, 3);
        }
        assert!(old.is_dir());
        let (code, _, err) = f.run(&direct, "echo", "", &["build"]);
        assert_eq!(code, 0, "{err}");
        assert!(!old.exists(), "the abandoned workspace stayed on the node");
    }

    #[test]
    fn cargo_run_starts_over_and_drops_the_old_workspace_when_a_file_becomes_a_folder() {
        let daemon = TestDaemon::start("cr_epoch");
        let f = Fix::new("epoch");
        let fleet = f.fleet(&daemon, daemon.addr.port());
        f.write("src/a", "file");
        assert_eq!(f.run(&fleet, "echo", "", &["build"]).0, 0);
        let old = daemon.ws_root(&f.ws(0));
        assert!(old.is_dir());

        fs::remove_file(f.dir.join("proj/src/a")).unwrap();
        fs::create_dir(f.dir.join("proj/src/a")).unwrap();
        f.write("src/a/b.rs", "x");
        let (code, _, err) = f.run(&fleet, "echo", "sub", &["build"]);
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("fresh workspace"), "{err}");
        assert!(daemon.ws_root(&f.ws(0)).join("src/a/b.rs").is_file());
        assert!(!old.exists(), "the abandoned workspace stayed on the node");
    }

    #[test]
    fn cargo_run_orphan_is_cancelled_before_the_slot_is_reused() {
        let daemon = TestDaemon::start("cr_orphan");
        let f = Fix::new("orphan");
        let fleet = f.fleet(&daemon, daemon.addr.port());
        assert_eq!(f.run(&fleet, "echo", "", &["build"]).0, 0);

        // Both node slots are taken by jobs of runs that were killed: the saturation itself.
        let (mut conn, _) = connect_node(&fleet.nodes[0]).unwrap();
        for (k, id) in [(0u32, "orphan0"), (1, "orphan1")] {
            let opts = SubmitOpts {
                id: id.into(),
                workspace: "left".into(),
                cmd: sleeper().into(),
                shell: None,
                subdir: String::new(),
                priority: "below-normal".into(),
                threads: None,
                timeout_secs: 120,
                log_cap_mb: 1,
                force_rerun: false,
                min_ram_mb: None,
                min_disk_mb: None,
                env: Vec::new(),
                require_tools: Vec::new(),
                require_arch: None,
                overflow_ram_override: None,
                argv: None,
                id_is_user_supplied: true,
            };
            let shell = if cfg!(windows) { "cmd" } else { "sh" };
            assert!(matches!(
                submit_on_conn(&mut conn, &opts, shell),
                SubmitOutcome::Accepted(_)
            ));
            let mut rec = f.record(0).unwrap();
            rec.active_job = Some(id.into());
            let path = wsstate::state_path(&f.state(), "tnode", &f.base(), k);
            wsstate::save(&path, &rec).unwrap();
        }

        // Slot 0 has nothing to clean up here; the killed job that fills the node is in slot 1.
        let slot0 = wsstate::state_path(&f.state(), "tnode", &f.base(), 0);
        let mut clean = f.record(0).unwrap();
        clean.active_job = None;
        wsstate::save(&slot0, &clean).unwrap();
        let (code, _, err) = f.run(&fleet, "echo", "", &["--no-wait", "build"]);
        assert_eq!(code, 0, "{err}");
        let phase = |conn: &mut ClientConn, id: &str| {
            let j = job_status(conn, id).unwrap().unwrap();
            j.str_of("phase").unwrap().to_string()
        };
        assert_eq!(phase(&mut conn, "orphan1"), "cancelled");
        assert_eq!(phase(&mut conn, "orphan0"), "running", "not ours to stop");
        cancel_job(&mut conn, "orphan0").unwrap();
    }

    #[test]
    fn cargo_run_keeps_the_union_record_when_the_job_never_proves_its_deletes() {
        let daemon = TestDaemon::start("cr_ambig");
        let f = Fix::new("ambig");
        f.write("src/gone.rs", "x");
        let direct = f.fleet(&daemon, daemon.addr.port());
        assert_eq!(f.run(&direct, "echo", "", &["build"]).0, 0);
        fs::remove_file(f.dir.join("proj/src/gone.rs")).unwrap();
        f.write("src/new.rs", "y");

        let proxy = FaultProxy::start(daemon.addr, Cut::EverySubmit);
        let cut = f.fleet(&daemon, proxy.addr.port());
        let (code, _, err) = f.run(&cut, "echo", "", &["build"]);
        assert_eq!(code, 3, "{err}");
        assert!(err.contains("F-UNKNOWN"), "{err}");
        assert_eq!(proxy.post_lengths("/v1/jobs/submit").len(), 1);
        let rec = f.record(0).unwrap();
        assert!(rec.files.contains("src/gone.rs") && rec.files.contains("src/new.rs"));
        assert!(rec.active_job.is_some(), "the next run must look it up");

        // The submit never arrived, so the next run finds no such job and carries on.
        let (code, _, err) = f.run(&direct, "echo", "", &["build"]);
        assert_eq!(code, 0, "{err}");
        assert!(!daemon.ws_root(&f.ws(0)).join("src/gone.rs").exists());
    }

    /// The script must stop before cargo when a stale file cannot be deleted, and the record must
    /// go on listing that file so the next run tries again.
    #[cfg(windows)]
    #[test]
    fn cargo_run_reports_a_file_the_node_could_not_delete_and_retries_it() {
        use std::os::windows::fs::OpenOptionsExt;
        let daemon = TestDaemon::start("cr_stale");
        let f = Fix::new("stale");
        let fleet = f.fleet(&daemon, daemon.addr.port());
        f.write("src/t.txt", "x");
        assert_eq!(f.run(&fleet, "echo", "", &["build"]).0, 0);
        fs::remove_file(f.dir.join("proj/src/t.txt")).unwrap();
        let remote = daemon.ws_root(&f.ws(0)).join("src/t.txt");
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&remote)
            .unwrap();

        let (code, out, err) = f.run(&fleet, "echo", "", &["build"]);
        assert_eq!((code, out.as_str()), (1, ""), "{err}");
        assert!(err.contains("F-STALE"), "{err}");
        let rec = f.record(0).unwrap();
        assert!(rec.files.contains("src/t.txt") && rec.active_job.is_none());

        drop(held);
        let (code, _, err) = f.run(&fleet, "echo", "", &["build"]);
        assert_eq!(code, 0, "{err}");
        assert!(!remote.exists() && !f.record(0).unwrap().files.contains("src/t.txt"));
    }

    #[test]
    fn cargo_run_uses_the_next_slot_or_waits_while_a_local_run_holds_one() {
        let daemon = TestDaemon::start("cr_slots");
        let f = Fix::new("slots");
        let fleet = f.fleet(&daemon, daemon.addr.port());
        let hold = |k| {
            let p = wsstate::run_lock_path(&f.state(), "tnode", &f.base(), k);
            wsstate::try_lock_slot(&p).unwrap().unwrap()
        };
        let first = hold(0);
        let (code, _, err) = f.run(&fleet, "echo", "", &["build"]);
        assert_eq!(code, 0, "{err}");
        assert!(f.record(0).is_none() && f.record(1).is_some());

        let second = hold(1);
        let (code, _, err) = f.run(&fleet, "echo", "", &["--no-wait", "build"]);
        assert_eq!(code, 3, "{err}");
        assert!(err.contains("F-GATE-WAIT: no slot within 0s"), "{err}");

        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            drop((first, second));
        });
        let (code, _, err) = f.run(&fleet, "echo", "", &["--slot-wait", "30", "build"]);
        release.join().unwrap();
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("waiting up to 30s"), "{err}");
    }

    #[test]
    fn cargo_run_never_picks_a_foreign_platform_by_itself() {
        let daemon = TestDaemon::start("cr_foreign");
        let f = Fix::new("foreign");
        let mut fleet = f.fleet(&daemon, daemon.addr.port());
        fleet.nodes[0].name = "missing".into();
        fleet.nodes[0].local_port = 1;
        fleet.nodes[0].remote_port = 1;
        // Unreachable is ineligible as well: fail at once instead of waiting ten minutes.
        let t0 = Instant::now();
        let (code, _, err) = f.run(&fleet, "echo", "", &["build"]);
        assert_eq!(code, 3, "{err}");
        assert!(err.contains("F-NO-NODE"), "{err}");
        assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());
        let (code, _, err) = f.run(&fleet, "echo", "", &["--node", "nope", "build"]);
        assert_eq!(code, 2, "{err}");
    }
}
