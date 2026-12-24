//! `pcomputed` — Zero-lag, crash-safe remote compute daemon bound strictly to 127.0.0.1.
//! Hardened against ALL COS Round 1 + Round 2 + Round 3 findings:
//! - `R2-01` + `R3-02`: Tombstone-rename under `table` lock in `prune`, serialized `retry_dirty_persists`
//!   under `table` lock, and unique `state.<run_seq>.<pid>.<seq>.tmp` (`create_new`)
//! - `R2-02`: Strict global lock order `ws_mutex(ws) -> table` across upload & submit
//! - `R2-03` + `R3-10`: Atomic `shutting_down` + `active_uploads` tracking inside `JobTable`,
//!   graceful listener drop + `active_handlers` drain + dirty flush before exit
//! - `R2-04`: Split `preauth_conns` (8) vs `auth_conns` (32) + absolute header deadlines
//! - `R2-05` + `R3-06`: Capacity-tracked global `inflight_body_bytes` budget across uploads, pull
//!   responses (with `shrink_to_fit()` + scratch), `/logs`, and `/jobs`
//! - `R2-08` + `R3-05`: Birth-protected secret creation + unconditional Win32 SDDL DACL & owner check on boot
//! - `R2-09` + `R3-08`: Full reparse-point guards on workspace root, job dirs, and `.pcompute_meta` parent
//! - `R2-12`: Kernel-atomic `CREATE_SUSPENDED` Job Object spawn (`spawn_in_job_suspended`),
//!   cancelled Staging jobs terminate BEFORE `ResumeThread` (zero instructions executed)

use crate::json::{parse_json, parse_json_bounded, J};
use crate::platform::{
    arch_name, atomic_replace, cpu_ticks, cpus_allowed_list, default_shell_path,
    ensure_no_reparse_in_tree, free_disk_mb, init_daemon_process, is_reparse_point, job_cores,
    os_name, probe_shells, probe_tools, ram_info, random_hex, read_thermal,
    restrict_file_acl_to_current_user, set_keep_awake, spawn_in_job_suspended,
    write_secret_file_atomic, ExclusiveFileLock, KillOnCloseJob, BELOW_NORMAL_PRIORITY_CLASS,
    CREATE_NO_WINDOW, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
};
use crate::proto::{
    cache_path_safe, diff_needed, join_rel, manifest_from_json, merge_hash_cache_entries,
    pack_files_to_vec, read_http_body, read_http_head, scan_manifest_bounded, unpack_slice,
    write_http_response, DEFAULT_EXCLUDES, DEFAULT_SCAN_MEM_BUDGET_BYTES, MAX_CONTROL_BODY_BYTES,
    MAX_RESPONSE_BODY_BYTES, MAX_UPLOAD_BODY_BYTES,
};
use crate::sha256::{ct_eq, hex_of_file};
use crate::vsm::{
    check_admission, evaluate_thermal_gate, recover_on_boot, safe_rel_path, valid_ident,
    GateConfig, JobPhase, JobRecord, MAX_CMD_BYTES, MAX_LOG_CAP_MB, MAX_THREADS, MAX_TIMEOUT_SECS,
    MIN_LOG_CAP_MB, MIN_THREADS, MIN_TIMEOUT_SECS, PROTOCOL_VERSION,
};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_PORT: u16 = 19421;
#[cfg(windows)]
pub const DEFAULT_ROOT: &str = r"C:\_pcompute";
#[cfg(not(windows))]
pub const DEFAULT_ROOT: &str = "pocket-compute";
const DEFAULT_LOG_CAP_MB: u64 = 32;
#[cfg(target_os = "android")]
const DEFAULT_THREADS: u32 = 4;
#[cfg(not(target_os = "android"))]
const DEFAULT_THREADS: u32 = 8;
const MAX_PREAUTH_CONNS: usize = 8;
const MAX_AUTH_CONNS: usize = 32;
const PREAUTH_HEADER_DEADLINE_SECS: u64 = 3;
const KEEPALIVE_HEADER_DEADLINE_SECS: u64 = 15;
const MAX_INFLIGHT_BODY_BYTES: usize = 512 * 1024 * 1024;
const PULL_SCRATCH_BYTES: usize = 2 * 1024 * 1024;
const UPLOAD_SCRATCH_BYTES: usize = 2 * 1024 * 1024;
const PULL_MANIFEST_SCRATCH_BYTES: usize = DEFAULT_SCAN_MEM_BUDGET_BYTES;
const MAX_JSON_PARSE_BUDGET_BYTES: usize = 24 * 1024 * 1024;
const OCPART_STALE_SECS: u64 = 300;
const TOMBSTONE_PREFIX: &str = ".prune_tombstone_";

static STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct JobEntry {
    record: JobRecord,
    cancel_flag: Arc<AtomicBool>,
    job_obj: Option<Arc<KillOnCloseJob>>,
    slot_held: bool,
}

struct JobTable {
    entries: HashMap<String, JobEntry>,
    next_run_seq: u64,
    shutting_down: bool,
    active_uploads: usize,
}

impl JobTable {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            next_run_seq: 1,
            shutting_down: false,
            active_uploads: 0,
        }
    }

    fn reserved_slots(&self) -> usize {
        self.entries.values().filter(|e| e.slot_held).count()
    }

    fn active_in_ws(&self, ws: &str) -> usize {
        self.entries
            .values()
            .filter(|e| e.slot_held && e.record.workspace == ws)
            .count()
    }

    fn dirty_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.record.persist_dirty)
            .count()
    }
}

/// Lock ordering invariant (R2-02, deadlock-free):
/// Whenever both are needed, ALWAYS acquire `ws_mutex(ws)` BEFORE `table`.
/// NEVER acquire any `ws_mutex` while holding `table`.
struct DaemonState {
    root: PathBuf,
    node_id: String,
    daemon_gen: String,
    shells: Vec<String>,
    tools: Vec<String>,
    bin_sha256: String,
    boot_nonce: Option<String>,
    token: String,
    started_at: Instant,
    gate_cfg: GateConfig,
    shutdown: AtomicBool,
    preauth_conns: AtomicUsize,
    auth_conns: AtomicUsize,
    active_handlers: AtomicUsize,
    inflight_body_bytes: AtomicUsize,
    // Lock-free health telemetry snapshot (R6-W03: /v1/health NEVER contends on `table` mutex!)
    snap_active_jobs: AtomicUsize,
    snap_active_uploads: AtomicUsize,
    snap_total_jobs: AtomicUsize,
    snap_dirty_jobs: AtomicUsize,
    thermal_latched: AtomicBool,
    quarantined: AtomicBool,
    table: Mutex<JobTable>,
    ws_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    notify: (Mutex<u64>, Condvar),
    last_cpu: Mutex<Option<(u64, u64)>>,
}

/// RAII mutable JobTable guard (R7-06): ALWAYS publishes atomic health telemetry on Drop,
/// making it structurally impossible for ANY early return or cancellation path to leave stale counters!
struct TableGuard<'a> {
    state: &'a DaemonState,
    guard: std::sync::MutexGuard<'a, JobTable>,
}

impl std::ops::Deref for TableGuard<'_> {
    type Target = JobTable;
    fn deref(&self) -> &JobTable {
        &self.guard
    }
}

impl std::ops::DerefMut for TableGuard<'_> {
    fn deref_mut(&mut self) -> &mut JobTable {
        &mut self.guard
    }
}

impl Drop for TableGuard<'_> {
    fn drop(&mut self) {
        self.state.publish_health_snapshot(&self.guard);
    }
}

impl DaemonState {
    fn lock_table_mut(&self) -> TableGuard<'_> {
        TableGuard {
            state: self,
            guard: self.table.lock().unwrap(),
        }
    }

    fn publish_health_snapshot(&self, tbl: &JobTable) {
        self.snap_active_jobs
            .store(tbl.reserved_slots(), Ordering::Release);
        self.snap_active_uploads
            .store(tbl.active_uploads, Ordering::Release);
        self.snap_total_jobs
            .store(tbl.entries.len(), Ordering::Release);
        self.snap_dirty_jobs
            .store(tbl.dirty_count(), Ordering::Release);
    }

    fn ws_mutex(&self, ws: &str) -> Arc<Mutex<()>> {
        let mut map = self.ws_locks.lock().unwrap();
        map.entry(ws.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn notify_seq(&self) -> u64 {
        *self.notify.0.lock().unwrap()
    }

    fn bump_notify(&self) {
        let (lock, cvar) = &self.notify;
        let mut seq = lock.lock().unwrap();
        *seq = seq.wrapping_add(1);
        cvar.notify_all();
    }

    /// Waits on Condvar ONLY if notify sequence has not advanced since `observed_seq` (zero lost wakeups).
    fn wait_since(&self, observed_seq: u64, dur: Duration) {
        let (lock, cvar) = &self.notify;
        let g = lock.lock().unwrap();
        if *g == observed_seq {
            let _ = cvar.wait_timeout(g, dur);
        }
    }

    fn job_dir(&self, id: &str) -> PathBuf {
        self.root.join("jobs").join(id)
    }

    fn ws_dir(&self, ws: &str) -> PathBuf {
        self.root.join("workspaces").join(ws)
    }

    /// True while a remote deploy transaction has started this daemon for health/SHA check
    /// but has not yet committed (R4-04: blocks job submit & workspace upload until committed).
    fn is_deploy_pending(&self) -> bool {
        self.root.join(".deploy_pending").exists()
    }

    /// Writes `state.json` via a globally unique `create_new` temp file (R3-02).
    /// MUST ONLY be called while the caller owns serialization for `rec.id` (`table` lock held).
    fn persist_job_once(&self, rec: &JobRecord) -> Result<(), String> {
        let jobs_root = self.root.join("jobs");
        fs::create_dir_all(&jobs_root)
            .map_err(|e| format!("F-IO: mkdir {}: {e}", jobs_root.display()))?;
        ensure_no_reparse_in_tree(&jobs_root, &rec.id)?;
        let dir = self.job_dir(&rec.id);
        fs::create_dir_all(&dir).map_err(|e| format!("F-IO: mkdir {}: {e}", dir.display()))?;
        let dst = dir.join("state.json");
        let seq = STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(
            "state.{}.{}.{}.tmp",
            rec.run_seq,
            std::process::id(),
            seq
        ));
        let mut clean = rec.clone();
        clean.persist_dirty = false;
        let payload = clean.to_json_val().to_json();
        let write_res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .and_then(|mut f| f.write_all(payload.as_bytes()).and_then(|_| f.sync_all()));
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(format!("F-IO: write {}: {e}", tmp.display()));
        }
        if let Err(e) = atomic_replace(&tmp, &dst) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }

    /// Durable persistence with bounded retry & explicit `persist_dirty` tracking (R2-13).
    fn persist_job_durable(&self, rec: &mut JobRecord) -> Result<(), String> {
        let mut last_err = String::new();
        for attempt in 0..3 {
            match self.persist_job_once(rec) {
                Ok(()) => {
                    rec.persist_dirty = false;
                    return Ok(());
                }
                Err(e) => {
                    last_err = e;
                    if attempt < 2 {
                        thread::sleep(Duration::from_millis(40 * (attempt as u64 + 1)));
                    }
                }
            }
        }
        rec.persist_dirty = true;
        eprintln!(
            "pcomputed: ERROR durable persist failed for job={} phase={}: {}",
            rec.id,
            rec.phase.as_str(),
            last_err
        );
        Err(last_err)
    }

    /// Serialized dirty-record flush under `table` lock (R3-02):
    /// NEVER writes unlocked snapshots, so stale `run_seq` overwrites and pruned-dir resurrections are impossible!
    fn retry_dirty_persists(&self) {
        let mut tbl = self.lock_table_mut();
        for ent in tbl.entries.values_mut() {
            if ent.record.persist_dirty && self.persist_job_once(&ent.record).is_ok() {
                ent.record.persist_dirty = false;
            }
        }
    }

    /// Unified failure/abort helper for any Staging error: releases slot, marks Failed,
    /// durably persists (or marks `persist_dirty`), and notifies waiters.
    fn fail_staging(&self, id: &str, run_seq: u64, detail: String) {
        {
            let mut t = self.lock_table_mut();
            if let Some(ent) = t.entries.get_mut(id) {
                if ent.record.run_seq == run_seq && !ent.record.phase.is_terminal() {
                    ent.slot_held = false;
                    ent.job_obj = None;
                    let _ = ent.record.transition(JobPhase::Failed, now_unix(), detail);
                    let _ = self.persist_job_durable(&mut ent.record);
                }
            }
        }
        self.bump_notify();
    }

    fn sample_cpu_pct(&self) -> f64 {
        let cur = cpu_ticks();
        let mut prev = self.last_cpu.lock().unwrap();
        let pct = match (*prev, cur) {
            (Some((pi, pt)), Some((ci, ct))) if ct > pt => {
                let dt = (ct - pt) as f64;
                let di = ci.saturating_sub(pi) as f64;
                ((1.0 - (di / dt)) * 100.0).clamp(0.0, 100.0)
            }
            _ => 0.0,
        };
        if cur.is_some() {
            *prev = cur;
        }
        (pct * 10.0).round() / 10.0
    }
}

struct UploadOpGuard<'a>(&'a DaemonState);
impl Drop for UploadOpGuard<'_> {
    fn drop(&mut self) {
        let mut tbl = self.0.lock_table_mut();
        tbl.active_uploads = tbl.active_uploads.saturating_sub(1);
    }
}

fn is_upload_endpoint(method: &str, raw_path: &str) -> bool {
    let (path, _) = parse_query(raw_path);
    method == "POST" && path.starts_with("/v1/ws/") && path.ends_with("/upload")
}

/// Acquires `active_uploads` protection BEFORE reading HTTP body from socket (R4-02 + R4-04).
fn begin_upload_op(state: &DaemonState) -> Result<UploadOpGuard<'_>, HttpReply> {
    if state.is_deploy_pending() {
        return Err(json_err(
            503,
            "F-DEPLOY-PENDING: daemon awaiting deploy commit",
        ));
    }
    let mut tbl = state.lock_table_mut();
    if tbl.shutting_down {
        return Err(json_err(503, "F-SHUTTING-DOWN: daemon is shutting down"));
    }
    tbl.active_uploads += 1;
    Ok(UploadOpGuard(state))
}

struct HandlerGuard(Arc<DaemonState>);
impl Drop for HandlerGuard {
    fn drop(&mut self) {
        self.0.active_handlers.fetch_sub(1, Ordering::AcqRel);
    }
}

struct BodyBudgetGuard {
    counter: Arc<DaemonState>,
    bytes: usize,
}
impl BodyBudgetGuard {
    fn shrink_to(&mut self, new_bytes: usize) {
        if new_bytes < self.bytes {
            let diff = self.bytes - new_bytes;
            self.counter
                .inflight_body_bytes
                .fetch_sub(diff, Ordering::AcqRel);
            self.bytes = new_bytes;
        }
    }
}
impl Drop for BodyBudgetGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter
                .inflight_body_bytes
                .fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

fn try_reserve_body_budget(state: &Arc<DaemonState>, bytes: usize) -> Option<BodyBudgetGuard> {
    if bytes == 0 {
        return Some(BodyBudgetGuard {
            counter: state.clone(),
            bytes: 0,
        });
    }
    let counter = &state.inflight_body_bytes;
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.checked_add(bytes)?;
        if next > MAX_INFLIGHT_BODY_BYTES {
            return None;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(BodyBudgetGuard {
                    counter: state.clone(),
                    bytes,
                })
            }
            Err(actual) => cur = actual,
        }
    }
}

fn try_acquire_slot(counter: &AtomicUsize, cap: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= cap {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

enum SlotKind {
    PreAuth,
    Authed,
    None,
}

/// RAII connection slot tracker separating pre-auth (8) from authenticated (32) pools (R2-04).
struct ConnSlotGuard {
    state: Arc<DaemonState>,
    kind: SlotKind,
}

impl ConnSlotGuard {
    fn new_preauth(state: Arc<DaemonState>) -> Self {
        Self {
            state,
            kind: SlotKind::PreAuth,
        }
    }

    fn is_authed(&self) -> bool {
        matches!(self.kind, SlotKind::Authed)
    }

    fn promote_to_authed(&mut self) -> bool {
        if self.is_authed() {
            return true;
        }
        if !try_acquire_slot(&self.state.auth_conns, MAX_AUTH_CONNS) {
            return false;
        }
        if matches!(self.kind, SlotKind::PreAuth) {
            self.state.preauth_conns.fetch_sub(1, Ordering::AcqRel);
        }
        self.kind = SlotKind::Authed;
        true
    }
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        match self.kind {
            SlotKind::PreAuth => {
                self.state.preauth_conns.fetch_sub(1, Ordering::AcqRel);
            }
            SlotKind::Authed => {
                self.state.auth_conns.fetch_sub(1, Ordering::AcqRel);
            }
            SlotKind::None => {}
        }
        self.kind = SlotKind::None;
    }
}

struct HttpReply {
    status: u16,
    content_type: String,
    body: Vec<u8>,
    _resp_budget: Option<BodyBudgetGuard>,
}

fn json_err(status: u16, msg: &str) -> HttpReply {
    HttpReply {
        status,
        content_type: "application/json".into(),
        body: J::obj()
            .with("ok", J::b(false))
            .with("error", J::s(msg))
            .to_json()
            .into_bytes(),
        _resp_budget: None,
    }
}

fn json_ok(v: J) -> HttpReply {
    HttpReply {
        status: 200,
        content_type: "application/json".into(),
        body: v.to_json().into_bytes(),
        _resp_budget: None,
    }
}

fn sweep_ocpart_files(root: &Path, min_age_secs: u64) -> usize {
    if !root.exists() || is_reparse_point(root) {
        return 0;
    }
    let now = SystemTime::now();
    let mut removed = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if is_reparse_point(&d) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&d) else {
            continue;
        };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            let p = ent.path();
            if ft.is_symlink() || is_reparse_point(&p) {
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(".ocpart"))
            {
                let old_enough = min_age_secs == 0
                    || ent
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| now.duration_since(t).ok())
                        .is_some_and(|age| age.as_secs() >= min_age_secs);
                if old_enough && fs::remove_file(&p).is_ok() {
                    removed += 1;
                }
            }
        }
    }
    removed
}

fn load_and_recover_jobs(state: &DaemonState) -> (usize, usize, usize) {
    let jobs_root = state.root.join("jobs");
    let _ = fs::create_dir_all(&jobs_root);
    if is_reparse_point(&jobs_root) {
        return (0, 0, 0);
    }
    let mut loaded = 0usize;
    let mut recovered = 0usize;
    let mut swept_tombstones = 0usize;
    let now = now_unix();
    let mut max_seq = 0u64;

    if let Ok(rd) = fs::read_dir(&jobs_root) {
        let mut tbl = state.lock_table_mut();
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            let path = ent.path();
            if !ft.is_dir() || ft.is_symlink() || is_reparse_point(&path) {
                continue;
            }
            let dir_name = ent.file_name().to_string_lossy().into_owned();
            if dir_name.starts_with(TOMBSTONE_PREFIX) {
                if fs::remove_dir_all(&path).is_ok() {
                    swept_tombstones += 1;
                }
                continue;
            }
            let sp = path.join("state.json");
            let Ok(text) = fs::read_to_string(&sp) else {
                continue;
            };
            let Ok(v) = parse_json(&text) else {
                continue;
            };
            let Ok(mut rec) = JobRecord::from_json_val(&v) else {
                continue;
            };
            if recover_on_boot(&mut rec, &state.daemon_gen, now) {
                let _ = state.persist_job_durable(&mut rec);
                recovered += 1;
            }
            max_seq = max_seq.max(rec.run_seq);
            tbl.entries.insert(
                rec.id.clone(),
                JobEntry {
                    record: rec,
                    cancel_flag: Arc::new(AtomicBool::new(false)),
                    job_obj: None,
                    slot_held: false,
                },
            );
            loaded += 1;
        }
        tbl.next_run_seq = max_seq + 1;
        state.publish_health_snapshot(&tbl);
    }
    (loaded, recovered, swept_tombstones)
}

/// Atomically tombstones eligible terminal jobs UNDER `table` lock before returning tombstone paths
/// to delete OUTSIDE the lock (R2-01 + R3-02: zero TOCTOU vs `force_rerun` or dirty retry).
fn collect_prune_tombstones(state: &DaemonState, cutoff_unix: u64) -> Vec<PathBuf> {
    let jobs_root = state.root.join("jobs");
    let mut tombstones = Vec::new();
    let mut tbl = state.lock_table_mut();
    let candidates: Vec<(String, u64)> = tbl
        .entries
        .values()
        .filter(|e| {
            !e.slot_held
                && e.record.phase.is_terminal()
                && e.record.finished_unix > 0
                && e.record.finished_unix <= cutoff_unix
        })
        .map(|e| (e.record.id.clone(), e.record.run_seq))
        .collect();

    for (id, run_seq) in candidates {
        let src = state.job_dir(&id);
        if src.exists() {
            if is_reparse_point(&src) {
                continue;
            }
            let tomb = jobs_root.join(format!(
                "{TOMBSTONE_PREFIX}{id}_{run_seq}_{}_{}",
                std::process::id(),
                STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::rename(&src, &tomb) {
                Ok(()) => {
                    tbl.entries.remove(&id);
                    tombstones.push(tomb);
                }
                Err(e) => {
                    eprintln!("pcomputed: deferring prune of job={id} (rename failed: {e})");
                }
            }
        } else {
            tbl.entries.remove(&id);
        }
    }
    state.publish_health_snapshot(&tbl);
    tombstones
}

fn bounded_pipe_reader<R: Read + Send + 'static>(
    mut pipe: R,
    log_path: PathBuf,
    cap_bytes: u64,
    byte_counter: Arc<AtomicU64>,
    trunc_flag: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut f = match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
        {
            Ok(f) => f,
            Err(_) => return,
        };
        let mut written = 0u64;
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            byte_counter.fetch_add(n as u64, Ordering::Relaxed);
            if written < cap_bytes {
                let keep = ((cap_bytes - written) as usize).min(n);
                let _ = f.write_all(&buf[..keep]);
                written += keep as u64;
                if keep < n {
                    trunc_flag.store(true, Ordering::Relaxed);
                    let _ = f.write_all(b"\n[OLDLAP_LOG_TRUNCATED: cap reached]\n");
                }
            } else if !trunc_flag.swap(true, Ordering::Relaxed) {
                let _ = f.write_all(b"\n[OLDLAP_LOG_TRUNCATED: cap reached]\n");
            }
        }
        let _ = f.flush();
    })
}

fn read_tail_utf8(path: &Path, max_bytes: usize) -> String {
    if is_reparse_point(path) {
        return String::new();
    }
    let Ok(mut f) = File::open(path) else {
        return String::new();
    };
    let Ok(meta) = f.metadata() else {
        return String::new();
    };
    let len = meta.len();
    let start = len.saturating_sub(max_bytes as u64);
    if start > 0 {
        let _ = f.seek(SeekFrom::Start(start));
    }
    // R4-05: Hard Read::take(max_bytes) cap prevents concurrent log growth from exceeding budget!
    let mut buf = Vec::with_capacity(max_bytes.min(len as usize));
    let _ = f.take(max_bytes as u64).read_to_end(&mut buf);
    let mut skip = 0usize;
    if start > 0 {
        while skip < buf.len().min(4) && (buf[skip] & 0b1100_0000) == 0b1000_0000 {
            skip += 1;
        }
    }
    String::from_utf8_lossy(&buf[skip..]).into_owned()
}

fn parse_query(path: &str) -> (&str, HashMap<String, String>) {
    let mut map = HashMap::new();
    let Some((base, qs)) = path.split_once('?') else {
        return (path, map);
    };
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    (base, map)
}

fn max_body_for_endpoint(method: &str, raw_path: &str) -> usize {
    let (path, _) = parse_query(raw_path);
    if method == "POST" && path.starts_with("/v1/ws/") && path.ends_with("/upload") {
        MAX_UPLOAD_BODY_BYTES
    } else if method == "POST" {
        MAX_CONTROL_BODY_BYTES
    } else {
        0
    }
}

fn build_child_env(
    threads: u32,
    test_threads: Option<usize>,
    job_token: &str,
    extra_env: &[(String, String)],
) -> Vec<(String, String)> {
    let mut map: HashMap<String, (String, String)> = HashMap::new();
    for (k, v) in std::env::vars() {
        #[cfg(windows)]
        let key = k.to_ascii_uppercase();
        #[cfg(not(windows))]
        let key = k.clone();
        map.insert(key, (k, v));
    }

    #[cfg(windows)]
    if let Ok(u) = std::env::var("USERPROFILE") {
        let orig_path = map.get("PATH").map(|(_, v)| v.clone()).unwrap_or_default();
        let extra = format!(r"{u}\.cargo\bin;{u}\AppData\Local\Microsoft\WinGet\Links;{orig_path}");
        map.insert("PATH".into(), ("PATH".into(), extra));
    }

    let t_str = threads.to_string();
    for (k, v) in [
        ("PYTHONUTF8", "1"),
        ("PYTHONIOENCODING", "utf-8"),
        ("CARGO_BUILD_JOBS", t_str.as_str()),
        ("RAYON_NUM_THREADS", t_str.as_str()),
        ("OMP_NUM_THREADS", t_str.as_str()),
        ("OPENBLAS_NUM_THREADS", t_str.as_str()),
        ("MKL_NUM_THREADS", t_str.as_str()),
        ("NUMEXPR_MAX_THREADS", t_str.as_str()),
        ("NUMEXPR_NUM_THREADS", t_str.as_str()),
        ("FFMPEG_THREADS", t_str.as_str()),
        ("PC_JOB_TOKEN", job_token),
    ] {
        #[cfg(windows)]
        let key = k.to_ascii_uppercase();
        #[cfg(not(windows))]
        let key = k.to_string();
        if k == "PC_JOB_TOKEN" {
            map.insert(key, (k.to_string(), v.to_string()));
        } else {
            map.entry(key)
                .or_insert_with(|| (k.to_string(), v.to_string()));
        }
    }
    if let Some(n) = test_threads {
        let k = "RUST_TEST_THREADS";
        map.entry(k.into()).or_insert((k.into(), n.to_string()));
    }
    for (k, v) in extra_env {
        #[cfg(windows)]
        let key = k.to_ascii_uppercase();
        #[cfg(not(windows))]
        let key = k.clone();
        if key.eq_ignore_ascii_case("PC_JOB_TOKEN") {
            continue;
        }
        map.insert(key, (k.clone(), v.clone()));
    }
    map.into_values().collect()
}

fn parse_req_json(body: &[u8], json_budget: usize) -> Result<J, HttpReply> {
    let Ok(text) = std::str::from_utf8(body) else {
        return Err(json_err(400, "F-INPUT: body not UTF-8"));
    };
    parse_json_bounded(text, json_budget.max(64 * 1024)).map_err(|e| {
        if e.starts_with("F-LIMIT:") {
            json_err(413, &e)
        } else {
            json_err(400, "F-INPUT: invalid JSON")
        }
    })
}

#[cfg(test)]
fn handle_request(
    state: &Arc<DaemonState>,
    method: &str,
    raw_path: &str,
    body: &[u8],
) -> HttpReply {
    handle_request_with_json_budget(state, method, raw_path, body, MAX_JSON_PARSE_BUDGET_BYTES)
}

fn handle_request_with_json_budget(
    state: &Arc<DaemonState>,
    method: &str,
    raw_path: &str,
    body: &[u8],
    json_budget: usize,
) -> HttpReply {
    let (path, qs) = parse_query(raw_path);

    // 1. GET /v1/health (strictly lock-free atomic snapshot + thermal/cpuset/capability telemetry)
    if method == "GET" && path == "/v1/health" {
        let ram = ram_info();
        let disk = free_disk_mb(&state.root.to_string_lossy());
        let thermal = read_thermal();
        let prev_latched = state.thermal_latched.load(Ordering::Acquire);
        let (now_latched, _) = evaluate_thermal_gate(thermal, state.gate_cfg, prev_latched);
        state.thermal_latched.store(now_latched, Ordering::Release);
        let active = state.snap_active_jobs.load(Ordering::Acquire);
        let active_uploads = state.snap_active_uploads.load(Ordering::Acquire);
        let total = state.snap_total_jobs.load(Ordering::Acquire);
        let dirty = state.snap_dirty_jobs.load(Ordering::Acquire);
        let cpu = state.sample_cpu_pct();
        let shells_j = J::Arr(state.shells.iter().map(J::s).collect());
        let tools_j = J::Arr(state.tools.iter().map(J::s).collect());
        let mut resp = J::obj()
            .with("ok", J::b(true))
            .with("version", J::s(PROTOCOL_VERSION))
            .with("node_id", J::s(&state.node_id))
            .with("os", J::s(os_name()))
            .with("arch", J::s(arch_name()))
            .with("shells", shells_j)
            .with("tools", tools_j)
            .with("cpus_allowed", J::s(cpus_allowed_list()))
            .with("bin_sha256", J::s(&state.bin_sha256))
            .with("daemon_gen", J::s(&state.daemon_gen))
            .with("root", J::s(state.root.to_string_lossy()))
            .with("pid", J::n(std::process::id() as u64))
            .with("uptime_s", J::n(state.started_at.elapsed().as_secs()))
            .with(
                "ram_free_mb",
                match ram {
                    Some(ref r) => J::n(r.free_mb),
                    None => J::Null,
                },
            )
            .with(
                "ram_total_mb",
                match ram {
                    Some(ref r) => J::n(r.total_mb),
                    None => J::Null,
                },
            )
            .with(
                "disk_free_mb",
                match disk {
                    Some(d) => J::n(d.0),
                    None => J::Null,
                },
            )
            .with(
                "disk_total_mb",
                match disk {
                    Some(d) => J::n(d.1),
                    None => J::Null,
                },
            )
            .with("cpu_pct", J::Num(cpu))
            .with(
                "cpu_temp_c",
                match thermal.cpu_temp_c {
                    Some(t) => J::Num((t * 10.0).round() / 10.0),
                    None => J::Null,
                },
            )
            .with(
                "batt_temp_c",
                match thermal.batt_temp_c {
                    Some(t) => J::Num((t * 10.0).round() / 10.0),
                    None => J::Null,
                },
            )
            .with("thermal_throttled", J::b(now_latched))
            .with(
                "quarantined",
                J::b(state.quarantined.load(Ordering::Acquire)),
            )
            .with("active_jobs", J::n(active as u64))
            .with("active_uploads", J::n(active_uploads as u64))
            .with("max_concurrent", J::n(state.gate_cfg.max_concurrent as u64))
            .with("min_ram_mb", J::n(state.gate_cfg.min_ram_mb))
            .with("min_disk_mb", J::n(state.gate_cfg.min_disk_mb))
            .with("total_jobs", J::n(total as u64))
            .with("dirty_jobs", J::n(dirty as u64))
            .with("deploy_pending", J::b(state.is_deploy_pending()));
        if let Some(ref bn) = state.boot_nonce {
            resp = resp.with("boot_nonce", J::s(bn));
        }
        return json_ok(resp);
    }

    // 2. Workspace sync endpoints: /v1/ws/<ws>/(diff|upload|pull)
    if let Some(rest) = path.strip_prefix("/v1/ws/") {
        if let Some((ws, action)) = rest.split_once('/') {
            if !valid_ident(ws) {
                return json_err(400, "F-INPUT: invalid workspace name");
            }
            let ws_lock = state.ws_mutex(ws);
            let _ws_guard = ws_lock.lock().unwrap();
            let ws_base = state.root.join("workspaces");
            let _ = fs::create_dir_all(&ws_base);
            if let Err(e) = ensure_no_reparse_in_tree(&ws_base, ws) {
                return json_err(400, &e);
            }
            let ws_root = state.ws_dir(ws);
            let cache_path = ws_root.join(".pcompute_meta").join("hash_cache.json");

            if method == "POST" && action == "diff" {
                let t0 = Instant::now();
                let req = match parse_req_json(body, json_budget) {
                    Ok(v) => v,
                    Err(rep) => return rep,
                };
                let Some(man_v) = req.get("manifest") else {
                    return json_err(400, "F-INPUT: missing manifest");
                };
                let want = match manifest_from_json(man_v) {
                    Ok(m) => m,
                    Err(e) => return json_err(400, &e),
                };
                let force_hash = req.bool_of("force_hash").unwrap_or(false);
                let excludes: Vec<String> = req
                    .arr_of("excludes")
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| match x {
                                J::Str(s) => Some(s.clone()),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_else(|| DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect());

                // R5-04 + R6-04: Reserve AND strictly bound manifest scan memory BEFORE scanning remote tree!
                let Some(_man_budget) = try_reserve_body_budget(state, PULL_MANIFEST_SCRATCH_BYTES)
                else {
                    return json_err(
                        503,
                        "F-BUSY: server in-flight memory budget saturated for diff scan",
                    );
                };
                let have = match scan_manifest_bounded(
                    &ws_root,
                    &excludes,
                    Some(&cache_path),
                    force_hash,
                    PULL_MANIFEST_SCRATCH_BYTES,
                ) {
                    Ok(m) => m,
                    Err(e) => {
                        let code = if e.starts_with("F-LIMIT") { 413 } else { 500 };
                        return json_err(code, &e);
                    }
                };
                let need = diff_needed(&want, &have);
                let need_arr = J::Arr(need.into_iter().map(J::s).collect());
                return json_ok(
                    J::obj()
                        .with("ok", J::b(true))
                        .with("need", need_arr)
                        .with("remote_files", J::n(have.len() as u64))
                        .with("scan_ms", J::n(t0.elapsed().as_millis() as u64)),
                );
            }

            if method == "POST" && action == "upload" {
                // R2-02 + R4-02 + R4-04: lock order ALWAYS ws_mutex -> table; active_uploads already
                // held across body reception in handle_client via `begin_upload_op`.
                if state.is_deploy_pending() {
                    return json_err(503, "F-DEPLOY-PENDING: daemon awaiting deploy commit");
                }
                {
                    let tbl = state.table.lock().unwrap();
                    if tbl.shutting_down {
                        return json_err(503, "F-SHUTTING-DOWN: daemon is shutting down");
                    }
                    let active_ws = tbl.active_in_ws(ws);
                    if active_ws > 0 {
                        return json_err(
                            409,
                            &format!("F-WS-BUSY: workspace '{ws}' has {active_ws} active job(s); wait or use a separate workspace"),
                        );
                    }
                }
                let t0 = Instant::now();
                match unpack_slice(body, &ws_root) {
                    Ok(stats) => {
                        // R3-08: guard BOTH `.pcompute_meta` parent dir AND `hash_cache.json` against reparse points,
                        // then incrementally merge newly unpacked file digests instead of wiping the entire cache!
                        if ensure_no_reparse_in_tree(&ws_root, ".pcompute_meta/hash_cache.json")
                            .is_ok()
                            && cache_path_safe(&cache_path)
                        {
                            merge_hash_cache_entries(
                                &cache_path,
                                &stats.unpacked,
                                PULL_MANIFEST_SCRATCH_BYTES,
                            );
                        }
                        return json_ok(
                            J::obj()
                                .with("ok", J::b(true))
                                .with("files", J::n(stats.files as u64))
                                .with("raw_bytes", J::n(stats.raw_bytes))
                                .with("wire_bytes", J::n(stats.wire_bytes))
                                .with("elapsed_ms", J::n(t0.elapsed().as_millis() as u64)),
                        );
                    }
                    Err(e) => return json_err(400, &e),
                }
            }

            if method == "POST" && action == "pull" {
                let req = match parse_req_json(body, json_budget) {
                    Ok(v) => v,
                    Err(rep) => return rep,
                };
                let subpath = req.str_of("subpath").unwrap_or("");
                let target = if subpath.is_empty() || subpath == "." {
                    ws_root.clone()
                } else {
                    if !safe_rel_path(subpath) {
                        return json_err(400, "F-SCOPE: invalid subpath");
                    }
                    if let Err(e) = ensure_no_reparse_in_tree(&ws_root, subpath) {
                        return json_err(400, &e);
                    }
                    join_rel(&ws_root, subpath)
                };
                if !target.exists() {
                    return json_err(
                        404,
                        &format!("F-INPUT-MISSING: remote subpath not found: {subpath}"),
                    );
                }
                let local_have = match req.get("local_manifest") {
                    Some(v) => match manifest_from_json(v) {
                        Ok(m) => m,
                        Err(e) => return json_err(400, &e),
                    },
                    None => Default::default(),
                };
                let excludes: Vec<String> = req
                    .arr_of("excludes")
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| match x {
                                J::Str(s) => Some(s.clone()),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_else(|| DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect());
                // R5-04 + R6-04: Reserve AND strictly bound manifest scan memory BEFORE scanning remote tree!
                let Some(_man_budget) = try_reserve_body_budget(state, PULL_MANIFEST_SCRATCH_BYTES)
                else {
                    return json_err(
                        503,
                        "F-BUSY: server in-flight memory budget saturated for pull scan",
                    );
                };
                let remote_man = match scan_manifest_bounded(
                    &target,
                    &excludes,
                    None,
                    false,
                    PULL_MANIFEST_SCRATCH_BYTES,
                ) {
                    Ok(m) => m,
                    Err(e) => {
                        let code = if e.starts_with("F-LIMIT") { 413 } else { 500 };
                        return json_err(code, &e);
                    }
                };
                let need = diff_needed(&remote_man, &local_have);

                // R2-05 + R3-06: Pre-reserve capacity cap + 1MB chunk/LZ4 scratch BEFORE packing;
                // shrink_to_fit() after packing and adjust reservation strictly to actual `wire.capacity()`!
                let raw_sum: u64 = need
                    .iter()
                    .filter_map(|rel| remote_man.get(rel).map(|e| e.size))
                    .fold(0u64, |acc, s| acc.saturating_add(s));
                let hdr_bytes: u64 = need
                    .iter()
                    .map(|rel| 96u64.saturating_add(rel.len() as u64))
                    .fold(0u64, |acc, n| acc.saturating_add(n));
                let chunk_overhead: u64 = (raw_sum / (512 * 1024))
                    .saturating_add(need.len() as u64)
                    .saturating_mul(16)
                    .saturating_add(64);
                let reserve_cap = raw_sum
                    .saturating_add(hdr_bytes)
                    .saturating_add(chunk_overhead)
                    .min(MAX_RESPONSE_BODY_BYTES as u64) as usize;
                let total_pack_reserve = reserve_cap.saturating_add(PULL_SCRATCH_BYTES);

                let Some(mut resp_budget) = try_reserve_body_budget(state, total_pack_reserve)
                else {
                    return json_err(
                        503,
                        "F-BUSY: server in-flight memory budget saturated for pull response",
                    );
                };

                match pack_files_to_vec(&target, &need, &remote_man, reserve_cap) {
                    Ok((mut wire, _stats)) => {
                        wire.shrink_to_fit();
                        resp_budget.shrink_to(wire.capacity());
                        return HttpReply {
                            status: 200,
                            content_type: "application/octet-stream".into(),
                            body: wire,
                            _resp_budget: Some(resp_budget),
                        };
                    }
                    Err(e) => {
                        let code = if e.starts_with("F-LIMIT") { 413 } else { 500 };
                        return json_err(code, &e);
                    }
                }
            }
        }
    }

    // 3. POST /v1/jobs/submit
    if method == "POST" && path == "/v1/jobs/submit" {
        let req = match parse_req_json(body, json_budget) {
            Ok(v) => v,
            Err(rep) => return rep,
        };
        let id = req.str_of("id").unwrap_or("").to_string();
        let workspace = req.str_of("workspace").unwrap_or("default").to_string();
        let cmd = req.str_of("cmd").unwrap_or("").to_string();
        let default_sh = if cfg!(windows) { "cmd" } else { "sh" };
        let shell = req.str_of("shell").unwrap_or(default_sh).to_string();
        let priority = req.str_of("priority").unwrap_or("below-normal").to_string();
        let threads = req
            .u64_of("threads")
            .unwrap_or(DEFAULT_THREADS as u64)
            .clamp(MIN_THREADS, MAX_THREADS) as u32;
        let timeout_secs = req
            .u64_of("timeout_secs")
            .unwrap_or(1800)
            .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS);
        let log_cap_mb = req
            .u64_of("log_cap_mb")
            .unwrap_or(DEFAULT_LOG_CAP_MB)
            .clamp(MIN_LOG_CAP_MB, MAX_LOG_CAP_MB);
        let force_rerun = req.bool_of("force_rerun").unwrap_or(false);
        let min_ram_override = req.u64_of("min_ram_mb");
        let min_disk_override = req.u64_of("min_disk_mb");
        let subdir = req.str_of("subdir").unwrap_or("").to_string();

        if !valid_ident(&id) {
            return json_err(400, "F-INPUT: invalid job id (a-z0-9_-, 1..48)");
        }
        if !valid_ident(&workspace) {
            return json_err(400, "F-INPUT: invalid workspace name");
        }
        if cmd.trim().is_empty() || cmd.contains('\0') || cmd.len() > MAX_CMD_BYTES {
            return json_err(400, "F-INPUT: empty, invalid, or oversized cmd (max 64KB)");
        }
        let Some(shell_exe) = default_shell_path(&shell) else {
            return json_err(
                400,
                &format!(
                    "F-INPUT: shell '{}' unsupported on {} (supported: {:?})",
                    shell,
                    os_name(),
                    state.shells
                ),
            );
        };
        if !matches!(priority.as_str(), "below-normal" | "normal" | "idle") {
            return json_err(
                400,
                "F-INPUT: priority must be below-normal, normal, or idle",
            );
        }
        if !subdir.is_empty() && !safe_rel_path(&subdir) {
            return json_err(400, "F-SCOPE: invalid subdir");
        }

        let mut extra_env: Vec<(String, String)> = Vec::new();
        if let Some(pairs) = req.obj_of("env") {
            for (k, v) in pairs {
                if let J::Str(sv) = v {
                    extra_env.push((k.clone(), sv.clone()));
                }
            }
        }

        let mut gate_cfg = state.gate_cfg;
        if let Some(v) = min_ram_override {
            gate_cfg.min_ram_mb = v;
        }
        if let Some(v) = min_disk_override {
            gate_cfg.min_disk_mb = v;
        }

        let ws_lock = state.ws_mutex(&workspace);
        let (run_seq, cancel_flag, workdir) = {
            let _ws_guard = ws_lock.lock().unwrap();
            let ws_base = state.root.join("workspaces");
            let ws_root = state.ws_dir(&workspace);
            if let Err(e) = ensure_no_reparse_in_tree(&ws_base, &workspace) {
                return json_err(400, &e);
            }
            if !subdir.is_empty() {
                if let Err(e) = ensure_no_reparse_in_tree(&ws_root, &subdir) {
                    return json_err(400, &e);
                }
            }
            let wd = if subdir.is_empty() {
                ws_root.clone()
            } else {
                let mut p = ws_root.clone();
                for seg in subdir.replace('\\', "/").split('/') {
                    if !seg.is_empty() {
                        p.push(seg);
                    }
                }
                p
            };

            let mut tbl = state.lock_table_mut();
            if state.is_deploy_pending() {
                return json_err(503, "F-DEPLOY-PENDING: daemon awaiting deploy commit");
            }
            if tbl.shutting_down {
                return json_err(503, "F-SHUTTING-DOWN: daemon is shutting down");
            }
            if let Some(existing) = tbl.entries.get(&id) {
                if !existing.record.phase.is_terminal() || existing.slot_held || !force_rerun {
                    let msg = if !existing.record.phase.is_terminal() || existing.slot_held {
                        format!(
                            "F-DUPLICATE-ID: job {id} is already {}",
                            existing.record.phase.as_str()
                        )
                    } else {
                        format!(
                            "F-DUPLICATE-ID: job {id} already finished ({}); pass --force-rerun to re-execute",
                            existing.record.phase.as_str()
                        )
                    };
                    return HttpReply {
                        status: 409,
                        content_type: "application/json".into(),
                        body: J::obj()
                            .with("ok", J::b(false))
                            .with("error", J::s(msg))
                            .with("job", existing.record.to_json_val())
                            .to_json()
                            .into_bytes(),
                        _resp_budget: None,
                    };
                }
            }
            // Measure RAM/disk/thermal and update hysteresis latch inside the table lock
            // to eliminate admission TOCTOU and thermal-latch lost updates (COS F11/F12).
            let free_ram = ram_info().map(|r| r.free_mb);
            let free_disk = free_disk_mb(&state.root.to_string_lossy()).map(|d| d.0);
            let thermal = read_thermal();
            let prev_latched = state.thermal_latched.load(Ordering::Acquire);
            let (now_latched, _) = evaluate_thermal_gate(thermal, gate_cfg, prev_latched);
            state.thermal_latched.store(now_latched, Ordering::Release);
            if let Err((code, msg)) = check_admission(
                free_ram,
                free_disk,
                tbl.reserved_slots(),
                thermal,
                now_latched,
                state.quarantined.load(Ordering::Acquire),
                gate_cfg,
            ) {
                return json_err(code, &msg);
            }
            // Only mutate workspace directories after admission passes (COS F13).
            if let Err(e) = fs::create_dir_all(&wd) {
                return json_err(500, &format!("F-IO: mkdir workdir: {e}"));
            }
            if let Err(e) = ensure_no_reparse_in_tree(&ws_base, &workspace) {
                return json_err(400, &e);
            }
            if !subdir.is_empty() {
                if let Err(e) = ensure_no_reparse_in_tree(&ws_root, &subdir) {
                    return json_err(400, &e);
                }
            }

            let seq = tbl.next_run_seq;
            tbl.next_run_seq += 1;
            let now = now_unix();
            let mut rec = JobRecord {
                id: id.clone(),
                workspace: workspace.clone(),
                cmd: cmd.clone(),
                phase: JobPhase::Staging,
                daemon_gen: state.daemon_gen.clone(),
                run_seq: seq,
                priority: priority.clone(),
                threads,
                timeout_secs,
                created_unix: now,
                started_unix: 0,
                finished_unix: 0,
                heartbeat_unix: now,
                elapsed_ms: 0,
                exit_code: None,
                stdout_bytes: 0,
                stderr_bytes: 0,
                stdout_truncated: false,
                stderr_truncated: false,
                persist_dirty: false,
                error_detail: String::new(),
            };
            if let Err(e) = state.persist_job_durable(&mut rec) {
                return json_err(500, &e);
            }
            let cflag = Arc::new(AtomicBool::new(false));
            tbl.entries.insert(
                id.clone(),
                JobEntry {
                    record: rec,
                    cancel_flag: cflag.clone(),
                    job_obj: None,
                    slot_held: true,
                },
            );
            state.publish_health_snapshot(&tbl);
            (seq, cflag, wd)
        };
        state.bump_notify();

        let job_dir = state.job_dir(&id);
        let exe_args: Vec<String> = match shell.as_str() {
            "powershell" => {
                let p = job_dir.join("run.ps1");
                let mut bytes = vec![0xEF, 0xBB, 0xBF];
                bytes.extend_from_slice(cmd.as_bytes());
                if let Err(e) = fs::write(&p, bytes) {
                    let msg = format!("F-IO: write run.ps1: {e}");
                    state.fail_staging(&id, run_seq, msg.clone());
                    return json_err(500, &msg);
                }
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-File".into(),
                    p.to_string_lossy().into_owned(),
                ]
            }
            "cmd" => {
                let p = job_dir.join("run.cmd");
                let body_cmd = format!(
                    "@echo off\r\nchcp 65001 >nul\r\n{}\r\n",
                    cmd.replace("\r\n", "\n").replace('\n', "\r\n")
                );
                if let Err(e) = fs::write(&p, body_cmd.as_bytes()) {
                    let msg = format!("F-IO: write run.cmd: {e}");
                    state.fail_staging(&id, run_seq, msg.clone());
                    return json_err(500, &msg);
                }
                vec!["/C".into(), p.to_string_lossy().into_owned()]
            }
            _ => {
                let p = job_dir.join("run.sh");
                let lf_cmd = cmd.replace("\r\n", "\n");
                let body_sh = format!("{lf_cmd}\n");
                if let Err(e) = fs::write(&p, body_sh.as_bytes()) {
                    let msg = format!("F-IO: write run.sh: {e}");
                    state.fail_staging(&id, run_seq, msg.clone());
                    return json_err(500, &msg);
                }
                vec![p.to_string_lossy().into_owned()]
            }
        };

        if cancel_flag.load(Ordering::SeqCst) {
            let snap = {
                let mut tbl = state.lock_table_mut();
                if let Some(ent) = tbl.entries.get_mut(&id) {
                    if ent.record.run_seq == run_seq && !ent.record.phase.is_terminal() {
                        ent.slot_held = false;
                        let _ = ent.record.transition(
                            JobPhase::Cancelled,
                            now_unix(),
                            "cancelled during staging",
                        );
                        let _ = state.persist_job_durable(&mut ent.record);
                    }
                    ent.record.to_json_val()
                } else {
                    J::obj()
                }
            };
            state.bump_notify();
            return HttpReply {
                status: 201,
                content_type: "application/json".into(),
                body: J::obj()
                    .with("ok", J::b(true))
                    .with("job", snap)
                    .to_json()
                    .into_bytes(),
                _resp_budget: None,
            };
        }

        let job_obj = match KillOnCloseJob::new() {
            Ok(j) => Arc::new(j),
            Err(e) => {
                state.fail_staging(&id, run_seq, e.clone());
                return json_err(500, &e);
            }
        };

        let prio_flag = match priority.as_str() {
            "normal" => NORMAL_PRIORITY_CLASS,
            "idle" => IDLE_PRIORITY_CLASS,
            _ => BELOW_NORMAL_PRIORITY_CLASS,
        };
        let job_token = format!(
            "{}_{}",
            run_seq,
            random_hex(8).unwrap_or_else(|_| "0".into())
        );
        let cores = job_cores(threads);
        // Rust's test harness counts the CPUs it may use. On the pinned ones alone it ran fewer
        // tests at once and took up to 1.8 times as long, so it is told the number it had before.
        let test_threads = cores.map(|c| c.unpinned);
        let envs = build_child_env(threads, test_threads, &job_token, &extra_env);

        // P0-01 FIX: Spawn AND wait inside the SAME dedicated job-runner thread!
        let (spawn_tx, spawn_rx) = std::sync::mpsc::sync_channel::<Result<J, HttpReply>>(1);
        let st_clone = state.clone();
        let id_clone = id.clone();
        let job_dir_clone = job_dir.clone();
        let cap_bytes = log_cap_mb * 1024 * 1024;

        let spawn_res = thread::Builder::new()
            .name(format!("job-{id}"))
            .spawn(move || {
                let mut child = match spawn_in_job_suspended(
                    &job_obj,
                    &shell_exe,
                    &exe_args,
                    Some(&workdir),
                    Some(&envs),
                    CREATE_NO_WINDOW | prio_flag,
                    cores,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        st_clone.fail_staging(&id_clone, run_seq, e.clone());
                        let _ = spawn_tx.send(Err(json_err(500, &e)));
                        return;
                    }
                };

                let commit_res: Result<J, HttpReply> = (|| {
                    let mut tbl = st_clone.lock_table_mut();
                    let is_shutting_down = tbl.shutting_down;
                    let Some(ent) = tbl.entries.get_mut(&id_clone) else {
                        let _ = job_obj.terminate(137);
                        return Err(json_err(500, "F-VSM: job entry disappeared during staging"));
                    };
                    if ent.record.run_seq != run_seq {
                        let _ = job_obj.terminate(137);
                        return Err(json_err(409, "F-VSM: superseded run_seq"));
                    }
                    if cancel_flag.load(Ordering::SeqCst)
                        || is_shutting_down
                        || ent.record.phase.is_terminal()
                    {
                        let _ = job_obj.terminate(137);
                        ent.slot_held = false;
                        ent.job_obj = None;
                        if !ent.record.phase.is_terminal() {
                            let reason = if is_shutting_down {
                                "cancelled by daemon shutdown before resume"
                            } else {
                                "cancelled during staging before resume"
                            };
                            let _ = ent
                                .record
                                .transition(JobPhase::Cancelled, now_unix(), reason);
                            let _ = st_clone.persist_job_durable(&mut ent.record);
                        }
                        let snap = ent.record.to_json_val();
                        drop(tbl);
                        st_clone.bump_notify();
                        return Err(HttpReply {
                            status: 201,
                            content_type: "application/json".into(),
                            body: J::obj()
                                .with("ok", J::b(true))
                                .with("job", snap)
                                .to_json()
                                .into_bytes(),
                            _resp_budget: None,
                        });
                    }

                    let mut next_rec = ent.record.clone();
                    if let Err(e) = next_rec.transition(JobPhase::Running, now_unix(), "") {
                        let _ = job_obj.terminate(137);
                        ent.slot_held = false;
                        ent.job_obj = None;
                        let _ = ent
                            .record
                            .transition(JobPhase::Failed, now_unix(), e.clone());
                        let _ = st_clone.persist_job_durable(&mut ent.record);
                        st_clone.publish_health_snapshot(&tbl);
                        drop(tbl);
                        st_clone.bump_notify();
                        return Err(json_err(500, &e));
                    }
                    if let Err(e) = st_clone.persist_job_durable(&mut next_rec) {
                        let _ = job_obj.terminate(137);
                        ent.slot_held = false;
                        ent.job_obj = None;
                        let _ = ent.record.transition(
                            JobPhase::Failed,
                            now_unix(),
                            format!("persist Running failed before resume: {e}"),
                        );
                        let _ = st_clone.persist_job_durable(&mut ent.record);
                        st_clone.publish_health_snapshot(&tbl);
                        drop(tbl);
                        st_clone.bump_notify();
                        return Err(json_err(500, &e));
                    }
                    if let Err(e) = child.resume() {
                        let _ = job_obj.terminate(137);
                        ent.slot_held = false;
                        ent.job_obj = None;
                        ent.record = next_rec;
                        let _ = ent
                            .record
                            .transition(JobPhase::Failed, now_unix(), e.clone());
                        let _ = st_clone.persist_job_durable(&mut ent.record);
                        st_clone.publish_health_snapshot(&tbl);
                        drop(tbl);
                        st_clone.bump_notify();
                        return Err(json_err(500, &e));
                    }

                    ent.record = next_rec;
                    ent.job_obj = Some(job_obj.clone());
                    let snap = ent.record.to_json_val();
                    st_clone.publish_health_snapshot(&tbl);
                    Ok(snap)
                })();

                match commit_res {
                    Ok(snap) => {
                        st_clone.bump_notify();
                        let _ = spawn_tx.send(Ok(snap));
                    }
                    Err(reply) => {
                        drop(child);
                        drop(job_obj);
                        let _ = spawn_tx.send(Err(reply));
                        return;
                    }
                }

                let stdout_bytes = Arc::new(AtomicU64::new(0));
                let stderr_bytes = Arc::new(AtomicU64::new(0));
                let stdout_trunc = Arc::new(AtomicBool::new(false));
                let stderr_trunc = Arc::new(AtomicBool::new(false));

                let h_out = child.stdout.take().map(|p| {
                    bounded_pipe_reader(
                        p,
                        job_dir_clone.join("stdout.log"),
                        cap_bytes,
                        stdout_bytes.clone(),
                        stdout_trunc.clone(),
                    )
                });
                let h_err = child.stderr.take().map(|p| {
                    bounded_pipe_reader(
                        p,
                        job_dir_clone.join("stderr.log"),
                        cap_bytes,
                        stderr_bytes.clone(),
                        stderr_trunc.clone(),
                    )
                });

                let t0 = Instant::now();
                let deadline = Duration::from_secs(timeout_secs);
                let mut last_hb = Instant::now();
                let mut timed_out = false;
                let mut exit_code: Option<i32> = None;

                loop {
                    match child.try_wait() {
                        Ok(Some(code)) => {
                            exit_code = Some(code);
                            break;
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                    if cancel_flag.load(Ordering::SeqCst) {
                        let clean = job_obj.terminate(137);
                        let _ = child.wait_blocking();
                        if !clean {
                            st_clone.quarantined.store(true, Ordering::SeqCst);
                        }
                        exit_code = Some(137);
                        break;
                    }
                    if t0.elapsed() >= deadline {
                        timed_out = true;
                        let clean = job_obj.terminate(124);
                        let _ = child.wait_blocking();
                        if !clean {
                            st_clone.quarantined.store(true, Ordering::SeqCst);
                        }
                        break;
                    }
                    if last_hb.elapsed() >= Duration::from_secs(2) {
                        last_hb = Instant::now();
                        let th = read_thermal();
                        let prev = st_clone.thermal_latched.load(Ordering::Acquire);
                        let (now_l, _) = evaluate_thermal_gate(th, st_clone.gate_cfg, prev);
                        st_clone.thermal_latched.store(now_l, Ordering::Release);
                        let mut tbl = st_clone.lock_table_mut();
                        if let Some(ent) = tbl.entries.get_mut(&id_clone) {
                            if ent.record.run_seq == run_seq {
                                ent.record.heartbeat_unix = now_unix();
                                ent.record.elapsed_ms = t0.elapsed().as_millis() as u64;
                                ent.record.stdout_bytes = stdout_bytes.load(Ordering::Relaxed);
                                ent.record.stderr_bytes = stderr_bytes.load(Ordering::Relaxed);
                                ent.record.stdout_truncated = stdout_trunc.load(Ordering::Relaxed);
                                ent.record.stderr_truncated = stderr_trunc.load(Ordering::Relaxed);
                                let _ = st_clone.persist_job_durable(&mut ent.record);
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(25));
                }

                let clean_end = job_obj.terminate(if timed_out { 124 } else { 137 });
                if !clean_end {
                    st_clone.quarantined.store(true, Ordering::SeqCst);
                }
                {
                    let mut tbl = st_clone.lock_table_mut();
                    if let Some(ent) = tbl.entries.get_mut(&id_clone) {
                        if ent.record.run_seq == run_seq {
                            ent.job_obj = None;
                        }
                    }
                }
                drop(job_obj);

                if let Some(h) = h_out {
                    let _ = h.join();
                }
                if let Some(h) = h_err {
                    let _ = h.join();
                }

                {
                    let mut tbl = st_clone.lock_table_mut();
                    if let Some(ent) = tbl.entries.get_mut(&id_clone) {
                        if ent.record.run_seq == run_seq {
                            ent.slot_held = !clean_end;
                            ent.record.elapsed_ms = t0.elapsed().as_millis() as u64;
                            ent.record.stdout_bytes = stdout_bytes.load(Ordering::Relaxed);
                            ent.record.stderr_bytes = stderr_bytes.load(Ordering::Relaxed);
                            ent.record.stdout_truncated = stdout_trunc.load(Ordering::Relaxed);
                            ent.record.stderr_truncated = stderr_trunc.load(Ordering::Relaxed);
                            ent.record.exit_code = exit_code;
                            let cancelled = cancel_flag.load(Ordering::SeqCst);
                            let (next_phase, detail) = if cancelled {
                                (JobPhase::Cancelled, "cancelled by client".to_string())
                            } else if timed_out {
                                (
                                    JobPhase::TimedOut,
                                    format!(
                                        "timed out after {timeout_secs}s (process tree terminated)"
                                    ),
                                )
                            } else if exit_code == Some(0) {
                                (JobPhase::Succeeded, String::new())
                            } else {
                                (
                                    JobPhase::Failed,
                                    format!("exited with code {:?}", exit_code),
                                )
                            };
                            if !ent.record.phase.is_terminal() {
                                let _ = ent.record.transition(next_phase, now_unix(), detail);
                            }
                            let _ = st_clone.persist_job_durable(&mut ent.record);
                        }
                    }
                }
                st_clone.bump_notify();
            });

        if let Err(e) = spawn_res {
            let msg = format!("F-EXEC: spawn job runner thread: {e}");
            state.fail_staging(&id, run_seq, msg.clone());
            return json_err(500, &msg);
        }

        let snapshot = match spawn_rx.recv() {
            Ok(Ok(s)) => s,
            Ok(Err(reply)) => return reply,
            Err(_) => return json_err(500, "F-EXEC: job runner channel closed before start"),
        };

        return HttpReply {
            status: 201,
            content_type: "application/json".into(),
            body: J::obj()
                .with("ok", J::b(true))
                .with("job", snapshot)
                .to_json()
                .into_bytes(),
            _resp_budget: None,
        };
    }

    // 4. GET /v1/jobs (R5-04: compute worst-case size & reserve budget BEFORE cloning any JobRecord!)
    if method == "GET" && path == "/v1/jobs" {
        state.retry_dirty_persists();
        let (mut resp_budget, top_recs) = {
            let tbl = state.table.lock().unwrap();
            let mut list: Vec<&JobRecord> = tbl.entries.values().map(|e| &e.record).collect();
            list.sort_by_key(|a| std::cmp::Reverse(a.created_unix));
            let slice = &list[..list.len().min(50)];
            let worst_json: usize = slice
                .iter()
                .map(|r| {
                    r.cmd
                        .len()
                        .saturating_mul(6)
                        .saturating_add(r.error_detail.len().saturating_mul(6))
                        .saturating_add(1024)
                })
                .fold(1024usize, |a, b| a.saturating_add(b));
            // Reserve 3x worst_json BEFORE cloning (covers cloned Vec + J AST + String serialization)
            let reserve_bytes = worst_json.saturating_mul(3);
            let Some(budget) = try_reserve_body_budget(state, reserve_bytes) else {
                return json_err(503, "F-BUSY: server in-flight memory budget saturated");
            };
            let cloned: Vec<JobRecord> = slice.iter().map(|r| (*r).clone()).collect();
            (budget, cloned)
        };
        let arr = J::Arr(top_recs.iter().map(|j| j.to_json_val()).collect());
        let mut resp_body = J::obj()
            .with("ok", J::b(true))
            .with("jobs", arr)
            .to_json()
            .into_bytes();
        resp_body.shrink_to_fit();
        resp_budget.shrink_to(resp_body.capacity());
        return HttpReply {
            status: 200,
            content_type: "application/json".into(),
            body: resp_body,
            _resp_budget: Some(resp_budget),
        };
    }

    // 5. Per-job endpoints: /v1/jobs/<id>[/(wait|logs|cancel)]
    if let Some(rest) = path.strip_prefix("/v1/jobs/") {
        let (id, action) = match rest.split_once('/') {
            Some((i, a)) => (i, Some(a)),
            None => (rest, None),
        };
        if !valid_ident(id) {
            return json_err(400, "F-INPUT: invalid job id");
        }

        if method == "GET" && action.is_none() {
            state.retry_dirty_persists();
            let tbl = state.table.lock().unwrap();
            return match tbl.entries.get(id) {
                Some(ent) => json_ok(
                    J::obj()
                        .with("ok", J::b(true))
                        .with("job", ent.record.to_json_val()),
                ),
                None => json_err(404, &format!("F-NOT-FOUND: job {id}")),
            };
        }

        if method == "GET" && action == Some("wait") {
            let wait_s: u64 = qs
                .get("timeout")
                .and_then(|s| s.parse().ok())
                .unwrap_or(25)
                .clamp(1, 60);
            let deadline = Instant::now() + Duration::from_secs(wait_s);

            loop {
                let seq = state.notify_seq();
                let (exists, snapshot, terminal) = {
                    let tbl = state.table.lock().unwrap();
                    match tbl.entries.get(id) {
                        Some(e) => (
                            true,
                            Some(e.record.to_json_val()),
                            e.record.phase.is_terminal(),
                        ),
                        None => (false, None, false),
                    }
                };
                if !exists {
                    return json_err(404, &format!("F-NOT-FOUND: job {id}"));
                }
                if terminal || state.shutdown.load(Ordering::SeqCst) || Instant::now() >= deadline {
                    return json_ok(
                        J::obj()
                            .with("ok", J::b(true))
                            .with("job", snapshot.unwrap()),
                    );
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                state.wait_since(seq, rem.min(Duration::from_secs(5)));
            }
        }

        if method == "GET" && action == Some("logs") {
            let tail: usize = qs
                .get("tail")
                .and_then(|s| s.parse().ok())
                .unwrap_or(32768)
                .clamp(256, 2 * 1024 * 1024);
            // R4-05: Budget 2 streams x Read::take(tail) x 6x worst-case JSON escape x 2x String growth!
            let log_reserve = tail.saturating_mul(24).saturating_add(256 * 1024);
            let Some(mut resp_budget) = try_reserve_body_budget(state, log_reserve) else {
                return json_err(
                    503,
                    "F-BUSY: server in-flight memory budget saturated for logs",
                );
            };
            let tbl = state.table.lock().unwrap();
            let Some(ent) = tbl.entries.get(id) else {
                return json_err(404, &format!("F-NOT-FOUND: job {id}"));
            };
            let rec = ent.record.clone();
            drop(tbl);
            if let Err(e) = ensure_no_reparse_in_tree(&state.root.join("jobs"), id) {
                return json_err(400, &e);
            }
            let jdir = state.job_dir(id);
            let out_s = read_tail_utf8(&jdir.join("stdout.log"), tail);
            let err_s = read_tail_utf8(&jdir.join("stderr.log"), tail);
            let mut resp_body = J::obj()
                .with("ok", J::b(true))
                .with("id", J::s(id))
                .with("phase", J::s(rec.phase.as_str()))
                .with("stdout", J::s(out_s))
                .with("stderr", J::s(err_s))
                .with("stdout_bytes", J::n(rec.stdout_bytes))
                .with("stderr_bytes", J::n(rec.stderr_bytes))
                .with("stdout_truncated", J::b(rec.stdout_truncated))
                .with("stderr_truncated", J::b(rec.stderr_truncated))
                .to_json()
                .into_bytes();
            resp_body.shrink_to_fit();
            resp_budget.shrink_to(resp_body.capacity());
            return HttpReply {
                status: 200,
                content_type: "application/json".into(),
                body: resp_body,
                _resp_budget: Some(resp_budget),
            };
        }

        if method == "POST" && action == Some("cancel") {
            let job_obj_opt = {
                let tbl = state.table.lock().unwrap();
                match tbl.entries.get(id) {
                    Some(ent) => {
                        ent.cancel_flag.store(true, Ordering::SeqCst);
                        ent.job_obj.clone()
                    }
                    None => return json_err(404, &format!("F-NOT-FOUND: job {id}")),
                }
            };
            if let Some(jo) = job_obj_opt {
                jo.terminate(137);
            }
            state.bump_notify();
            for _ in 0..60 {
                let seq = state.notify_seq();
                let done = state
                    .table
                    .lock()
                    .unwrap()
                    .entries
                    .get(id)
                    .is_some_and(|e| e.record.phase.is_terminal());
                if done {
                    break;
                }
                state.wait_since(seq, Duration::from_millis(50));
            }
            let tbl = state.table.lock().unwrap();
            return match tbl.entries.get(id) {
                Some(ent) => json_ok(
                    J::obj()
                        .with("ok", J::b(true))
                        .with("job", ent.record.to_json_val()),
                ),
                None => json_err(404, &format!("F-NOT-FOUND: job {id}")),
            };
        }
    }

    // 6. POST /v1/admin/prune (R2-01 + R3-W03 saturating_mul)
    if method == "POST" && path == "/v1/admin/prune" {
        let days = if body.is_empty() {
            7
        } else {
            match parse_req_json(body, json_budget) {
                Ok(v) => v.u64_of("days").unwrap_or(7),
                Err(rep) => return rep,
            }
        };
        let cutoff = now_unix().saturating_sub(days.saturating_mul(86400));

        let tombstones = collect_prune_tombstones(state, cutoff);
        let mut pruned = 0usize;
        for tomb in tombstones {
            if fs::remove_dir_all(&tomb).is_ok() {
                pruned += 1;
            }
        }

        let mut ocparts = 0usize;
        if let Ok(rd) = fs::read_dir(state.root.join("workspaces")) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !ent.file_type().map(|t| t.is_dir()).unwrap_or(false) || is_reparse_point(&p) {
                    continue;
                }
                let ws_name = ent.file_name().to_string_lossy().into_owned();
                let ws_lock = state.ws_mutex(&ws_name);
                let _g = ws_lock.lock().unwrap();
                ocparts += sweep_ocpart_files(&p, OCPART_STALE_SECS);
            }
        }
        return json_ok(
            J::obj()
                .with("ok", J::b(true))
                .with("pruned_jobs", J::n(pruned as u64))
                .with("pruned_ocparts", J::n(ocparts as u64)),
        );
    }

    // 7. POST /v1/admin/shutdown (R2-03 + R3-10 + R5-06: flush dirty records & refuse non-force if jobs, uploads, OR dirty_jobs > 0!)
    if method == "POST" && path == "/v1/admin/shutdown" {
        let force = if body.is_empty() {
            false
        } else {
            match parse_req_json(body, json_budget) {
                Ok(v) => v.bool_of("force").unwrap_or(false),
                Err(rep) => return rep,
            }
        };
        if !force {
            state.retry_dirty_persists();
        }
        let handles_to_kill: Vec<Arc<KillOnCloseJob>> = {
            let mut tbl = state.lock_table_mut();
            let active_jobs = tbl.reserved_slots();
            let active_uploads = tbl.active_uploads;
            let dirty_jobs = tbl.dirty_count();
            if (active_jobs > 0 || active_uploads > 0 || dirty_jobs > 0) && !force {
                return json_err(
                    409,
                    &format!(
                        "F-BUSY: {active_jobs} active job(s), {active_uploads} active upload(s), {dirty_jobs} unsaved dirty job(s); pass force=true to terminate"
                    ),
                );
            }
            tbl.shutting_down = true;
            state.shutdown.store(true, Ordering::SeqCst);
            if force {
                tbl.entries
                    .values()
                    .filter_map(|e| {
                        e.cancel_flag.store(true, Ordering::SeqCst);
                        e.job_obj.clone()
                    })
                    .collect()
            } else {
                Vec::new()
            }
        };
        for j in handles_to_kill {
            j.terminate(137);
        }
        state.bump_notify();
        return json_ok(
            J::obj()
                .with("ok", J::b(true))
                .with("shutting_down", J::b(true)),
        );
    }

    json_err(404, &format!("F-NOT-FOUND: {method} {path}"))
}

fn handle_client(
    stream: TcpStream,
    state: Arc<DaemonState>,
    mut slot: ConnSlotGuard,
    _handler_guard: HandlerGuard,
) {
    let _ = stream.set_nodelay(true);
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(64 * 1024, stream);

    loop {
        let hdr_window = if slot.is_authed() {
            Duration::from_secs(KEEPALIVE_HEADER_DEADLINE_SECS)
        } else {
            Duration::from_secs(PREAUTH_HEADER_DEADLINE_SECS)
        };
        let abs_deadline = Instant::now() + hdr_window;
        let _ = writer.set_write_timeout(Some(Duration::from_secs(30)));
        let head = match read_http_head(&mut reader, Some(&writer), Some(abs_deadline)) {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    let rep = json_err(400, &format!("F-HTTP: {e}"));
                    let _ = write_http_response(
                        &mut writer,
                        rep.status,
                        &rep.content_type,
                        &rep.body,
                        false,
                    );
                }
                break;
            }
        };

        let auth_ok = head
            .headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|tok| ct_eq(tok.as_bytes(), state.token.as_bytes()));
        if !auth_ok {
            let rep = json_err(401, "F-AUTH: invalid or missing bearer token");
            let _ =
                write_http_response(&mut writer, rep.status, &rep.content_type, &rep.body, false);
            break;
        }

        if !slot.promote_to_authed() {
            let rep = json_err(503, "F-BUSY: max authenticated connections reached");
            let _ =
                write_http_response(&mut writer, rep.status, &rep.content_type, &rep.body, false);
            break;
        }

        let max_len = max_body_for_endpoint(&head.method, &head.path);
        if head.content_length > max_len {
            let rep = json_err(
                413,
                &format!(
                    "F-LIMIT: body {} exceeds endpoint cap {}",
                    head.content_length, max_len
                ),
            );
            let _ =
                write_http_response(&mut writer, rep.status, &rep.content_type, &rep.body, false);
            break;
        }
        // R5-04 + R6-04: Account for BOTH raw body AND processing scratch simultaneously:
        // - upload: body + 2 MiB decompression scratch
        // - JSON control POST: body + incremental AST scratch budget enforced inside parse_json_bounded
        let is_upload = is_upload_endpoint(&head.method, &head.path);
        let json_scratch = if !is_upload && head.method == "POST" && head.content_length > 0 {
            head.content_length
                .saturating_mul(16)
                .clamp(64 * 1024, MAX_JSON_PARSE_BUDGET_BYTES)
        } else {
            0
        };
        let req_reserve = if is_upload {
            head.content_length.saturating_add(UPLOAD_SCRATCH_BYTES)
        } else {
            head.content_length.saturating_add(json_scratch)
        };
        let Some(_req_budget) = try_reserve_body_budget(&state, req_reserve) else {
            let rep = json_err(503, "F-BUSY: server in-flight memory budget saturated");
            let _ =
                write_http_response(&mut writer, rep.status, &rep.content_type, &rep.body, false);
            break;
        };

        // R4-02: Track active_uploads BEFORE reading HTTP body (protects up to 256MiB body receive from shutdown!)
        let _upload_guard = if is_upload {
            match begin_upload_op(&state) {
                Ok(g) => Some(g),
                Err(rep) => {
                    let _ = write_http_response(
                        &mut writer,
                        rep.status,
                        &rep.content_type,
                        &rep.body,
                        false,
                    );
                    break;
                }
            }
        } else {
            None
        };

        let _ = reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(180)));
        let _ = writer.set_write_timeout(Some(Duration::from_secs(180)));
        let body = match read_http_body(&mut reader, head.content_length) {
            Ok(b) => b,
            Err(_) => break,
        };

        let wants_close = head
            .headers
            .get("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
        let rep =
            handle_request_with_json_budget(&state, &head.method, &head.path, &body, json_scratch);
        drop(body);
        drop(_req_budget);
        let keep_alive = !wants_close && !state.shutdown.load(Ordering::SeqCst);
        if write_http_response(
            &mut writer,
            rep.status,
            &rep.content_type,
            &rep.body,
            keep_alive,
        )
        .is_err()
        {
            break;
        }
        drop(rep);
        drop(_upload_guard);
        if !keep_alive {
            break;
        }
    }
}

/// Safely strips Windows verbatim prefixes from canonicalized paths while preserving UNC (`\\?\UNC\s\p` -> `\\s\p`)
/// and non-drive namespaces verbatim (R10-01).
fn strip_windows_verbatim(c: PathBuf) -> PathBuf {
    let s = c.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(dos) = s.strip_prefix(r"\\?\") {
        let b = dos.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            PathBuf::from(dos)
        } else {
            c
        }
    } else {
        c
    }
}

pub fn run_daemon(
    root: PathBuf,
    port: u16,
    gate_cfg: GateConfig,
    boot_nonce: Option<String>,
) -> Result<(), String> {
    #[cfg(windows)]
    crate::platform::unthrottle_current_process();
    init_daemon_process();
    fs::create_dir_all(&root).map_err(|e| format!("F-IO: mkdir {}: {e}", root.display()))?;
    fs::create_dir_all(root.join("workspaces"))
        .map_err(|e| format!("F-IO: mkdir workspaces: {e}"))?;
    fs::create_dir_all(root.join("jobs")).map_err(|e| format!("F-IO: mkdir jobs: {e}"))?;
    // R9-01 + R10-01: Canonicalize daemon root on boot while preserving UNC and non-DOS namespaces
    let root = match fs::canonicalize(&root) {
        Ok(c) => strip_windows_verbatim(c),
        Err(_) => root,
    };

    let lock_path = root.join("pcomputed.lock");
    let _lock = match ExclusiveFileLock::try_acquire(&lock_path)? {
        Some(l) => l,
        None => {
            eprintln!(
                "pcomputed: another instance already holds {}",
                lock_path.display()
            );
            return Ok(());
        }
    };

    // R2-08 + R3-05: Unconditional protected SDDL DACL + owner check on boot; birth-protected creation!
    let token_path = root.join("pcompute.token");
    let token = if token_path.exists() {
        restrict_file_acl_to_current_user(&token_path)?;
        fs::read_to_string(&token_path)
            .map_err(|e| format!("F-AUTH: read token: {e}"))?
            .trim()
            .to_string()
    } else {
        let tok = random_hex(32)?;
        write_secret_file_atomic(&token_path, &tok)?;
        tok
    };
    if token.len() < 32 {
        return Err("F-AUTH: token shorter than 32 hex chars".into());
    }

    let bin_sha256 = std::env::current_exe()
        .ok()
        .and_then(|p| hex_of_file(&p).ok())
        .unwrap_or_else(|| "unknown".into());

    // INV-01: Persistent unique node_id per physical host
    let node_id_path = root.join("node_id");
    let node_id = if node_id_path.exists() {
        fs::read_to_string(&node_id_path)
            .map_err(|e| format!("F-IO: read node_id: {e}"))?
            .trim()
            .to_string()
    } else {
        let nid = format!("{}-{}-{}", os_name(), arch_name(), random_hex(8)?);
        write_secret_file_atomic(&node_id_path, &nid)?;
        nid
    };

    let shells = probe_shells();
    let tools = probe_tools();
    let daemon_gen = format!("gen-{}-{}", now_unix(), std::process::id());
    let state = Arc::new(DaemonState {
        root: root.clone(),
        node_id,
        daemon_gen: daemon_gen.clone(),
        shells,
        tools,
        bin_sha256,
        boot_nonce,
        token,
        started_at: Instant::now(),
        gate_cfg,
        shutdown: AtomicBool::new(false),
        preauth_conns: AtomicUsize::new(0),
        auth_conns: AtomicUsize::new(0),
        active_handlers: AtomicUsize::new(0),
        inflight_body_bytes: AtomicUsize::new(0),
        snap_active_jobs: AtomicUsize::new(0),
        snap_active_uploads: AtomicUsize::new(0),
        snap_total_jobs: AtomicUsize::new(0),
        snap_dirty_jobs: AtomicUsize::new(0),
        thermal_latched: AtomicBool::new(false),
        quarantined: AtomicBool::new(false),
        table: Mutex::new(JobTable::new()),
        ws_locks: Mutex::new(HashMap::new()),
        notify: (Mutex::new(0), Condvar::new()),
        last_cpu: Mutex::new(cpu_ticks()),
    });

    let (loaded, recovered, swept_tombs) = load_and_recover_jobs(&state);
    let cleaned_parts = sweep_ocpart_files(&root.join("workspaces"), 0);

    let ka_state = state.clone();
    let ka_handle = thread::spawn(move || {
        let mut last_active = false;
        let _ = set_keep_awake(false);
        loop {
            let seq = ka_state.notify_seq();
            if ka_state.shutdown.load(Ordering::SeqCst) {
                break;
            }
            // R5-07 + R6-W03: Read lock-free atomic snapshot first; only lock `table` when dirty flush needed!
            let active = ka_state.snap_active_jobs.load(Ordering::Acquire) > 0;
            let has_dirty = ka_state.snap_dirty_jobs.load(Ordering::Acquire) > 0;
            if has_dirty {
                ka_state.retry_dirty_persists();
            }
            if active != last_active || active {
                if !set_keep_awake(active) {
                    eprintln!("pcomputed: warning: SetThreadExecutionState({active}) returned 0");
                }
                last_active = active;
            }
            ka_state.wait_since(seq, Duration::from_secs(if has_dirty { 5 } else { 30 }));
        }
        let _ = set_keep_awake(false);
    });

    let bind_addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("F-NET: bind {bind_addr} failed: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("F-NET: set_nonblocking: {e}"))?;

    eprintln!(
        "pcomputed v{PROTOCOL_VERSION} listening on {bind_addr} gen={daemon_gen} jobs={loaded} recovered={recovered} swept_tombs={swept_tombs} cleaned_parts={cleaned_parts}"
    );

    loop {
        if state.shutdown.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                if !try_acquire_slot(&state.preauth_conns, MAX_PREAUTH_CONNS) {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                    let rep = json_err(503, "F-BUSY: pre-auth connection pool saturated");
                    let _ = write_http_response(
                        &mut stream,
                        rep.status,
                        &rep.content_type,
                        &rep.body,
                        false,
                    );
                    continue;
                }
                let _ = stream.set_nonblocking(false);
                state.active_handlers.fetch_add(1, Ordering::AcqRel);
                let hguard = HandlerGuard(state.clone());
                let st = state.clone();
                let slot = ConnSlotGuard::new_preauth(state.clone());
                thread::spawn(move || handle_client(stream, st, slot, hguard));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    // R3-10: Stop accepting new sockets, drain in-flight HTTP responses/uploads up to 5s, flush dirty state!
    drop(listener);
    let drain_t0 = Instant::now();
    while state.active_handlers.load(Ordering::Acquire) > 0
        && drain_t0.elapsed() < Duration::from_secs(5)
    {
        thread::sleep(Duration::from_millis(25));
    }
    state.retry_dirty_persists();
    state.bump_notify();
    let _ = ka_handle.join();
    eprintln!("pcomputed shutdown complete");
    Ok(())
}

/// In-process daemon fixtures shared by this module's tests and the client sync regression tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::net::SocketAddr;

    pub(super) fn test_state(tag: &str) -> Arc<DaemonState> {
        let root = std::env::temp_dir().join(format!(
            "pcompute_daemon_test_{tag}_{}_{}",
            std::process::id(),
            now_unix()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("jobs")).unwrap();
        fs::create_dir_all(root.join("workspaces")).unwrap();
        Arc::new(DaemonState {
            root,
            node_id: "test-node-01".into(),
            daemon_gen: "gen-test".into(),
            shells: probe_shells(),
            tools: probe_tools(),
            bin_sha256: "0".repeat(64),
            boot_nonce: None,
            token: "a".repeat(64),
            started_at: Instant::now(),
            gate_cfg: GateConfig {
                min_ram_mb: 1,
                min_disk_mb: 1,
                max_concurrent: 2,
                max_cpu_temp_c: None,
                max_batt_temp_c: None,
                thermal_hysteresis_c: 5.0,
                require_thermal_sensors: false,
            },
            shutdown: AtomicBool::new(false),
            preauth_conns: AtomicUsize::new(0),
            auth_conns: AtomicUsize::new(0),
            active_handlers: AtomicUsize::new(0),
            inflight_body_bytes: AtomicUsize::new(0),
            snap_active_jobs: AtomicUsize::new(0),
            snap_active_uploads: AtomicUsize::new(0),
            snap_total_jobs: AtomicUsize::new(0),
            snap_dirty_jobs: AtomicUsize::new(0),
            thermal_latched: AtomicBool::new(false),
            quarantined: AtomicBool::new(false),
            table: Mutex::new(JobTable::new()),
            ws_locks: Mutex::new(HashMap::new()),
            notify: (Mutex::new(0), Condvar::new()),
            last_cpu: Mutex::new(None),
        })
    }

    /// Real `handle_client` behind an ephemeral loopback listener, one thread per connection,
    /// exactly like `run_daemon`'s accept loop (pre-auth slot, handler guard).
    pub(crate) struct TestDaemon {
        pub(crate) addr: SocketAddr,
        state: Arc<DaemonState>,
        stop: Arc<AtomicBool>,
        accept_thread: Option<thread::JoinHandle<()>>,
    }

    impl TestDaemon {
        pub(crate) fn start(tag: &str) -> TestDaemon {
            let state = test_state(tag);
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind test daemon");
            let addr = listener.local_addr().expect("test daemon addr");
            let stop = Arc::new(AtomicBool::new(false));
            let (st, stop_flag) = (state.clone(), stop.clone());
            let accept_thread = thread::spawn(move || {
                for incoming in listener.incoming() {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else { continue };
                    if !try_acquire_slot(&st.preauth_conns, MAX_PREAUTH_CONNS) {
                        continue;
                    }
                    st.active_handlers.fetch_add(1, Ordering::AcqRel);
                    let hguard = HandlerGuard(st.clone());
                    let slot = ConnSlotGuard::new_preauth(st.clone());
                    let st_conn = st.clone();
                    thread::spawn(move || handle_client(stream, st_conn, slot, hguard));
                }
            });
            TestDaemon {
                addr,
                state,
                stop,
                accept_thread: Some(accept_thread),
            }
        }

        pub(crate) fn token(&self) -> String {
            self.state.token.clone()
        }

        pub(crate) fn ws_root(&self, ws: &str) -> PathBuf {
            self.state.root.join("workspaces").join(ws)
        }

        /// Puts the daemon into (or out of) "awaiting deploy commit": uploads are then refused
        /// with `503 F-DEPLOY-PENDING` before their body is read, and health reports
        /// `deploy_pending: true`.
        pub(crate) fn set_deploy_pending(&self, on: bool) {
            let flag = self.state.root.join(".deploy_pending");
            if on {
                fs::write(&flag, b"test").unwrap();
            } else {
                let _ = fs::remove_file(&flag);
            }
        }

        /// Fakes a saturated in-flight body budget, so every request body is refused with
        /// `503 F-BUSY` (explicit back-pressure) until cleared.
        pub(crate) fn set_body_budget_saturated(&self, saturated: bool) {
            let v = if saturated {
                MAX_INFLIGHT_BODY_BYTES
            } else {
                0
            };
            self.state.inflight_body_bytes.store(v, Ordering::Release);
        }
    }

    impl Drop for TestDaemon {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            // Wake the blocking accept() so the loop observes `stop`.
            let _ = TcpStream::connect(self.addr);
            if let Some(h) = self.accept_thread.take() {
                let _ = h.join();
            }
            let _ = fs::remove_dir_all(&self.state.root);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::test_state;
    use super::*;

    #[test]
    fn a_pinned_job_keeps_its_test_threads_unless_the_caller_sets_them() {
        let get = |pinned, extra: &[(String, String)]| {
            build_child_env(4, pinned, "tok", extra)
                .into_iter()
                .filter(|(k, _)| k == "RUST_TEST_THREADS")
                .map(|(_, v)| v)
                .collect::<Vec<_>>()
        };
        if std::env::var_os("RUST_TEST_THREADS").is_none() {
            assert_eq!(get(Some(7), &[]), ["7"]);
            assert!(get(None, &[]).is_empty());
        }
        assert_eq!(
            get(Some(7), &[("RUST_TEST_THREADS".into(), "1".into())]),
            ["1"]
        );
    }
    use std::sync::Barrier;

    fn make_terminal_rec(id: &str, ws: &str, run_seq: u64, finished_unix: u64) -> JobRecord {
        JobRecord {
            id: id.into(),
            workspace: ws.into(),
            cmd: "echo hi".into(),
            phase: JobPhase::Succeeded,
            daemon_gen: "gen-test".into(),
            run_seq,
            priority: "below-normal".into(),
            threads: 2,
            timeout_secs: 30,
            created_unix: finished_unix.saturating_sub(1),
            started_unix: finished_unix.saturating_sub(1),
            finished_unix,
            heartbeat_unix: finished_unix,
            elapsed_ms: 10,
            exit_code: Some(0),
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            persist_dirty: false,
            error_detail: String::new(),
        }
    }

    #[test]
    fn barrier_prune_tombstone_never_deletes_concurrent_force_rerun() {
        let st = test_state("r2_01_prune");
        let mut old_rec = make_terminal_rec("job1", "ws1", 1, 100);
        st.persist_job_durable(&mut old_rec).unwrap();
        st.table.lock().unwrap().entries.insert(
            "job1".into(),
            JobEntry {
                record: old_rec,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                job_obj: None,
                slot_held: false,
            },
        );

        let b_after_tombstone = Arc::new(Barrier::new(2));
        let b_after_resubmit = Arc::new(Barrier::new(2));

        let st_a = st.clone();
        let b1_a = b_after_tombstone.clone();
        let b2_a = b_after_resubmit.clone();
        let t_prune = thread::spawn(move || {
            let tombs = collect_prune_tombstones(&st_a, 200);
            assert_eq!(tombs.len(), 1);
            b1_a.wait();
            b2_a.wait();
            for t in tombs {
                fs::remove_dir_all(&t).unwrap();
            }
        });

        let st_b = st.clone();
        let b1_b = b_after_tombstone.clone();
        let b2_b = b_after_resubmit.clone();
        let t_resubmit = thread::spawn(move || {
            b1_b.wait();
            let mut new_rec = make_terminal_rec("job1", "ws1", 2, 500);
            new_rec.phase = JobPhase::Staging;
            new_rec.finished_unix = 0;
            st_b.persist_job_durable(&mut new_rec).unwrap();
            st_b.table.lock().unwrap().entries.insert(
                "job1".into(),
                JobEntry {
                    record: new_rec,
                    cancel_flag: Arc::new(AtomicBool::new(false)),
                    job_obj: None,
                    slot_held: true,
                },
            );
            b2_b.wait();
        });

        t_prune.join().unwrap();
        t_resubmit.join().unwrap();

        let state_file = st.job_dir("job1").join("state.json");
        assert!(state_file.exists(), "new job1 state.json was clobbered!");
        let parsed = parse_json(&fs::read_to_string(&state_file).unwrap()).unwrap();
        assert_eq!(parsed.u64_of("run_seq"), Some(2));
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn barrier_upload_and_submit_serialize_via_ws_mutex_order() {
        let st = test_state("r2_02_wslock");
        let b_upload_holds = Arc::new(Barrier::new(2));
        let upload_done = Arc::new(AtomicBool::new(false));

        let st_u = st.clone();
        let b_u = b_upload_holds.clone();
        let ud_u = upload_done.clone();
        let t_upload = thread::spawn(move || {
            let ws_l = st_u.ws_mutex("wsa");
            let _g = ws_l.lock().unwrap();
            assert_eq!(st_u.table.lock().unwrap().active_in_ws("wsa"), 0);
            b_u.wait();
            thread::sleep(Duration::from_millis(80));
            ud_u.store(true, Ordering::SeqCst);
        });

        let st_s = st.clone();
        let b_s = b_upload_holds.clone();
        let ud_s = upload_done.clone();
        let t_submit = thread::spawn(move || {
            b_s.wait();
            let ws_l = st_s.ws_mutex("wsa");
            let _g = ws_l.lock().unwrap();
            assert!(
                ud_s.load(Ordering::SeqCst),
                "submit entered workspace while upload still held ws_mutex!"
            );
            let mut tbl = st_s.table.lock().unwrap();
            let mut rec = make_terminal_rec("sub1", "wsa", 1, 0);
            rec.phase = JobPhase::Staging;
            tbl.entries.insert(
                "sub1".into(),
                JobEntry {
                    record: rec,
                    cancel_flag: Arc::new(AtomicBool::new(false)),
                    job_obj: None,
                    slot_held: true,
                },
            );
        });

        t_upload.join().unwrap();
        t_submit.join().unwrap();
        assert_eq!(st.table.lock().unwrap().active_in_ws("wsa"), 1);
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn shutdown_blocks_subsequent_submit_with_503() {
        let st = test_state("r2_03_shutdown");
        let rep1 = handle_request(&st, "POST", "/v1/admin/shutdown", b"{\"force\":false}");
        assert_eq!(rep1.status, 200);
        let rep2 = handle_request(
            &st,
            "POST",
            "/v1/jobs/submit",
            br#"{"id":"aftershut","workspace":"ws1","cmd":"echo hi"}"#,
        );
        assert_eq!(rep2.status, 503);
        assert!(String::from_utf8_lossy(&rep2.body).contains("F-SHUTTING-DOWN"));
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn non_force_shutdown_rejects_while_upload_active_and_blocks_new_upload() {
        let st = test_state("r3_10_upload_shut");
        {
            let mut tbl = st.table.lock().unwrap();
            tbl.active_uploads = 1;
        }
        let rep_busy = handle_request(&st, "POST", "/v1/admin/shutdown", b"{\"force\":false}");
        assert_eq!(rep_busy.status, 409);
        assert!(String::from_utf8_lossy(&rep_busy.body).contains("active upload"));

        st.table.lock().unwrap().active_uploads = 0;
        let rep_ok = handle_request(&st, "POST", "/v1/admin/shutdown", b"{\"force\":false}");
        assert_eq!(rep_ok.status, 200);

        let rep_up = handle_request(&st, "POST", "/v1/ws/ws1/upload", b"OCPK1");
        assert_eq!(rep_up.status, 503);
        assert!(String::from_utf8_lossy(&rep_up.body).contains("F-SHUTTING-DOWN"));
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn persist_failure_marks_dirty_and_heals_on_retry() {
        let st = test_state("r2_13_dirty");
        let jdir = st.job_dir("dirty1");
        fs::create_dir_all(jdir.join("state.json")).unwrap();
        let mut rec = make_terminal_rec("dirty1", "ws1", 1, 100);
        assert!(st.persist_job_durable(&mut rec).is_err());
        assert!(rec.persist_dirty);

        st.table.lock().unwrap().entries.insert(
            "dirty1".into(),
            JobEntry {
                record: rec,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                job_obj: None,
                slot_held: false,
            },
        );
        assert_eq!(st.table.lock().unwrap().dirty_count(), 1);

        fs::remove_dir(jdir.join("state.json")).unwrap();
        st.retry_dirty_persists();
        assert_eq!(st.table.lock().unwrap().dirty_count(), 0);
        assert!(jdir.join("state.json").is_file());
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn serialized_dirty_retry_never_resurrects_pruned_or_overwrites_newer_seq() {
        let st = test_state("r3_02_dirty_race");
        let mut rec1 = make_terminal_rec("jrace", "ws1", 1, 100);
        rec1.persist_dirty = true;
        st.persist_job_once(&rec1).unwrap();
        st.table.lock().unwrap().entries.insert(
            "jrace".into(),
            JobEntry {
                record: rec1,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                job_obj: None,
                slot_held: false,
            },
        );

        // Part A: Prune then dirty retry -> pruned dir MUST NOT be resurrected
        let tombs = collect_prune_tombstones(&st, 200);
        assert_eq!(tombs.len(), 1);
        for t in tombs {
            fs::remove_dir_all(&t).unwrap();
        }
        st.retry_dirty_persists();
        assert!(
            !st.job_dir("jrace").exists(),
            "dirty retry resurrected a pruned job directory!"
        );

        // Part B (R4-W06): Concurrent force_rerun (run_seq=2) vs dirty retry -> state.json MUST stay run_seq=2!
        let mut d1 = make_terminal_rec("jseq", "ws1", 1, 100);
        d1.persist_dirty = true;
        st.persist_job_once(&d1).unwrap();
        st.table.lock().unwrap().entries.insert(
            "jseq".into(),
            JobEntry {
                record: d1,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                job_obj: None,
                slot_held: false,
            },
        );
        let b = Arc::new(Barrier::new(2));
        let st1 = st.clone();
        let b1 = b.clone();
        let t_retry = thread::spawn(move || {
            b1.wait();
            st1.retry_dirty_persists();
        });
        let st2 = st.clone();
        let b2 = b.clone();
        let t_rerun = thread::spawn(move || {
            b2.wait();
            let mut tbl = st2.table.lock().unwrap();
            let mut r2 = make_terminal_rec("jseq", "ws1", 2, 500);
            r2.phase = JobPhase::Staging;
            r2.finished_unix = 0;
            st2.persist_job_durable(&mut r2).unwrap();
            tbl.entries.insert(
                "jseq".into(),
                JobEntry {
                    record: r2,
                    cancel_flag: Arc::new(AtomicBool::new(false)),
                    job_obj: None,
                    slot_held: true,
                },
            );
        });
        t_retry.join().unwrap();
        t_rerun.join().unwrap();
        let disk = parse_json(&fs::read_to_string(st.job_dir("jseq").join("state.json")).unwrap())
            .unwrap();
        assert_eq!(
            disk.u64_of("run_seq"),
            Some(2),
            "dirty retry clobbered run_seq=2!"
        );
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn tcp_mid_body_upload_blocks_non_force_shutdown_with_409() {
        let st = test_state("r4_02_tcp_mid_body");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let st_srv = st.clone();
        let srv = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            st_srv.active_handlers.fetch_add(1, Ordering::AcqRel);
            let hg = HandlerGuard(st_srv.clone());
            st_srv.preauth_conns.fetch_add(1, Ordering::AcqRel);
            let slot = ConnSlotGuard::new_preauth(st_srv.clone());
            handle_client(stream, st_srv, slot, hg);
        });

        let mut cli = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /v1/ws/ws1/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Length: 100\r\n\r\n0123456789",
            st.token
        );
        cli.write_all(req.as_bytes()).unwrap();
        cli.flush().unwrap();

        // Wait until server enters body reception with active_uploads == 1
        let t0 = Instant::now();
        while st.table.lock().unwrap().active_uploads == 0 && t0.elapsed() < Duration::from_secs(3)
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(st.table.lock().unwrap().active_uploads, 1);

        // Non-force shutdown MUST reject with 409 F-BUSY while upload body is mid-flight!
        let rep = handle_request(&st, "POST", "/v1/admin/shutdown", b"{\"force\":false}");
        assert_eq!(rep.status, 409);

        // Drop client socket -> handler exits -> active_uploads returns to 0 -> shutdown succeeds!
        drop(cli);
        srv.join().unwrap();
        assert_eq!(st.table.lock().unwrap().active_uploads, 0);
        let rep2 = handle_request(&st, "POST", "/v1/admin/shutdown", b"{\"force\":false}");
        assert_eq!(rep2.status, 200);
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn non_force_shutdown_refuses_dirty_jobs_until_flushed() {
        let st = test_state("r5_06_dirty_shut");
        let jdir = st.job_dir("dshut");
        fs::create_dir_all(jdir.join("state.json")).unwrap();
        let mut rec = make_terminal_rec("dshut", "ws1", 1, 100);
        assert!(st.persist_job_durable(&mut rec).is_err());
        assert!(rec.persist_dirty);
        st.table.lock().unwrap().entries.insert(
            "dshut".into(),
            JobEntry {
                record: rec,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                job_obj: None,
                slot_held: false,
            },
        );
        // Disk still blocked -> non-force shutdown MUST refuse with 409 F-BUSY!
        let rep_busy = handle_request(&st, "POST", "/v1/admin/shutdown", b"{\"force\":false}");
        assert_eq!(rep_busy.status, 409);
        assert!(String::from_utf8_lossy(&rep_busy.body).contains("dirty"));

        // Clear disk blocker -> non-force shutdown retries flush, persists state.json, and returns 200!
        fs::remove_dir(jdir.join("state.json")).unwrap();
        let rep_ok = handle_request(&st, "POST", "/v1/admin/shutdown", b"{\"force\":false}");
        assert_eq!(rep_ok.status, 200);
        assert!(jdir.join("state.json").is_file());
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn deploy_pending_marker_blocks_submit_and_upload_until_cleared() {
        let st = test_state("r4_04_pending");
        fs::write(st.root.join(".deploy_pending"), "tx-test").unwrap();
        assert!(st.is_deploy_pending());
        let rep_sub = handle_request(
            &st,
            "POST",
            "/v1/jobs/submit",
            br#"{"id":"p1","workspace":"ws1","cmd":"echo hi"}"#,
        );
        assert_eq!(rep_sub.status, 503);
        assert!(String::from_utf8_lossy(&rep_sub.body).contains("F-DEPLOY-PENDING"));
        assert!(begin_upload_op(&st).is_err());
        let rep_health = handle_request(&st, "GET", "/v1/health", b"");
        assert_eq!(rep_health.status, 200);
        assert!(String::from_utf8_lossy(&rep_health.body).contains("\"deploy_pending\":true"));
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn health_endpoint_never_blocks_while_table_mutex_held() {
        let st = test_state("r6_w03_lockfree_health");
        {
            let mut tbl = st.table.lock().unwrap();
            tbl.active_uploads = 2;
            st.publish_health_snapshot(&tbl);
            // Hold `table` mutex intentionally while another thread calls GET /v1/health!
            let st2 = st.clone();
            let t0 = Instant::now();
            let rep = thread::spawn(move || handle_request(&st2, "GET", "/v1/health", b""))
                .join()
                .unwrap();
            assert_eq!(rep.status, 200);
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "health should be lock-free"
            );
            let body = String::from_utf8_lossy(&rep.body);
            assert!(body.contains("\"active_uploads\":2"), "got {body}");
        }
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn table_guard_publishes_dirty_and_zero_active_on_early_cancel_return() {
        let st = test_state("r7_06_cancel_snap");
        let jdir = st.job_dir("cjob");
        let mut rec = make_terminal_rec("cjob", "ws1", 1, 0);
        rec.phase = JobPhase::Staging;
        {
            let mut tbl = st.lock_table_mut();
            tbl.entries.insert(
                "cjob".into(),
                JobEntry {
                    record: rec,
                    cancel_flag: Arc::new(AtomicBool::new(true)),
                    job_obj: None,
                    slot_held: true,
                },
            );
        }
        assert_eq!(st.snap_active_jobs.load(Ordering::Acquire), 1);
        assert_eq!(st.snap_dirty_jobs.load(Ordering::Acquire), 0);

        // Block state.json persistence with a directory, then simulate early-return staging cancellation!
        fs::create_dir_all(jdir.join("state.json")).unwrap();
        let early: Result<(), ()> = {
            let mut tbl = st.lock_table_mut();
            if let Some(ent) = tbl.entries.get_mut("cjob") {
                ent.slot_held = false;
                let _ =
                    ent.record
                        .transition(JobPhase::Cancelled, now_unix(), "cancelled in staging");
                let _ = st.persist_job_durable(&mut ent.record);
            }
            Err(()) // early return MUST still publish snapshot via TableGuard Drop!
        };
        assert!(early.is_err());
        assert_eq!(st.snap_active_jobs.load(Ordering::Acquire), 0);
        assert_eq!(st.snap_dirty_jobs.load(Ordering::Acquire), 1);

        // Background worker sees dirty_jobs==1, flushes once disk blocker clears, and resets dirty to 0!
        fs::remove_dir(jdir.join("state.json")).unwrap();
        st.retry_dirty_persists();
        assert_eq!(st.snap_dirty_jobs.load(Ordering::Acquire), 0);
        assert!(jdir.join("state.json").is_file());
        let _ = fs::remove_dir_all(&st.root);
    }

    #[test]
    fn strip_windows_verbatim_preserves_unc_and_drive_paths() {
        assert_eq!(
            strip_windows_verbatim(PathBuf::from(r"\\?\C:\_compute")),
            PathBuf::from(r"C:\_compute")
        );
        assert_eq!(
            strip_windows_verbatim(PathBuf::from(r"\\?\UNC\server\share\compute")),
            PathBuf::from(r"\\server\share\compute")
        );
        assert_eq!(
            strip_windows_verbatim(PathBuf::from(r"\\?\Volume{1234}\compute")),
            PathBuf::from(r"\\?\Volume{1234}\compute")
        );
    }
}
