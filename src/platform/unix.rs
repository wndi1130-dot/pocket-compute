//! POSIX / Non-Root Android 13 (Termux ARM64) & Linux platform layer (zero external crates).
//!
//! Matches `platform/windows.rs` 1:1 while implementing every COS P0/P1 invariant:
//! - P0-01: `spawn_in_job_suspended` runs inside the dedicated job-runner thread (which outlives
//!   `wait`), sets `PR_SET_PDEATHSIG(SIGKILL)`, and immediately re-checks `getppid()` inside
//!   async-signal-safe `pre_exec` (zero heap allocation, zero mutexes, zero logging).
//! - P0-03: `KillOnCloseJob::terminate` sweeps `/proc/<pid>/stat` matching `(pid, starttime)` +
//!   PGID/SID/PPID + optional `PC_JOB_TOKEN` across repeated SIGSTOP -> SIGKILL rounds; returns
//!   `false` if any verified descendant refuses to exit (triggering daemon quarantine).
//! - P0-05: Component-by-component `openat(dirfd, seg, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
//!   using exact arch-specific `aarch64` vs `x86_64` `fcntl.h` constants verified on NDK 28.
//! - P0-06: `write -> file.sync_all() -> rename() -> parent_dir.sync_all()`.
//! - P0-08: Real-time `/sys/class/thermal/thermal_zone*` + `/proc/meminfo` + `Cpus_allowed_list`.

use super::cores::{self, JobCores};
use crate::vsm::ThermalReading;
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

pub const CREATE_NO_WINDOW: u32 = 0;
pub const BELOW_NORMAL_PRIORITY_CLASS: u32 = 10; // nice +10
pub const IDLE_PRIORITY_CLASS: u32 = 19; // nice +19
pub const NORMAL_PRIORITY_CLASS: u32 = 0; // nice 0

// Exact Linux/Android constants verified directly against Android NDK 28 sysroot headers
#[cfg(not(target_pointer_width = "64"))]
compile_error!("pocket-compute unix backend requires a 64-bit target (StatVfs ABI)");

const AT_FDCWD: i32 = -100;
const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_NONBLOCK: i32 = 0o4000;
const O_CLOEXEC: i32 = 0o2000000;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_DIRECTORY: i32 = 0o40000;
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW: i32 = 0o100000;

#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_DIRECTORY: i32 = 0o200000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o400000;

const PR_SET_PDEATHSIG: i32 = 1;
const PR_SET_CHILD_SUBREAPER: i32 = 36;
const PRIO_PROCESS: i32 = 0;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const SIGKILL: i32 = 9;
const SIGSTOP: i32 = 19;
const EAGAIN: i32 = 11;

#[repr(C)]
struct StatVfs {
    f_bsize: u64,
    f_frsize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: u64,
    f_flag: u64,
    f_namemax: u64,
    #[cfg(target_pointer_width = "64")]
    __f_reserved: [u32; 6],
}

extern "C" {
    fn openat(dirfd: i32, pathname: *const c_char, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn fsync(fd: i32) -> i32;
    fn fchmod(fd: i32, mode: u32) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
    fn statvfs(path: *const c_char, buf: *mut StatVfs) -> i32;
    fn setsid() -> i32;
    fn getppid() -> i32;
    fn getpid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
    fn setpriority(which: i32, who: u32, prio: i32) -> i32;
    fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u64) -> i32;
    fn _exit(status: i32) -> !;
}

pub fn init_daemon_process() {
    unsafe {
        let _ = prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }
}

pub fn os_name() -> &'static str {
    #[cfg(target_os = "android")]
    {
        "android"
    }
    #[cfg(not(target_os = "android"))]
    {
        "linux"
    }
}

pub fn arch_name() -> &'static str {
    std::env::consts::ARCH
}

pub fn default_shell_path(shell: &str) -> Option<String> {
    let prefix = std::env::var("PREFIX").ok();
    let candidates: Vec<String> = match shell {
        "bash" => {
            let mut v = Vec::new();
            if let Some(ref p) = prefix {
                v.push(format!("{p}/bin/bash"));
            }
            v.push("/data/data/com.termux/files/usr/bin/bash".into());
            v.push("/bin/bash".into());
            v.push("/usr/bin/bash".into());
            v
        }
        "sh" => {
            let mut v = Vec::new();
            if let Some(ref p) = prefix {
                v.push(format!("{p}/bin/sh"));
            }
            v.push("/data/data/com.termux/files/usr/bin/sh".into());
            v.push("/bin/sh".into());
            v.push("/system/bin/sh".into());
            v
        }
        _ => return None,
    };
    candidates.into_iter().find(|p| Path::new(p).is_file())
}

pub fn probe_shells() -> Vec<String> {
    let mut out = Vec::new();
    if default_shell_path("sh").is_some() {
        out.push("sh".into());
    }
    if default_shell_path("bash").is_some() {
        out.push("bash".into());
    }
    out
}

pub fn probe_tools() -> Vec<String> {
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("PREFIX") {
        search_dirs.push(PathBuf::from(p).join("bin"));
    }
    search_dirs.push(PathBuf::from("/data/data/com.termux/files/usr/bin"));
    if let Ok(path_env) = std::env::var("PATH") {
        for seg in path_env.split(':') {
            if !seg.is_empty() {
                search_dirs.push(PathBuf::from(seg));
            }
        }
    }
    let candidates = [
        "python3", "python", "cargo", "rustc", "clang", "gcc", "ffmpeg", "node", "npm", "git",
        "rg", "make", "cmake",
    ];
    let mut found = Vec::new();
    for tool in candidates {
        if search_dirs.iter().any(|d| d.join(tool).is_file()) {
            found.push(tool.to_string());
        }
    }
    found
}

pub fn cpus_allowed_list() -> String {
    let Ok(txt) = fs::read_to_string("/proc/self/status") else {
        return "unknown".into();
    };
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("Cpus_allowed_list:") {
            return rest.trim().to_string();
        }
    }
    "unknown".into()
}

/// The CPUs to pin a job of `threads` threads to. Read again for every job, since Android moves the
/// daemon between cpusets.
pub fn job_cores(threads: u32) -> Option<JobCores> {
    if !cfg!(target_os = "android") {
        return None;
    }
    let capacity: Vec<u32> = (0..)
        .map_while(|n| {
            let p = format!("/sys/devices/system/cpu/cpu{n}/cpu_capacity");
            fs::read_to_string(p).ok()?.trim().parse().ok()
        })
        .collect();
    cores::pick(&cpus_allowed_list(), &capacity, threads)
}

struct ThermalSensor {
    path: PathBuf,
    is_cpu: bool,
    prefer_tenths: bool,
}

fn discover_thermal_sensors() -> &'static [ThermalSensor] {
    static SENSORS: std::sync::OnceLock<Vec<ThermalSensor>> = std::sync::OnceLock::new();
    SENSORS.get_or_init(|| {
        let mut list = Vec::new();
        let ps_batt = PathBuf::from("/sys/class/power_supply/battery/temp");
        if fs::read_to_string(&ps_batt).is_ok() {
            list.push(ThermalSensor {
                path: ps_batt,
                is_cpu: false,
                prefer_tenths: true,
            });
        }
        if let Ok(rd) = fs::read_dir("/sys/class/thermal") {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let ns = name.to_string_lossy();
                if !ns.starts_with("thermal_zone") {
                    continue;
                }
                let zdir = ent.path();
                let Ok(ztype) = fs::read_to_string(zdir.join("type")) else {
                    continue;
                };
                let zt = ztype.trim().to_ascii_lowercase();
                let is_cpu = zt.contains("cpu") || zt.contains("cpuss") || zt.contains("soc");
                let is_batt = zt == "battery" || zt.contains("batt");
                if !is_cpu && !is_batt {
                    continue;
                }
                let tpath = zdir.join("temp");
                if fs::read_to_string(&tpath).is_ok() {
                    list.push(ThermalSensor {
                        path: tpath,
                        is_cpu,
                        prefer_tenths: false,
                    });
                }
            }
        }
        list
    })
}

pub fn read_thermal() -> ThermalReading {
    static CACHE: std::sync::OnceLock<Mutex<Option<(Instant, ThermalReading)>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = cache.lock() {
        if let Some((ts, val)) = *g {
            if ts.elapsed() < Duration::from_millis(500) {
                return val;
            }
        }
    }

    let mut max_cpu: Option<f64> = None;
    let mut batt: Option<f64> = None;
    for s in discover_thermal_sensors() {
        let Ok(raw) = fs::read_to_string(&s.path) else {
            continue;
        };
        if let Some(c) = parse_temp_c(raw.trim(), s.prefer_tenths) {
            if s.is_cpu {
                max_cpu = Some(match max_cpu {
                    Some(prev) => prev.max(c),
                    None => c,
                });
            } else if batt.is_none() {
                batt = Some(c);
            }
        }
    }

    let reading = ThermalReading {
        cpu_temp_c: max_cpu,
        batt_temp_c: batt,
    };
    if let Ok(mut g) = cache.lock() {
        *g = Some((Instant::now(), reading));
    }
    reading
}

fn parse_temp_c(s: &str, prefer_tenths: bool) -> Option<f64> {
    let v: f64 = s.parse().ok()?;
    let c = if v.abs() >= 1000.0 {
        v / 1000.0
    } else if prefer_tenths || v.abs() > 130.0 {
        v / 10.0
    } else {
        v
    };
    if (0.0..=130.0).contains(&c) {
        Some(c)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RamInfo {
    pub total_mb: u64,
    pub free_mb: u64,
}

pub fn ram_info() -> Option<RamInfo> {
    let txt = fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    let mut free_kb: Option<u64> = None;
    for line in txt.lines() {
        let mut parts = line.split_whitespace();
        let Some(k) = parts.next() else { continue };
        let Some(v) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match k {
            "MemTotal:" => total_kb = Some(v),
            "MemAvailable:" => avail_kb = Some(v),
            "MemFree:" => free_kb = Some(v),
            _ => {}
        }
    }
    let total = total_kb? / 1024;
    let avail = avail_kb.or(free_kb)? / 1024;
    Some(RamInfo {
        total_mb: total,
        free_mb: avail,
    })
}

pub fn free_disk_mb(dir: &str) -> Option<(u64, u64)> {
    let c = CString::new(dir).ok()?;
    let mut st: StatVfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let bsz = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    let free = st.f_bavail.saturating_mul(bsz) / (1024 * 1024);
    let total = st.f_blocks.saturating_mul(bsz) / (1024 * 1024);
    Some((free, total))
}

pub fn cpu_ticks() -> Option<(u64, u64)> {
    let txt = fs::read_to_string("/proc/stat").ok()?;
    let first = txt.lines().next()?;
    let mut it = first.split_whitespace();
    if it.next()? != "cpu" {
        return None;
    }
    let vals: Vec<u64> = it.filter_map(|s| s.parse::<u64>().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3].saturating_add(*vals.get(4).unwrap_or(&0));
    let total: u64 = vals.iter().copied().sum();
    Some((idle, total))
}

pub fn set_keep_awake(active: bool) -> bool {
    let bin = if active {
        "termux-wake-lock"
    } else {
        "termux-wake-unlock"
    };
    let mut candidates = Vec::new();
    if let Ok(p) = std::env::var("PREFIX") {
        candidates.push(format!("{p}/bin/{bin}"));
    }
    candidates.push(format!("/data/data/com.termux/files/usr/bin/{bin}"));
    for c in candidates {
        if Path::new(&c).is_file() {
            return Command::new(c)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
        }
    }
    false
}

pub fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

struct OwnedFd(RawFd);
impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                close(self.0);
            }
        }
    }
}

/// P0-05: Strict component-by-component `openat(dirfd, seg, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
/// traversal anchored at trusted `root`. Immune to intermediate-directory symlink race TOCTOU.
pub fn ensure_no_reparse_in_tree(root: &Path, rel: &str) -> Result<(), String> {
    if is_reparse_point(root) {
        return Err(format!("F-PATH: root is a symlink: {}", root.display()));
    }
    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| "F-PATH: invalid NUL in root".to_string())?;
    let root_fd = unsafe {
        openat(
            AT_FDCWD,
            root_c.as_ptr(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(2) {
            // ENOENT: root directory (e.g. brand-new workspace) does not exist yet
            return Ok(());
        }
        return Err(format!(
            "F-PATH: open root failed ({}): {err}",
            root.display()
        ));
    }
    let mut cur = OwnedFd(root_fd);
    let norm = rel.replace('\\', "/");
    let comps: Vec<&OsStr> = Path::new(&norm)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    for (idx, seg) in comps.iter().enumerate() {
        let is_last = idx + 1 == comps.len();
        let seg_c = CString::new(seg.as_bytes())
            .map_err(|_| "F-PATH: invalid NUL in segment".to_string())?;
        let flags = if is_last {
            O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC
        } else {
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        };
        let next_fd = unsafe { openat(cur.0, seg_c.as_ptr(), flags) };
        if next_fd < 0 {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw == 2 {
                // ENOENT: upcoming file/dir does not exist yet
                return Ok(());
            }
            return Err(format!(
                "F-PATH: symlink/traversal blocked at '{}' ({err})",
                seg.to_string_lossy()
            ));
        }
        if is_last {
            // Reject special files (FIFO/socket/device) without blocking (COS F8).
            let leaf = unsafe { File::from_raw_fd(next_fd) };
            let meta = leaf.metadata().map_err(|e| {
                format!("F-PATH: fstat failed at '{}' ({e})", seg.to_string_lossy())
            })?;
            let ft = meta.file_type();
            if ft.is_symlink()
                || ft.is_fifo()
                || ft.is_socket()
                || ft.is_block_device()
                || ft.is_char_device()
            {
                return Err(format!(
                    "F-PATH: special/symlink file blocked at '{}'",
                    seg.to_string_lossy()
                ));
            }
            return Ok(());
        }
        cur = OwnedFd(next_fd);
    }
    Ok(())
}

/// Workspace batch atomic replace (symlink-checked atomic rename without per-file fsync).
/// Call `sync_dirs` once per touched directory at the end of a workspace unpack batch (~10x faster on UFS/F2FS).
pub fn atomic_replace_batch(src_tmp: &Path, dst: &Path) -> Result<(), String> {
    if is_reparse_point(src_tmp) {
        return Err("F-PATH: refused symlink src_tmp".into());
    }
    if dst.exists() && is_reparse_point(dst) {
        return Err("F-PATH: refused symlink destination".into());
    }
    fs::rename(src_tmp, dst).map_err(|e| format!("rename tmp -> dst: {e}"))
}

fn sync_one_dir(dir: &Path) -> Result<(), String> {
    let target = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let dir_c = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| format!("F-IO: invalid NUL in dir path {}", target.display()))?;
    let dfd = unsafe {
        openat(
            AT_FDCWD,
            dir_c.as_ptr(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
        )
    };
    if dfd < 0 {
        return Err(format!(
            "F-IO: open dir {} for fsync failed: {}",
            target.display(),
            io::Error::last_os_error()
        ));
    }
    let _guard = OwnedFd(dfd);
    if unsafe { fsync(dfd) } != 0 {
        return Err(format!(
            "F-IO: fsync dir {} failed: {}",
            target.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Syncs each unique parent directory once after a batch of `atomic_replace_batch` renames.
pub fn sync_dirs(dirs: &[PathBuf]) -> Result<(), String> {
    for dir in dirs {
        sync_one_dir(dir)?;
    }
    Ok(())
}

/// P0-06: Crash-safe durability: fsync(src_tmp) -> rename(src_tmp, dst) -> fsync(parent_dir).
pub fn atomic_replace(src_tmp: &Path, dst: &Path) -> Result<(), String> {
    if is_reparse_point(src_tmp) {
        return Err("F-PATH: refused symlink src_tmp".into());
    }
    if dst.exists() && is_reparse_point(dst) {
        return Err("F-PATH: refused symlink destination".into());
    }
    {
        let f = File::open(src_tmp).map_err(|e| format!("open tmp for fsync: {e}"))?;
        f.sync_all().map_err(|e| format!("fsync tmp: {e}"))?;
    }
    fs::rename(src_tmp, dst).map_err(|e| format!("rename tmp -> dst: {e}"))?;
    if let Some(parent) = dst.parent() {
        sync_one_dir(parent)?;
    }
    Ok(())
}

pub fn restrict_file_acl_to_current_user(path: &Path) -> Result<(), String> {
    if is_reparse_point(path) {
        return Err("F-ACL: refused symlink secret file".into());
    }
    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(path, perms).map_err(|e| format!("chmod 0600 failed: {e}"))
}

pub fn write_secret_file_atomic(dst: &Path, secret: &str) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let nonce = random_hex(8)?;
    let tmp = dst.with_extension(format!("sec.{nonce}.tmp"));
    let tmp_c = CString::new(tmp.as_os_str().as_bytes())
        .map_err(|_| "F-PATH: invalid NUL in tmp path".to_string())?;
    let fd = unsafe {
        openat(
            AT_FDCWD,
            tmp_c.as_ptr(),
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0o600u32,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open secret tmp failed: {}",
            io::Error::last_os_error()
        ));
    }
    let mut f = unsafe { File::from_raw_fd(fd) };
    unsafe {
        let _ = fchmod(f.as_raw_fd(), 0o600);
    }
    if let Err(e) = f.write_all(secret.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("write secret tmp: {e}"));
    }
    drop(f);
    if let Err(e) = atomic_replace(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

pub fn random_hex(n_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; n_bytes];
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(n_bytes * 2);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

pub struct ExclusiveFileLock {
    _file: File,
}

impl ExclusiveFileLock {
    pub fn try_acquire(path: &Path) -> Result<Option<Self>, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("F-LOCK: mkdir {}: {e}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("F-LOCK: open {}: {e}", path.display()))?;
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EAGAIN) {
                return Ok(None);
            }
            return Err(format!("F-LOCK: flock {}: {err}", path.display()));
        }
        Ok(Some(Self { _file: file }))
    }
}

#[derive(Debug, Clone)]
struct ProcInfo {
    pid: i32,
    ppid: i32,
    pgid: i32,
    sid: i32,
    state: char,
    starttime: u64,
}

fn parse_proc_stat_bytes(pid: i32, raw: &[u8]) -> Option<ProcInfo> {
    // Parse raw bytes so non-UTF-8 process `comm` names never drop a live descendant (COS F5).
    let rparen = raw.iter().rposition(|&b| b == b')')?;
    let after = std::str::from_utf8(raw.get(rparen + 2..)?).ok()?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    if fields.len() < 20 {
        return None;
    }
    Some(ProcInfo {
        pid,
        state: fields[0].chars().next().unwrap_or('?'),
        ppid: fields[1].parse().ok()?,
        pgid: fields[2].parse().ok()?,
        sid: fields[3].parse().ok()?,
        starttime: fields[19].parse().ok()?,
    })
}

fn read_proc_stat(pid: i32) -> Option<ProcInfo> {
    let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_bytes(pid, &raw)
}

fn proc_has_token(pid: i32, token_kv: &str) -> bool {
    let Ok(bytes) = fs::read(format!("/proc/{pid}/environ")) else {
        return false;
    };
    let needle = token_kv.as_bytes();
    bytes.split(|&b| b == 0).any(|entry| entry == needle)
}

fn scan_my_procs() -> Result<HashMap<i32, ProcInfo>, String> {
    let mut map = HashMap::new();
    let rd = fs::read_dir("/proc").map_err(|e| format!("F-PROC: read_dir /proc failed: {e}"))?;
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<i32>() else {
            continue;
        };
        if pid <= 1 {
            continue;
        }
        if let Some(info) = read_proc_stat(pid) {
            if info.state != 'Z' {
                map.insert(pid, info);
            }
        }
    }
    Ok(map)
}

fn collect_job_targets(
    procs: &HashMap<i32, ProcInfo>,
    my_pid: i32,
    pgid: i32,
    root_st: u64,
    tok_kv: &str,
) -> (bool, Vec<(i32, u64)>) {
    // Only trust `pgid`/`sid` group membership when either the verified root process
    // `(pid == pgid, starttime == root_st)` is still alive OR a live process in that
    // group/session carries our unique `PC_JOB_TOKEN` (prevents killing reused PGIDs, COS F4).
    let root_alive = procs
        .get(&pgid)
        .is_some_and(|info| info.pid != my_pid && (root_st == 0 || info.starttime == root_st));
    let mut token_pids: HashSet<i32> = HashSet::new();
    let mut group_has_token = false;
    if !tok_kv.is_empty() {
        for info in procs.values() {
            if info.pid != my_pid && info.starttime >= root_st && proc_has_token(info.pid, tok_kv) {
                token_pids.insert(info.pid);
                if info.pgid == pgid || info.sid == pgid {
                    group_has_token = true;
                }
            }
        }
    }
    let pgid_owned = root_alive || group_has_token;

    let mut targets: Vec<(i32, u64)> = Vec::new();
    let mut seen: HashSet<i32> = HashSet::new();
    for info in procs.values() {
        if info.pid == my_pid {
            continue;
        }
        let root_match = info.pid == pgid && (root_st == 0 || info.starttime == root_st);
        let grp_match =
            pgid_owned && (info.pgid == pgid || info.sid == pgid) && info.starttime >= root_st;
        let tok_match = token_pids.contains(&info.pid);
        if (root_match || grp_match || tok_match) && seen.insert(info.pid) {
            targets.push((info.pid, info.starttime));
        }
    }
    let mut idx = 0;
    while idx < targets.len() {
        let parent = targets[idx].0;
        idx += 1;
        for info in procs.values() {
            if info.pid != my_pid
                && info.ppid == parent
                && info.starttime >= root_st
                && seen.insert(info.pid)
            {
                targets.push((info.pid, info.starttime));
            }
        }
    }
    (pgid_owned, targets)
}

pub struct KillOnCloseJob {
    pgid: AtomicI32,
    root_starttime: AtomicU64,
    job_token_kv: Mutex<String>,
    terminated: AtomicBool,
}

impl KillOnCloseJob {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            pgid: AtomicI32::new(0),
            root_starttime: AtomicU64::new(0),
            job_token_kv: Mutex::new(String::new()),
            terminated: AtomicBool::new(false),
        })
    }

    pub fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }

    fn bind_child(&self, cpid: i32, starttime: u64, token_kv: String) {
        if let Ok(mut g) = self.job_token_kv.lock() {
            *g = token_kv;
        }
        self.root_starttime.store(starttime, Ordering::SeqCst);
        self.pgid.store(cpid, Ordering::SeqCst);
    }

    /// Terminates verified `(pid, starttime)` descendants across multiple rounds.
    /// Returns `true` iff `/proc` scan succeeds AND zero non-zombie matched descendants remain (P0-03, INV-09).
    pub fn terminate(&self, _exit_code: u32) -> bool {
        self.terminated.store(true, Ordering::SeqCst);
        let pgid = self.pgid.load(Ordering::SeqCst);
        let my_pid = unsafe { getpid() };
        if pgid <= 1 || pgid == my_pid {
            return true;
        }
        let root_st = self.root_starttime.load(Ordering::SeqCst);
        let tok_kv = self
            .job_token_kv
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        // Up to 10 kill rounds plus a final post-round-9 verification scan (COS F4/F5/F9).
        for round in 0..=10 {
            let Ok(procs) = scan_my_procs() else {
                // Fail-closed: if `/proc` cannot be scanned, never claim cleanup succeeded (COS F5).
                return false;
            };
            let (pgid_owned, targets) = collect_job_targets(&procs, my_pid, pgid, root_st, &tok_kv);

            if targets.is_empty() {
                return true;
            }
            if round == 10 {
                return false;
            }
            if pgid_owned {
                unsafe {
                    let _ = kill(-pgid, SIGSTOP);
                }
            } else {
                for (pid, st) in &targets {
                    if let Some(cur) = read_proc_stat(*pid) {
                        if cur.starttime == *st {
                            unsafe {
                                let _ = kill(*pid, SIGSTOP);
                            }
                        }
                    }
                }
            }
            for (pid, st) in &targets {
                if let Some(cur) = read_proc_stat(*pid) {
                    if cur.starttime == *st {
                        unsafe {
                            let _ = kill(*pid, SIGKILL);
                        }
                    }
                }
            }
            if pgid_owned {
                unsafe {
                    let _ = kill(-pgid, SIGKILL);
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        if !self.terminated.load(Ordering::SeqCst) {
            let _ = self.terminate(1);
        }
    }
}

pub struct JobChild {
    child: Mutex<Child>,
    #[allow(dead_code)]
    pub pid: u32,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
}

impl JobChild {
    pub fn resume(&mut self) -> Result<(), String> {
        Ok(())
    }

    pub fn try_wait(&self) -> Result<Option<i32>, String> {
        let mut guard = self
            .child
            .lock()
            .map_err(|_| "F-EXEC: child lock poisoned")?;
        match guard
            .try_wait()
            .map_err(|e| format!("F-EXEC: try_wait: {e}"))?
        {
            None => Ok(None),
            Some(st) => {
                let code = st
                    .code()
                    .unwrap_or_else(|| st.signal().map(|s| 128 + s).unwrap_or(1));
                Ok(Some(code))
            }
        }
    }

    #[allow(dead_code)]
    pub fn wait_blocking(&self) -> Result<i32, String> {
        let mut guard = self
            .child
            .lock()
            .map_err(|_| "F-EXEC: child lock poisoned")?;
        let st = guard.wait().map_err(|e| format!("F-EXEC: wait: {e}"))?;
        Ok(st
            .code()
            .unwrap_or_else(|| st.signal().map(|s| 128 + s).unwrap_or(1)))
    }
}

pub fn spawn_in_job_suspended(
    job: &KillOnCloseJob,
    exe: &str,
    args: &[String],
    workdir: Option<&Path>,
    envs: Option<&[(String, String)]>,
    extra_flags: u32,
    cores: Option<JobCores>,
) -> Result<JobChild, String> {
    if job.is_terminated() {
        return Err("F-CANCELLED: job already terminated before spawn".into());
    }
    let parent_pid = unsafe { getpid() };
    let nice_val = (extra_flags as i32).clamp(0, 19);

    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(wd) = workdir {
        cmd.current_dir(wd);
    }

    let mut token_kv = String::new();
    if let Some(es) = envs {
        for (k, v) in es {
            cmd.env(k, v);
            if k == "PC_JOB_TOKEN" {
                token_kv = format!("PC_JOB_TOKEN={v}");
            }
        }
    }
    if let Ok(prefix) = std::env::var("PREFIX") {
        let cur_path = std::env::var("PATH").unwrap_or_default();
        let pbin = format!("{prefix}/bin");
        if !cur_path.split(':').any(|s| s == pbin) {
            cmd.env("PATH", format!("{pbin}:{cur_path}"));
        }
    }

    // Async-signal-safe pre_exec ONLY (P0-01 + P1)
    unsafe {
        cmd.pre_exec(move || {
            if setsid() == -1 {
                _exit(127);
            }
            let _ = prctl(PR_SET_PDEATHSIG, SIGKILL as usize, 0, 0, 0);
            if getppid() != parent_pid {
                _exit(127);
            }
            if nice_val > 0 {
                let _ = setpriority(PRIO_PROCESS, 0, nice_val);
            }
            // Best effort: a refused pin leaves the job on every CPU it was allowed before.
            if let Some(c) = &cores {
                let _ = sched_setaffinity(0, size_of_val(&c.mask), c.mask.as_ptr());
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("F-EXEC: spawn {exe}: {e}"))?;
    let pid = child.id();
    let cpid = pid as i32;
    let start = read_proc_stat(cpid).map(|p| p.starttime).unwrap_or(0);
    job.bind_child(cpid, start, token_kv);

    if job.is_terminated() {
        let _ = job.terminate(1);
        let _ = child.wait();
        return Err("F-CANCELLED: job terminated concurrently during spawn".into());
    }

    let stdout = child
        .stdout
        .take()
        .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) });
    let stderr = child
        .stderr
        .take()
        .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) });

    Ok(JobChild {
        child: Mutex::new(child),
        pid,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn temp_unit_normalization() {
        assert_eq!(parse_temp_c("26700", false), Some(26.7));
        assert_eq!(parse_temp_c("345", true), Some(34.5));
        assert_eq!(parse_temp_c("420", false), Some(42.0));
        assert_eq!(parse_temp_c("65", false), Some(65.0));
        assert_eq!(parse_temp_c("-40000", false), None);
        assert_eq!(parse_temp_c("999999", false), None);
    }

    #[test]
    fn openat_tree_blocks_intermediate_and_leaf_symlinks() {
        let base = std::env::temp_dir().join(format!("pcompute_sym_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("ws");
        let outside = base.join("outside");
        fs::create_dir_all(root.join("safe")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "nope").unwrap();
        symlink(&outside, root.join("escape_dir")).unwrap();
        symlink(outside.join("secret.txt"), root.join("safe/escape_leaf")).unwrap();

        assert!(ensure_no_reparse_in_tree(&root, "safe/new_file.txt").is_ok());
        assert!(ensure_no_reparse_in_tree(&base.join("not_created_yet"), "a/b.txt").is_ok());
        let dangling_root = base.join("dangling_ws");
        symlink(base.join("ghost_target"), &dangling_root).unwrap();
        assert!(ensure_no_reparse_in_tree(&dangling_root, "a.txt").is_err());
        assert!(ensure_no_reparse_in_tree(&root, "escape_dir/secret.txt").is_err());
        assert!(ensure_no_reparse_in_tree(&root, "safe/escape_leaf").is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn secret_file_is_0600_and_atomic_replace_persists() {
        let base = std::env::temp_dir().join(format!("pcompute_sec_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let tok = base.join("pcompute.token");
        write_secret_file_atomic(&tok, "0123456789abcdef0123456789abcdef").unwrap();
        let mode = fs::metadata(&tok).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            fs::read_to_string(&tok).unwrap(),
            "0123456789abcdef0123456789abcdef"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn posix_job_terminates_subshell_and_grandchild_cleanly() {
        let sh = default_shell_path("sh").expect("sh available");
        let job = KillOnCloseJob::new().unwrap();
        let tok = format!("test_{}", std::process::id());
        let envs = vec![("PC_JOB_TOKEN".into(), tok)];
        let child = spawn_in_job_suspended(
            &job,
            &sh,
            &["-c".into(), "(sleep 60 & sleep 60 & wait)".into()],
            None,
            Some(&envs),
            BELOW_NORMAL_PRIORITY_CLASS,
            None,
        )
        .unwrap();
        thread::sleep(Duration::from_millis(250));
        let clean = job.terminate(137);
        let _ = child.wait_blocking();
        assert!(
            clean,
            "all descendants including subshell grandchildren must terminate"
        );
    }

    #[test]
    fn a_job_and_its_children_run_on_the_given_cpus_only() {
        let allowed = cpus_allowed_list();
        // All but the first CPU: phones switch cores off at any moment, and the kernel drops a pin
        // that has no running CPU left.
        let rest = cores::parse_cpu_list(&allowed).unwrap().split_off(1);
        if rest.is_empty() {
            return;
        }
        let mut mask = [0u64; 16];
        for cpu in &rest {
            mask[cpu / 64] |= 1 << (cpu % 64);
        }
        let seen = |cores| {
            let job = KillOnCloseJob::new().unwrap();
            let mut child = spawn_in_job_suspended(
                &job,
                &default_shell_path("sh").expect("sh available"),
                &[
                    "-c".into(),
                    "grep Cpus_allowed_list /proc/self/status; exit 0".into(),
                ],
                None,
                None,
                NORMAL_PRIORITY_CLASS,
                cores,
            )
            .unwrap();
            let mut out = String::new();
            let mut pipe = child.stdout.take().unwrap();
            pipe.read_to_string(&mut out).unwrap();
            child.wait_blocking().unwrap();
            out.split_whitespace().last().unwrap().to_string()
        };
        let pin = |mask| Some(JobCores { mask, unpinned: 1 });
        assert_eq!(cores::parse_cpu_list(&seen(pin(mask))), Some(rest));
        assert_eq!(seen(None), allowed);
        assert_eq!(
            seen(pin([0; 16])),
            allowed,
            "a refused pin must not stop the job"
        );
        assert_eq!(
            cpus_allowed_list(),
            allowed,
            "the daemon itself stays unpinned"
        );
    }

    #[test]
    fn openat_tree_rejects_fifo_without_blocking() {
        extern "C" {
            fn mkfifo(path: *const c_char, mode: u32) -> i32;
        }
        let base = std::env::temp_dir().join(format!("pcompute_fifo_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let fifo = base.join("hang.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let t0 = Instant::now();
        let res = ensure_no_reparse_in_tree(&base, "hang.fifo");
        assert!(res.is_err(), "FIFO leaf must be rejected");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "FIFO check must not block"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reused_pgid_without_root_or_token_is_not_targeted() {
        let mut procs = HashMap::new();
        // Simulated unrelated process that reused PGID 5000 with a newer starttime
        procs.insert(
            5000,
            ProcInfo {
                pid: 5000,
                state: 'S',
                ppid: 1,
                pgid: 5000,
                sid: 5000,
                starttime: 99999,
            },
        );
        procs.insert(
            5001,
            ProcInfo {
                pid: 5001,
                state: 'S',
                ppid: 5000,
                pgid: 5000,
                sid: 5000,
                starttime: 100000,
            },
        );
        let (owned, targets) =
            collect_job_targets(&procs, 100, 5000, 12345, "PC_JOB_TOKEN=nonexistent_tok");
        assert!(!owned);
        assert!(targets.is_empty());

        // Non-UTF-8 comm bytes must still parse cleanly
        let raw = b"42 (bad\xffname) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77777 0 0\n";
        let info = parse_proc_stat_bytes(42, raw).expect("parse non-utf8 comm");
        assert_eq!(info.starttime, 77777);
        assert_eq!(info.pgid, 42);
    }
}
