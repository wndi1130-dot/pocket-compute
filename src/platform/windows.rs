#![allow(dead_code)]
//! Audited Win32 FFI helpers (kernel32 + advapi32 + bcrypt):
//! - Kernel-atomic suspended process spawn inside Job Object
//!   (CREATE_SUSPENDED + STARTUPINFOEXW + PROC_THREAD_ATTRIBUTE_JOB_LIST + HANDLE_LIST + ResumeThread)
//! - Handle-isolated detached spawn (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST=[NUL]`)
//! - Instant RAM/disk/CPU metrics, SetThreadExecutionState keep-awake with return check
//! - ExclusiveFileLock, MoveFileExW atomic replace, reparse-point guard
//! - Exact 64-bit FILETIME PID verification, BCryptGenRandom CSPRNG
//! - Birth-protected secret creation (`CreateFileW` with SDDL `SECURITY_ATTRIBUTES`) +
//!   atomic Win32 `SetNamedSecurityInfoW` DACL replacement + `GetNamedSecurityInfoW` owner check

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const DETACHED_PROCESS: u32 = 0x0000_0008;
pub const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
pub const CREATE_SUSPENDED: u32 = 0x0000_0004;
pub const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
pub const IDLE_PRIORITY_CLASS: u32 = 0x0000_0040;
pub const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;

const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_JOB_LIST: usize = 0x0002_000D;

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
const JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION: i32 = 7;
const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_POWER_THROTTLING: i32 = 4;

const ES_CONTINUOUS: u32 = 0x8000_0000;
const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;

const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const CREATE_NEW: u32 = 1;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_TERMINATE: u32 = 0x0001;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const STILL_ACTIVE: u32 = 259;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
const SE_FILE_OBJECT: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const SDDL_REVISION_1: u32 = 1;

#[repr(C)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page: u64,
    avail_page: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_ext_virtual: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FileTime {
    low: u32,
    high: u32,
}

impl FileTime {
    fn as_u64(self) -> u64 {
        ((self.high as u64) << 32) | (self.low as u64)
    }
}

#[repr(C)]
#[derive(Default)]
struct BasicLimit {
    per_process_user_time: i64,
    per_job_user_time: i64,
    limit_flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct ExtendedLimit {
    basic: BasicLimit,
    io: [u64; 6],
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[repr(C)]
#[derive(Default)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    std_input: Handle,
    std_output: Handle,
    std_error: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    attribute_list: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
    fn GetDiskFreeSpaceExW(
        dir: *const u16,
        free_to_caller: *mut u64,
        total: *mut u64,
        total_free: *mut u64,
    ) -> i32;
    fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    fn SetThreadExecutionState(flags: u32) -> u32;
    fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(job: Handle, class: i32, info: *const c_void, len: u32) -> i32;
    fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
    fn CreateIoCompletionPort(file: Handle, port: Handle, key: usize, threads: u32) -> Handle;
    fn GetQueuedCompletionStatus(
        port: Handle,
        message: *mut u32,
        key: *mut usize,
        overlapped: *mut usize,
        millis: u32,
    ) -> i32;
    fn SetProcessInformation(process: Handle, class: i32, info: *const c_void, len: u32) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetLastError() -> u32;
    fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sec: *mut SecurityAttributes,
        disp: u32,
        flags: u32,
        tmpl: Handle,
    ) -> Handle;
    fn LockFileEx(
        file: Handle,
        flags: u32,
        reserved: u32,
        low: u32,
        high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn GetCurrentProcess() -> Handle;
    fn GetProcessTimes(
        process: Handle,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
    fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
    fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
    fn ResumeThread(thread: Handle) -> u32;
    fn CreatePipe(
        read_pipe: *mut Handle,
        write_pipe: *mut Handle,
        sec: *mut SecurityAttributes,
        size: u32,
    ) -> i32;
    fn SetHandleInformation(obj: Handle, mask: u32, flags: u32) -> i32;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        attr_count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *mut c_void,
        size: usize,
        prev_value: *mut c_void,
        return_size: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        app_name: *const u16,
        cmd_line: *mut u16,
        proc_attrs: *mut c_void,
        thread_attrs: *mut c_void,
        inherit_handles: i32,
        creation_flags: u32,
        environment: *mut c_void,
        current_dir: *const u16,
        startup_info: *mut StartupInfoW,
        proc_info: *mut ProcessInformation,
    ) -> i32;
    fn LocalFree(hmem: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        string_sd_revision: u32,
        sd: *mut *mut c_void,
        sd_size: *mut u32,
    ) -> i32;
    fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    fn GetSecurityDescriptorDacl(
        sd: *mut c_void,
        dacl_present: *mut i32,
        dacl: *mut *mut c_void,
        dacl_defaulted: *mut i32,
    ) -> i32;
    fn GetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        sd: *mut *mut c_void,
    ) -> u32;
    fn SetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(alg: *mut c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_env_block(envs: &[(String, String)]) -> Vec<u16> {
    let mut pairs: Vec<(String, String)> = envs.to_vec();
    pairs.sort_by_key(|a| a.0.to_ascii_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in pairs {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        block.extend(k.encode_utf16());
        block.push('=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

pub struct RamInfo {
    pub total_mb: u64,
    pub free_mb: u64,
    pub load_pct: u32,
}

pub fn ram_info() -> Option<RamInfo> {
    let mut m = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page: 0,
        avail_page: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_ext_virtual: 0,
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut m) };
    if ok == 0 {
        None
    } else {
        Some(RamInfo {
            total_mb: m.total_phys / (1024 * 1024),
            free_mb: m.avail_phys / (1024 * 1024),
            load_pct: m.memory_load,
        })
    }
}

pub fn free_disk_mb(dir: &str) -> Option<(u64, u64)> {
    let wide = to_wide(dir);
    let mut free = 0u64;
    let mut total = 0u64;
    let ok =
        unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) };
    if ok == 0 {
        None
    } else {
        Some((free / (1024 * 1024), total / (1024 * 1024)))
    }
}

pub fn cpu_ticks() -> Option<(u64, u64)> {
    let mut idle = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok == 0 {
        None
    } else {
        Some((idle.as_u64(), kernel.as_u64().saturating_add(user.as_u64())))
    }
}

pub fn set_keep_awake(active: bool) -> bool {
    let flags = if active {
        ES_CONTINUOUS | ES_SYSTEM_REQUIRED
    } else {
        ES_CONTINUOUS
    };
    unsafe { SetThreadExecutionState(flags) != 0 }
}

pub fn is_reparse_point(path: &Path) -> bool {
    let wide = to_wide(&path.to_string_lossy());
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

pub fn ensure_no_reparse_in_tree(root: &Path, rel: &str) -> Result<(), String> {
    if root.exists() && is_reparse_point(root) {
        return Err(format!(
            "F-SCOPE: root is a reparse point: {}",
            root.display()
        ));
    }
    let mut cur = root.to_path_buf();
    for seg in rel.replace('\\', "/").split('/') {
        if seg.is_empty() {
            continue;
        }
        cur.push(seg);
        if cur.exists() && is_reparse_point(&cur) {
            return Err(format!(
                "F-SCOPE: reparse point blocked at {}",
                cur.display()
            ));
        }
    }
    Ok(())
}

#[repr(C)]
struct PowerThrottling {
    version: u32,
    control: u32,
    state: u32,
}

#[repr(C)]
struct CompletionPortInfo {
    key: usize,
    port: Handle,
}

/// Windows parks windowless processes in EcoQoS, which ran every job 4-5x slower on the efficiency
/// cores. The opt-out is per process and is NOT inherited, whatever the priority class.
fn run_at_full_speed(process: Handle) -> bool {
    let state = PowerThrottling {
        version: 1,
        control: 1,
        state: 0,
    };
    unsafe {
        SetProcessInformation(
            process,
            PROCESS_POWER_THROTTLING,
            &state as *const PowerThrottling as *const c_void,
            std::mem::size_of::<PowerThrottling>() as u32,
        ) != 0
    }
}

pub fn unthrottle_current_process() -> bool {
    run_at_full_speed(unsafe { GetCurrentProcess() })
}

/// One completion port and one watcher thread for the whole process, shared by every job: nothing
/// per job to stop, close or leak.
fn full_speed_port() -> Option<Handle> {
    static PORT: OnceLock<Option<usize>> = OnceLock::new();
    let addr = *PORT.get_or_init(|| {
        let port =
            unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1) };
        if port.is_null() {
            return None;
        }
        let addr = port as usize;
        let started = thread::Builder::new()
            .name("job-full-speed".into())
            .spawn(move || watch_port(addr as Handle));
        if started.is_err() {
            unsafe {
                let _ = CloseHandle(port);
            }
            return None;
        }
        Some(addr)
    });
    addr.map(|a| a as Handle)
}

/// Best effort: on failure the job still works, at the old speed.
fn run_job_at_full_speed(job: Handle) -> bool {
    let Some(port) = full_speed_port() else {
        return false;
    };
    let info = CompletionPortInfo { key: 0, port };
    unsafe {
        SetInformationJobObject(
            job,
            JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION,
            &info as *const CompletionPortInfo as *const c_void,
            std::mem::size_of::<CompletionPortInfo>() as u32,
        ) != 0
    }
}

fn watch_port(port: Handle) {
    loop {
        let (mut message, mut key, mut pid) = (0u32, 0usize, 0usize);
        let ok =
            unsafe { GetQueuedCompletionStatus(port, &mut message, &mut key, &mut pid, u32::MAX) };
        if ok == 0 {
            break;
        }
        if message == JOB_OBJECT_MSG_NEW_PROCESS {
            let process = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid as u32) };
            if !process.is_null() {
                run_at_full_speed(process);
                unsafe {
                    let _ = CloseHandle(process);
                }
            }
        }
    }
}

/// Per-job Windows Job Object with KILL_ON_JOB_CLOSE.
pub struct KillOnCloseJob(Handle);
unsafe impl Send for KillOnCloseJob {}
unsafe impl Sync for KillOnCloseJob {}

impl KillOnCloseJob {
    pub fn new() -> Result<Self, String> {
        let h = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if h.is_null() {
            return Err(format!("F-WIN32: CreateJobObjectW failed ({})", unsafe {
                GetLastError()
            }));
        }
        let job = Self(h);
        let mut info = ExtendedLimit::default();
        info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                &info as *const ExtendedLimit as *const c_void,
                std::mem::size_of::<ExtendedLimit>() as u32,
            )
        };
        if ok == 0 {
            return Err(format!(
                "F-WIN32: SetInformationJobObject failed ({})",
                unsafe { GetLastError() }
            ));
        }
        run_job_at_full_speed(job.0);
        Ok(job)
    }

    pub fn raw(&self) -> Handle {
        self.0
    }

    pub fn terminate(&self, exit_code: u32) -> bool {
        unsafe { TerminateJobObject(self.0, exit_code) != 0 }
    }
}

impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Child process created atomically inside a KillOnCloseJob.
/// When created suspended (`spawn_in_job_suspended`), ZERO user-mode instructions run until `resume()`.
pub struct JobChild {
    process: Handle,
    thread_handle: Handle,
    #[allow(dead_code)]
    pub pid: u32,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
}
unsafe impl Send for JobChild {}

impl JobChild {
    /// Resumes the suspended primary thread and closes the thread handle (R3-W02).
    pub fn resume(&mut self) -> Result<(), String> {
        if self.thread_handle.is_null() {
            return Ok(());
        }
        let h = self.thread_handle;
        self.thread_handle = std::ptr::null_mut();
        let prev = unsafe { ResumeThread(h) };
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = CloseHandle(h);
        }
        if prev == u32::MAX {
            return Err(format!("F-WIN32: ResumeThread failed ({err})"));
        }
        if prev != 1 {
            return Err(format!(
                "F-WIN32: ResumeThread unexpected previous suspend count {prev} (expected 1)"
            ));
        }
        Ok(())
    }

    pub fn try_wait(&self) -> Result<Option<i32>, String> {
        let w = unsafe { WaitForSingleObject(self.process, 0) };
        if w == WAIT_TIMEOUT {
            return Ok(None);
        }
        if w != WAIT_OBJECT_0 {
            return Err(format!(
                "F-WIN32: WaitForSingleObject failed (ret={w}, err={})",
                unsafe { GetLastError() }
            ));
        }
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
            return Err(format!("F-WIN32: GetExitCodeProcess failed ({})", unsafe {
                GetLastError()
            }));
        }
        Ok(Some(code as i32))
    }

    pub fn wait_blocking(&self) -> Result<i32, String> {
        let w = unsafe { WaitForSingleObject(self.process, u32::MAX) };
        if w != WAIT_OBJECT_0 {
            return Err(format!(
                "F-WIN32: WaitForSingleObject blocking failed (ret={w}, err={})",
                unsafe { GetLastError() }
            ));
        }
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
            return Err(format!("F-WIN32: GetExitCodeProcess failed ({})", unsafe {
                GetLastError()
            }));
        }
        Ok(code as i32)
    }
}

impl Drop for JobChild {
    fn drop(&mut self) {
        if !self.thread_handle.is_null() {
            unsafe {
                let _ = CloseHandle(self.thread_handle);
            }
            self.thread_handle = std::ptr::null_mut();
        }
        if !self.process.is_null() {
            unsafe {
                let _ = CloseHandle(self.process);
            }
            self.process = std::ptr::null_mut();
        }
    }
}

struct OwnedHandle(Handle);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn spawn_in_job_inner(
    job: &KillOnCloseJob,
    exe: &str,
    args: &[String],
    workdir: Option<&Path>,
    envs: Option<&[(String, String)]>,
    extra_flags: u32,
    suspended: bool,
) -> Result<JobChild, String> {
    let mut sa = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: std::ptr::null_mut(),
        inherit_handle: 1,
    };

    let w_nul = to_wide("NUL");
    let nul_h = unsafe {
        CreateFileW(
            w_nul.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &mut sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if nul_h.is_null() || nul_h == INVALID_HANDLE_VALUE {
        return Err(format!("F-SPAWN: open NUL failed ({})", unsafe {
            GetLastError()
        }));
    }
    let nul_guard = OwnedHandle(nul_h);

    let (mut out_r, mut out_w) = (std::ptr::null_mut(), std::ptr::null_mut());
    if unsafe { CreatePipe(&mut out_r, &mut out_w, &mut sa, 0) } == 0 {
        return Err(format!("F-SPAWN: CreatePipe stdout ({})", unsafe {
            GetLastError()
        }));
    }
    let out_r_guard = OwnedHandle(out_r);
    let out_w_guard = OwnedHandle(out_w);
    if unsafe { SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(format!(
            "F-SPAWN: SetHandleInformation stdout ({})",
            unsafe { GetLastError() }
        ));
    }

    let (mut err_r, mut err_w) = (std::ptr::null_mut(), std::ptr::null_mut());
    if unsafe { CreatePipe(&mut err_r, &mut err_w, &mut sa, 0) } == 0 {
        return Err(format!("F-SPAWN: CreatePipe stderr ({})", unsafe {
            GetLastError()
        }));
    }
    let err_r_guard = OwnedHandle(err_r);
    let err_w_guard = OwnedHandle(err_w);
    if unsafe { SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(format!(
            "F-SPAWN: SetHandleInformation stderr ({})",
            unsafe { GetLastError() }
        ));
    }

    let mut attr_size: usize = 0;
    unsafe {
        let _ = InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &mut attr_size);
    }
    if attr_size == 0 {
        return Err(format!(
            "F-SPAWN: InitializeProcThreadAttributeList size ({})",
            unsafe { GetLastError() }
        ));
    }
    let mut attr_buf = vec![0u64; attr_size.div_ceil(8)];
    let attr_ptr = attr_buf.as_mut_ptr() as *mut c_void;
    if unsafe { InitializeProcThreadAttributeList(attr_ptr, 2, 0, &mut attr_size) } == 0 {
        return Err(format!(
            "F-SPAWN: InitializeProcThreadAttributeList ({})",
            unsafe { GetLastError() }
        ));
    }

    struct AttrGuard(*mut c_void);
    impl Drop for AttrGuard {
        fn drop(&mut self) {
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
    let _attr_guard = AttrGuard(attr_ptr);

    let mut job_list: [Handle; 1] = [job.raw()];
    if unsafe {
        UpdateProcThreadAttribute(
            attr_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST,
            job_list.as_mut_ptr() as *mut c_void,
            std::mem::size_of_val(&job_list),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "F-SPAWN: UpdateProcThreadAttribute JOB_LIST ({})",
            unsafe { GetLastError() }
        ));
    }

    let mut handle_list: [Handle; 3] = [nul_h, out_w, err_w];
    if unsafe {
        UpdateProcThreadAttribute(
            attr_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handle_list.as_mut_ptr() as *mut c_void,
            std::mem::size_of_val(&handle_list),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "F-SPAWN: UpdateProcThreadAttribute HANDLE_LIST ({})",
            unsafe { GetLastError() }
        ));
    }

    let mut cmd_str = quote_win_arg(exe);
    for a in args {
        cmd_str.push(' ');
        cmd_str.push_str(&quote_win_arg(a));
    }
    let w_app = to_wide(exe);
    let mut w_cmd = to_wide(&cmd_str);
    let w_dir = workdir.map(|d| to_wide(&d.to_string_lossy()));
    let mut env_block = envs.map(build_env_block);

    let mut si = StartupInfoExW {
        startup_info: StartupInfoW {
            cb: std::mem::size_of::<StartupInfoExW>() as u32,
            reserved: std::ptr::null_mut(),
            desktop: std::ptr::null_mut(),
            title: std::ptr::null_mut(),
            x: 0,
            y: 0,
            x_size: 0,
            y_size: 0,
            x_count_chars: 0,
            y_count_chars: 0,
            fill_attribute: 0,
            flags: STARTF_USESTDHANDLES,
            show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: std::ptr::null_mut(),
            std_input: nul_h,
            std_output: out_w,
            std_error: err_w,
        },
        attribute_list: attr_ptr,
    };

    let mut pi = ProcessInformation {
        process: std::ptr::null_mut(),
        thread: std::ptr::null_mut(),
        process_id: 0,
        thread_id: 0,
    };

    let mut flags = EXTENDED_STARTUPINFO_PRESENT | extra_flags;
    if suspended {
        flags |= CREATE_SUSPENDED;
    }
    let env_ptr = match env_block.as_mut() {
        Some(b) => {
            flags |= CREATE_UNICODE_ENVIRONMENT;
            b.as_mut_ptr() as *mut c_void
        }
        None => std::ptr::null_mut(),
    };
    let dir_ptr = w_dir
        .as_ref()
        .map(|d| d.as_ptr())
        .unwrap_or(std::ptr::null());

    let ok = unsafe {
        CreateProcessW(
            w_app.as_ptr(),
            w_cmd.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            1,
            flags,
            env_ptr,
            dir_ptr,
            &mut si.startup_info as *mut StartupInfoW,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!(
            "F-SPAWN: CreateProcessW {exe} failed ({})",
            unsafe { GetLastError() }
        ));
    }

    let thread_handle = if suspended {
        pi.thread
    } else {
        if !pi.thread.is_null() {
            unsafe {
                let _ = CloseHandle(pi.thread);
            }
        }
        std::ptr::null_mut()
    };
    drop(nul_guard);
    drop(out_w_guard);
    drop(err_w_guard);

    let out_file = unsafe { File::from_raw_handle(out_r_guard.0 as _) };
    std::mem::forget(out_r_guard);
    let err_file = unsafe { File::from_raw_handle(err_r_guard.0 as _) };
    std::mem::forget(err_r_guard);

    Ok(JobChild {
        process: pi.process,
        thread_handle,
        pid: pi.process_id,
        stdout: Some(out_file),
        stderr: Some(err_file),
    })
}

/// Spawns a detached background process (e.g., persistent SSH tunnel) with STRICT handle isolation:
/// ONLY a fresh `NUL` handle is placed in `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, so caller stdout/stderr
/// pipes (Python subprocess, CI, AI agent runners) are NEVER inherited and never hang waiting for EOF.
/// Returns `(pid, exact_creation_time)` read from the live process handle before closing it (zero PID reuse race).
pub fn spawn_detached_isolated(
    exe: &str,
    args: &[&str],
    extra_flags: u32,
) -> Result<(u32, u64), String> {
    let mut sa = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: std::ptr::null_mut(),
        inherit_handle: 1,
    };
    let w_nul = to_wide("NUL");
    let nul_h = unsafe {
        CreateFileW(
            w_nul.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &mut sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if nul_h.is_null() || nul_h == INVALID_HANDLE_VALUE {
        return Err(format!("F-SPAWN: open NUL failed ({})", unsafe {
            GetLastError()
        }));
    }
    let _nul_guard = OwnedHandle(nul_h);

    let mut attr_size: usize = 0;
    unsafe {
        let _ = InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    if attr_size == 0 {
        return Err(format!(
            "F-SPAWN: InitializeProcThreadAttributeList size ({})",
            unsafe { GetLastError() }
        ));
    }
    let mut attr_buf = vec![0u64; attr_size.div_ceil(8)];
    let attr_ptr = attr_buf.as_mut_ptr() as *mut c_void;
    if unsafe { InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut attr_size) } == 0 {
        return Err(format!(
            "F-SPAWN: InitializeProcThreadAttributeList ({})",
            unsafe { GetLastError() }
        ));
    }

    struct AttrGuard(*mut c_void);
    impl Drop for AttrGuard {
        fn drop(&mut self) {
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
    let _attr_guard = AttrGuard(attr_ptr);

    let mut handle_list: [Handle; 1] = [nul_h];
    if unsafe {
        UpdateProcThreadAttribute(
            attr_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handle_list.as_mut_ptr() as *mut c_void,
            std::mem::size_of_val(&handle_list),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "F-SPAWN: UpdateProcThreadAttribute HANDLE_LIST ({})",
            unsafe { GetLastError() }
        ));
    }

    let mut cmd_str = quote_win_arg(exe);
    for a in args {
        cmd_str.push(' ');
        cmd_str.push_str(&quote_win_arg(a));
    }
    let w_app = to_wide(exe);
    let mut w_cmd = to_wide(&cmd_str);

    let mut si = StartupInfoExW {
        startup_info: StartupInfoW {
            cb: std::mem::size_of::<StartupInfoExW>() as u32,
            reserved: std::ptr::null_mut(),
            desktop: std::ptr::null_mut(),
            title: std::ptr::null_mut(),
            x: 0,
            y: 0,
            x_size: 0,
            y_size: 0,
            x_count_chars: 0,
            y_count_chars: 0,
            fill_attribute: 0,
            flags: STARTF_USESTDHANDLES,
            show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: std::ptr::null_mut(),
            std_input: nul_h,
            std_output: nul_h,
            std_error: nul_h,
        },
        attribute_list: attr_ptr,
    };

    let mut pi = ProcessInformation {
        process: std::ptr::null_mut(),
        thread: std::ptr::null_mut(),
        process_id: 0,
        thread_id: 0,
    };

    let ok = unsafe {
        CreateProcessW(
            w_app.as_ptr(),
            w_cmd.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | extra_flags,
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut si.startup_info as *mut StartupInfoW,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!(
            "F-SPAWN: CreateProcessW detached {exe} failed ({})",
            unsafe { GetLastError() }
        ));
    }
    if !pi.thread.is_null() {
        unsafe {
            let _ = CloseHandle(pi.thread);
        }
    }
    let mut creation = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    let got_ct = unsafe {
        GetProcessTimes(pi.process, &mut creation, &mut exit, &mut kernel, &mut user) != 0
    };
    if !got_ct {
        let gt_err = unsafe { GetLastError() };
        let mut term_ok = unsafe { TerminateProcess(pi.process, 1) != 0 };
        let mut wait_rc = unsafe { WaitForSingleObject(pi.process, 2000) };
        if !term_ok || wait_rc != WAIT_OBJECT_0 {
            // One retry to avoid leaving a live detached child behind on transient failure (R4-W02)
            term_ok = unsafe { TerminateProcess(pi.process, 1) != 0 };
            wait_rc = unsafe { WaitForSingleObject(pi.process, 2000) };
        }
        unsafe {
            let _ = CloseHandle(pi.process);
        }
        return Err(format!(
            "F-SPAWN: GetProcessTimes on detached child pid={} failed (err={gt_err}, terminated={term_ok}, exited={})",
            pi.process_id,
            wait_rc == WAIT_OBJECT_0
        ));
    }
    unsafe {
        let _ = CloseHandle(pi.process);
    }
    Ok((pi.process_id, creation.as_u64()))
}

pub fn spawn_in_job(
    job: &KillOnCloseJob,
    exe: &str,
    args: &[String],
    workdir: Option<&Path>,
    envs: Option<&[(String, String)]>,
    extra_flags: u32,
) -> Result<JobChild, String> {
    spawn_in_job_inner(job, exe, args, workdir, envs, extra_flags, false)
}

/// Spawns atomically inside `job` AND suspended (R2-12: zero user-mode instructions run until `resume()`).
pub fn spawn_in_job_suspended(
    job: &KillOnCloseJob,
    exe: &str,
    args: &[String],
    workdir: Option<&Path>,
    envs: Option<&[(String, String)]>,
    extra_flags: u32,
    _cores: Option<super::cores::JobCores>,
) -> Result<JobChild, String> {
    spawn_in_job_inner(job, exe, args, workdir, envs, extra_flags, true)
}

pub struct ExclusiveFileLock(Handle);
unsafe impl Send for ExclusiveFileLock {}

impl ExclusiveFileLock {
    pub fn try_acquire(path: &Path) -> Result<Option<Self>, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("F-LOCK: mkdir {}: {e}", parent.display()))?;
        }
        let wide = to_wide(&path.to_string_lossy());
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(format!(
                "F-LOCK: CreateFileW {} failed ({})",
                path.display(),
                unsafe { GetLastError() }
            ));
        }
        let mut ov = Overlapped::default();
        let ok = unsafe {
            LockFileEx(
                h,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut ov,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = CloseHandle(h);
            }
            if err == 33 || err == 32 {
                return Ok(None);
            }
            return Err(format!("F-LOCK: LockFileEx failed ({err})"));
        }
        Ok(Some(Self(h)))
    }
}

impl Drop for ExclusiveFileLock {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub fn atomic_replace(src_tmp: &Path, dst: &Path) -> Result<(), String> {
    let w_src = to_wide(&src_tmp.to_string_lossy());
    let w_dst = to_wide(&dst.to_string_lossy());
    let mut last_err = 0u32;
    for attempt in 0..8 {
        let ok = unsafe {
            MoveFileExW(
                w_src.as_ptr(),
                w_dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        last_err = unsafe { GetLastError() };
        if last_err != 5 && last_err != 32 {
            break;
        }
        thread::sleep(Duration::from_millis(25 * (attempt + 1)));
    }
    Err(format!(
        "F-IO: MoveFileExW {} -> {} failed ({last_err})",
        src_tmp.display(),
        dst.display()
    ))
}

/// Workspace batch atomic replace on Windows (`MOVEFILE_REPLACE_EXISTING` without per-file
/// `MOVEFILE_WRITE_THROUGH` flush barrier, ~5-10x faster for multi-file workspace unpacks).
pub fn atomic_replace_batch(src_tmp: &Path, dst: &Path) -> Result<(), String> {
    if is_reparse_point(src_tmp) {
        return Err(format!(
            "F-SCOPE: refused reparse src {}",
            src_tmp.display()
        ));
    }
    if dst.exists() && is_reparse_point(dst) {
        return Err(format!("F-SCOPE: refused reparse dst {}", dst.display()));
    }
    let w_src = to_wide(&src_tmp.to_string_lossy());
    let w_dst = to_wide(&dst.to_string_lossy());
    let mut last_err = 0u32;
    for attempt in 0..8 {
        let ok = unsafe { MoveFileExW(w_src.as_ptr(), w_dst.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
        if ok != 0 {
            return Ok(());
        }
        last_err = unsafe { GetLastError() };
        if last_err != 5 && last_err != 32 {
            break;
        }
        thread::sleep(Duration::from_millis(25 * (attempt + 1)));
    }
    Err(format!(
        "F-IO: MoveFileExW {} -> {} failed ({last_err})",
        src_tmp.display(),
        dst.display()
    ))
}

pub fn sync_dirs(_dirs: &[std::path::PathBuf]) -> Result<(), String> {
    Ok(())
}

pub fn live_process_creation_time(pid: u32) -> Option<u64> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut code = 0u32;
    let alive = unsafe { GetExitCodeProcess(h, &mut code) != 0 && code == STILL_ACTIVE };
    let out = if alive {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        if unsafe { GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) != 0 } {
            Some(creation.as_u64())
        } else {
            None
        }
    } else {
        None
    };
    unsafe {
        let _ = CloseHandle(h);
    }
    out
}

pub fn kill_pid_if_matches(pid: u32, expected_ct: u64) -> bool {
    let h = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            0,
            pid,
        )
    };
    if h.is_null() {
        return false;
    }
    let mut creation = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    let mut killed = false;
    if unsafe { GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) != 0 }
        && creation.as_u64() == expected_ct
    {
        killed = unsafe { TerminateProcess(h, 1) != 0 };
    }
    unsafe {
        let _ = CloseHandle(h);
    }
    killed
}

pub fn random_hex(n_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; n_bytes];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!("F-CRYPTO: BCryptGenRandom failed (0x{status:08x})"));
    }
    Ok(crate::sha256::to_hex(&buf))
}

struct LocalMemGuard(*mut c_void);
impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

fn current_user_sid() -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let out = Command::new(r"C:\Windows\System32\whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("F-ACL: whoami failed: {e}"))?;
    if !out.status.success() {
        return Err("F-ACL: whoami exited non-zero".into());
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let sid = line
        .trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| {
            s.starts_with("S-1-")
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
        })
        .ok_or_else(|| format!("F-ACL: could not parse SID from whoami: {}", line.trim()))?;
    Ok(sid.to_string())
}

fn build_protected_user_sd(sid: &str) -> Result<LocalMemGuard, String> {
    let sddl = format!("D:P(A;;FA;;;{sid})");
    let w_sddl = to_wide(&sddl);
    let mut sd_ptr: *mut c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd_ptr.is_null() {
        return Err(format!(
            "F-ACL: ConvertStringSecurityDescriptorToSecurityDescriptorW failed ({})",
            unsafe { GetLastError() }
        ));
    }
    Ok(LocalMemGuard(sd_ptr))
}

fn file_owner_sid(path: &Path) -> Result<String, String> {
    let w_path = to_wide(&path.to_string_lossy());
    let mut owner_sid: *mut c_void = std::ptr::null_mut();
    let mut sd_ptr: *mut c_void = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            w_path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd_ptr,
        )
    };
    if err != 0 || sd_ptr.is_null() || owner_sid.is_null() {
        return Err(format!(
            "F-ACL: GetNamedSecurityInfoW owner({}) failed ({err})",
            path.display()
        ));
    }
    let _sd_guard = LocalMemGuard(sd_ptr);
    let mut w_sid: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(owner_sid, &mut w_sid) } == 0 || w_sid.is_null() {
        return Err(format!(
            "F-ACL: ConvertSidToStringSidW failed ({})",
            unsafe { GetLastError() }
        ));
    }
    let _str_guard = LocalMemGuard(w_sid as *mut c_void);
    let mut len = 0usize;
    unsafe {
        while *w_sid.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(w_sid, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

fn verify_or_set_owner_to_sid(path: &Path, expected_sid: &str) -> Result<(), String> {
    let cur_owner = file_owner_sid(path)?;
    if cur_owner.eq_ignore_ascii_case(expected_sid) {
        return Ok(());
    }
    let w_sid = to_wide(expected_sid);
    let mut bin_sid: *mut c_void = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(w_sid.as_ptr(), &mut bin_sid) } == 0 || bin_sid.is_null() {
        return Err(format!(
            "F-ACL: ConvertStringSidToSidW failed ({})",
            unsafe { GetLastError() }
        ));
    }
    let _sid_guard = LocalMemGuard(bin_sid);
    let w_path = to_wide(&path.to_string_lossy());
    let err = unsafe {
        SetNamedSecurityInfoW(
            w_path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            bin_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(format!(
            "F-ACL: file {} owned by {} (expected {}); SetNamedSecurityInfoW owner failed ({err})",
            path.display(),
            cur_owner,
            expected_sid
        ));
    }
    let after = file_owner_sid(path)?;
    if !after.eq_ignore_ascii_case(expected_sid) {
        return Err(format!(
            "F-ACL: owner verification failed for {} (got {}, expected {})",
            path.display(),
            after,
            expected_sid
        ));
    }
    Ok(())
}

/// Atomically replaces the entire file DACL in ONE kernel call (`SetNamedSecurityInfoW` with SDDL
/// `D:P(A;;FA;;;SID)`) AND verifies/enforces file owner == current user SID (R2-08, R3-05, fail-closed).
pub fn restrict_file_acl_to_current_user(path: &Path) -> Result<(), String> {
    let sid = current_user_sid()?;
    let sd_guard = build_protected_user_sd(&sid)?;

    let mut dacl_present: i32 = 0;
    let mut dacl_ptr: *mut c_void = std::ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    if unsafe {
        GetSecurityDescriptorDacl(
            sd_guard.0,
            &mut dacl_present,
            &mut dacl_ptr,
            &mut dacl_defaulted,
        )
    } == 0
        || dacl_present == 0
        || dacl_ptr.is_null()
    {
        return Err(format!(
            "F-ACL: GetSecurityDescriptorDacl failed ({})",
            unsafe { GetLastError() }
        ));
    }

    let w_path = to_wide(&path.to_string_lossy());
    let err = unsafe {
        SetNamedSecurityInfoW(
            w_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl_ptr,
            std::ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(format!(
            "F-ACL: SetNamedSecurityInfoW({}) failed with Win32 error {err}",
            path.display()
        ));
    }
    verify_or_set_owner_to_sid(path, &sid)
}

/// Creates a secret file BORN with a protected single-ACE DACL (`CreateFileW` + `SECURITY_ATTRIBUTES`
/// before writing a single byte, exclusive share=0), verifies owner, and atomically publishes it (R3-05).
pub fn write_secret_file_atomic(dst: &Path, secret: &str) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("F-AUTH: mkdir {}: {e}", parent.display()))?;
    }
    let sid = current_user_sid()?;
    let sd_guard = build_protected_user_sd(&sid)?;
    let nonce = random_hex(8)?;
    let tmp = dst.with_extension(format!("tmp.{}.{nonce}", std::process::id()));

    let mut sa = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: sd_guard.0,
        inherit_handle: 0,
    };
    let w_tmp = to_wide(&tmp.to_string_lossy());
    let h = unsafe {
        CreateFileW(
            w_tmp.as_ptr(),
            GENERIC_WRITE,
            0, // Exclusive: zero sharing while writing secret!
            &mut sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(format!(
            "F-AUTH: CreateFileW protected secret {} failed ({})",
            tmp.display(),
            unsafe { GetLastError() }
        ));
    }
    {
        let mut f = unsafe { File::from_raw_handle(h as _) };
        if let Err(e) = f.write_all(secret.as_bytes()).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("F-AUTH: write protected secret: {e}"));
        }
    }
    if let Err(e) = verify_or_set_owner_to_sid(&tmp, &sid) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = atomic_replace(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    restrict_file_acl_to_current_user(dst)
}

// --- Cross-platform telemetry & probe helpers matching platform/unix.rs ---

pub fn init_daemon_process() {}

pub fn os_name() -> &'static str {
    "windows"
}

pub fn arch_name() -> &'static str {
    std::env::consts::ARCH
}

pub fn default_shell_path(shell: &str) -> Option<String> {
    match shell {
        "cmd" => Some(r"C:\Windows\System32\cmd.exe".into()),
        "powershell" => Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()),
        _ => None,
    }
}

pub fn probe_shells() -> Vec<String> {
    vec!["cmd".into(), "powershell".into()]
}

pub fn probe_tools() -> Vec<String> {
    let path_env = std::env::var("PATH").unwrap_or_default();
    let dirs: Vec<std::path::PathBuf> = path_env
        .split(';')
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .collect();
    let candidates = [
        ("python", "python.exe"),
        ("python3", "python3.exe"),
        ("cargo", "cargo.exe"),
        ("rustc", "rustc.exe"),
        ("ffmpeg", "ffmpeg.exe"),
        ("node", "node.exe"),
        ("git", "git.exe"),
        ("rg", "rg.exe"),
        ("adb", "adb.exe"),
    ];
    let mut out = Vec::new();
    for (name, exe) in candidates {
        if dirs.iter().any(|d| d.join(exe).is_file()) {
            out.push(name.to_string());
        }
    }
    out
}

/// Windows places threads by core speed itself.
pub fn job_cores(_threads: u32) -> Option<super::cores::JobCores> {
    None
}

pub fn cpus_allowed_list() -> String {
    let n = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(1);
    if n <= 1 {
        "0".into()
    } else {
        format!("0-{}", n - 1)
    }
}

pub fn read_thermal() -> crate::vsm::ThermalReading {
    crate::vsm::ThermalReading {
        cpu_temp_c: None,
        batt_temp_c: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::time::Instant;

    #[test]
    fn struct_sizes_match_win64() {
        assert_eq!(std::mem::size_of::<MemoryStatusEx>(), 64);
        assert_eq!(std::mem::size_of::<BasicLimit>(), 64);
        assert_eq!(std::mem::size_of::<ExtendedLimit>(), 144);
        assert_eq!(std::mem::size_of::<StartupInfoW>(), 104);
        assert_eq!(std::mem::size_of::<StartupInfoExW>(), 112);
    }

    #[test]
    fn metrics_and_rng_work() {
        let r = ram_info().unwrap();
        assert!(r.total_mb > 1024 && r.free_mb > 0);
        let (free_d, total_d) = free_disk_mb("C:\\").unwrap();
        assert!(total_d > 0 && free_d <= total_d);
        let (i1, t1) = cpu_ticks().unwrap();
        assert!(t1 >= i1);
        let a = random_hex(32).unwrap();
        let b = random_hex(32).unwrap();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }

    #[test]
    fn exclusive_lock_blocks_second_holder_and_releases_on_drop() {
        let p =
            std::env::temp_dir().join(format!("pcompute_lock_test_{}.lock", std::process::id()));
        let l1 = ExclusiveFileLock::try_acquire(&p).unwrap();
        assert!(l1.is_some());
        let l2 = ExclusiveFileLock::try_acquire(&p).unwrap();
        assert!(l2.is_none());
        drop(l1);
        let l3 = ExclusiveFileLock::try_acquire(&p).unwrap();
        assert!(l3.is_some());
        drop(l3);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn suspended_spawn_cancelled_before_resume_produces_zero_side_effects() {
        let marker =
            std::env::temp_dir().join(format!("pcompute_susp_no_run_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        let job = KillOnCloseJob::new().unwrap();
        let ch = spawn_in_job_suspended(
            &job,
            r"C:\Windows\System32\cmd.exe",
            &["/C".into(), format!("echo ran > \"{}\"", marker.display())],
            None,
            None,
            CREATE_NO_WINDOW,
            None,
        )
        .unwrap();
        // Cancel BEFORE calling resume -> zero instructions execute!
        job.terminate(137);
        drop(job);
        let _ = ch.wait_blocking();
        assert!(
            !marker.exists(),
            "suspended cancelled child must never execute side effects"
        );
    }

    #[test]
    fn kernel_atomic_spawn_in_job_captures_output_and_kills_grandchild() {
        let job1 = KillOnCloseJob::new().unwrap();
        let mut ch1 = spawn_in_job_suspended(
            &job1,
            r"C:\Windows\System32\cmd.exe",
            &["/C".into(), "echo hello_atomic_job& exit 7".into()],
            None,
            None,
            CREATE_NO_WINDOW,
            None,
        )
        .unwrap();
        ch1.resume().unwrap();
        let mut s = String::new();
        ch1.stdout.take().unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(ch1.wait_blocking().unwrap(), 7);
        assert!(s.contains("hello_atomic_job"));

        let job2 = KillOnCloseJob::new().unwrap();
        let ch2 = spawn_in_job(
            &job2,
            r"C:\Windows\System32\cmd.exe",
            &[
                "/C".into(),
                r"C:\Windows\System32\PING.EXE -n 60 127.0.0.1 >nul".into(),
            ],
            None,
            None,
            CREATE_NO_WINDOW,
        )
        .unwrap();
        thread::sleep(Duration::from_millis(300));
        let t0 = Instant::now();
        job2.terminate(137);
        drop(job2);
        let _ = ch2.wait_blocking().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn atomic_secret_file_with_sid_acl_strips_stray_and_inherited_aces() {
        let p = std::env::temp_dir().join(format!("pcompute_acl_test_{}.tok", std::process::id()));
        write_secret_file_atomic(&p, "dummy_test_token").unwrap();
        // Inject a stray explicit ACE (BUILTIN\Users Read) and prove restrict_file_acl removes it atomically!
        let _ = Command::new(r"C:\Windows\System32\icacls.exe")
            .args([p.to_string_lossy().as_ref(), "/grant", "*S-1-5-32-545:R"])
            .output();
        restrict_file_acl_to_current_user(&p).unwrap();
        let out = Command::new(r"C:\Windows\System32\icacls.exe")
            .arg(&p)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.contains("BUILTIN\\Users") && !text.contains("(I)"),
            "stray or inherited ACE survived atomic DACL replacement: {text}"
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "dummy_test_token");
        let _ = std::fs::remove_file(&p);
    }

    const JOB_OBJECT_BASIC_PROCESS_ID_LIST: i32 = 3;

    #[link(name = "kernel32")]
    extern "system" {
        fn QueryInformationJobObject(
            job: Handle,
            class: i32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        fn GetProcessInformation(process: Handle, class: i32, info: *mut c_void, len: u32) -> i32;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            len: *mut u32,
        ) -> i32;
    }

    #[repr(C)]
    struct ProcessIdList {
        assigned: u32,
        listed: u32,
        pids: [usize; 64],
    }

    /// (exe path, runs at full speed) per live process in the job; `None` when it cannot be read.
    fn job_speeds(job: &KillOnCloseJob) -> Vec<Option<(String, bool)>> {
        let mut list = ProcessIdList {
            assigned: 0,
            listed: 0,
            pids: [0; 64],
        };
        let ok = unsafe {
            QueryInformationJobObject(
                job.raw(),
                JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                &mut list as *mut ProcessIdList as *mut c_void,
                std::mem::size_of::<ProcessIdList>() as u32,
                std::ptr::null_mut(),
            )
        };
        assert!(ok != 0, "QueryInformationJobObject failed");
        let mut out = Vec::new();
        for pid in &list.pids[..list.listed as usize] {
            let process = unsafe { OpenProcess(0x1000, 0, *pid as u32) };
            if process.is_null() {
                continue;
            }
            let mut state = PowerThrottling {
                version: 1,
                control: 0,
                state: 0,
            };
            let mut name = [0u16; 260];
            let mut len = name.len() as u32;
            let read = unsafe {
                let named = QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut len);
                let asked = GetProcessInformation(
                    process,
                    PROCESS_POWER_THROTTLING,
                    &mut state as *mut PowerThrottling as *mut c_void,
                    std::mem::size_of::<PowerThrottling>() as u32,
                );
                let _ = CloseHandle(process);
                named != 0 && asked != 0
            };
            out.push(read.then(|| {
                let path = String::from_utf16_lossy(&name[..len as usize]).to_lowercase();
                (path, state.control & 1 == 1 && state.state & 1 == 0)
            }));
        }
        out
    }

    #[test]
    fn full_speed_reaches_grandchildren_even_after_many_jobs() {
        for _ in 0..200 {
            drop(KillOnCloseJob::new().unwrap());
        }
        let job = KillOnCloseJob::new().unwrap();
        let _child = spawn_in_job(
            &job,
            r"C:\Windows\System32\cmd.exe",
            &["/C".into(), "cmd /c ping -n 9 127.0.0.1 >nul".into()],
            None,
            None,
            CREATE_NO_WINDOW,
        )
        .unwrap();
        let t0 = Instant::now();
        let mut seen = Vec::new();
        while t0.elapsed() < Duration::from_secs(5) {
            seen = job_speeds(&job);
            let all_fast = seen.iter().all(|p| matches!(p, Some((_, true))));
            let grandchild = seen.iter().flatten().any(|(p, _)| p.ends_with("ping.exe"));
            if all_fast && grandchild {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("grandchild never reached full speed: {seen:?}");
    }
}
