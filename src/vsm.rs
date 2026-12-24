//! Pure Virtual State Machine (VSM) for cross-platform remote compute jobs.
//! Incorporates COS Round 12 + Android/POSIX adversarial review invariants:
//! - Strict phase transitions & boot crash recovery (INV-04, INV-11)
//! - Fail-closed admission gate covering slots, RAM, disk, AND thermal sensors with hysteresis (P0-08)
//! - Fail-closed heterogeneous capability matching (INV-07, never infer unknown capabilities)
//! - Case-insensitive path collision detection for F2FS/ext4 <-> NTFS cross-OS sync (P1)
//! - Explicit pre-execution rejection classifier so transport ambiguity NEVER double-submits (P0-04, INV-02)

use crate::json::J;
use std::collections::HashSet;
use std::path::{Component, Path};

pub const PROTOCOL_VERSION: &str = "2.0.0";
#[allow(dead_code)]
pub const LEGACY_COMPAT_MIN: &str = "1.10.0";

pub const MIN_THREADS: u64 = 1;
pub const MAX_THREADS: u64 = 64;
pub const MIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_TIMEOUT_SECS: u64 = 86_400;
pub const MIN_LOG_CAP_MB: u64 = 1;
pub const MAX_LOG_CAP_MB: u64 = 256;
pub const MAX_CMD_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobPhase {
    Staging,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    CrashedRecovered,
}

impl JobPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            JobPhase::Staging => "staging",
            JobPhase::Running => "running",
            JobPhase::Succeeded => "succeeded",
            JobPhase::Failed => "failed",
            JobPhase::TimedOut => "timed_out",
            JobPhase::Cancelled => "cancelled",
            JobPhase::CrashedRecovered => "crashed_recovered",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "staging" => Some(JobPhase::Staging),
            "running" => Some(JobPhase::Running),
            "succeeded" => Some(JobPhase::Succeeded),
            "failed" => Some(JobPhase::Failed),
            "timed_out" => Some(JobPhase::TimedOut),
            "cancelled" => Some(JobPhase::Cancelled),
            "crashed_recovered" => Some(JobPhase::CrashedRecovered),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            JobPhase::Succeeded
                | JobPhase::Failed
                | JobPhase::TimedOut
                | JobPhase::Cancelled
                | JobPhase::CrashedRecovered
        )
    }

    pub fn cli_exit_code(self) -> i32 {
        match self {
            JobPhase::Succeeded => 0,
            JobPhase::Failed => 1,
            JobPhase::TimedOut => 4,
            JobPhase::Cancelled => 5,
            JobPhase::CrashedRecovered => 6,
            JobPhase::Staging | JobPhase::Running => 10,
        }
    }
}

pub fn can_transition(from: JobPhase, to: JobPhase) -> bool {
    matches!(
        (from, to),
        (JobPhase::Staging, JobPhase::Running)
            | (JobPhase::Staging, JobPhase::Failed)
            | (JobPhase::Staging, JobPhase::Cancelled)
            | (JobPhase::Staging, JobPhase::CrashedRecovered)
            | (JobPhase::Running, JobPhase::Succeeded)
            | (JobPhase::Running, JobPhase::Failed)
            | (JobPhase::Running, JobPhase::TimedOut)
            | (JobPhase::Running, JobPhase::Cancelled)
            | (JobPhase::Running, JobPhase::CrashedRecovered)
    )
}

#[derive(Debug, Clone, PartialEq)]
pub struct JobRecord {
    pub id: String,
    pub workspace: String,
    pub cmd: String,
    pub phase: JobPhase,
    pub daemon_gen: String,
    pub run_seq: u64,
    pub priority: String,
    pub threads: u32,
    pub timeout_secs: u64,
    pub created_unix: u64,
    pub started_unix: u64,
    pub finished_unix: u64,
    pub heartbeat_unix: u64,
    pub elapsed_ms: u64,
    pub exit_code: Option<i32>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub persist_dirty: bool,
    pub error_detail: String,
}

impl JobRecord {
    pub fn transition(
        &mut self,
        to: JobPhase,
        now_unix: u64,
        detail: impl Into<String>,
    ) -> Result<(), String> {
        if !can_transition(self.phase, to) {
            return Err(format!(
                "F-VSM: illegal transition {} -> {} for job {}",
                self.phase.as_str(),
                to.as_str(),
                self.id
            ));
        }
        self.phase = to;
        self.heartbeat_unix = now_unix;
        if to == JobPhase::Running {
            self.started_unix = now_unix;
        }
        if to.is_terminal() {
            self.finished_unix = now_unix;
        }
        let d = detail.into();
        if !d.is_empty() {
            self.error_detail = d;
        }
        Ok(())
    }

    pub fn to_json_val(&self) -> J {
        J::obj()
            .with("id", J::s(&self.id))
            .with("workspace", J::s(&self.workspace))
            .with("cmd", J::s(&self.cmd))
            .with("phase", J::s(self.phase.as_str()))
            .with("terminal", J::b(self.phase.is_terminal()))
            .with("daemon_gen", J::s(&self.daemon_gen))
            .with("run_seq", J::n(self.run_seq))
            .with("priority", J::s(&self.priority))
            .with("threads", J::n(self.threads as u64))
            .with("timeout_secs", J::n(self.timeout_secs))
            .with("created_unix", J::n(self.created_unix))
            .with("started_unix", J::n(self.started_unix))
            .with("finished_unix", J::n(self.finished_unix))
            .with("heartbeat_unix", J::n(self.heartbeat_unix))
            .with("elapsed_ms", J::n(self.elapsed_ms))
            .with(
                "exit_code",
                match self.exit_code {
                    Some(c) => J::i(c as i64),
                    None => J::Null,
                },
            )
            .with("stdout_bytes", J::n(self.stdout_bytes))
            .with("stderr_bytes", J::n(self.stderr_bytes))
            .with("stdout_truncated", J::b(self.stdout_truncated))
            .with("stderr_truncated", J::b(self.stderr_truncated))
            .with("persist_dirty", J::b(self.persist_dirty))
            .with("error_detail", J::s(&self.error_detail))
    }

    pub fn from_json_val(v: &J) -> Result<Self, String> {
        let phase_s = v.str_of("phase").ok_or("F-VSM: missing phase")?;
        let phase =
            JobPhase::parse(phase_s).ok_or_else(|| format!("F-VSM: unknown phase {phase_s}"))?;
        Ok(Self {
            id: v.str_of("id").ok_or("F-VSM: missing id")?.to_string(),
            workspace: v.str_of("workspace").unwrap_or("").to_string(),
            cmd: v.str_of("cmd").unwrap_or("").to_string(),
            phase,
            daemon_gen: v.str_of("daemon_gen").unwrap_or("").to_string(),
            run_seq: v.u64_of("run_seq").unwrap_or(0),
            priority: v.str_of("priority").unwrap_or("below-normal").to_string(),
            threads: v.u64_of("threads").unwrap_or(4) as u32,
            timeout_secs: v.u64_of("timeout_secs").unwrap_or(1800),
            created_unix: v.u64_of("created_unix").unwrap_or(0),
            started_unix: v.u64_of("started_unix").unwrap_or(0),
            finished_unix: v.u64_of("finished_unix").unwrap_or(0),
            heartbeat_unix: v.u64_of("heartbeat_unix").unwrap_or(0),
            elapsed_ms: v.u64_of("elapsed_ms").unwrap_or(0),
            exit_code: v.i64_of("exit_code").map(|x| x as i32),
            stdout_bytes: v.u64_of("stdout_bytes").unwrap_or(0),
            stderr_bytes: v.u64_of("stderr_bytes").unwrap_or(0),
            stdout_truncated: v.bool_of("stdout_truncated").unwrap_or(false),
            stderr_truncated: v.bool_of("stderr_truncated").unwrap_or(false),
            persist_dirty: v.bool_of("persist_dirty").unwrap_or(false),
            error_detail: v.str_of("error_detail").unwrap_or("").to_string(),
        })
    }
}

pub fn recover_on_boot(rec: &mut JobRecord, current_gen: &str, now_unix: u64) -> bool {
    if !rec.phase.is_terminal() && rec.daemon_gen != current_gen {
        let prev = rec.phase.as_str();
        let _ = rec.transition(
            JobPhase::CrashedRecovered,
            now_unix,
            format!(
                "daemon restarted while job was {prev} (previous gen {})",
                rec.daemon_gen
            ),
        );
        return true;
    }
    false
}

#[derive(Debug, Clone, Copy)]
pub struct ThermalReading {
    pub cpu_temp_c: Option<f64>,
    pub batt_temp_c: Option<f64>,
}

#[derive(Debug, Clone, Copy)]
pub struct GateConfig {
    pub min_ram_mb: u64,
    pub min_disk_mb: u64,
    pub max_concurrent: usize,
    pub max_cpu_temp_c: Option<f64>,
    pub max_batt_temp_c: Option<f64>,
    pub thermal_hysteresis_c: f64,
    /// Fail-closed if a configured thermal cap has no readable sensor (P0-08).
    pub require_thermal_sensors: bool,
}

impl Default for GateConfig {
    fn default() -> Self {
        #[cfg(target_os = "android")]
        {
            Self {
                min_ram_mb: 2048,
                min_disk_mb: 5120,
                max_concurrent: 1,
                max_cpu_temp_c: Some(82.0),
                max_batt_temp_c: Some(42.0),
                thermal_hysteresis_c: 5.0,
                require_thermal_sensors: true,
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            Self {
                min_ram_mb: 3072,
                min_disk_mb: 5120,
                max_concurrent: 2,
                max_cpu_temp_c: None,
                max_batt_temp_c: None,
                thermal_hysteresis_c: 5.0,
                require_thermal_sensors: false,
            }
        }
    }
}

/// Evaluates thermal hysteresis latch: once tripped at `max`, stays latched until reading drops
/// to `<= max - hysteresis`. Returns `(new_latched, Option<error_msg>)`.
pub fn evaluate_thermal_gate(
    reading: ThermalReading,
    cfg: GateConfig,
    prev_latched: bool,
) -> (bool, Option<String>) {
    let hyst = cfg.thermal_hysteresis_c.max(0.0);

    if let Some(max_cpu) = cfg.max_cpu_temp_c {
        match reading.cpu_temp_c {
            None if cfg.require_thermal_sensors => {
                return (
                    true,
                    Some("F-GATE-THERMAL: cpu thermal sensor unavailable (fail-closed)".into()),
                );
            }
            Some(t) if t >= max_cpu => {
                return (
                    true,
                    Some(format!(
                        "F-GATE-THERMAL: cpu_temp_c={t:.1} >= max_cpu_temp_c={max_cpu:.1}"
                    )),
                );
            }
            Some(t) if prev_latched && t > (max_cpu - hyst) => {
                return (
                    true,
                    Some(format!(
                        "F-GATE-THERMAL: cpu cooling hysteresis cpu_temp_c={t:.1} > resume={:.1}",
                        max_cpu - hyst
                    )),
                );
            }
            _ => {}
        }
    }

    if let Some(max_batt) = cfg.max_batt_temp_c {
        match reading.batt_temp_c {
            None if cfg.require_thermal_sensors => {
                return (
                    true,
                    Some("F-GATE-THERMAL: battery thermal sensor unavailable (fail-closed)".into()),
                );
            }
            Some(t) if t >= max_batt => {
                return (
                    true,
                    Some(format!(
                        "F-GATE-THERMAL: batt_temp_c={t:.1} >= max_batt_temp_c={max_batt:.1}"
                    )),
                );
            }
            Some(t) if prev_latched && t > (max_batt - hyst) => {
                return (
                    true,
                    Some(format!(
                        "F-GATE-THERMAL: batt cooling hysteresis batt_temp_c={t:.1} > resume={:.1}",
                        max_batt - hyst
                    )),
                );
            }
            _ => {}
        }
    }

    (false, None)
}

pub fn check_admission(
    free_ram_mb: Option<u64>,
    free_disk_mb: Option<u64>,
    reserved_slots: usize,
    thermal: ThermalReading,
    thermal_latched: bool,
    node_quarantined: bool,
    cfg: GateConfig,
) -> Result<(), (u16, String)> {
    if node_quarantined {
        return Err((
            503,
            "F-GATE-QUARANTINE: node quarantined after unresolved child termination".into(),
        ));
    }
    if reserved_slots >= cfg.max_concurrent {
        return Err((
            429,
            format!(
                "F-GATE-CONCURRENCY: reserved_slots={reserved_slots} >= max_concurrent={}",
                cfg.max_concurrent
            ),
        ));
    }
    let Some(ram) = free_ram_mb else {
        return Err((
            503,
            "F-GATE-RAM: unable to measure free RAM (fail-closed)".into(),
        ));
    };
    if ram < cfg.min_ram_mb {
        return Err((
            503,
            format!(
                "F-GATE-RAM: free_ram_mb={ram} < min_ram_mb={}",
                cfg.min_ram_mb
            ),
        ));
    }
    let Some(disk) = free_disk_mb else {
        return Err((
            503,
            "F-GATE-DISK: unable to measure free disk (fail-closed)".into(),
        ));
    };
    if disk < cfg.min_disk_mb {
        return Err((
            503,
            format!(
                "F-GATE-DISK: free_disk_mb={disk} < min_disk_mb={}",
                cfg.min_disk_mb
            ),
        ));
    }
    let (_, thermal_err) = evaluate_thermal_gate(thermal, cfg, thermal_latched);
    if let Some(msg) = thermal_err {
        return Err((503, msg));
    }
    Ok(())
}

/// P0-04 / INV-02: ONLY explicit pre-execution admission rejections may trigger overflow
/// to the next tier. Transport errors, timeouts, 500s, and auth errors NEVER overflow!
pub fn is_pre_exec_admission_rejection(http_status: u16, body: &str) -> bool {
    if http_status == 429 && body.contains("F-GATE-CONCURRENCY") {
        return true;
    }
    if http_status == 503
        && (body.contains("F-GATE-RAM")
            || body.contains("F-GATE-DISK")
            || body.contains("F-GATE-THERMAL")
            || body.contains("F-GATE-QUARANTINE"))
    {
        return true;
    }
    false
}

/// Pure: a gate that minutes of waiting do not open. Slots, RAM and heat recover by themselves; a
/// full disk or a quarantined node needs somebody to act.
pub fn gate_outlasts_a_wait(body: &str) -> bool {
    body.contains("F-GATE-DISK") || body.contains("F-GATE-QUARANTINE")
}

/// Fail-closed capability matching (INV-07): unknown fields NEVER satisfy requirements.
#[derive(Debug, Clone)]
pub struct NodeHealthCaps {
    pub os: String,
    pub arch: String,
    pub shells: Vec<String>,
    pub tools: Vec<String>,
    pub ram_free_mb: Option<u64>,
    pub disk_free_mb: Option<u64>,
    pub active_jobs: Option<u64>,
    pub max_concurrent: Option<u64>,
    pub thermal_throttled: bool,
    pub quarantined: bool,
}

pub fn node_matches_requirements(
    caps: &NodeHealthCaps,
    req_shell: &str,
    req_tools: &[String],
    require_arch: Option<&str>,
) -> Result<(), String> {
    if caps.quarantined {
        return Err("node quarantined".into());
    }
    if caps.thermal_throttled {
        return Err("node thermally throttled".into());
    }
    if caps.os == "unknown" || caps.arch == "unknown" {
        return Err(
            "node os/arch unknown (configure explicit legacy profile in nodes.json)".into(),
        );
    }
    if let Some(a) = require_arch {
        if caps.arch != a {
            return Err(format!("arch mismatch: need {a}, node is {}", caps.arch));
        }
    }
    if !caps.shells.iter().any(|s| s == req_shell) {
        return Err(format!(
            "shell '{req_shell}' not supported by node (shells={:?})",
            caps.shells
        ));
    }
    for t in req_tools {
        if !caps.tools.iter().any(|avail| avail == t) {
            return Err(format!("required tool '{t}' not advertised by node"));
        }
    }
    Ok(())
}

/// Detects case-insensitive path collisions (e.g. `Foo.py` + `foo.py`) before syncing to NTFS.
pub fn find_case_collision(rel_paths: &[String]) -> Option<(String, String)> {
    let mut seen: HashSet<String> = HashSet::with_capacity(rel_paths.len());
    let mut orig: std::collections::HashMap<String, String> =
        std::collections::HashMap::with_capacity(rel_paths.len());
    for p in rel_paths {
        let lower = p.to_lowercase();
        if !seen.insert(lower.clone()) {
            let first = orig.get(&lower).cloned().unwrap_or_default();
            return Some((first, p.clone()));
        }
        orig.insert(lower, p.clone());
    }
    None
}

/// Complete Windows reserved device name filter including superscripts COM¹²³ / LPT¹²³.
pub fn is_win_reserved_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_end();
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

pub fn valid_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 48
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
        && !is_win_reserved_name(s)
}

pub fn has_win_forbidden_path_char(s: &str) -> bool {
    s.bytes()
        .any(|b| b < 0x20 || matches!(b, b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*'))
}

pub fn safe_rel_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.len() > 512
        || rel.contains('\0')
        || has_win_forbidden_path_char(rel)
        || rel.starts_with('/')
        || rel.starts_with('\\')
    {
        return false;
    }
    let norm = rel.replace('\\', "/");
    let mut count = 0usize;
    for comp in Path::new(&norm).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty()
                    || s == "."
                    || s == ".."
                    || s.ends_with(' ')
                    || s.ends_with('.')
                    || is_win_reserved_name(&s)
                {
                    return false;
                }
                count += 1;
            }
            _ => return false,
        }
    }
    count > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_job() -> JobRecord {
        JobRecord {
            id: "job_01".into(),
            workspace: "proj_a".into(),
            cmd: "echo hi".into(),
            phase: JobPhase::Staging,
            daemon_gen: "gen1".into(),
            run_seq: 1,
            priority: "below-normal".into(),
            threads: 4,
            timeout_secs: 600,
            created_unix: 100,
            started_unix: 0,
            finished_unix: 0,
            heartbeat_unix: 100,
            elapsed_ms: 0,
            exit_code: None,
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            persist_dirty: false,
            error_detail: String::new(),
        }
    }

    #[test]
    fn legal_and_illegal_transitions() {
        let mut j = sample_job();
        assert!(j.transition(JobPhase::Running, 105, "").is_ok());
        assert!(j.transition(JobPhase::Succeeded, 120, "").is_ok());
        assert!(j.transition(JobPhase::Running, 121, "").is_err());
        assert!(j.transition(JobPhase::Cancelled, 121, "").is_err());
    }

    #[test]
    fn thermal_hysteresis_and_fail_closed_sensors() {
        let cfg = GateConfig {
            min_ram_mb: 2048,
            min_disk_mb: 5120,
            max_concurrent: 1,
            max_cpu_temp_c: Some(80.0),
            max_batt_temp_c: Some(42.0),
            thermal_hysteresis_c: 5.0,
            require_thermal_sensors: true,
        };
        // Missing sensor fails closed
        let (latched, err) = evaluate_thermal_gate(
            ThermalReading {
                cpu_temp_c: None,
                batt_temp_c: Some(30.0),
            },
            cfg,
            false,
        );
        assert!(latched && err.unwrap().contains("F-GATE-THERMAL"));

        // Trip at 42.0C battery
        let (latched, err) = evaluate_thermal_gate(
            ThermalReading {
                cpu_temp_c: Some(50.0),
                batt_temp_c: Some(42.1),
            },
            cfg,
            false,
        );
        assert!(latched && err.is_some());

        // Still latched at 39.0C (> 42 - 5 = 37C)
        let (latched2, err2) = evaluate_thermal_gate(
            ThermalReading {
                cpu_temp_c: Some(50.0),
                batt_temp_c: Some(39.0),
            },
            cfg,
            latched,
        );
        assert!(latched2 && err2.is_some());

        // Clears at 37.0C
        let (latched3, err3) = evaluate_thermal_gate(
            ThermalReading {
                cpu_temp_c: Some(50.0),
                batt_temp_c: Some(37.0),
            },
            cfg,
            latched2,
        );
        assert!(!latched3 && err3.is_none());
    }

    #[test]
    fn pre_exec_rejection_never_treats_generic_503_or_500_as_overflow() {
        assert!(is_pre_exec_admission_rejection(
            429,
            "F-GATE-CONCURRENCY: busy"
        ));
        assert!(is_pre_exec_admission_rejection(503, "F-GATE-RAM: low"));
        assert!(is_pre_exec_admission_rejection(503, "F-GATE-THERMAL: hot"));
        assert!(!is_pre_exec_admission_rejection(
            503,
            "upstream nginx error"
        ));
        assert!(!is_pre_exec_admission_rejection(500, "internal error"));
        assert!(!is_pre_exec_admission_rejection(401, "unauthorized"));
    }

    #[test]
    fn capability_matching_fails_closed_on_unknown() {
        let legacy = NodeHealthCaps {
            os: "unknown".into(),
            arch: "unknown".into(),
            shells: vec![],
            tools: vec![],
            ram_free_mb: Some(8000),
            disk_free_mb: Some(50000),
            active_jobs: Some(0),
            max_concurrent: Some(2),
            thermal_throttled: false,
            quarantined: false,
        };
        assert!(node_matches_requirements(&legacy, "sh", &[], None).is_err());

        let android = NodeHealthCaps {
            os: "android".into(),
            arch: "aarch64".into(),
            shells: vec!["sh".into(), "bash".into()],
            tools: vec!["python3".into(), "ffmpeg".into()],
            ram_free_mb: Some(6000),
            disk_free_mb: Some(200000),
            active_jobs: Some(0),
            max_concurrent: Some(1),
            thermal_throttled: false,
            quarantined: false,
        };
        // PowerShell blocked on Android
        assert!(node_matches_requirements(&android, "powershell", &[], None).is_err());
        // Portable sh + python3 allowed
        assert!(node_matches_requirements(&android, "sh", &["python3".into()], None).is_ok());
        // Missing tool blocked
        assert!(node_matches_requirements(&android, "sh", &["blender".into()], None).is_err());
    }

    #[test]
    fn case_collision_detector_catches_ntfs_conflicts() {
        let ok = vec!["src/main.rs".into(), "src/lib.rs".into()];
        assert!(find_case_collision(&ok).is_none());
        let bad = vec!["src/App.py".into(), "src/app.py".into()];
        assert!(find_case_collision(&bad).is_some());
    }
}
