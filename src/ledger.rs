//! Append-only run ledger and its totals. Ledger errors never fail a run.
//!
//! Invariants: a row is one line of JSON with no command text and no env values, and
//! `append` swallows every error.

use crate::json::{parse_json, J};
use crate::vsm::JobPhase;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct LedgerRow<'a> {
    pub ts_unix: u64,
    pub sub: &'a str,
    pub verb: &'a str,
    pub node: &'a str,
    pub ws: &'a str,
    pub key16: &'a str,
    pub outcome: &'a str,
    pub exit: i32,
    pub wait_ms: u64,
    pub sync_ms: u64,
    pub run_ms: u64,
}

pub fn ledger_path(state_dir: &Path) -> PathBuf {
    state_dir.join("ledger.jsonl")
}

/// Ledger outcome for a finished job: the job's own final phase decides the word.
pub fn outcome_of_phase(job: &J) -> &'static str {
    match JobPhase::parse(job.str_of("phase").unwrap_or("")) {
        Some(JobPhase::Succeeded) => "ok",
        Some(JobPhase::Failed | JobPhase::CrashedRecovered) => "fail",
        Some(JobPhase::TimedOut) => "timeout",
        Some(JobPhase::Cancelled) => "cancelled",
        _ => "error",
    }
}

/// Pure: only verb and key16 are recorded, never the command text or env values.
pub fn row_json(row: &LedgerRow) -> String {
    J::obj()
        .with("ts_unix", J::n(row.ts_unix))
        .with("sub", J::s(row.sub))
        .with("verb", J::s(row.verb))
        .with("node", J::s(row.node))
        .with("ws", J::s(row.ws))
        .with("key16", J::s(row.key16))
        .with("outcome", J::s(row.outcome))
        .with("exit", J::i(i64::from(row.exit)))
        .with("wait_ms", J::n(row.wait_ms))
        .with("sync_ms", J::n(row.sync_ms))
        .with("run_ms", J::n(row.run_ms))
        .to_json()
}

/// The ledger is diagnostics only, so a missing folder or a failed write is ignored rather
/// than failing the run that produced the row.
pub fn append(path: &Path, row: &LedgerRow) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().append(true).create(true).open(path) {
        let mut line = row_json(row);
        line.push('\n');
        let _ = f.write_all(line.as_bytes());
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub rows: u64,
    pub hits: u64,
    pub ok: u64,
    pub failed: u64,
    pub gate: u64,
    pub ambiguous: u64,
    pub wait_ms: u64,
    pub run_ms: u64,
    pub saved_ms: u64,
}

/// Pure: damaged lines and rows older than `since_unix` are skipped so one torn write or an
/// old row never poisons the totals.
pub fn summarize(text: &str, since_unix: u64) -> Stats {
    let mut st = Stats::default();
    for line in text.lines() {
        let Ok(j) = parse_json(line) else {
            continue;
        };
        let Some(ts) = j.u64_of("ts_unix") else {
            continue;
        };
        if ts < since_unix {
            continue;
        }
        let run_ms = j.u64_of("run_ms").unwrap_or(0);
        st.rows = st.rows.saturating_add(1);
        st.wait_ms = st.wait_ms.saturating_add(j.u64_of("wait_ms").unwrap_or(0));
        // A hit's `run_ms` is time not spent, so it counts as saved and never as run.
        if j.str_of("outcome") != Some("hit") {
            st.run_ms = st.run_ms.saturating_add(run_ms);
        }
        match j.str_of("outcome") {
            Some("hit") => {
                st.hits = st.hits.saturating_add(1);
                st.saved_ms = st.saved_ms.saturating_add(run_ms);
            }
            Some("ok") => st.ok = st.ok.saturating_add(1),
            Some("fail" | "error" | "timeout" | "cancelled") => {
                st.failed = st.failed.saturating_add(1)
            }
            Some("gate") => st.gate = st.gate.saturating_add(1),
            Some("ambiguous") => st.ambiguous = st.ambiguous.saturating_add(1),
            _ => {}
        }
    }
    st
}

pub fn print_stats(st: &Stats) {
    println!("rows={}", st.rows);
    println!("hits={}", st.hits);
    println!("ok={}", st.ok);
    println!("failed={}", st.failed);
    println!("gate={}", st.gate);
    println!("ambiguous={}", st.ambiguous);
    println!("wait_ms={}", st.wait_ms);
    println!("run_ms={}", st.run_ms);
    println!("saved_ms={}", st.saved_ms);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!("pcompute_test_{name}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("temp dir");
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample_row() -> LedgerRow<'static> {
        LedgerRow {
            ts_unix: 1_700_000_000,
            sub: "run",
            verb: "cargo test",
            node: "phone1",
            ws: "demo",
            key16: "0123456789abcdef",
            outcome: "hit",
            exit: 0,
            wait_ms: 12,
            sync_ms: 34,
            run_ms: 5600,
        }
    }

    #[test]
    fn ledger_rows_are_single_lines_without_secrets() {
        let row = sample_row();
        let line = row_json(&row);
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        for forbidden in ["cmd", "env", "command", "F-SECRET", "TOKEN"] {
            assert!(!line.contains(forbidden), "leaked {forbidden}: {line}");
        }
        let j = parse_json(&line).expect("row parses");
        assert_eq!(j.u64_of("ts_unix"), Some(row.ts_unix));
        assert_eq!(j.str_of("sub"), Some(row.sub));
        assert_eq!(j.str_of("verb"), Some(row.verb));
        assert_eq!(j.str_of("node"), Some(row.node));
        assert_eq!(j.str_of("ws"), Some(row.ws));
        assert_eq!(j.str_of("key16"), Some(row.key16));
        assert_eq!(j.str_of("outcome"), Some(row.outcome));
        assert_eq!(j.i64_of("exit"), Some(i64::from(row.exit)));
        assert_eq!(j.u64_of("wait_ms"), Some(row.wait_ms));
        assert_eq!(j.u64_of("sync_ms"), Some(row.sync_ms));
        assert_eq!(j.u64_of("run_ms"), Some(row.run_ms));
    }

    #[test]
    fn append_to_an_unwritable_path_is_silent() {
        let dir = TempDir::new("append_unwritable");
        let blocker = dir.0.join("ledger.jsonl");
        std::fs::write(&blocker, "not a directory").expect("blocker file");
        let row = sample_row();
        append(&blocker.join("ledger.jsonl"), &row);
        append(
            &dir.0.join("missing").join("deeper").join("ledger.jsonl"),
            &row,
        );
    }

    #[test]
    fn summary_skips_damaged_and_old_rows() {
        let mut hit = sample_row();
        hit.outcome = "hit";
        hit.run_ms = 4_200;
        let mut ok = sample_row();
        ok.ts_unix = 1_700_000_100;
        ok.outcome = "ok";
        ok.run_ms = 900;
        let mut old = sample_row();
        old.ts_unix = 1_600_000_000;
        old.outcome = "hit";
        old.run_ms = 77_777;
        let text = format!(
            "{}\nnot json at all\n{}\n{}\n",
            row_json(&hit),
            row_json(&ok),
            row_json(&old)
        );
        let st = summarize(&text, 1_700_000_000);
        assert_eq!(st.rows, 2);
        assert_eq!(st.hits, 1);
        assert_eq!(st.ok, 1);
        assert_eq!(st.saved_ms, 4_200);
        assert_eq!(st.run_ms, 900);
    }
}
