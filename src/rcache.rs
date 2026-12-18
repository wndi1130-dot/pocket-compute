//! Stored results of successful cargo checks, keyed by everything that can change the outcome.
//!
//! Invariants: an entry reaches disk only via `<key>.json.tmp.<pid>` + `atomic_replace_batch`, and
//! a damaged, stale, foreign or future entry reads as a miss — never as an error in a run.

use crate::json::{parse_json_bounded, J};
use crate::platform::atomic_replace_batch;
use crate::proto::Manifest;
use crate::sha256::hex_of;
use crate::wsstate::file_label;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const FP_MAGIC: &[u8; 6] = b"PCFP1\n";
pub const TTL_SECS: u64 = 24 * 3600;
pub const MAX_ENTRY_OUTPUT_BYTES: usize = 1024 * 1024;

/// Leftover temp files are never read, so they only need to be swept sooner than entries.
const TMP_TTL_SECS: u64 = 3600;
/// Clock skew tolerated between the machine that wrote an entry and the one reading it.
const FUTURE_SLACK_SECS: u64 = 300;
/// No valid entry is this large; refusing it before reading keeps a hostile cache cheap.
const MAX_ENTRY_FILE_BYTES: usize = 4 * 1024 * 1024;

pub struct FpInput<'a> {
    pub node: &'a str,
    pub os: &'a str,
    pub arch: &'a str,
    pub toolver: &'a str,
    pub shell: &'a str,
    pub subdir: &'a str,
    pub cargo_args: &'a [String],
    pub env: &'a [(String, String)],
    pub threads: Option<u32>,
    pub manifest: &'a Manifest,
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Lists are counted with a fixed-width u32; a length past u32 cannot exist in memory anyway.
fn push_count(out: &mut Vec<u8>, n: usize) {
    push_u32(out, u32::try_from(n).unwrap_or(u32::MAX));
}

/// The length prefix is what keeps `["ab","c"]` from colliding with `["a","bc"]`.
fn push_s(out: &mut Vec<u8>, x: &str) {
    push_count(out, x.len());
    out.extend_from_slice(x.as_bytes());
}

/// Pure: the canonical bytes of §4-1. mtime, job id, workspace, priority, timeout and log caps are
/// excluded because none of them can change what the toolchain prints.
pub fn fingerprint_bytes(inp: &FpInput) -> Vec<u8> {
    let toolver = inp.toolver.replace("\r\n", "\n");
    let mut out = Vec::new();
    out.extend_from_slice(FP_MAGIC);
    push_s(&mut out, inp.node);
    push_s(&mut out, inp.os);
    push_s(&mut out, inp.arch);
    push_s(&mut out, toolver.trim());
    push_s(&mut out, inp.shell);
    push_s(&mut out, inp.subdir.trim_matches('/'));
    push_count(&mut out, inp.cargo_args.len());
    for a in inp.cargo_args {
        push_s(&mut out, a);
    }
    // In the order given: of two values for one name the last wins, so order can matter.
    push_count(&mut out, inp.env.len());
    for (k, v) in inp.env {
        push_s(&mut out, k);
        push_s(&mut out, v);
    }
    push_u32(&mut out, inp.threads.unwrap_or(0));
    push_u64(&mut out, inp.manifest.len() as u64);
    for (rel, e) in inp.manifest {
        push_s(&mut out, rel);
        push_u64(&mut out, e.size);
        push_s(&mut out, &e.sha256);
    }
    out
}

/// Pure: the 64 lowercase hex characters naming the stored file of `inp`.
pub fn fingerprint_key(inp: &FpInput) -> String {
    hex_of(&fingerprint_bytes(inp))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub saved_unix: u64,
    pub node: String,
    pub job_id: String,
    pub ws: String,
    pub elapsed_ms: u64,
    pub toolver: String,
    pub stdout: String,
    pub stderr: String,
}

/// Pure: `<state>/rcache/<key>.json`.
pub fn entry_path(state_dir: &Path, key: &str) -> PathBuf {
    state_dir.join("rcache").join(format!("{key}.json"))
}

/// Pure: `hex_of(stdout ++ [0] ++ stderr)`; the NUL keeps the stdout/stderr split unambiguous.
fn output_sum(stdout: &str, stderr: &str) -> String {
    let mut buf = Vec::with_capacity(stdout.len() + stderr.len() + 1);
    buf.extend_from_slice(stdout.as_bytes());
    buf.push(0);
    buf.extend_from_slice(stderr.as_bytes());
    hex_of(&buf)
}

/// Pure: the object of §4-2. Shared with the tests so they corrupt the layout that is really
/// written instead of a copy of it.
fn entry_json(e: &Entry) -> J {
    let sum = output_sum(&e.stdout, &e.stderr);
    J::obj()
        .with("v", J::n(1))
        .with("key", J::s(e.key.as_str()))
        .with("saved_unix", J::n(e.saved_unix))
        .with("node", J::s(e.node.as_str()))
        .with("job_id", J::s(e.job_id.as_str()))
        .with("ws", J::s(e.ws.as_str()))
        .with("elapsed_ms", J::n(e.elapsed_ms))
        .with("toolver", J::s(e.toolver.as_str()))
        .with("stdout", J::s(e.stdout.as_str()))
        .with("stderr", J::s(e.stderr.as_str()))
        .with("sum", J::s(sum))
}

/// Reads a small JSON file; anything over the cap, non-UTF-8 or unparsable is a miss.
fn read_json(path: &Path) -> Option<J> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_ENTRY_FILE_BYTES as u64 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    // Escaping non-ASCII grows the text, so the AST budget is twice the file cap.
    parse_json_bounded(&text, MAX_ENTRY_FILE_BYTES * 2).ok()
}

fn write_tmp(tmp: &Path, body: &str, dst: &Path) -> Result<(), String> {
    if let Err(err) = fs::write(tmp, body.as_bytes()) {
        let _ = fs::remove_file(tmp);
        return Err(format!("F-IO: write {}: {err}", tmp.display()));
    }
    if let Err(err) = atomic_replace_batch(tmp, dst) {
        let _ = fs::remove_file(tmp);
        return Err(err);
    }
    Ok(())
}

/// Stores one result. On failure the temp file is gone and the caller still has its run to report,
/// so a cache write can never fail a run.
pub fn store(state_dir: &Path, e: &Entry) -> Result<(), String> {
    let total = e.stdout.len().saturating_add(e.stderr.len());
    if total > MAX_ENTRY_OUTPUT_BYTES {
        return Err(format!("F-LIMIT: cached output {total} bytes over 1MiB"));
    }
    let path = entry_path(state_dir, &e.key);
    let Some(dir) = path.parent() else {
        return Err("F-INPUT: cache entry has no parent dir".to_string());
    };
    fs::create_dir_all(dir).map_err(|err| format!("F-IO: mkdir {}: {err}", dir.display()))?;
    let pid = std::process::id();
    let tmp = dir.join(format!("{}.json.tmp.{pid}", e.key));
    write_tmp(&tmp, &entry_json(e).to_json(), &path)
}

/// Removes the stored success of `key`, because the same question was just answered otherwise.
pub fn forget(state_dir: &Path, key: &str) {
    let _ = fs::remove_file(entry_path(state_dir, key));
}

/// Pure: an entry is usable only inside the TTL and not from the future.
fn in_window(saved_unix: u64, now_unix: u64) -> bool {
    saved_unix <= now_unix.saturating_add(FUTURE_SLACK_SECS)
        && now_unix.saturating_sub(saved_unix) <= TTL_SECS
}

/// Reads one result; any disagreement with §4-2 is a miss. Damaged files are left alone so the next
/// successful save overwrites them or `sweep` ages them out.
pub fn load(state_dir: &Path, key: &str, now_unix: u64) -> Option<Entry> {
    let j = read_json(&entry_path(state_dir, key))?;
    if j.u64_of("v") != Some(1) || j.str_of("key") != Some(key) {
        return None;
    }
    let saved_unix = j.u64_of("saved_unix")?;
    if !in_window(saved_unix, now_unix) {
        return None;
    }
    let stdout = j.str_of("stdout")?.to_string();
    let stderr = j.str_of("stderr")?.to_string();
    let sum = output_sum(&stdout, &stderr);
    if j.str_of("sum")? != sum {
        return None;
    }
    Some(Entry {
        key: key.to_string(),
        saved_unix,
        node: j.str_of("node")?.to_string(),
        job_id: j.str_of("job_id")?.to_string(),
        ws: j.str_of("ws")?.to_string(),
        elapsed_ms: j.u64_of("elapsed_ms")?,
        toolver: j.str_of("toolver")?.to_string(),
        stdout,
        stderr,
    })
}

/// Removes aged cache files; called only right after a successful store. `rcache/` holds nothing
/// but regenerable results of this tool, so age alone is enough to delete.
pub fn sweep(state_dir: &Path, now_unix: u64, max_remove: usize) -> usize {
    let dir = state_dir.join("rcache");
    let Ok(rd) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for ent in rd.flatten() {
        if removed >= max_remove {
            break;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        let limit = if name.contains(".json.tmp.") {
            TMP_TTL_SECS
        } else if name.ends_with(".json") {
            TTL_SECS
        } else {
            continue;
        };
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(now_unix);
        if now_unix.saturating_sub(mtime) <= limit {
            continue;
        }
        if fs::remove_file(ent.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeFacts {
    pub os: String,
    pub arch: String,
    pub shell: String,
    pub toolver: String,
    pub recorded_unix: u64,
}

/// The same rule as `sync_lock_path`: no character that could steer a path out of `auto/`.
/// Pure: `<state>/auto/<node>.<base>.<verb>.facts.json`.
pub fn facts_path(state_dir: &Path, node: &str, base: &str, verb: &str) -> PathBuf {
    let (n, b, v) = (file_label(node), file_label(base), file_label(verb));
    state_dir
        .join("auto")
        .join(format!("{n}.{b}.{v}.facts.json"))
}

pub fn load_facts(path: &Path) -> Option<NodeFacts> {
    let j = read_json(path)?;
    if j.u64_of("v") != Some(1) {
        return None;
    }
    Some(NodeFacts {
        os: j.str_of("os")?.to_string(),
        arch: j.str_of("arch")?.to_string(),
        shell: j.str_of("shell")?.to_string(),
        toolver: j.str_of("toolver")?.to_string(),
        recorded_unix: j.u64_of("recorded_unix")?,
    })
}

/// Facts are kept per project and verb. When a run shows that the node's compiler changed, what
/// the others remember about that node is outdated, and their stored results must stop matching.
pub fn forget_old_compiler(state_dir: &Path, node: &str, toolver: &str) {
    let compiler = |t: &str| t.split("\ncargo ").next().map(str::to_string);
    let prefix = format!("{}.", file_label(node));
    let Ok(dir) = fs::read_dir(state_dir.join("auto")) else {
        return;
    };
    for path in dir.flatten().map(|e| e.path()) {
        let ours = path.file_name().is_some_and(|n| {
            let n = n.to_string_lossy();
            n.starts_with(&prefix) && n.ends_with(".facts.json")
        });
        if ours && load_facts(&path).is_some_and(|f| compiler(&f.toolver) != compiler(toolver)) {
            let _ = fs::remove_file(&path);
        }
    }
}

pub fn save_facts(path: &Path, f: &NodeFacts) -> Result<(), String> {
    let body = J::obj()
        .with("v", J::n(1))
        .with("os", J::s(f.os.as_str()))
        .with("arch", J::s(f.arch.as_str()))
        .with("shell", J::s(f.shell.as_str()))
        .with("toolver", J::s(f.toolver.as_str()))
        .with("recorded_unix", J::n(f.recorded_unix))
        .to_json();
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err("F-INPUT: facts path needs a parent dir and a name".to_string());
    };
    fs::create_dir_all(dir).map_err(|err| format!("F-IO: mkdir {}: {err}", dir.display()))?;
    let pid = std::process::id();
    let name = name.to_string_lossy().into_owned();
    let tmp = dir.join(format!("{name}.tmp.{pid}"));
    write_tmp(&tmp, &body, path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preamble {
    pub toolver: String,
    pub rest: String,
}

/// Pure: one line without its CRLF carriage return, so a Windows and a Unix node agree.
fn bare_line(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

/// Pulls the tool-version banner out of a job's stdout. The markers carry the job nonce, so output
/// printed by the build itself can never be mistaken for the banner.
pub fn split_preamble(stdout: &str, nonce: &str) -> Option<Preamble> {
    let begin = format!("PCOMPUTE-PRE-BEGIN {nonce}");
    let end = format!("PCOMPUTE-PRE-END {nonce}");
    let lines: Vec<&str> = stdout.split('\n').collect();
    let bi = lines.iter().position(|l| bare_line(l) == begin)?;
    let ei = bi + 1 + lines[bi + 1..].iter().position(|l| bare_line(l) == end)?;
    let mut banner: Vec<&str> = Vec::new();
    for l in &lines[bi + 1..ei] {
        banner.push(bare_line(l));
    }
    let toolver = banner.join("\n").trim().to_string();
    let tail = lines[ei + 1..].join("\n");
    let rest = if bi == 0 {
        tail
    } else {
        let head = lines[..bi].join("\n");
        format!("{head}\n{tail}")
    };
    Some(Preamble { toolver, rest })
}

/// Pure: same paths with the same size and content hash. mtime is left out because a copy or a
/// restored file can carry a different one with the bytes unchanged.
pub fn manifests_equal(a: &Manifest, b: &Manifest) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for ((ra, ea), (rb, eb)) in a.iter().zip(b.iter()) {
        if ra != rb || ea.size != eb.size || ea.sha256 != eb.sha256 {
            return false;
        }
    }
    true
}

/// Pure: days since 1970-01-01 to a civil date (Howard Hinnant's era arithmetic).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Pure: `"2026-12-18T14:03:07Z"`, the stamp shown on a cache hit.
pub fn utc_stamp(unix: u64) -> String {
    let (y, mo, d) = civil_from_days((unix / 86_400) as i64);
    let s = unix % 86_400;
    let (hh, mm, ss) = (s / 3600, (s % 3600) / 60, s % 60);
    format!("{y:04}-{mo:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One run proves the node's compiler changed, for every project that used that node.
    #[test]
    fn a_new_compiler_outdates_the_facts_of_every_project_on_that_node_only() {
        let dir = std::env::temp_dir().join(format!("pcompute_facts_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let save = |node: &str, base: &str, ver: &str| {
            let p = facts_path(&dir, node, base, "test");
            let f = NodeFacts {
                os: "windows".into(),
                arch: "x86_64".into(),
                shell: "cmd".into(),
                toolver: format!("rustc {ver}\ncargo {ver}"),
                recorded_unix: 1,
            };
            save_facts(&p, &f).unwrap();
            p
        };
        let other = save("n1", "projb", "1.84");
        let same = save("n1", "projc", "1.85");
        let elsewhere = save("n10", "projb", "1.84");
        forget_old_compiler(&dir, "n1", "rustc 1.85\ncargo 1.85");
        assert!(!other.exists() && same.exists() && elsewhere.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nodes_whose_names_differ_only_in_punctuation_do_not_share_files() {
        let p = |n: &str| facts_path(Path::new("s"), n, "b", "test");
        assert_ne!(p("box.1"), p("box_1"));
        let lower = |n: &str| p(n).to_string_lossy().to_lowercase();
        assert_ne!(lower("Box"), lower("box"), "NTFS would make these one file");
        assert!(p("note20u").ends_with("auto/note20u.b.test.facts.json"));
    }
    use crate::proto::FileEntry;
    use std::time::Duration;

    /// Per-test temp folder, removed on drop.
    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tmp_dir(tag: &str) -> Tmp {
        let name = format!("pcompute_rcache_test_{tag}_{}", std::process::id());
        let p = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }

    fn set_mtime(path: &Path, unix: u64) {
        let f = fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_secs(unix))
            .unwrap();
    }

    /// A 64-char stand-in for a real file sha, distinct per `c`.
    fn sha_of(c: char) -> String {
        c.to_string().repeat(64)
    }

    /// Owned fingerprint input so a test can vary one field at a time.
    struct Fp {
        node: String,
        os: String,
        arch: String,
        toolver: String,
        shell: String,
        subdir: String,
        cargo_args: Vec<String>,
        env: Vec<(String, String)>,
        threads: Option<u32>,
        manifest: Manifest,
    }

    impl Fp {
        fn new() -> Self {
            let mut manifest = Manifest::new();
            let sha = sha_of('a');
            manifest.insert(
                "Cargo.lock".to_string(),
                FileEntry {
                    size: 3,
                    mtime_ns: 111,
                    sha256: sha,
                },
            );
            Fp {
                node: "n1".into(),
                os: "linux".into(),
                arch: "aarch64".into(),
                toolver: "rustc 1.80.0\ncargo 1.80.0".into(),
                shell: "bash".into(),
                subdir: "sub".into(),
                cargo_args: vec!["check".into(), "--all".into()],
                env: vec![("A".into(), "1".into()), ("B".into(), "2".into())],
                threads: None,
                manifest,
            }
        }

        fn key(&self) -> String {
            fingerprint_key(&FpInput {
                node: &self.node,
                os: &self.os,
                arch: &self.arch,
                toolver: &self.toolver,
                shell: &self.shell,
                subdir: &self.subdir,
                cargo_args: &self.cargo_args,
                env: &self.env,
                threads: self.threads,
                manifest: &self.manifest,
            })
        }
    }

    fn sample_entry(key: &str, saved_unix: u64) -> Entry {
        Entry {
            key: key.to_string(),
            saved_unix,
            node: "n1".into(),
            job_id: "pc-7".into(),
            ws: "ws1".into(),
            elapsed_ms: 4321,
            toolver: "rustc 1.80.0\ncargo 1.80.0".into(),
            stdout: "ok\n\"quoted\" 한글\n".into(),
            stderr: "warn\n".into(),
        }
    }

    #[test]
    fn fingerprint_layout_is_length_prefixed_and_stable() {
        fn s(x: &str) -> Vec<u8> {
            let mut v = (x.len() as u32).to_le_bytes().to_vec();
            v.extend_from_slice(x.as_bytes());
            v
        }
        let mut f = Fp::new();
        // subdir slashes and env order must not leak into the bytes.
        f.subdir = "/sub/".into();
        f.env = vec![("B".into(), "2".into()), ("A".into(), "1".into())];

        let mut want = b"PCFP1\n".to_vec();
        want.extend(s("n1"));
        want.extend(s("linux"));
        want.extend(s("aarch64"));
        want.extend(s("rustc 1.80.0\ncargo 1.80.0"));
        want.extend(s("bash"));
        want.extend(s("sub"));
        want.extend(2u32.to_le_bytes());
        want.extend(s("check"));
        want.extend(s("--all"));
        want.extend(2u32.to_le_bytes());
        want.extend(s("B"));
        want.extend(s("2"));
        want.extend(s("A"));
        want.extend(s("1"));
        want.extend(0u32.to_le_bytes());
        want.extend(1u64.to_le_bytes());
        want.extend(s("Cargo.lock"));
        want.extend(3u64.to_le_bytes());
        want.extend(s(&sha_of('a')));

        let got = fingerprint_bytes(&FpInput {
            node: &f.node,
            os: &f.os,
            arch: &f.arch,
            toolver: &f.toolver,
            shell: &f.shell,
            subdir: &f.subdir,
            cargo_args: &f.cargo_args,
            env: &f.env,
            threads: f.threads,
            manifest: &f.manifest,
        });
        assert_eq!(got, want);
        assert_eq!(f.key(), hex_of(&want));
    }

    #[test]
    fn any_single_input_change_changes_the_key() {
        let base = Fp::new().key();
        let mut cases: Vec<(&str, Fp)> = Vec::new();

        let mut f = Fp::new();
        f.manifest.get_mut("Cargo.lock").unwrap().sha256 = sha_of('b');
        cases.push(("sha", f));

        let mut f = Fp::new();
        let e = f.manifest.remove("Cargo.lock").unwrap();
        f.manifest.insert("Cargo.lock2".into(), e);
        cases.push(("file name", f));

        let mut f = Fp::new();
        let sha = sha_of('c');
        f.manifest.insert(
            "src/a.rs".into(),
            FileEntry {
                size: 1,
                mtime_ns: 5,
                sha256: sha,
            },
        );
        cases.push(("file added", f));

        let mut f = Fp::new();
        f.manifest.remove("Cargo.lock");
        cases.push(("file removed", f));

        let mut f = Fp::new();
        f.cargo_args = vec!["chec".into(), "--all".into()];
        cases.push(("arg byte", f));

        let mut f = Fp::new();
        f.cargo_args = vec!["ab".into(), "c".into()];
        cases.push(("arg boundary 1", f));

        let mut f = Fp::new();
        f.cargo_args = vec!["a".into(), "bc".into()];
        cases.push(("arg boundary 2", f));

        let mut f = Fp::new();
        f.env[0].1 = "9".into();
        cases.push(("env value", f));

        let mut f = Fp::new();
        f.env[0].0 = "Z".into();
        cases.push(("env key", f));

        let mut f = Fp::new();
        f.threads = Some(4);
        cases.push(("threads", f));

        let mut f = Fp::new();
        f.subdir = "sub2".into();
        cases.push(("subdir", f));

        let mut f = Fp::new();
        f.node = "n2".into();
        cases.push(("node", f));

        let mut f = Fp::new();
        f.os = "windows".into();
        cases.push(("os", f));

        let mut f = Fp::new();
        f.arch = "x86_64".into();
        cases.push(("arch", f));

        let mut f = Fp::new();
        f.toolver = "rustc 1.81.0\ncargo 1.80.0".into();
        cases.push(("toolver", f));

        let mut f = Fp::new();
        f.shell = "sh".into();
        cases.push(("shell", f));

        for (what, c) in &cases {
            assert_ne!(c.key(), base, "{what} did not change the key");
        }
        assert_eq!(base.len(), 64);
    }

    #[test]
    fn mtime_does_not_change_the_key_but_env_order_does() {
        let base = Fp::new().key();

        let mut f = Fp::new();
        f.manifest.get_mut("Cargo.lock").unwrap().mtime_ns = 999_999;
        assert_eq!(f.key(), base);

        let mut f = Fp::new();
        f.env = vec![("K".into(), "a".into()), ("K".into(), "b".into())];
        let last_is_b = f.key();
        f.env.reverse();
        assert_ne!(f.key(), last_is_b, "the last value of a name wins");

        let mut f = Fp::new();
        f.subdir = "/sub/".into();
        let mut g = Fp::new();
        g.subdir = "sub".into();
        assert_eq!(f.key(), g.key());
    }

    #[test]
    fn entry_round_trips_through_store_and_load() {
        let d = tmp_dir("round_trip");
        let k = sha_of('a');
        let e = sample_entry(&k, 1_000);
        store(&d.0, &e).unwrap();
        assert_eq!(load(&d.0, &k, 1_000), Some(e));
    }

    #[test]
    fn expired_future_and_foreign_entries_are_misses() {
        let d = tmp_dir("misses");
        let k = sha_of('a');
        let now = 1_000_000u64;
        store(&d.0, &sample_entry(&k, now)).unwrap();
        assert!(load(&d.0, &k, now).is_some());

        assert_eq!(load(&d.0, &k, now + TTL_SECS + 1), None);
        assert_eq!(load(&d.0, &k, now - 301), None);

        let from = entry_path(&d.0, &k);
        let to = entry_path(&d.0, &sha_of('b'));
        fs::rename(&from, &to).unwrap();
        assert_eq!(load(&d.0, &sha_of('b'), now), None);
    }

    #[test]
    fn damaged_entries_are_misses_not_errors() {
        let d = tmp_dir("damaged");
        let now = 1_000_000u64;
        let dir = d.0.join("rcache");
        fs::create_dir_all(&dir).unwrap();

        let k_empty = sha_of('0');
        fs::write(entry_path(&d.0, &k_empty), b"").unwrap();
        assert_eq!(load(&d.0, &k_empty, now), None);

        let k_trunc = sha_of('1');
        fs::write(entry_path(&d.0, &k_trunc), b"{\"v\":1,\"key\":\"").unwrap();
        assert_eq!(load(&d.0, &k_trunc, now), None);

        let k_good = sha_of('2');
        let good = entry_json(&sample_entry(&k_good, now));
        fs::write(entry_path(&d.0, &k_good), good.to_json()).unwrap();
        assert!(load(&d.0, &k_good, now).is_some());

        let k_ver = sha_of('3');
        let mut bad = good.clone();
        bad.set("key", J::s(k_ver.as_str()));
        bad.set("v", J::n(2));
        fs::write(entry_path(&d.0, &k_ver), bad.to_json()).unwrap();
        assert_eq!(load(&d.0, &k_ver, now), None);

        let k_sum = sha_of('4');
        let mut bad = good.clone();
        bad.set("key", J::s(k_sum.as_str()));
        bad.set("sum", J::s(sha_of('f')));
        fs::write(entry_path(&d.0, &k_sum), bad.to_json()).unwrap();
        assert_eq!(load(&d.0, &k_sum, now), None);

        let k_big = sha_of('5');
        let big = fs::File::create(entry_path(&d.0, &k_big)).unwrap();
        big.set_len(MAX_ENTRY_FILE_BYTES as u64 + 1).unwrap();
        assert_eq!(load(&d.0, &k_big, now), None);
    }

    #[test]
    fn oversized_output_is_not_stored() {
        let d = tmp_dir("oversized");
        let k = sha_of('a');
        let mut e = sample_entry(&k, 1_000);
        e.stdout = "x".repeat(MAX_ENTRY_OUTPUT_BYTES);
        e.stderr = "y".to_string();
        assert!(store(&d.0, &e).is_err());
        assert!(!entry_path(&d.0, &k).exists());
    }

    #[test]
    fn store_replaces_atomically_and_leaves_no_temp_file() {
        let d = tmp_dir("replace");
        let k = sha_of('a');
        store(&d.0, &sample_entry(&k, 1_000)).unwrap();
        let second = Entry {
            stdout: "second\n".into(),
            ..sample_entry(&k, 2_000)
        };
        store(&d.0, &second).unwrap();
        assert_eq!(load(&d.0, &k, 2_000), Some(second));

        let mut names: Vec<String> = Vec::new();
        for ent in fs::read_dir(d.0.join("rcache")).unwrap() {
            let n = ent.unwrap().file_name().to_string_lossy().into_owned();
            names.push(n);
        }
        assert_eq!(names.len(), 1, "unexpected files: {names:?}");
        assert!(!names[0].contains(".tmp."), "temp file left: {names:?}");
    }

    #[test]
    fn sweep_removes_only_old_cache_files() {
        let d = tmp_dir("sweep");
        let now = 1_700_000_000u64;
        let dir = d.0.join("rcache");
        fs::create_dir_all(&dir).unwrap();

        let old = dir.join(format!("{}.json", sha_of('1')));
        let fresh = dir.join(format!("{}.json", sha_of('2')));
        let other = dir.join("keep.txt");
        fs::write(&old, b"{}").unwrap();
        fs::write(&fresh, b"{}").unwrap();
        fs::write(&other, b"{}").unwrap();
        set_mtime(&old, now - 25 * 3600);
        set_mtime(&fresh, now - 3600);
        set_mtime(&other, now - 25 * 3600);

        // max_remove caps one call; the recent file and the foreign name stay.
        assert_eq!(sweep(&d.0, now, 0), 0);
        assert_eq!(sweep(&d.0, now, 1), 1);
        assert!(!old.exists());
        assert!(fresh.exists());
        assert!(other.exists());

        let old2 = dir.join(format!("{}.json", sha_of('3')));
        fs::write(&old2, b"{}").unwrap();
        set_mtime(&old2, now - 25 * 3600);
        assert_eq!(sweep(&d.0, now, 1), 1);
        assert_eq!(sweep(&d.0, now, 10), 0);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }

    #[test]
    fn a_new_compiler_drops_what_the_other_verbs_remember() {
        let d = tmp_dir("old_compiler");
        let facts = |toolver: &str| NodeFacts {
            os: "linux".into(),
            arch: "aarch64".into(),
            shell: "sh".into(),
            toolver: toolver.into(),
            recorded_unix: 1,
        };
        let path = |v: &str| facts_path(&d.0, "n", "p", v);
        save_facts(&path("test"), &facts("rustc 1\nhost: h\ncargo 1")).unwrap();
        save_facts(&path("check"), &facts("rustc 2\nhost: h\ncargo 2")).unwrap();
        forget_old_compiler(&d.0, "n", "rustc 2\nhost: h\ncargo 2\nclippy 2");
        assert_eq!(load_facts(&path("test")), None);
        assert!(load_facts(&path("check")).is_some());
    }

    #[test]
    fn facts_round_trip_and_damage_is_a_miss() {
        let d = tmp_dir("facts");
        let p = facts_path(&d.0, "n:1", "proj", "check");
        assert_eq!(
            p,
            d.0.join("auto").join("n_1-c96504c8.proj.check.facts.json")
        );
        let f = NodeFacts {
            os: "linux".into(),
            arch: "aarch64".into(),
            shell: "bash".into(),
            toolver: "rustc 1.80.0\ncargo 1.80.0".into(),
            recorded_unix: 1_700_000_000,
        };
        save_facts(&p, &f).unwrap();
        assert_eq!(load_facts(&p), Some(f));

        fs::write(&p, b"not json").unwrap();
        assert_eq!(load_facts(&p), None);

        let bad = J::obj()
            .with("v", J::n(2))
            .with("os", J::s("linux"))
            .with("arch", J::s("aarch64"))
            .with("shell", J::s("bash"))
            .with("toolver", J::s("x"))
            .with("recorded_unix", J::n(1));
        fs::write(&p, bad.to_json()).unwrap();
        assert_eq!(load_facts(&p), None);

        let missing = d.0.join("auto").join("absent.facts.json");
        assert_eq!(load_facts(&missing), None);
    }

    #[test]
    fn preamble_is_split_on_exact_nonce_lines() {
        let nonce = "9f3a";
        // BEGIN/END lines may end in CR; the banner lines join with plain LF.
        let mut out = String::from("before\n");
        out.push_str(&format!("PCOMPUTE-PRE-BEGIN {nonce}\r\n"));
        out.push_str("rustc 1.80.0\ncargo 1.80.0\r\n");
        out.push_str(&format!("PCOMPUTE-PRE-END {nonce}\r\n"));
        out.push_str("body\n");
        let p = split_preamble(&out, nonce).unwrap();
        assert_eq!(p.toolver, "rustc 1.80.0\ncargo 1.80.0");
        assert_eq!(p.rest, "before\nbody\n");

        let mut wrong_nonce = String::from("PCOMPUTE-PRE-BEGIN 9f3b\n");
        wrong_nonce.push_str("rustc 1.80.0\nPCOMPUTE-PRE-END 9f3b\nx\n");
        assert_eq!(split_preamble(&wrong_nonce, nonce), None);

        let mut no_end = String::from("PCOMPUTE-PRE-BEGIN 9f3a\n");
        no_end.push_str("rustc 1.80.0\nbody\n");
        assert_eq!(split_preamble(&no_end, nonce), None);

        let mut no_begin = String::from("rustc 1.80.0\n");
        no_begin.push_str("PCOMPUTE-PRE-END 9f3a\nbody\n");
        assert_eq!(split_preamble(&no_begin, nonce), None);
    }

    #[test]
    fn utc_stamp_matches_known_instants() {
        assert_eq!(utc_stamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_stamp(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(utc_stamp(951_782_400), "2000-02-29T00:00:00Z");
    }
}
