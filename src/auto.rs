//! `pcompute cargo` planning: options, project root, workspace names, job script. Pure except `find_project_root`.
//! Invariant: only tokens before the first non-option token belong to `pcompute`; the rest, `--`
//! included, goes to cargo verbatim.

use crate::sha256::hex_of;
use std::path::{Component, Path, PathBuf};

/// The walk stops after this many parents so a broken mount cannot spin forever.
const MAX_ROOT_WALK: usize = 32;
/// 24 + 1 + 8 (`ws_base`) + 8 (`-<epoch>-s<k>`) stays inside `valid_ident`'s 48 bytes.
const MAX_STEM_BYTES: usize = 24;

/// Split of `pcompute cargo` argv: pcompute's own options first, cargo's tokens from the first
/// non-option on (cargo has its own `--config`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoInvocation {
    pub node: Option<String>,
    pub fresh: bool,
    pub no_wait: bool,
    pub slot_wait_secs: Option<u64>,
    pub timeout_secs: Option<u64>,
    pub threads: Option<u32>,
    pub tail: Option<u64>,
    pub config: Option<String>,
    pub env: Vec<(String, String)>,
    pub cargo_args: Vec<String>,
    pub verb: String,
    pub cacheable: bool,
}

/// Pure: value of a pcompute option; a missing value is an input error, never a silent default.
fn option_value<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str, String> {
    args.get(i + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("F-INPUT: {flag} needs a value"))
}

/// Pure: numeric option value.
fn option_number(flag: &str, value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("F-INPUT: {flag} needs a number"))
}

/// Pure: parse the argv of `pcompute cargo` up to the first token that does not start with `-`.
pub fn parse_cargo_invocation(args: &[String]) -> Result<CargoInvocation, String> {
    let mut inv = CargoInvocation {
        node: None,
        fresh: false,
        no_wait: false,
        slot_wait_secs: None,
        timeout_secs: None,
        threads: None,
        tail: None,
        config: None,
        env: Vec::new(),
        cargo_args: Vec::new(),
        verb: String::new(),
        cacheable: false,
    };
    let mut i = 0usize;
    while i < args.len() {
        let t = args[i].as_str();
        if !t.starts_with('-') {
            // A toolchain token (`+nightly`) and the verb start cargo's share of the line.
            inv.cargo_args = args[i..].to_vec();
            break;
        }
        match t {
            "--fresh" => {
                inv.fresh = true;
                i += 1;
            }
            "--no-wait" => {
                inv.no_wait = true;
                i += 1;
            }
            "--node" => {
                inv.node = Some(option_value(args, i, t)?.to_string());
                i += 2;
            }
            "--config" => {
                inv.config = Some(option_value(args, i, t)?.to_string());
                i += 2;
            }
            "--slot-wait" => {
                inv.slot_wait_secs = Some(option_number(t, option_value(args, i, t)?)?);
                i += 2;
            }
            "--timeout" => {
                inv.timeout_secs = Some(option_number(t, option_value(args, i, t)?)?);
                i += 2;
            }
            "--tail" => {
                inv.tail = Some(option_number(t, option_value(args, i, t)?)?);
                i += 2;
            }
            "--threads" => {
                let v = option_number(t, option_value(args, i, t)?)?;
                inv.threads = Some(
                    u32::try_from(v.max(1)).map_err(|_| format!("F-INPUT: {t} needs a number"))?,
                );
                i += 2;
            }
            "--env" => {
                let raw = option_value(args, i, t)?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("F-INPUT: {t} needs a value"))?;
                inv.env.push((k.to_string(), v.to_string()));
                i += 2;
            }
            other => {
                return Err(format!(
                    "F-INPUT: unknown pcompute option {other} before the cargo subcommand"
                ));
            }
        }
    }
    if inv.cargo_args.is_empty() {
        return Err("F-INPUT: pcompute cargo needs a cargo subcommand".into());
    }
    inv.verb = inv
        .cargo_args
        .iter()
        .find(|a| !a.starts_with('+') && !a.starts_with('-'))
        .cloned()
        .ok_or_else(|| "F-INPUT: pcompute cargo needs a cargo subcommand".to_string())?;
    // Only verbs that answer a question about the tree can be answered from a stored result. Not
    // with `--fix`, which rewrites the node's copy, and not with `+toolchain`: the version probe
    // sees the default toolchain, so an updated `+nightly` would go unnoticed.
    let has = |flag: &str| inv.cargo_args.iter().any(|a| a == flag);
    inv.cacheable = (matches!(inv.verb.as_str(), "check" | "clippy" | "test")
        || (inv.verb == "fmt" && has("--check")))
        && !has("--fix")
        && !inv.cargo_args[0].starts_with('+');
    Ok(inv)
}

/// The highest folder with a Cargo.toml at or above `cwd`, looking no further up than the checkout
/// it is in. Never the checkout itself when it is not a Cargo project: a small tool kept inside a
/// repository of notes or state must not upload all of that. Path dependencies outside the
/// returned folder are therefore not sent, and cargo on the node says so.
pub fn find_project_root(cwd: &Path) -> Result<PathBuf, String> {
    let mut top_cargo: Option<PathBuf> = None;
    let mut cur = cwd.to_path_buf();
    for _ in 0..MAX_ROOT_WALK {
        if cur.join("Cargo.toml").exists() {
            top_cargo = Some(cur.clone());
        }
        if cur.join(".git").exists() {
            break;
        }
        let parent = match cur.parent() {
            Some(p) => p.to_path_buf(),
            None => break,
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    top_cargo.ok_or_else(|| format!("F-INPUT: no Cargo.toml at or above {}", cwd.display()))
}

/// Pure: a stray Cargo.toml in the home folder (or above it) would make everything the user owns
/// the "project", so such a root is refused.
pub fn refuse_home_root(root: &Path, home: &Path) -> Result<(), String> {
    if home.starts_with(root) {
        return Err(format!(
            "F-INPUT: refusing to upload {}: it contains the home folder",
            root.display()
        ));
    }
    Ok(())
}

/// Pure: `cwd` relative to `root` with `/` separators (empty when `cwd == root`).
pub fn subdir_of(root: &Path, cwd: &Path) -> Result<String, String> {
    let outside = || format!("F-INPUT: {} is not under {}", cwd.display(), root.display());
    let rel = cwd.strip_prefix(root).map_err(|_| outside())?;
    let mut parts: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => parts.push(
                seg.to_str()
                    .ok_or_else(|| format!("F-INPUT: non-UTF-8 path under {}", root.display()))?
                    .to_string(),
            ),
            Component::CurDir => {}
            _ => return Err(outside()),
        }
    }
    Ok(parts.join("/"))
}

/// Pure: number of path segments in a `subdir_of` result.
pub fn subdir_depth(subdir: &str) -> usize {
    subdir.split('/').filter(|s| !s.is_empty()).count()
}

/// Pure: stable workspace base name. The hash of the lowercased canonical root keeps two checkouts
/// with the same folder name apart; the 24-byte stem keeps `ws_name` inside `valid_ident`'s 48 bytes.
pub fn ws_base(root_canonical: &str, root_name: &str) -> String {
    let mut stem = String::new();
    for c in root_name.to_ascii_lowercase().chars() {
        let mapped = if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
            c
        } else {
            '-'
        };
        if mapped == '-' && stem.ends_with('-') {
            continue;
        }
        stem.push(mapped);
    }
    let trimmed = stem.trim_matches(&['-', '_'][..]);
    let mut cut: String = trimmed.chars().take(MAX_STEM_BYTES).collect();
    while cut.ends_with('-') {
        cut.truncate(cut.len() - 1);
    }
    let stem = if cut.is_empty() {
        "ws".to_string()
    } else {
        cut
    };
    let hash = hex_of(root_canonical.to_lowercase().as_bytes());
    let hash8: String = hash.chars().take(8).collect();
    format!("{stem}-{hash8}")
}

/// Pure: the remote workspace name for one `(base, epoch, slot)`; 41 bytes at most.
pub fn ws_name(base: &str, epoch: &str, slot: u32) -> String {
    format!("{base}-{epoch}-s{slot}")
}

/// Pure: the remote job script. The probe block is bracketed by the nonce so the client can strip
/// it from the captured output; `cargo_line` is last because its exit code is the job's. No line
/// depends on the shell: the daemon rewrites line endings for cmd.
pub fn build_job_script(
    delete_lines: &[String],
    nonce: &str,
    verb: &str,
    cargo_line: &str,
) -> String {
    let mut lines: Vec<String> = delete_lines.to_vec();
    lines.push(format!("echo PCOMPUTE-PRE-BEGIN {nonce}"));
    lines.push("rustc -vV".into());
    lines.push("cargo -V".into());
    if verb == "clippy" {
        lines.push("cargo clippy -V".into());
    }
    if verb == "fmt" {
        lines.push("cargo fmt --version".into());
    }
    lines.push(format!("echo PCOMPUTE-PRE-END {nonce}"));
    lines.push(cargo_line.to_string());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vsm::valid_ident;
    use std::fs;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("pcompute_auto_test_{tag}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn owned(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_string()).collect()
    }

    fn inv(args: &[&str]) -> CargoInvocation {
        parse_cargo_invocation(&owned(args)).unwrap()
    }

    #[test]
    fn pcompute_options_end_at_the_cargo_subcommand() {
        let i = inv(&["--node", "note20u", "--fresh", "test", "--", "--nocapture"]);
        assert_eq!(
            (i.node.as_deref(), i.config, i.verb.as_str()),
            (Some("note20u"), None, "test")
        );
        assert!(i.fresh);
        assert_eq!(i.verb, "test");
        assert_eq!(i.cargo_args, vec!["test", "--", "--nocapture"]);
        assert!(i.cacheable);
    }

    #[test]
    fn cargo_own_config_flag_is_left_to_cargo() {
        let i = inv(&["check", "--config", "a=b"]);
        assert_eq!(i.config, None);
        assert_eq!(i.cargo_args, vec!["check", "--config", "a=b"]);
        assert_eq!(i.verb, "check");
    }

    #[test]
    fn toolchain_token_starts_the_cargo_arguments() {
        let i = inv(&["+nightly", "clippy", "-p", "x"]);
        assert_eq!(i.verb, "clippy");
        assert_eq!(i.cargo_args, vec!["+nightly", "clippy", "-p", "x"]);
        assert_eq!(i.node, None);
    }

    #[test]
    fn only_checks_are_cacheable() {
        assert!(!inv(&["build"]).cacheable);
        assert!(!inv(&["run"]).cacheable);
        assert!(!inv(&["fmt"]).cacheable);
        assert!(inv(&["fmt", "--check"]).cacheable);
        assert!(inv(&["fmt", "--", "--check"]).cacheable);
        assert!(inv(&["check"]).cacheable);
        assert!(inv(&["clippy"]).cacheable);
        assert!(inv(&["test"]).cacheable);
        assert!(!inv(&["clippy", "--fix"]).cacheable);
        assert!(!inv(&["+nightly", "test"]).cacheable);
    }

    #[test]
    fn bad_pcompute_options_are_input_errors() {
        let cases: [&[&str]; 5] = [
            &[],
            &["--node"],
            &["--threads", "x", "test"],
            &["--bogus", "test"],
            &["--env", "novalue", "test"],
        ];
        for case in cases {
            let err = parse_cargo_invocation(&owned(case)).unwrap_err();
            assert!(err.starts_with("F-INPUT"), "{case:?} -> {err}");
        }
    }

    #[test]
    fn root_is_the_highest_cargo_project_inside_the_checkout() {
        let tmp = TempDir::new("root_git");
        let base = fs::canonicalize(&tmp.0).unwrap();
        let r = base.join("r");
        fs::create_dir_all(r.join(".git")).unwrap();
        fs::create_dir_all(r.join("a").join("src")).unwrap();
        fs::write(r.join("Cargo.toml"), "[package]\nname = \"r\"\n").unwrap();
        fs::write(r.join("a").join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        let cwd = r.join("a").join("src");
        assert_eq!(find_project_root(&cwd).unwrap(), r);
        assert_eq!(subdir_of(&r, &cwd).unwrap(), "a/src");
        assert_eq!(subdir_depth("a/src"), 2);
        assert_eq!(subdir_of(&r, &r).unwrap(), "");

        // A checkout that is not a Cargo project: only the tool inside it is the project.
        let state = base.join("state");
        let tool = state.join("tools").join("t");
        fs::create_dir_all(state.join(".git")).unwrap();
        fs::create_dir_all(tool.join("src")).unwrap();
        fs::write(tool.join("Cargo.toml"), "[package]\nname = \"t\"\n").unwrap();
        assert_eq!(find_project_root(&tool.join("src")).unwrap(), tool);
        assert_eq!(subdir_depth(""), 0);
    }

    #[test]
    fn root_falls_back_to_the_highest_cargo_toml() {
        let tmp = TempDir::new("root_nogit");
        let base = fs::canonicalize(&tmp.0).unwrap();
        let r = base.join("r");
        fs::create_dir_all(r.join("a")).unwrap();
        fs::write(r.join("Cargo.toml"), "[package]\nname = \"r\"\n").unwrap();
        fs::write(r.join("a").join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        assert_eq!(find_project_root(&r.join("a")).unwrap(), r);
    }

    #[test]
    fn a_root_that_holds_the_home_folder_is_refused() {
        let home = Path::new("/x/home/me");
        for root in ["/x/home/me", "/x/home", "/"] {
            let err = refuse_home_root(Path::new(root), home).unwrap_err();
            assert!(err.starts_with("F-INPUT: refusing to upload"), "{err}");
        }
        for root in ["/x/home/me/p", "/x/home/you", "/y"] {
            assert!(refuse_home_root(Path::new(root), home).is_ok(), "{root}");
        }
    }

    #[test]
    fn a_directory_without_cargo_toml_is_refused() {
        let tmp = TempDir::new("root_none");
        let err = find_project_root(&tmp.0).unwrap_err();
        assert!(err.starts_with("F-INPUT"), "{err}");
    }

    #[test]
    fn workspace_names_are_stable_valid_and_short() {
        let a = ws_base("C:\\X\\My Repo!!", "My Repo!!");
        assert_eq!(a, ws_base("C:\\X\\My Repo!!", "My Repo!!"));
        assert!(a.starts_with("my-repo-"), "{a}");
        assert_eq!(a.len(), "my-repo-".len() + 8);
        assert!(a["my-repo-".len()..].chars().all(|c| c.is_ascii_hexdigit()));
        let lower = ws_base("C:\\X\\Repo", "Repo");
        assert_eq!(lower, ws_base("c:\\x\\repo", "repo"));
        assert!(valid_ident(&ws_name(&lower, "0a1f", 1)));
        let long = "x".repeat(80);
        let cases = [
            ("CON", "C:\\X\\CON"),
            ("한글", "C:\\X\\한글"),
            (long.as_str(), "C:\\X\\long"),
        ];
        for (name, path) in cases {
            let ws = ws_name(&ws_base(path, name), "0a1f", 1);
            assert!(ws.len() <= 42, "{ws} is {} bytes", ws.len());
            assert!(valid_ident(&ws), "{ws}");
        }
    }

    #[test]
    fn job_script_puts_deletes_then_probe_then_cargo() {
        let deletes = vec!["rm -f a.rs".to_string(), "rm -f b.rs".to_string()];
        let clippy = build_job_script(&deletes, "pc_1", "clippy", "cargo clippy --offline");
        let lines: Vec<&str> = clippy.lines().collect();
        assert_eq!(
            lines,
            vec![
                "rm -f a.rs",
                "rm -f b.rs",
                "echo PCOMPUTE-PRE-BEGIN pc_1",
                "rustc -vV",
                "cargo -V",
                "cargo clippy -V",
                "echo PCOMPUTE-PRE-END pc_1",
                "cargo clippy --offline",
            ]
        );
        assert_eq!(lines.last().copied(), Some("cargo clippy --offline"));

        let fmt = build_job_script(&[], "pc_1", "fmt", "cargo fmt --check");
        let flines: Vec<&str> = fmt.lines().collect();
        assert_eq!(flines.len(), 6);
        assert_eq!(flines[3], "cargo fmt --version");
        assert!(!flines.iter().any(|l| l.starts_with("cargo clippy")));
        assert_eq!(flines.last().copied(), Some("cargo fmt --check"));

        let build = build_job_script(&[], "pc_1", "build", "cargo build");
        let blines: Vec<&str> = build.lines().collect();
        assert_eq!(blines.len(), 5);
        assert!(!blines.iter().any(|l| l.starts_with("cargo clippy")));
        assert!(!blines.iter().any(|l| l.starts_with("cargo fmt")));
        assert_eq!(blines.last().copied(), Some("cargo build"));
    }
}
