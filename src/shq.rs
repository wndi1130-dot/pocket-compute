//! Quoting rules for scripts that run on a node.
//!
//! Invariant: only paths that pass `scriptable_rel` reach a generated delete line, so
//! those lines never need a character from the shell's metacharacter set.

use crate::vsm::valid_ident;

/// Pure: join `argv` into one command line for `shell` (sh, bash or cmd). A node runs
/// the result from a script file (run.cmd after `@echo off` and `chcp 65001`, run.sh),
/// so cmd follows batch-file rules and sh follows POSIX single quoting.
pub fn quote_argv(argv: &[String], shell: &str) -> Result<String, String> {
    if argv.is_empty() {
        return Err("F-QUOTE: empty command".to_string());
    }
    for (i, arg) in argv.iter().enumerate() {
        if arg.chars().any(|c| c.is_ascii_control()) {
            return Err(format!("F-QUOTE: control character in argument {i}"));
        }
    }
    match shell {
        "sh" | "bash" => {
            let mut parts = Vec::with_capacity(argv.len());
            for (i, arg) in argv.iter().enumerate() {
                // In command position `A=1` is an assignment, not a program.
                parts.push(if i == 0 && arg.contains('=') {
                    sh_wrap(arg)
                } else {
                    sh_quote(arg)
                });
            }
            Ok(parts.join(" "))
        }
        "cmd" => {
            let mut parts = Vec::with_capacity(argv.len());
            for (i, arg) in argv.iter().enumerate() {
                parts.push(cmd_quote(i, arg)?);
            }
            Ok(parts.join(" "))
        }
        other => Err(format!(
            "F-QUOTE: the -- form supports cmd, sh and bash; use --cmd for {other}"
        )),
    }
}

/// Pure: a relative path may go into a generated delete line only if it needs no
/// quoting at all; `safe_rel_path` is wider and would let `%`, `^`, `'`, `$` through.
pub fn scriptable_rel(rel: &str) -> bool {
    if rel.is_empty() || rel.len() > 240 {
        return false;
    }
    if !rel.chars().all(is_rel_safe) {
        return false;
    }
    if rel.starts_with('/') || rel.ends_with('/') {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Pure: one delete line per path, relative to the job folder as seen from the folder
/// `up_levels` below it. A line ends the script with 97 if the file survives, so the
/// real command never starts while a removed file is still there.
pub fn delete_lines(rels: &[String], shell: &str, up_levels: usize) -> Result<Vec<String>, String> {
    if rels.iter().any(|r| !scriptable_rel(r)) {
        return Err("F-QUOTE: unscriptable path".to_string());
    }
    match shell {
        "cmd" => {
            let head = if up_levels == 0 {
                ".\\".to_string()
            } else {
                "..\\".repeat(up_levels)
            };
            let mut lines = Vec::with_capacity(rels.len());
            for rel in rels {
                // The path always starts with `.\` or `..\`, so `del` never sees an option.
                let p = format!("{head}{}", rel.replace('/', "\\"));
                let q = format!("\"{p}\"");
                lines.push(format!("del /f /q /a {q} 2>nul & if exist {q} exit 97"));
            }
            Ok(lines)
        }
        "sh" | "bash" => {
            let head = if up_levels == 0 {
                "./".to_string()
            } else {
                "../".repeat(up_levels)
            };
            let mut lines = Vec::with_capacity(rels.len());
            for rel in rels {
                // `scriptable_rel` keeps `'` out, so the single-quoted path cannot end early.
                lines.push(format!("rm -f -- '{head}{rel}' || exit 97"));
            }
            Ok(lines)
        }
        other => Err(format!(
            "F-QUOTE: the -- form supports cmd, sh and bash; use --cmd for {other}"
        )),
    }
}

/// Pure: one line per folder, children first. Only an empty folder goes: `rd` and `rmdir` refuse
/// the others, and what a job left in there is not ours to judge.
pub fn remove_empty_dir_lines(
    dirs: &[String],
    shell: &str,
    up_levels: usize,
) -> Result<Vec<String>, String> {
    if dirs.iter().any(|d| !scriptable_rel(d)) {
        return Err("F-QUOTE: unscriptable path".to_string());
    }
    let cmd = shell == "cmd";
    let (here, up) = if cmd { (".\\", "..\\") } else { ("./", "../") };
    let head = match up_levels {
        0 => here.to_string(),
        n => up.repeat(n),
    };
    let line = |d: &String| {
        if cmd {
            format!("rd \"{head}{}\" 2>nul", d.replace('/', "\\"))
        } else {
            format!("rmdir -- '{head}{d}' 2>/dev/null || true")
        }
    };
    Ok(dirs.iter().map(line).collect())
}

/// Pure: removes a sibling workspace `up_levels` above the job folder. Best effort: a leftover
/// only costs disk. `valid_ident` admits no separator, dot, quote or space, so the line can name
/// nothing but one folder next to the job's own.
pub fn remove_workspace_line(ws: &str, shell: &str, up_levels: usize) -> Option<String> {
    if !valid_ident(ws) || up_levels == 0 {
        return None;
    }
    match shell {
        "cmd" => {
            let up = "..\\".repeat(up_levels);
            Some(format!("rmdir /s /q \"{up}{ws}\" 2>nul"))
        }
        "sh" | "bash" => Some(format!("rm -rf -- '{}{ws}'", "../".repeat(up_levels))),
        _ => None,
    }
}

fn is_rel_safe(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | ' ' | '+' | '@' | '-')
}

fn is_sh_safe(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-')
}

fn is_cmd_safe(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '+' | ':' | '.' | '/' | '\\' | '-')
}

fn sh_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    if arg.chars().all(is_sh_safe) {
        return arg.to_string();
    }
    sh_wrap(arg)
}

fn sh_wrap(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for c in arg.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

fn cmd_quote(i: usize, arg: &str) -> Result<String, String> {
    // cmd.exe drops an embedded quote and mangles the rest of the line, so refuse.
    if arg.contains('"') {
        return Err(format!(
            "F-QUOTE: argument {i} contains a double quote, which cmd.exe cannot carry safely; use single quotes inside it or pass --cmd"
        ));
    }
    // A batch file reads `%` as a variable reference, so a literal one must be doubled.
    let doubled = arg.replace('%', "%%");
    // In command position cmd splits at `/`, skips a `:` line and eats a leading `@`.
    let reread = i == 0 && (arg.contains('/') || arg.starts_with([':', '@']));
    if !reread && !doubled.is_empty() && doubled.chars().all(is_cmd_safe) {
        return Ok(doubled);
    }
    let trailing = doubled.chars().rev().take_while(|&c| c == '\\').count();
    let mut out = String::with_capacity(doubled.len() + trailing + 2);
    out.push('"');
    out.push_str(&doubled);
    // Windows argv parsing lets a backslash escape the closing quote; doubling keeps them.
    for _ in 0..trailing {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn joined(items: &[&str], shell: &str) -> Result<String, String> {
        quote_argv(&v(items), shell)
    }

    #[test]
    fn sh_quotes_only_what_needs_it() {
        let got = joined(&["python", "-c", "print('a b')"], "sh");
        assert_eq!(got, Ok(r"python -c 'print('\''a b'\'')'".to_string()));
        assert_eq!(joined(&["x", ""], "sh"), Ok("x ''".to_string()));
        let got = joined(&["a/b.rs", "-p", "k=v"], "sh");
        assert_eq!(got, Ok("a/b.rs -p k=v".to_string()));
    }

    /// In command position cmd splits at `/`, skips a `:` line and eats a leading `@`; sh reads
    /// `A=1` as an assignment. As ordinary arguments the same characters are harmless.
    #[test]
    fn the_program_name_is_quoted_where_the_shell_would_reinterpret_it() {
        let cmd = |a: &[&str]| joined(a, "cmd").unwrap();
        assert_eq!(
            cmd(&["target/debug/app.exe", "a/b"]),
            r#""target/debug/app.exe" a/b"#
        );
        assert_eq!(cmd(&[":foo"]), r#"":foo""#);
        assert_eq!(cmd(&["@foo", "@x"]), r#""@foo" @x"#);
        assert_eq!(cmd(&["cargo", "test"]), "cargo test");
        assert_eq!(joined(&["A=1", "B=2"], "sh").unwrap(), "'A=1' B=2");
        assert_eq!(joined(&["./run.sh"], "sh").unwrap(), "./run.sh");
    }

    #[test]
    fn cmd_wraps_metacharacters_in_plain_double_quotes() {
        let got = joined(&["python", "-c", "print('a b')"], "cmd");
        assert_eq!(got, Ok(r#"python -c "print('a b')""#.to_string()));
        let got = joined(&["cargo", "test", "--", "--skip", "a&b"], "cmd");
        assert_eq!(got, Ok(r#"cargo test -- --skip "a&b""#.to_string()));
        assert_eq!(joined(&["x", ""], "cmd"), Ok(r#"x """#.to_string()));
    }

    #[test]
    fn cmd_doubles_percent_and_trailing_backslashes() {
        let got = joined(&["echo", "100%"], "cmd");
        assert_eq!(got, Ok(r#"echo "100%%""#.to_string()));
        let got = joined(&["x", "C:\\dir one\\"], "cmd");
        assert_eq!(got, Ok(r#"x "C:\dir one\\""#.to_string()));
    }

    #[test]
    fn cmd_refuses_embedded_double_quotes() {
        let got = joined(&["x", "say \"hi\""], "cmd");
        assert!(matches!(got, Err(e) if e.starts_with("F-QUOTE")));
    }

    #[test]
    fn control_characters_and_unknown_shells_are_refused() {
        for shell in ["sh", "cmd"] {
            let got = joined(&["x", "a\nb"], shell);
            assert!(got.is_err(), "{shell}");
        }
        assert!(joined(&["x", "y"], "powershell").is_err());
        assert!(quote_argv(&[], "sh").is_err());
    }

    #[test]
    fn scriptable_paths_are_a_strict_ascii_allowlist() {
        assert!(scriptable_rel("tests/x.rs"));
        assert!(scriptable_rel("a b/c+d@e.rs"));
        let bads = ["a%b", "a'b", "a&b", "한글.rs", "", "/a", "a//b", "a/../b"];
        for bad in bads {
            assert!(!scriptable_rel(bad), "{bad}");
        }
        let long = "a".repeat(241);
        assert!(!scriptable_rel(&long));
    }

    #[test]
    fn delete_lines_follow_the_shell_and_depth() {
        let rels = v(&["tests/x.rs"]);
        let cmd0 = r#"del /f /q /a ".\tests\x.rs" 2>nul & if exist ".\tests\x.rs" exit 97"#;
        let got = delete_lines(&rels, "cmd", 0).expect("cmd lines");
        assert_eq!(got, [cmd0]);
        let head = r#"del /f /q /a "..\..\tests\x.rs" 2>nul & "#;
        let tail = r#"if exist "..\..\tests\x.rs" exit 97"#;
        let want = format!("{head}{tail}");
        let got = delete_lines(&rels, "cmd", 2).expect("cmd lines");
        assert_eq!(got, [want]);
        let sh1 = "rm -f -- '../tests/x.rs' || exit 97";
        let got = delete_lines(&rels, "sh", 1).expect("sh lines");
        assert_eq!(got, [sh1]);
    }

    #[test]
    fn workspace_removal_only_ever_names_a_sibling_folder() {
        let cmd = remove_workspace_line("p-0a1f-s0", "cmd", 2);
        assert_eq!(
            cmd.as_deref(),
            Some(r#"rmdir /s /q "..\..\p-0a1f-s0" 2>nul"#)
        );
        let sh = remove_workspace_line("p-0a1f-s0", "sh", 1);
        assert_eq!(sh.as_deref(), Some("rm -rf -- '../p-0a1f-s0'"));
        for bad in ["", "..", ".", "a/b", "a\\b", "a b", "a'b", "a\"b", "*"] {
            assert_eq!(remove_workspace_line(bad, "sh", 1), None, "{bad}");
        }
        assert_eq!(remove_workspace_line("p-0a1f-s0", "sh", 0), None);
    }

    #[test]
    fn delete_lines_refuse_any_unscriptable_path() {
        let rels = v(&["ok.rs", "a%b"]);
        assert!(delete_lines(&rels, "sh", 0).is_err());
        assert!(delete_lines(&rels, "cmd", 0).is_err());
    }
}
