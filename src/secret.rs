//! Names that must never leave this machine.
//!
//! Invariant: only exact names and suffixes are matched; a substring rule such as
//! `*token*` would block `src/token.rs` and break the build.

/// Pure: true when `rel` (slash separated, ASCII case-insensitive) names a credential
/// file that must not be synced to a node.
pub fn is_secret_rel(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('/').collect();
    let Some((last, dirs)) = parts.split_last() else {
        return false;
    };
    // Only parent segments count: `.ssh` as the file name itself is not a directory.
    for seg in dirs {
        if matches!(*seg, ".ssh" | ".gnupg" | ".aws" | "고객검증" | "도면자료") {
            return true;
        }
    }
    if lower.ends_with(".cargo/credentials") || lower.ends_with(".cargo/credentials.toml") {
        return true;
    }
    let name = *last;
    if name == ".env" {
        return true;
    }
    if name.starts_with(".env.") && name != ".env.example" {
        return true;
    }
    if name.ends_with(".env") {
        return true;
    }
    if matches!(
        name,
        ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | ".credentials.json"
            | ".mcp.json"
            | "secrets.json"
            | "secrets.toml"
            | "secrets.yaml"
            | "secrets.yml"
    ) {
        return true;
    }
    let json = name.ends_with(".json");
    if json && (name.starts_with("credentials") || name.starts_with("service-account")) {
        return true;
    }
    if name.ends_with(".kdbx") || name.contains(".tfstate") {
        return true;
    }
    if name.starts_with("id_rsa") || name.starts_with("id_dsa") {
        return true;
    }
    if name.starts_with("id_ecdsa") || name.starts_with("id_ed25519") {
        return true;
    }
    if name.ends_with(".pem") || name.ends_with(".pfx") || name.ends_with(".key") {
        return true;
    }
    if name.ends_with(".p12") || name.ends_with(".jks") {
        return true;
    }
    if name.ends_with(".keystore") || name.ends_with(".token") {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same restricted names the AIS lane refuses, minus the ones that are ordinary source.
    #[test]
    fn restricted_folders_and_credential_stores_are_blocked_and_sources_are_not() {
        for p in [
            "고객검증/a.csv",
            "docs/도면자료/b/c.dwg",
            "C:/work/고객검증/app/Cargo.toml",
            "vault.kdbx",
            "service-account-prod.json",
            "credentials-old.json",
            "infra/terraform.tfstate.backup",
            ".mcp.json",
            "config/secrets.toml",
        ] {
            assert!(is_secret_rel(p), "{p}");
        }
        for p in [
            "src/secrets.rs",
            "src/service_account.rs",
            "고객검증.md",
            "src/credentials.rs",
        ] {
            assert!(!is_secret_rel(p), "{p}");
        }
    }

    #[test]
    fn secret_names_are_blocked_and_sources_are_not() {
        assert!(is_secret_rel(".env"));
        assert!(is_secret_rel("a/.env.local"));
        assert!(is_secret_rel("keys.env"));
        assert!(is_secret_rel("KEYS.ENV"));
        assert!(is_secret_rel("certs/server.pem"));
        assert!(is_secret_rel("id_ed25519.pub"));
        assert!(is_secret_rel(".ssh/config"));
        assert!(is_secret_rel(".cargo/credentials.toml"));
        assert!(is_secret_rel("a.keystore"));
        assert!(is_secret_rel("x.token"));
        assert!(is_secret_rel(".credentials.json"));
        assert!(is_secret_rel("gcp/credentials.json"));
        assert!(is_secret_rel(".git-credentials"));
        assert!(!is_secret_rel(".env.example"));
        assert!(!is_secret_rel("src/token.rs"));
        assert!(!is_secret_rel("src/env.rs"));
        assert!(!is_secret_rel("my.ssh/config"));
        assert!(!is_secret_rel(".cargo/config.toml"));
        assert!(!is_secret_rel("Cargo.toml"));
        assert!(!is_secret_rel("secret.json"));
        assert!(!is_secret_rel("monkey"));
        assert!(!is_secret_rel("turkey.rs"));
    }
}
