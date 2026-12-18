//! Names that must never leave this machine.
//!
//! Invariant: ordinary source files pass; a rule such as `*token*` would block `src/token.rs` and
//! break the build. Only the two restricted folder names match anywhere inside a folder's name.

/// A file that starts like an SSH key but ends in one of these is code about keys, not a key.
const SOURCE_EXTS: [&str; 14] = [
    "c", "cc", "cpp", "cs", "go", "h", "java", "js", "kt", "md", "py", "rs", "sh", "ts",
];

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
        if matches!(*seg, ".ssh" | ".gnupg" | ".aws" | ".kube")
            || seg.contains("고객검증")
            || seg.contains("도면자료")
        {
            return true;
        }
    }
    let name = *last;
    if matches!(
        (dirs.last().copied().unwrap_or(""), name),
        (".cargo", "credentials") | (".docker", "config.json") | ("gh", "hosts.yml")
    ) {
        return true;
    }
    if matches!(name, ".env.example" | ".env.sample" | ".env.template") {
        return false;
    }
    if name == ".env" || name == ".envrc" || name.starts_with(".env.") {
        return true;
    }
    if name.ends_with(".env") {
        return true;
    }
    if matches!(
        name,
        ".netrc" | ".npmrc" | ".pypirc" | ".pgpass" | ".my.cnf" | ".git-credentials" | ".mcp.json"
    ) {
        return true;
    }
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    if matches!(ext, "json" | "toml" | "yaml" | "yml") {
        let words = stem.replace('_', "-");
        if words.split(['.', '-']).any(|w| w == "secrets")
            || words.contains("credentials")
            || words.contains("service-account")
            || words.starts_with("client-secret")
        {
            return true;
        }
    }
    if name.ends_with(".kdbx") || name.contains(".tfstate") {
        return true;
    }
    let ssh_key = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    // `id_rsa.myhost.sh` is a key named after a host, so only a single dot counts as an extension.
    let source = !stem.contains('.') && SOURCE_EXTS.contains(&ext);
    if ssh_key.iter().any(|k| name.starts_with(k)) && !source {
        return true;
    }
    if name.ends_with(".pem") || name.ends_with(".pfx") || name.ends_with(".key") {
        return true;
    }
    if matches!(ext, "p12" | "jks" | "ppk" | "ovpn") {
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
            "credentials2.json",
            "infra/terraform.tfstate.backup",
            ".mcp.json",
            "config/secrets.toml",
            "고객검증_2026/a.csv",
            "docs/2026 도면자료 v2/b.dwg",
            "service_account.json",
            "gcp/my-service-account.json",
            "aws_credentials.json",
            "config/secrets.prod.toml",
            ".secrets.yaml",
            ".envrc",
            "id_rsa",
            "keys/id_rsa_work",
            "id_ed25519.bak",
            "id_ecdsa_sk-cert.pub",
            "keys/id_ed25519.myhost.sh",
            "secrets-prod.toml",
            "prod_secrets.json",
            "app.secrets.yml",
            ".credentials.prod.json",
            "aws_credentials.yml",
            "client_secret_12345.apps.googleusercontent.com.json",
            "home/.kube/config",
            "home/.docker/config.json",
            "home/.config/gh/hosts.yml",
            ".pgpass",
            ".my.cnf",
            "keys/server.ppk",
            "vpn/office.ovpn",
        ] {
            assert!(is_secret_rel(p), "{p}");
        }
        for p in [
            "src/secrets.rs",
            "src/service_account.rs",
            "고객검증.md",
            "src/credentials.rs",
            "src/id_ed25519.rs",
            "tests/id_rsa_test.py",
            "my.cargo/credentials",
            "web/hosts.yml",
            "config.json",
            "src/app_secrets.ts",
            "nosecrets.json",
            ".env.sample",
            ".env.template",
            "src/secrets.prod.rs",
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
