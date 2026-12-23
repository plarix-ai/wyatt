//! What the sandbox is asked to do, and the parts every platform shares. The
//! kernel side is in the platform module.

mod linux;

use std::fs;
use std::io;
use std::path::PathBuf;

pub use linux::enter;

#[derive(Debug, Default)]
pub struct Spec {
    /// Files and directories the command must not read. Missing ones are skipped.
    pub hide: Vec<PathBuf>,
    /// Paths inside a writable directory that must stay as they are.
    pub protect: Vec<PathBuf>,
    /// The only places the command may write.
    pub write: Vec<PathBuf>,
    /// Leave the network on.
    pub net: bool,
}

fn ctx(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// Resolves symlinks and drops paths that do not exist or sit below another
/// path in the list. Any other failure is an error: a secret we cannot look at
/// is a secret we cannot promise to hide.
fn resolve(paths: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        match fs::canonicalize(p) {
            Ok(r) => out.push(r),
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {}
            Err(e) => return Err(ctx(p.display())(e)),
        }
    }
    out.sort();
    out.dedup_by(|b, a| b.starts_with(&*a));
    Ok(out)
}

/// Whether an environment variable looks like it holds a credential, or leads
/// to a socket that does.
pub fn is_secret_env(name: &str) -> bool {
    const EXACT: &[&str] =
        &["SSH_AUTH_SOCK", "SSH_AGENT_PID", "DBUS_SESSION_BUS_ADDRESS", "DATABASE_URL", "PGPASSWORD"];
    const PARTS: &[&str] = &["TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "APIKEY"];
    const PAIRS: &[&str] = &["API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "AUTH_KEY", "ENCRYPTION_KEY", "SIGNING_KEY"];
    let n = name.to_ascii_uppercase();
    EXACT.contains(&n.as_str())
        || n.split('_').any(|w| PARTS.iter().any(|p| w.strip_suffix('S').unwrap_or(w) == *p))
        || PAIRS.iter().any(|p| n.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_env_names() {
        for n in
            ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY", "npm_config__authToken_TOKEN", "DB_PASSWORD"]
        {
            assert!(is_secret_env(n), "{n}");
        }
        for n in ["PATH", "HOME", "TOKENIZERS_PARALLELISM", "KEYBOARD", "MONKEY", "SSH_TTY"] {
            assert!(!is_secret_env(n), "{n}");
        }
    }

    #[test]
    fn resolve_skips_missing_and_nested() {
        let d = std::env::temp_dir().join(format!("wyatt-resolve-{}", std::process::id()));
        fs::create_dir_all(d.join("a/b")).unwrap();
        let d = fs::canonicalize(&d).unwrap();
        let got = resolve(&[d.join("a/b"), d.join("gone"), d.join("a"), d.join("a/../a")]).unwrap();
        assert_eq!(got, [d.join("a")]);
        fs::remove_dir_all(d).unwrap();
    }
}
