//! What the sandbox is asked to do, and the parts every platform shares. The
//! kernel side is in the platform module.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::{ffi::OsString, path::Path, process::Command};

#[cfg(target_os = "macos")]
pub use macos::confine;

/// Confines this process and returns `command`, ready to become it.
#[cfg(target_os = "linux")]
pub fn confine(mut spec: Spec, state: &Path, command: &[OsString]) -> io::Result<Command> {
    linux::enter(&mut spec, state).map_err(apparmor_hint)?;
    let mut c = Command::new(&command[0]);
    c.args(&command[1..]);
    Ok(c)
}

/// Inside a user namespace a command holds every capability over it, which is
/// the kernel surface Ubuntu closes. So none may be made below the sandbox's
/// own. Landlock then keeps the limit from being raised, even by root.
#[cfg(target_os = "linux")]
fn forbid_nested_userns() -> io::Result<()> {
    fs::write("/proc/sys/user/max_user_namespaces", "0").map_err(ctx("forbidding nested user namespaces"))
}

/// Ubuntu 23.10 and later lets only programs with an AppArmor profile use user
/// namespaces, so a failure there has to name the one command that fixes it.
#[cfg(target_os = "linux")]
fn apparmor_hint(e: io::Error) -> io::Error {
    let restricted = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    if !restricted.is_ok_and(|v| v.trim() == "1") {
        return e;
    }
    let profile = crate::paths::home().join(".local/share/wyatt/wyatt.apparmor");
    io::Error::new(
        e.kind(),
        format!(
            "{e}\nwyatt: Ubuntu's AppArmor blocks user namespaces. Load Wyatt's profile once:\n  \
             sudo sh -c 'install -m 644 \"{}\" /etc/apparmor.d/wyatt && apparmor_parser -r /etc/apparmor.d/wyatt'\n\
             wyatt: the profile covers wyatt in ~/.local/bin and /usr/local/bin only",
            profile.display()
        ),
    )
}

#[derive(Debug, Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct Spec {
    /// Files and directories the command must not read. Missing ones are skipped.
    pub hide: Vec<PathBuf>,
    /// Files the command sees with another content: the real path, and the file
    /// that lies over it. The command can change neither.
    pub cover: Vec<(PathBuf, PathBuf)>,
    /// Env files, which become part of `cover` right before the command runs.
    pub env_files: Vec<PathBuf>,
    /// The project whose rules count for them.
    pub project: PathBuf,
    /// Stays open for as long as anything the command started runs.
    pub life: Option<OwnedFd>,
    /// Paths inside a writable directory that must stay as they are.
    pub protect: Vec<PathBuf>,
    /// The only places the command may write.
    pub write: Vec<PathBuf>,
    /// Leave the network on.
    pub net: bool,
    /// An empty private directory, made and deleted by the caller. When set,
    /// nothing the command writes is visible outside or survives: `write`
    /// directories are overlays with their changes in here, temp directories
    /// are private and empty, and every process dies with the command.
    ///
    /// macOS has no overlays. There the `write` directories are read-only,
    /// the command gets this directory as its `TMPDIR`, and a process left
    /// running stays confined instead of dying.
    pub scratch: Option<PathBuf>,
    /// With `scratch`: leave the changes there for the caller, who reads in
    /// `<n>/dir` what `<n>/upper` belongs to. A directory that gets no overlay
    /// is then an error.
    pub keep: bool,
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
