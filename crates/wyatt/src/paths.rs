//! Where Wyatt keeps its files. Both directories are hidden from the agent.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

fn from_env(name: &str) -> Option<PathBuf> {
    env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub fn home() -> PathBuf {
    from_env("HOME").unwrap_or_else(|| PathBuf::from("/"))
}

/// Audit log and key, session labels and the file ledger.
pub fn state_dir() -> PathBuf {
    from_env("WYATT_STATE")
        .unwrap_or_else(|| from_env("XDG_STATE_HOME").unwrap_or_else(|| home().join(".local/state")).join("wyatt"))
}

/// `config.yaml` (guard settings) and the optional `policy.yaml` (extra rules).
pub fn config_dir() -> PathBuf {
    from_env("WYATT_CONFIG")
        .unwrap_or_else(|| from_env("XDG_CONFIG_HOME").unwrap_or_else(|| home().join(".config")).join("wyatt"))
}

/// The policy for `check`, `test`, `eval` and `bench` when none is named.
pub fn policy() -> PathBuf {
    from_env("WYATT_POLICY").unwrap_or_else(|| config_dir().join("policy.yaml"))
}

/// Claude Code's own directories: the default one and the one in use.
pub fn claude_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![home().join(".claude")];
    dirs.extend(from_env("CLAUDE_CONFIG_DIR").filter(|d| *d != dirs[0]));
    dirs
}

/// The settings file every user and project is bound by.
pub fn managed_settings() -> PathBuf {
    let dir = if cfg!(target_os = "macos") { "/Library/Application Support/ClaudeCode" } else { "/etc/claude-code" };
    Path::new(dir).join("managed-settings.json")
}

/// The path with `.` and `..` folded by name alone, as a person reads it.
pub fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => drop(out.pop()),
            Component::CurDir => {}
            _ => out.push(part),
        }
    }
    out
}

/// The path the kernel would reach: symlinks followed and `.` and `..` folded,
/// also for a file that does not exist yet.
pub fn canonical(path: &Path) -> PathBuf {
    let mut todo: Vec<OsString> = path.components().rev().map(|c| c.as_os_str().to_owned()).collect();
    let mut out = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = todo.pop() {
        match Path::new(&part).components().next() {
            Some(Component::Normal(name)) => {
                let next = out.join(name);
                match fs::read_link(&next) {
                    Ok(target) if links < 40 => {
                        links += 1;
                        if target.is_absolute() {
                            out = PathBuf::from("/");
                        }
                        todo.extend(target.components().rev().map(|c| c.as_os_str().to_owned()));
                    }
                    _ => out = next,
                }
            }
            Some(Component::ParentDir) => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}
