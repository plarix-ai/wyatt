//! Where Wyatt keeps its files. Both directories are hidden from the agent.

use std::env;
use std::path::PathBuf;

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
