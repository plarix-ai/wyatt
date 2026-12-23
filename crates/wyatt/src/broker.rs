//! Commands that need a credential the agent may use but never see.
#![allow(dead_code)]

/// A `git` or `gh` command that is safe to run with its credentials visible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brokered {
    /// The program and arguments to run, with hardening flags added.
    pub argv: Vec<String>,
    /// Hidden paths this one command may read.
    pub show: Vec<std::path::PathBuf>,
}

/// Returns `Some` only for one simple command from a fixed list. Anything with
/// shell syntax, an unknown flag or a remote that is not a configured name is
/// `None`, and then runs in the normal sandbox.
pub fn parse(_command: &str, _home: &std::path::Path) -> Option<Brokered> {
    None
}
