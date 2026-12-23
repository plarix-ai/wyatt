//! `wyatt exec`: confine this process, then become the command.

use std::ffi::OsString;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use crate::sandbox::{self, Spec};

/// Exit codes used by `env`, `timeout` and Docker for the same cases.
const SETUP_FAILED: u8 = 125;
const CANNOT_RUN: u8 = 126;
const NOT_FOUND: u8 = 127;

/// Only returns if the command could not be started.
pub fn run(spec: &Spec, state: &Path, keep_env: &[String], command: &[OsString]) -> u8 {
    let ready = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(state);
    if let Err(e) = ready.and_then(|()| sandbox::enter(spec, state)) {
        eprintln!("wyatt: the sandbox could not be set up, so the command did not run: {e}");
        return SETUP_FAILED;
    }
    let mut c = Command::new(&command[0]);
    c.args(&command[1..]);
    for (name, _) in std::env::vars_os() {
        let n = name.to_string_lossy();
        if sandbox::is_secret_env(&n) && !keep_env.iter().any(|k| *k == n) {
            c.env_remove(&name);
        }
    }
    let e = c.exec();
    eprintln!("wyatt: {}: {e}", command[0].to_string_lossy());
    if e.kind() == io::ErrorKind::NotFound { NOT_FOUND } else { CANNOT_RUN }
}
