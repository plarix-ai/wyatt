//! `wyatt exec`: confine this process, then become the command.

use std::ffi::OsString;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use crate::broker;
use crate::config::{IGNORE_FILES, IgnoreFile};
use crate::sandbox::{self, Spec};
use crate::{paths, secrets};

/// Exit codes used by `env`, `timeout` and Docker for the same cases.
const SETUP_FAILED: u8 = 125;
const CANNOT_RUN: u8 = 126;
const NOT_FOUND: u8 = 127;

/// Adds every known secret to `hide`, except those below a `show` path.
pub fn hide_secrets(hide: &mut Vec<PathBuf>, show: &[PathBuf]) -> io::Result<()> {
    let show: Vec<PathBuf> = show.iter().map(|p| paths::canonical(p)).collect();
    let found = secrets::find(&paths::home(), &std::env::current_dir()?)?;
    hide.extend(found.into_iter().map(|s| s.path).filter(|p| !show.iter().any(|s| p.starts_with(s))));
    Ok(())
}

/// What `.agentignore` of the current directory names is hidden, and neither
/// ignore file can be changed.
pub fn honour_ignore_files(spec: &mut Spec) -> anyhow::Result<()> {
    let here = std::env::current_dir()?.canonicalize()?;
    IgnoreFile::load(&here, IGNORE_FILES[0])?.expand(&mut spec.hide)?;
    spec.protect.extend(IGNORE_FILES.map(|f| here.join(f)).into_iter().filter(|f| f.exists()));
    Ok(())
}

/// Only returns if the command could not be started.
pub fn run(mut spec: Spec, state: &Path, keep_env: &[String], command: &[OsString], brokered: bool) -> u8 {
    let ready = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(state);
    let confined = ready.and_then(|()| {
        if (spec.scratch.is_some() || spec.sealed) && !cfg!(target_os = "linux") {
            let what = "--scratch and private files need Linux";
            return Err(io::Error::new(io::ErrorKind::Unsupported, what));
        }
        // A brokered command is checked twice: here, and again inside.
        let home = crate::paths::home();
        let broker = brokered.then(|| broker::prepare(command, &home, &mut spec.hide, &spec.write)).transpose()?;
        let plain = sandbox::confine(&spec, state, command)?;
        match broker {
            Some(b) => Ok((b.command()?, b.token)),
            None => Ok((plain, None)),
        }
    });
    let (mut c, token) = match confined {
        Ok(c) => c,
        Err(e) => {
            eprintln!("wyatt: the sandbox could not be set up, so the command did not run: {e}");
            return SETUP_FAILED;
        }
    };
    for (name, _) in std::env::vars_os() {
        let n = name.to_string_lossy();
        if sandbox::is_secret_env(&n) && !keep_env.iter().any(|k| *k == n) {
            c.env_remove(&name);
        }
    }
    // After the sweep above: this one is meant for the command.
    if let Some(token) = token {
        c.env("GH_TOKEN", token);
    }
    let e = c.exec();
    eprintln!("wyatt: {}: {e}", command[0].to_string_lossy());
    if e.kind() == io::ErrorKind::NotFound { NOT_FOUND } else { CANNOT_RUN }
}
