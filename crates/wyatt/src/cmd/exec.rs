//! `wyatt exec`: confine this process, then become the command.

use std::ffi::OsString;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use crate::broker;
use crate::config::{IGNORE_FILES, IgnoreFile};
use crate::sandbox::{self, Spec};
#[cfg(target_os = "linux")]
use crate::{ca, logins, proxy};
use crate::{disguise, paths, secrets};

/// Exit codes used by `env`, `timeout` and Docker for the same cases.
const SETUP_FAILED: u8 = 125;
const CANNOT_RUN: u8 = 126;
const NOT_FOUND: u8 = 127;

/// Adds every known secret to `hide`, except those below a `show` path. Env
/// files of the project come back: they are shown with stand-ins.
pub fn hide_secrets(hide: &mut Vec<PathBuf>, show: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let given: Vec<PathBuf> = hide.iter().map(|p| paths::canonical(p)).collect();
    let show: Vec<PathBuf> = show.iter().map(|p| paths::canonical(p)).collect();
    let here = std::env::current_dir()?.canonicalize()?;
    let found = secrets::find(&paths::home(), &here)?;
    let found = found.into_iter().map(|s| s.path).filter(|p| !show.iter().any(|s| p.starts_with(s)));
    let root = disguise::root(&here, &paths::canonical(&paths::home()));
    let disguise = |p: &PathBuf| {
        let named = given.iter().any(|h| p.starts_with(h));
        cfg!(target_os = "linux") && p.starts_with(&root) && !named && disguise::can_show(p)
    };
    let (env_files, others): (Vec<_>, Vec<_>) = found.partition(disguise);
    hide.extend(others);
    Ok(env_files)
}

/// What `.agentignore` of the current directory names is hidden, and neither
/// ignore file can be changed.
pub fn honour_ignore_files(spec: &mut Spec) -> anyhow::Result<()> {
    let here = std::env::current_dir()?.canonicalize()?;
    IgnoreFile::load(&here, IGNORE_FILES[0])?.expand(&mut spec.hide)?;
    let hidden = |f: &PathBuf| spec.hide.iter().any(|h| f.starts_with(paths::canonical(h)));
    spec.env_files = std::mem::take(&mut spec.env_files).into_iter().filter(|f| !hidden(f)).collect();
    spec.project.clone_from(&here);
    spec.protect.extend(IGNORE_FILES.map(|f| here.join(f)).into_iter().filter(|f| f.exists()));
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn give_stand_ins(_: &mut Spec, _: &Path) -> anyhow::Result<Vec<(OsString, OsString)>> {
    Ok(Vec::new())
}

/// Prepares what lies over the env files and starts the proxy that holds their
/// real values. Returns the variables the command gets.
#[cfg(target_os = "linux")]
fn give_stand_ins(spec: &mut Spec, state: &Path) -> anyhow::Result<Vec<(OsString, OsString)>> {
    let mut vars: Vec<(OsString, OsString)> = Vec::new();
    let made = disguise::make(state, &paths::config_dir(), &spec.project, &spec.env_files)?;
    spec.cover.extend(made.cover);
    vars.extend(made.env.into_iter().map(|(n, v)| (n.into(), v.into())));
    if !spec.net || (made.secrets.is_empty() && made.logins.is_empty()) {
        return Ok(vars);
    }
    // Without the proxy the command still runs, and its keys stay made up.
    match start_proxy(spec, state, made.secrets, made.logins) {
        Ok(more) => vars.extend(more),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
        Err(e) => eprintln!("wyatt: no key of the env files works in this command: {e}"),
    }
    Ok(vars)
}

#[cfg(target_os = "linux")]
fn start_proxy(
    spec: &mut Spec,
    state: &Path,
    secrets: Vec<disguise::Secret>,
    logins: Vec<disguise::Login>,
) -> io::Result<impl Iterator<Item = (OsString, OsString)> + use<>> {
    let trust = ca::trust(&disguise::keys_dir(state))?;
    let next = ["HTTPS_PROXY", "https_proxy"].iter().find_map(|n| std::env::var(n).ok()).filter(|v| !v.is_empty());
    let job = proxy::Job {
        ca: disguise::keys_dir(state),
        notes: disguise::notes_dir(state),
        project: spec.project.clone(),
        secrets,
        logins,
        next,
    };
    let running = proxy::start(&job)?;
    let vars = proxy::variables(&running.address, &trust);
    spec.cover.push((trust.system, trust.all));
    if !running.servers.is_empty() {
        for (file, text) in logins::hosts_files(&running.servers)? {
            spec.cover.push((file.into(), disguise::keep_shown(state, &text)?));
        }
    }
    spec.life = Some(running.life.into());
    Ok(vars.into_iter().map(|(n, v)| (n.into(), v)))
}

/// Only returns if the command could not be started.
pub fn run(mut spec: Spec, state: &Path, keep_env: &[String], command: &[OsString], brokered: bool) -> u8 {
    let ready = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(state);
    let confined = ready.and_then(|()| {
        if spec.keep && !cfg!(target_os = "linux") {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "private files need Linux"));
        }
        // A brokered command is checked twice: here, and again inside.
        let secret = [&spec.hide[..], &spec.env_files].concat();
        let git = if spec.keep { Vec::new() } else { crate::gitattrs::prepare(&secret, &mut spec.protect)? };
        let keys = give_stand_ins(&mut spec, state).map_err(|e| io::Error::other(format!("env files: {e:#}")))?;
        let home = crate::paths::home();
        let broker = brokered.then(|| broker::prepare(command, &home, &mut spec.hide, &spec.write)).transpose()?;
        let plain = sandbox::confine(spec, state, command)?;
        match broker {
            Some(b) => Ok((b.command()?, b.token, git, keys)),
            None => Ok((plain, None, git, keys)),
        }
    });
    let (mut c, token, git, keys) = match confined {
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
    c.envs(git);
    c.envs(keys);
    // Chrome does not start without a settings folder that it can write, and
    // the one in the home folder is read-only here.
    if std::env::var_os("CHROME_CONFIG_HOME").is_none() {
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        c.env("CHROME_CONFIG_HOME", std::env::temp_dir().join(format!("wyatt-chrome-{uid}")));
    }
    // After the sweep above: this one is meant for the command.
    if let Some(token) = token {
        c.env("GH_TOKEN", token);
    }
    let e = c.exec();
    eprintln!("wyatt: {}: {e}", command[0].to_string_lossy());
    if e.kind() == io::ErrorKind::NotFound { NOT_FOUND } else { CANNOT_RUN }
}
