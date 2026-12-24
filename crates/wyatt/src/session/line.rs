//! The shell line: what the sandbox of one command may see and write, how the
//! command gets into it and what happens to its output.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Context as _;
use serde_json::json;
use wyatt_core::dlp::{Dlp, Findings, is_high_confidence};
use wyatt_core::labels::{Masker, Vault};

use super::{Private, Secrets, Turn, cells, dlp, pump, runs};
use crate::audit::Audit;
use crate::config::{self, Config, IGNORE_FILES};
use crate::guard::Run;
use crate::state::{self, PRIVATE, SECRET, State};
use crate::{agents, disguise, paths, sandbox, spec};

impl Turn {
    /// Where a sandboxed command may write.
    fn writable(&self, config: &Config) -> anyhow::Result<Vec<PathBuf>> {
        let caches = [".cache", ".npm", ".cargo/registry", ".cargo/git"];
        for dir in caches {
            let dir = self.home.join(dir);
            // A cache the first install would create must exist to be granted.
            if dir.parent().is_some_and(Path::is_dir) {
                fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            }
        }
        let more = [
            ".cargo/.package-cache",
            ".cargo/.package-cache-mutate",
            ".cargo/.global-cache",
            ".local/share/pnpm/store",
            ".yarn/berry/cache",
            "go/pkg/mod",
        ];
        let mut out: Vec<PathBuf> = caches.iter().chain(&more).map(|d| self.home.join(d)).collect();
        for p in &config.write {
            p.expand(&mut out)?;
        }
        // A cache that holds programs on PATH would let a command replace them.
        let on_path: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).map(|d| paths::canonical(&d)).collect())
            .unwrap_or_default();
        out.retain(|w| {
            let w = paths::canonical(w);
            !on_path.iter().any(|d| d.starts_with(&w))
        });
        let temp = paths::canonical(&std::env::temp_dir());
        out.push(self.project.clone());
        out.push(temp.clone());
        // macOS keeps a per-user TMPDIR, and programs still use /tmp.
        #[cfg(target_os = "macos")]
        out.push(PathBuf::from("/private/tmp"));
        out.extend(self.ctx.scratch.iter().cloned());
        // Never the home directory or anything that holds it or Wyatt's files.
        let keep = [&self.home, &self.state_dir, &self.config_dir];
        Ok(out
            .iter()
            .filter(|p| p.exists())
            .map(|p| paths::canonical(p))
            .filter(|w| *w == temp || !keep.iter().any(|k| k.starts_with(w)))
            .collect())
    }

    /// What stays read-only even inside a writable directory. Whole `.claude`
    /// directories, because a parent of a protected file can be renamed.
    fn protected(&self, writable: &[PathBuf]) -> anyhow::Result<Vec<PathBuf>> {
        let mut out = self.controls();
        if writable.contains(&self.project) {
            // Missing ones are made now, or a command could create them.
            for dir in [agents::CLAUDE.dir, self.ctx.agent.dir] {
                let dir = self.project.join(dir);
                if fs::symlink_metadata(&dir).is_err() {
                    fs::create_dir(&dir)?;
                }
            }
            let git = self.project.join(".git");
            if git.is_dir() && !git.join("hooks").exists() {
                fs::create_dir(git.join("hooks"))?;
            }
        }
        for agent in agents::ALL {
            out.push(self.project.join(agent.dir));
            out.extend(agent.project_control.iter().map(|f| self.project.join(f)));
        }
        out.extend([".git/hooks", ".git/config"].map(|p| self.project.join(p)));
        out.extend(IGNORE_FILES.map(|f| self.project.join(f)));
        // Always: the command that brings hostile text in could write it there
        // at once. The agent changes memory with Write and Edit, which label it.
        let (files, dirs) = self.project_memory()?;
        out.extend(files.into_iter().chain(dirs));
        // The rest cannot be written anyway, and every path lengthens the line.
        out.retain(|p| writable.iter().any(|w| p.starts_with(w)));
        Ok(outermost(out))
    }

    /// The hidden env files a command sees with stand-ins: those of the project
    /// that nobody has asked to hide completely.
    pub(super) fn shown(&self, hide: &[PathBuf], config: &Config) -> Vec<PathBuf> {
        let root = disguise::root(&self.project, &self.home);
        let closed = |p: &Path| config.is_hidden(p) || config.is_private(p);
        let of_project = hide.iter().filter(|p| p.starts_with(&root) && !closed(p));
        of_project.filter(|p| disguise::can_show(p)).cloned().collect()
    }

    /// The shell line that runs the command inside `wyatt exec`, and the id of
    /// its spec if it gets the network.
    pub(super) fn wrap(
        &self,
        command: &str,
        run: &Run,
        config: &Config,
        secrets: &Secrets,
        private: &Private,
    ) -> anyhow::Result<(String, Option<String>)> {
        let exe = std::env::current_exe()?;
        let mut writable = self.writable(config)?;
        let mut hide = outermost(secrets.hide.clone());
        if let Some(results) = &self.ctx.own_output {
            hide = open_up(hide, results)?;
        }
        let keep_env = config.keep_env.clone();
        let mut net = !self.session.has(SECRET);
        let mut env_files = Vec::new();
        if matches!(run, Run::Secrets(_)) {
            net = false;
            let is_env = |p: &Path| {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                name.starts_with(".env") || name.ends_with(".env")
            };
            env_files = hide.iter().filter(|p| p.starts_with(&self.project) && is_env(p)).cloned().collect();
            hide.retain(|p| !env_files.contains(p));
        }

        let mut read_only = Vec::new();
        if let Run::Private(named) = run {
            net = false;
            hide.retain(|p| !named.contains(p));
            writable.retain(|w| *w == self.project || self.ctx.scratch.iter().any(|s| *w == paths::canonical(s)));
            // Git would keep what it is given where nothing can hide it.
            read_only.push(self.project.join(".git"));
        }

        let mut shown = Vec::new();
        if *run == Run::Sandbox && cfg!(target_os = "linux") {
            shown = self.shown(&hide, config);
            hide.retain(|p| !shown.contains(p));
            disguise::remember(&self.state_dir, &self.config_dir, &self.project, &shown).context("env files")?;
        }

        let existing = |list: Vec<PathBuf>| list.into_iter().filter(|p| p.exists()).collect::<Vec<_>>();
        read_only.extend(self.protected(&writable)?);
        let protect = existing(read_only.clone());
        let keep = matches!(run, Run::Private(_));
        let roots = writable.clone();
        let sandbox = sandbox::Spec {
            hide: existing(hide),
            protect,
            write: writable,
            net,
            keep,
            env_files: shown,
            project: self.project.clone(),
            ..sandbox::Spec::default()
        };
        let id = spec::save(&self.state_dir, &sandbox, &keep_env).context("writing the sandbox spec")?;
        let mut args: Vec<OsString> = vec![exe.clone().into(), "exec".into(), "--state".into()];
        args.extend([self.state_dir.clone().into(), "--spec".into(), id.clone().into()]);
        let networked = net.then_some(id);
        let mut outer: Vec<OsString> = vec![exe.clone().into(), "hook".into(), "clean".into()];
        outer.extend(["--state".into(), self.state_dir.clone().into()]);
        outer.extend(["--project".into(), self.project.clone().into()]);
        outer.extend(["--session".into(), self.ctx.session_id.clone().into()]);
        if matches!(run, Run::Secrets(_)) {
            outer.push("--throw-away".into());
        }
        for f in env_files {
            outer.extend(["--env-file".into(), f.into()]);
        }
        outer.push("--".into());
        if *run == Run::Brokered {
            // Exec takes the line as one word and checks it again inside.
            args.extend(["--brokered".into(), "--".into(), command.into()]);
            outer.append(&mut args);
            return Ok((shell_line(&outer), networked));
        }
        args.push("--".into());
        if let Run::Private(named) = run {
            // The shell and the script are added outside, where the labels are
            // turned into values: the line the agent keeps holds none.
            let job = self.private_job(command, named, private, &secrets.hide, roots, read_only)?;
            let mut outer: Vec<OsString> = vec![exe.into(), "hook".into(), "private".into()];
            outer.extend(["--state".into(), self.state_dir.clone().into(), "--job".into(), job.into()]);
            outer.push("--".into());
            outer.append(&mut args);
            return Ok((carry_directory(&shell_line(&outer), &self.state_dir.join("tmp")), networked));
        }
        let inner = match run {
            Run::Secrets(inner) => inner,
            _ => command,
        };
        let hint = *run == Run::Sandbox && !private.files.is_empty();
        args.extend(["bash".into(), "-c".into(), script(inner, hint).into()]);
        outer.append(&mut args);
        Ok((carry_directory(&shell_line(&outer), &self.state_dir.join("tmp")), networked))
    }
}

/// The command with the trap that reports its directory and, with `hint`, says
/// why a private file could not be read when it fails.
pub(super) fn script(command: &str, hint: bool) -> String {
    let hint = if hint {
        "; [ $w = 0 ] || echo \"wyatt: private files are hidden from this command; name the one it needs\" >&2"
    } else {
        ""
    };
    format!("trap 'w=$?; pwd -P >&9{hint}' EXIT\n{command}")
}

/// Makes `keep` readable inside a hidden directory: hides what lies next to the
/// way down to it instead of the whole.
fn open_up(hide: Vec<PathBuf>, keep: &Path) -> io::Result<Vec<PathBuf>> {
    if !keep.is_dir() {
        return Ok(hide);
    }
    let mut out = Vec::new();
    for hidden in hide {
        let Some(below) = keep.strip_prefix(&hidden).ok().filter(|b| !b.as_os_str().is_empty()) else {
            out.push(hidden);
            continue;
        };
        let mut beside = Vec::new();
        let mut dir = hidden.clone();
        for step in below.iter() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if entry.file_name() != step {
                    beside.push(entry.path());
                }
            }
            dir.push(step);
        }
        out.extend(beside);
    }
    Ok(out)
}

/// Drops paths that lie inside another path of the list.
fn outermost(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.sort();
    paths.dedup_by(|inner, outer| inner.starts_with(&*outer));
    paths
}

/// One shell word that stands for exactly these bytes.
fn quote(s: &OsStr) -> String {
    match s.to_str() {
        Some(s) => format!("'{}'", s.replace('\'', r"'\''")),
        None => format!("$'{}'", s.as_bytes().iter().map(|b| format!("\\x{b:02x}")).collect::<String>()),
    }
}

fn shell_line(args: &[OsString]) -> String {
    args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ")
}

/// Runs `line` with fd 9 on a file the sandbox cannot see, then moves the outer
/// shell to the directory written there and keeps the exit code.
fn carry_directory(line: &str, dir: &Path) -> String {
    let template = quote(dir.join("cwd.XXXXXX").as_os_str());
    format!(
        "wd=$(command mktemp {template}) || exit 125; {line} 9>\"$wd\" && rc=0 || rc=$?; \
         d=$(command cat \"$wd\"; echo .); command rm -f \"$wd\"; d=${{d%??}}; \
         builtin cd -- \"$d\" 2>/dev/null || :; (exit $rc)"
    )
}

/// Words that are settings in any project. A short fixed list: whatever else an
/// env file holds may be a secret, however ordinary it looks.
const PLAIN: &[&str] = &[
    "true",
    "false",
    "development",
    "production",
    "test",
    "localhost",
    "127.0.0.1",
    "trace",
    "debug",
    "info",
    "warn",
    "warning",
    "error",
    "fatal",
];

/// Whether a value is one of those, a port, or a URL without credentials.
fn is_plain(value: &str) -> bool {
    let url = value
        .split_once("://")
        .is_some_and(|(_, rest)| !rest.contains(['@', '?']) && rest.split('/').skip(1).all(|part| part.len() < 16));
    url || value.parse::<u16>().is_ok() || PLAIN.iter().any(|p| value.eq_ignore_ascii_case(p))
}

/// The values of the env files that must not show in output. Secret names are
/// masked whatever they hold.
fn env_values(files: &[PathBuf], dlp: &Dlp) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for file in files {
        let text = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
        for line in String::from_utf8_lossy(&text).lines() {
            let line = line.trim();
            let Some((key, value)) = line.split_once('=').filter(|_| !line.starts_with('#')) else { continue };
            let key = key.strip_prefix("export ").unwrap_or(key).trim();
            let value = value.trim().trim_matches(['"', '\'']);
            let mut known = Findings::new();
            dlp.redact_str(value, &mut known);
            if value.len() >= 6 && (sandbox::is_secret_env(key) || !known.is_empty() || !is_plain(value)) {
                out.push(value.to_string());
            }
        }
    }
    Ok(out)
}

/// What whole lines of output become before anyone reads them. `None` leaves it as it
/// is, also when it is not text.
pub type Clean = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// A directory for the writes of one command, removed with all of them. Its
/// owner holds a lock on it, so one that a killed process left is known.
pub(super) struct Scratch {
    pub dir: PathBuf,
    _lock: fs::File,
}

/// The lock on a directory, if nobody else holds it.
fn lock(dir: &Path) -> Option<fs::File> {
    let f = fs::File::open(dir).ok()?;
    // SAFETY: flock on a valid fd that `f` owns.
    (unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0).then_some(f)
}

fn remove_scratch(dir: &Path) -> io::Result<()> {
    open_all(dir);
    fs::remove_dir_all(dir)
}

impl Scratch {
    pub(super) fn new(state: &Path) -> anyhow::Result<Scratch> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no random bytes: {e}"))?;
        let all = state.join("scratch");
        // Under another name until it is locked, so that nobody takes it for left over.
        let new = all.join(format!("new-{}", hex::encode(bytes)));
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&new).context("making the scratch directory")?;
        for old in fs::read_dir(&all)?.flatten() {
            if !old.file_name().as_bytes().starts_with(b"new-")
                && let Some(_lock) = lock(&old.path())
            {
                // Another command may be removing it too.
                let _ = remove_scratch(&old.path());
            }
        }
        let held = lock(&new).context("locking the scratch directory")?;
        let dir = all.join(hex::encode(bytes));
        fs::rename(&new, &dir)?;
        Ok(Scratch { dir, _lock: held })
    }
}

/// An overlay leaves directories nobody may open, even their owner.
fn open_all(dir: &Path) {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            open_all(&entry.path());
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = remove_scratch(&self.dir) {
            eprintln!("wyatt: could not delete {}: {e}", self.dir.display());
        }
    }
}

/// The private values the project knows, to label them in output. `None` without
/// a vault or private files: there is nothing to look for.
fn masker(state: &State, project: &Path) -> anyhow::Result<Option<(Masker, Vault)>> {
    let home = paths::canonical(&paths::home());
    let config_dir = paths::canonical(&std::path::absolute(paths::config_dir())?);
    let mut private = config::load(&config_dir, &home, project)?.private_files()?;
    // What a private command wrote is private too.
    let ledger = state.ledger()?;
    let written = ledger.iter().filter(|(_, l)| l.contains_key(PRIVATE)).map(|(p, _)| PathBuf::from(p));
    private.extend(written.filter(|p| p.starts_with(project) && p.is_file()));
    let vault = state.vault(project)?;
    if vault.is_empty() && private.is_empty() {
        return Ok(None);
    }
    Ok(Some((Masker::new(&cells(&private, &[])?, &vault), vault)))
}

/// `text` with labels for private values, saved so they can be put back.
/// `None` if there is none in it.
fn mask(known: &Mutex<(Masker, Vault)>, state: &State, project: &Path, text: &str) -> Option<String> {
    let (masker, vault) = &mut *known.lock().unwrap_or_else(PoisonError::into_inner);
    if let Cow::Borrowed(_) = masker.mask(vault, text) {
        return None;
    }
    let mut out = String::new();
    match state.update_vault(project, |v| out = masker.mask(v, text).into_owned()) {
        Ok(saved) => *vault = saved,
        // A label nobody saved could not be put back, and the value must not show.
        Err(e) => out = format!("[wyatt: a line with private values was left out: {e}]\n"),
    }
    Some(out)
}

/// The model saw none of what was cut, but a command may have: the session
/// counts as holding the secret, as when one shows up in any other output.
fn keep_record(state: &State, state_dir: &Path, session: &str, found: &Findings) -> anyhow::Result<()> {
    if found.is_empty() {
        return Ok(());
    }
    let high: Vec<&str> = found.keys().map(String::as_str).filter(|n| is_high_confidence(n)).collect();
    if !high.is_empty() {
        let why = format!("{} showed up in the output of a command", high.join(", "));
        let mut runs = BTreeMap::new();
        state.update_session(session, |s| {
            state::add(&mut s.labels, SECRET, &why);
            runs = std::mem::take(&mut s.runs);
        })?;
        runs::stop(state_dir, &runs)?;
    }
    let record = json!({ "event": "output", "session": session, "redacted": found });
    let record = record.as_object().cloned().unwrap_or_default();
    Audit::open(state_dir)?.append("hook", record).context("writing the audit log")?;
    Ok(())
}

/// `wyatt hook clean`: the outside half of a sandboxed command. With
/// `throw_away`, a `wyatt-secrets` command.
pub fn clean_run(
    state_dir: &Path,
    project: &Path,
    session: &str,
    throw_away: bool,
    env_files: &[PathBuf],
    command: &[OsString],
) -> anyhow::Result<u8> {
    let plain = dlp()?;
    let values = env_values(env_files, &plain)?;
    let redactor = plain.with_values(values).with_safe(disguise::made(state_dir, project).stand_ins);
    let scrub = disguise::scrubber(state_dir, &paths::config_dir(), project)?;
    let state = State::open(state_dir).with_context(|| format!("opening {}", state_dir.display()))?;
    let known = masker(&state, project)?.map(Mutex::new);
    let mut command = command.to_vec();
    // After `exec`, which the hook wrote as the second word.
    if command.get(1).is_none_or(|a| a != "exec") {
        anyhow::bail!("not a `wyatt exec` command");
    }
    let scratch = throw_away.then(|| Scratch::new(state_dir)).transpose()?;
    if let Some(scratch) = &scratch {
        command.splice(2..2, ["--scratch".into(), scratch.dir.clone().into()]);
    }
    let found = Mutex::new(Findings::new());
    let stopped = Cell::new(false);
    let clean = |line: &str| {
        // Python, the shell, Go and Node say it in one of these ways.
        if line.contains("ead-only file system") || line.contains("EROFS") {
            stopped.set(true);
        }
        let scrubbed = scrub.text(line);
        let redacted = redactor.redact_str(&scrubbed, &mut found.lock().unwrap_or_else(PoisonError::into_inner));
        let redacted = match (redacted, &scrubbed) {
            (Cow::Borrowed(_), Cow::Owned(s)) => Cow::Owned(s.clone()),
            (redacted, _) => redacted,
        };
        let masked = known.as_ref().and_then(|k| mask(k, &state, project, &redacted));
        masked.or(match redacted {
            Cow::Borrowed(_) => None,
            Cow::Owned(redacted) => Some(redacted),
        })
    };
    let at_end = || {
        let found = std::mem::take(&mut *found.lock().unwrap_or_else(PoisonError::into_inner));
        if let Err(e) = keep_record(&state, state_dir, session, &found) {
            eprintln!("wyatt: {e:#}");
        }
        if stopped.take() {
            let file = paths::config_dir().join("config.yaml");
            eprintln!(
                "wyatt: this command can write only in the project, the temp folder and package caches. If it needs \
                 another folder, the user creates it and adds it under `write:` in {}. Do not do that yourself.",
                file.display()
            );
        }
    };
    let mut c = Command::new(&command[0]);
    c.args(&command[1..]);
    pump::run(c, &clean, &at_end).context("running the sandbox")
}

/// Runs `command` with `clean` between it and whoever reads its output, and
/// returns its exit code.
pub fn run_cleaned(command: &[OsString], clean: Clean) -> anyhow::Result<u8> {
    let mut c = Command::new(&command[0]);
    c.args(&command[1..]);
    pump::run(c, &*clean, &|| {}).context("running the sandbox")
}
