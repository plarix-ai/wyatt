//! The shell line: what the sandbox of one command may see and write, how the
//! command gets into it and what happens to its output.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use anyhow::Context as _;
use wyatt_core::dlp::{Dlp, Findings};

use super::{Private, Secrets, Turn, dlp};
use crate::config::{Config, IGNORE_FILES};
use crate::guard::Run;
use crate::state::SECRET;
use crate::{agents, paths, sandbox, spec};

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

        let existing = |list: Vec<PathBuf>| list.into_iter().filter(|p| p.exists()).collect::<Vec<_>>();
        read_only.extend(self.protected(&writable)?);
        let protect = existing(read_only.clone());
        let keep = matches!(run, Run::Private(_));
        let roots = writable.clone();
        let sandbox = sandbox::Spec { hide: existing(hide), protect, write: writable, net, scratch: None, keep };
        let id = spec::save(&self.state_dir, &sandbox, &keep_env).context("writing the sandbox spec")?;
        let mut args: Vec<OsString> = vec![exe.clone().into(), "exec".into(), "--state".into()];
        args.extend([self.state_dir.clone().into(), "--spec".into(), id.clone().into()]);
        let networked = net.then_some(id);
        if *run == Run::Brokered {
            // Exec takes the line as one word and checks it again inside.
            args.extend(["--brokered".into(), "--".into(), command.into()]);
            return Ok((shell_line(&args), networked));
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
        if matches!(run, Run::Secrets(_)) {
            let mut outer: Vec<OsString> = vec![exe.into(), "hook".into(), "secrets".into()];
            outer.extend(["--state".into(), self.state_dir.clone().into()]);
            for f in env_files {
                outer.extend(["--env-file".into(), f.into()]);
            }
            outer.push("--".into());
            outer.append(&mut args);
            args = outer;
        }
        Ok((carry_directory(&shell_line(&args), &self.state_dir.join("tmp")), networked))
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

/// What a line of output becomes before anyone reads it. `None` leaves it as it
/// is, also when it is not text.
pub type Clean = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

fn pipe(from: impl Read + Send + 'static, to_stderr: bool, clean: Clean, done: mpsc::Sender<()>) {
    std::thread::spawn(move || {
        let mut from = BufReader::new(from);
        let mut line = Vec::new();
        while from.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            let cleaned = clean(&String::from_utf8_lossy(&line)).map(String::into_bytes);
            let clean = cleaned.as_deref().unwrap_or(&line);
            let written = if to_stderr {
                io::stderr().write_all(clean)
            } else {
                io::stdout().write_all(clean).and_then(|()| io::stdout().flush())
            };
            if written.is_err() {
                break;
            }
            line.clear();
        }
        let _ = done.send(());
    });
}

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

    /// `command` is a `wyatt exec` line; this makes it write here.
    pub(super) fn take_writes(&self, command: &[OsString]) -> anyhow::Result<Vec<OsString>> {
        let mut command = command.to_vec();
        // After `exec`, which the hook wrote as the second word.
        if command.get(1).is_none_or(|a| a != "exec") {
            anyhow::bail!("not a `wyatt exec` command");
        }
        command.splice(2..2, ["--scratch".into(), self.dir.clone().into()]);
        Ok(command)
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

/// `wyatt hook secrets`: the outside half of a `wyatt-secrets` command.
pub fn secrets_run(state: &Path, env_files: &[PathBuf], command: &[OsString]) -> anyhow::Result<u8> {
    let plain = dlp()?;
    let values = env_values(env_files, &plain)?;
    let scratch = Scratch::new(state)?;
    let command = scratch.take_writes(command)?;
    let redactor = plain.with_values(values);
    run_to_end(
        &command,
        Arc::new(move |line| match redactor.redact_str(line, &mut Findings::new()) {
            Cow::Borrowed(_) => None,
            Cow::Owned(redacted) => Some(redacted),
        }),
    )
}

/// Runs `command` with `clean` between it and whoever reads its output, and
/// returns its exit code.
pub fn run_cleaned(command: &[OsString], clean: Clean) -> anyhow::Result<u8> {
    // A process left running keeps the pipes open; do not wait for it.
    run(command, clean, Some(Duration::from_millis(500)))
}

/// [`run_cleaned`] for a command that nothing outlives: all of its output is
/// read, however long the cleaning takes.
pub(super) fn run_to_end(command: &[OsString], clean: Clean) -> anyhow::Result<u8> {
    run(command, clean, None)
}

fn run(command: &[OsString], clean: Clean, patience: Option<Duration>) -> anyhow::Result<u8> {
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting the sandbox")?;
    let (done, finished) = mpsc::channel();
    pipe(child.stdout.take().context("stdout")?, false, clean.clone(), done.clone());
    pipe(child.stderr.take().context("stderr")?, true, clean, done);
    let status = child.wait()?;
    for _ in 0..2 {
        match patience {
            Some(p) => drop(finished.recv_timeout(p)),
            None => drop(finished.recv()),
        }
    }
    Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8)
}
