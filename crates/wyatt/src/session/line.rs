//! The shell line: what the sandbox of one command may see and write, how the
//! command gets into it and what happens to its output.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, SystemTime};

use anyhow::Context as _;
use wyatt_core::dlp::{Dlp, Findings};

use super::{Secrets, Turn, dlp};
use crate::config::{self, Config, SKIP_DIRS};
use crate::guard::Run;
use crate::state::{self, SECRET, State};
use crate::{agents, broker, paths, sandbox, spec};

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
        // Always: the command that brings hostile text in could write it there
        // at once. The agent changes memory with Write and Edit, which label it.
        let (files, dirs) = self.project_memory()?;
        out.extend(files.into_iter().chain(dirs));
        // The rest cannot be written anyway, and every path lengthens the line.
        out.retain(|p| writable.iter().any(|w| p.starts_with(w)));
        Ok(outermost(out))
    }

    /// The shell line that runs the command inside `wyatt exec`.
    pub(super) fn wrap(&self, command: &str, run: &Run, config: &Config, secrets: &Secrets) -> anyhow::Result<String> {
        let exe = std::env::current_exe()?;
        let writable = self.writable(config)?;
        let mut hide = outermost(secrets.hide.clone());
        if let Some(results) = &self.ctx.own_output {
            hide = open_up(hide, results)?;
        }
        let mut keep_env = config.keep_env.clone();
        let mut net = !self.session.has(SECRET);
        let mut env_files = Vec::new();
        let brokered = match run {
            Run::Brokered => broker::parse_in(command, &self.home, &self.ctx.cwd),
            _ => None,
        };
        if let Some(b) = &brokered {
            let show: Vec<PathBuf> = b.show.iter().map(|s| paths::canonical(s)).collect();
            hide.retain(|h| !show.iter().any(|s| h.starts_with(s)));
            keep_env.extend(["SSH_AUTH_SOCK", "GH_TOKEN", "GITHUB_TOKEN"].map(String::from));
        }
        if matches!(run, Run::Secrets(_)) {
            net = false;
            let is_env = |p: &Path| {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                name.starts_with(".env") || name.ends_with(".env")
            };
            env_files = hide.iter().filter(|p| p.starts_with(&self.project) && is_env(p)).cloned().collect();
            hide.retain(|p| !env_files.contains(p));
        }

        let existing = |list: Vec<PathBuf>| list.into_iter().filter(|p| p.exists()).collect::<Vec<_>>();
        let protect = existing(self.protected(&writable)?);
        let sandbox = sandbox::Spec { hide: existing(hide), protect, write: writable, net };
        let id = spec::save(&self.state_dir, &sandbox, &keep_env).context("writing the sandbox spec")?;
        let mut args: Vec<OsString> = vec![exe.clone().into(), "exec".into(), "--state".into()];
        args.extend([self.state_dir.clone().into(), "--spec".into(), id.into()]);
        if let Some(b) = brokered {
            args.extend(brokered_tail(b, command));
            return Ok(shell_line(&args));
        }
        args.push("--".into());
        let inner = match run {
            Run::Secrets(inner) => inner,
            _ => command,
        };
        args.extend(["bash".into(), "-c".into(), format!("trap 'pwd -P >&9' EXIT\n{inner}").into()]);
        if matches!(run, Run::Secrets(_)) {
            let mut outer: Vec<OsString> = vec![exe.into(), "hook".into(), "secrets".into()];
            outer.extend(["--state".into(), self.state_dir.clone().into()]);
            outer.extend(["--project".into(), self.project.clone().into()]);
            for f in env_files {
                outer.extend(["--env-file".into(), f.into()]);
            }
            outer.push("--".into());
            outer.append(&mut args);
            args = outer;
        }
        Ok(carry_directory(&shell_line(&args), &self.state_dir.join("tmp")))
    }
}

/// How a brokered command enters `wyatt exec`. No secret goes into it.
fn brokered_tail(brokered: broker::Brokered, _command: &str) -> Vec<OsString> {
    std::iter::once("--".to_string()).chain(brokered.argv).map(OsString::from).collect()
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

/// Whether a value is plainly a setting: a word, a number, a host name or an
/// address without credentials. Anything else may be a secret.
fn is_setting(value: &str) -> bool {
    let only = |extra: &str| value.chars().all(|c| c.is_ascii_lowercase() || extra.contains(c));
    let word = value.chars().all(|c| c.is_ascii_alphabetic() || "-_.".contains(c));
    let mixed_case = value.chars().any(|c| c.is_ascii_uppercase()) && value.chars().any(|c| c.is_ascii_lowercase());
    let address = value
        .split_once("://")
        .is_some_and(|(_, rest)| !rest.contains(['@', '?']) && rest.split('/').skip(1).all(|part| part.len() < 16));
    address
        || value.chars().all(|c| c.is_ascii_digit() || c == '.')
        || (word && !(mixed_case && value.len() >= 16))
        || (value.len() < 16 && only("0123456789-_.:/"))
}

/// The values of the env files that must not show in output. Ordinary settings
/// such as `development` stay readable.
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
            if value.len() >= 6 && (sandbox::is_secret_env(key) || !known.is_empty() || !is_setting(value)) {
                out.push(value.to_string());
            }
        }
    }
    Ok(out)
}

fn pipe(from: impl Read + Send + 'static, to_stderr: bool, dlp: Arc<Dlp>, done: mpsc::Sender<()>) {
    std::thread::spawn(move || {
        let mut from = BufReader::new(from);
        let mut line = Vec::new();
        while from.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            let text = String::from_utf8_lossy(&line);
            // Bytes that are not text pass as they are unless a secret is in them.
            let clean = match dlp.redact_str(&text, &mut Findings::new()) {
                Cow::Borrowed(_) => Cow::Borrowed(line.as_slice()),
                Cow::Owned(redacted) => Cow::Owned(redacted.into_bytes()),
            };
            let written = if to_stderr {
                io::stderr().write_all(&clean)
            } else {
                io::stdout().write_all(&clean).and_then(|()| io::stdout().flush())
            };
            if written.is_err() {
                break;
            }
            line.clear();
        }
        let _ = done.send(());
    });
}

/// Files changed since `start` that now hold one of the values.
fn written_with_values(root: &Path, values: &[String], start: SystemTime) -> io::Result<Vec<PathBuf>> {
    let since = start.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let mut out = Vec::new();
    config::walk(root, &mut |path, _| {
        let changed =
            fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.ctime() >= since - 1 && m.len() < 4 << 20);
        let holds = |b: Vec<u8>| {
            let text = String::from_utf8_lossy(&b);
            values.iter().any(|v| text.contains(v.as_str()))
        };
        if changed && fs::read(path).is_ok_and(holds) {
            out.push(path.to_path_buf());
        }
        true
    })?;
    Ok(out)
}

/// `wyatt hook secrets`: the outside half of a `wyatt-secrets` command.
pub fn secrets_run(state: &Path, project: &Path, env_files: &[PathBuf], command: &[OsString]) -> anyhow::Result<u8> {
    let plain = dlp()?;
    let values = env_values(env_files, &plain)?;
    let state = State::open(state)?;
    let start = SystemTime::now();
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting the sandbox")?;
    let redactor = Arc::new(plain.with_values(values.clone()));
    let (done, finished) = mpsc::channel();
    pipe(child.stdout.take().context("stdout")?, false, redactor.clone(), done.clone());
    pipe(child.stderr.take().context("stderr")?, true, redactor, done);
    let status = child.wait()?;
    // A process left running keeps the pipes open; do not wait for it.
    for _ in 0..2 {
        let _ = finished.recv_timeout(Duration::from_millis(500));
    }
    let mut leaked = written_with_values(project, &values, start)?;
    leaked.retain(|p| !env_files.contains(p) && !p.iter().any(|c| SKIP_DIRS.iter().any(|d| c == *d)));
    if !leaked.is_empty() {
        state.update_ledger(|l| {
            for file in &leaked {
                let labels = l.entry(file.to_string_lossy().into_owned()).or_default();
                state::add(labels, SECRET, "a wyatt-secrets command wrote an env value into it");
            }
        })?;
    }
    Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8)
}
