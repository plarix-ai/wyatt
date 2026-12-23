//! Private files: which there are, how their values are kept out of what the
//! model reads, and the outer half of a command that may use them.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wyatt_core::labels::{self, Cells, Form, Masker, Seen, Vault};

use super::line::{run_cleaned, script};
use super::{Secrets, Turn, runs};
use crate::audit::Audit;
use crate::config::{self, Config};
use crate::state::{self, Ledger, PRIVATE, PRIVATE_TABLE, Stamp, State};

/// What the model is told when the project has private files.
pub(super) const CONTEXT: &str = "Some files here are private: you see labels such as [[NAME_1]] in place of their \
    values, everywhere, and the files hold the real values. Read, write and edit private files with shell commands \
    only, and name the file in the command; labels in a command become the real values when it runs. To compute on \
    private data, run code: its result comes back as a label such as [[RESULT_1]]. The user sees the real value \
    wherever you write a label, in replies and in files. Use labels as if they were the values.";

/// The private files read for one call may not be larger than this together.
const MOST: u64 = 10 << 20;
/// A file the model names is read to know its words, up to this size.
const MOST_SHOWN: u64 = 1 << 20;
const MOST_FILES: usize = 500_000;
/// The formats whose cells are known.
const TABLES: [&str; 5] = ["csv", "tsv", "json", "jsonl", "ndjson"];

/// The private files that exist now.
pub(super) struct Private {
    pub files: Vec<PathBuf>,
    /// Those a command may name. A file that is also secret stays hidden.
    pub open: Vec<PathBuf>,
}

impl Private {
    /// Whether a file tool is refused because the path is private, and not for
    /// being a secret too.
    pub fn covers(&self, config: &Config, path: &Path) -> bool {
        let new = config.is_private(path) && !self.files.iter().any(|f| f == path);
        new || self.open.iter().any(|f| path.starts_with(f))
    }

    /// The files the command names: relative to the project or the directory,
    /// absolute, or from `~/`.
    pub fn named(&self, command: &str, project: &Path, cwd: &Path, home: &Path) -> Vec<PathBuf> {
        self.open.iter().filter(|f| names(command, f, project, cwd, home)).cloned().collect()
    }
}

fn names(command: &str, file: &Path, project: &Path, cwd: &Path, home: &Path) -> bool {
    let mut spellings = vec![file.to_path_buf()];
    spellings.extend([project, cwd].iter().filter_map(|d| file.strip_prefix(d).ok()).map(Path::to_path_buf));
    spellings.extend(file.strip_prefix(home).ok().map(|rest| Path::new("~").join(rest)));
    spellings.iter().filter_map(|s| s.to_str()).any(|s| holds_name(command, s))
}

/// Whether `name` is in `text` and not as a piece of a longer file name.
fn holds_name(text: &str, name: &str) -> bool {
    let part = |c: char| c.is_alphanumeric() || "_-".contains(c);
    !name.is_empty()
        && text.match_indices(name).any(|(at, _)| {
            let before = text[..at].chars().next_back();
            let mut after = text[at + name.len()..].chars();
            let goes_on = match after.next() {
                Some('.') => after.next().is_some_and(part),
                c => c.is_some_and(part),
            };
            !before.is_some_and(|c| part(c) || c == '.') && !goes_on
        })
}

fn extension(path: &Path) -> String {
    path.extension().unwrap_or_default().to_string_lossy().to_ascii_lowercase()
}

fn form(path: &Path) -> Form {
    Form::of(&path.file_name().unwrap_or_default().to_string_lossy())
}

/// What the private tables hold. The `named` files are read for the same call,
/// so they count to the limit.
pub(crate) fn cells(files: &[PathBuf], named: &[PathBuf]) -> anyhow::Result<Cells> {
    let tables: Vec<&PathBuf> = files.iter().filter(|f| TABLES.contains(&extension(f).as_str())).collect();
    let mut size = 0;
    for file in tables.iter().copied().chain(named.iter().filter(|f| !tables.contains(f))) {
        size += fs::metadata(file).with_context(|| format!("reading the private file {}", file.display()))?.len();
    }
    if size > MOST {
        let mb = size as f64 / f64::from(1 << 20);
        bail!("the private files are {mb:.1} MB together and Wyatt can mask 10 MB; make them smaller");
    }
    let mut cells = Cells::default();
    for file in tables {
        let what = || format!("reading the private file {}", file.display());
        let text = fs::read_to_string(file).with_context(what)?;
        let lines: Vec<&str> = match extension(file).as_str() {
            "json" => vec![&text],
            "jsonl" | "ndjson" => text.lines().collect(),
            _ => Vec::new(),
        };
        for json in lines.into_iter().filter(|l| !l.trim().is_empty()) {
            serde_json::from_str::<Value>(json).with_context(what)?;
        }
        cells.read(&file.to_string_lossy(), &text);
    }
    Ok(cells)
}

/// The vault as this process knows it. A new label is only shown once it is
/// saved, under the lock, so a label never changes its value.
struct Live {
    state: State,
    project: PathBuf,
    vault: Vault,
}

impl Live {
    fn open(state_dir: &Path, project: &Path) -> anyhow::Result<Live> {
        let state = State::open(state_dir)?;
        let vault = state.vault(project)?;
        Ok(Live { state, project: project.into(), vault })
    }

    /// Runs `change` here first and, only if that made a label, again on the
    /// saved vault.
    fn with<T>(&mut self, change: impl Fn(&mut Vault) -> T) -> io::Result<T> {
        let before = self.vault.len();
        let out = change(&mut self.vault);
        if self.vault.len() == before {
            return Ok(out);
        }
        let mut saved = None;
        self.vault = self.state.update_vault(&self.project, |v| saved = Some(change(v)))?;
        Ok(saved.unwrap_or(out))
    }
}

fn each_string(value: &mut Value, change: &mut dyn FnMut(&mut String)) {
    match value {
        Value::String(s) => change(s),
        Value::Array(a) => a.iter_mut().for_each(|v| each_string(v, change)),
        Value::Object(o) => o.values_mut().for_each(|v| each_string(v, change)),
        _ => {}
    }
}

/// What the outer process needs to know about one private command.
#[derive(Serialize, Deserialize)]
struct Job {
    session: String,
    project: PathBuf,
    /// As the model wrote it.
    command: String,
    private: Vec<PathBuf>,
    named: Vec<PathBuf>,
    /// Named files of the project that are not private.
    shown: Vec<PathBuf>,
    /// Where the command may write.
    roots: Vec<PathBuf>,
}

impl Turn {
    /// The hidden paths and the private files among them.
    pub(super) fn hidden(&self, config: &mut Config, ledger: &Ledger) -> anyhow::Result<(Secrets, Private)> {
        let mut files = config.private_files()?;
        let written = ledger.iter().filter(|(_, l)| l.contains_key(PRIVATE)).map(|(p, _)| PathBuf::from(p));
        files.extend(written.filter(|p| p.exists()));
        files = files.iter().map(|f| crate::paths::canonical(f)).collect();
        files.sort();
        files.dedup();
        // Without the private entries, to see what is hidden in its own right.
        let patterns = std::mem::take(&mut config.private);
        let agent_private = std::mem::take(&mut config.agent_private);
        let secrets = self.secrets(config).map(|s| {
            let open = files.iter().filter(|f| !self.holds_secret(f, config, &s)).cloned().collect();
            (s, open)
        });
        config.private = patterns;
        config.agent_private = agent_private;
        let (mut secrets, open): (Secrets, Vec<PathBuf>) = secrets?;
        secrets.hide.extend(files.iter().cloned());
        Ok((secrets, Private { files, open }))
    }

    /// Labels the private values in what a tool returned. If that cannot be
    /// done, none of it is shown. Returns whether anything changed.
    pub(super) fn mask_private(&self, output: &mut Value) -> bool {
        match self.try_mask(output) {
            Ok(changed) => changed,
            Err(e) => {
                let notice = format!("wyatt withheld this output: {e:#}");
                each_string(output, &mut |s| s.clone_from(&notice));
                true
            }
        }
    }

    fn try_mask(&self, output: &mut Value) -> anyhow::Result<bool> {
        let mut config = self.config()?;
        let (_, private) = self.hidden(&mut config, &self.state.ledger()?)?;
        let mut live = Live::open(&self.state_dir, &self.project)?;
        if private.files.is_empty() && live.vault.is_empty() {
            return Ok(false);
        }
        let masker = Masker::new(&cells(&private.files, &[])?, &live.vault);
        let masked = live.with(|vault| {
            let mut out = output.clone();
            each_string(&mut out, &mut |s| {
                let new = masker.mask(vault, s).into_owned();
                *s = new;
            });
            out
        })?;
        let changed = masked != *output;
        *output = masked;
        Ok(changed)
    }

    /// Checks that the private files can be masked and packs what the outer
    /// process needs.
    pub(super) fn private_job(
        &self,
        command: &str,
        named: &[PathBuf],
        private: &Private,
        hidden: &[PathBuf],
        roots: Vec<PathBuf>,
    ) -> anyhow::Result<String> {
        cells(&private.files, named)?;
        let mut shown = Vec::new();
        config::walk(&self.project, &mut |path, is_dir| {
            let small = || fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MOST_SHOWN);
            let public = !hidden.iter().any(|h| path.starts_with(h));
            if !is_dir && public && names(command, path, &self.project, &self.ctx.cwd, &self.home) && small() {
                shown.push(path.to_path_buf());
            }
            true
        })?;
        let job = Job {
            session: self.ctx.session_id.clone(),
            project: self.project.clone(),
            command: command.into(),
            private: private.files.clone(),
            named: named.to_vec(),
            shown,
            roots,
        };
        Ok(serde_json::to_string(&job)?)
    }
}

/// Every file below the roots, without following links. A directory the command
/// closed is opened again, or what it put there could not be hidden.
fn snapshot(roots: &[PathBuf], skip: &Path) -> anyhow::Result<BTreeMap<PathBuf, Stamp>> {
    let mut out = BTreeMap::new();
    let mut todo = roots.to_vec();
    let mut seen = 0;
    while let Some(dir) = todo.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("opening {}", dir.display()))?;
                fs::read_dir(&dir)?
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => continue,
            Err(e) => return Err(e).context(format!("listing {}", dir.display())),
        };
        for entry in entries {
            let path = entry?.path();
            seen += 1;
            if seen > MOST_FILES {
                bail!("the project holds more than {MOST_FILES} files, too many to watch a private command");
            }
            // A background build may remove a file between the two calls.
            let Ok(m) = fs::symlink_metadata(&path) else { continue };
            if m.is_dir() && path != skip {
                todo.push(path);
            } else if m.is_file() {
                out.insert(path, Stamp::of(&m));
            }
        }
    }
    Ok(out)
}

/// Puts the values into a file, through a new file beside it.
fn fill(path: &Path, vault: &Vault) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Ok(());
    }
    let Ok(text) = String::from_utf8(fs::read(path)?) else { return Ok(()) };
    if !vault.holds_label(&text) {
        return Ok(());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let filled = vault.reveal(&text, labels::in_file(&name));
    let new = path.with_file_name(format!(".wyatt-fill-{}", std::process::id()));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    let written = file
        .write_all(filled.as_bytes())
        .and_then(|()| file.set_permissions(meta.permissions()))
        .and_then(|()| fs::rename(&new, path));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}

/// Stops the commands of the session that have the network.
fn stop_networked(state_dir: &Path, state: &State, session: &str, why: &str) -> anyhow::Result<()> {
    let mut running = BTreeMap::new();
    state.update_session(session, |s| running = std::mem::take(&mut s.runs))?;
    let stopped = runs::stop(state_dir, &running)?;
    if !stopped.is_empty() {
        eprintln!("wyatt: stopped these commands, which had the network and {why}: {}", stopped.join(", "));
    }
    Ok(())
}

/// Hides the files the command changed and fills in their labels. Stops the
/// commands with network if there is a new private file they could read.
fn settle(state_dir: &Path, job: &Job, before: &BTreeMap<PathBuf, Stamp>, table: bool) -> anyhow::Result<()> {
    let state = State::open(state_dir)?;
    let after = snapshot(&job.roots, &job.project.join(".git"))?;
    let vault = state.vault(&job.project)?;
    // A text that was part of the command, the model wrote itself.
    let own = |path: &Path| {
        let text = fs::read(path).ok().and_then(|b| String::from_utf8(b).ok());
        text.is_some_and(|t| job.command.contains(t.strip_suffix('\n').unwrap_or(&t)) && !vault.holds_label(&t))
    };
    let changed: Vec<&PathBuf> =
        after.iter().filter(|(p, s)| before.get(*p) != Some(s) && !own(p)).map(|(p, _)| p).collect();
    if changed.is_empty() {
        return Ok(());
    }
    let reason = format!("written by a private command of session {}", job.session);
    let mut new = false;
    state.update_ledger(|ledger| {
        for path in &changed {
            let entry = ledger.entry(path.to_string_lossy().into_owned()).or_default();
            new |= !entry.contains_key(PRIVATE) && !job.private.contains(path);
            state::add(entry, PRIVATE, &reason);
            if table {
                state::add(entry, PRIVATE_TABLE, &reason);
            }
        }
    })?;
    let audit = Audit::open(state_dir)?;
    for path in &changed {
        let record = json!({ "file": path, "label": PRIVATE, "reason": reason, "session": job.session });
        audit.append("label", record.as_object().cloned().unwrap_or_default())?;
    }
    for path in &changed {
        if let Err(e) = fill(path, &vault) {
            eprintln!("wyatt: the labels in {} could not be filled in: {e}", path.display());
        }
    }
    if new {
        stop_networked(state_dir, &state, &job.session, "could read the new private files")?;
    }
    Ok(())
}

extern "C" fn outlive(_: libc::c_int) {}

/// The files a command wrote must be hidden even when the agent interrupts it.
/// The command itself still gets the signal.
fn outlive_signals() {
    let handler = outlive as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGPIPE] {
        // SAFETY: the handler does nothing.
        unsafe {
            libc::signal(signal, handler);
        }
    }
}

/// `wyatt hook private`: the outside half of a private command.
pub fn private_run(state_dir: &Path, job: &str, command: &[OsString]) -> anyhow::Result<u8> {
    let job: Job = serde_json::from_str(job).context("reading the job")?;
    let mut live = Live::open(state_dir, &job.project)?;
    let masker = Masker::new(&cells(&job.private, &job.named)?, &live.vault);
    let ledger = live.state.ledger()?;
    let table = job.named.iter().any(|f| {
        form(f) == Form::Table || ledger.get(&*f.to_string_lossy()).is_some_and(|l| l.contains_key(PRIVATE_TABLE))
    });
    let output_form = if table { Form::Table } else { Form::Text };

    let mut seen = Seen::default();
    seen.command(&job.command);
    seen.text(&job.project.to_string_lossy());
    config::walk(&job.project, &mut |path, _| {
        seen.text(&path.strip_prefix(&job.project).unwrap_or(path).to_string_lossy());
        true
    })?;
    for file in &job.shown {
        seen.text(&fs::read_to_string(file).unwrap_or_default());
    }
    for file in &job.named {
        // Not text: then nothing of it is known and all output is hidden.
        let Ok(text) = String::from_utf8(fs::read(file)?) else { continue };
        if form(file) == Form::Text {
            let wording = live.with(|v| masker.text(v, &text))?;
            seen.text(&wording);
        }
        // Labels for the whole file at once, so that printing it saves nothing.
        live.with(|v| drop(masker.mask_output(v, &text, output_form, &seen)))?;
    }

    let real = live.vault.reveal(&job.command, labels::in_shell).into_owned();
    let mut command = command.to_vec();
    let setup = "export TMPDIR=/tmp PYTHONDONTWRITEBYTECODE=1\n";
    command.extend(["bash".into(), "-c".into(), script(&format!("{setup}{real}"), false).into()]);

    let skip = job.project.join(".git");
    let before = snapshot(&job.roots, &skip)?;
    outlive_signals();
    // Before it starts: one that is waiting would read a file, or a pipe, while
    // the command is still writing it.
    stop_networked(state_dir, &live.state, &job.session, "could read what a private command writes")?;
    let live = Arc::new(Mutex::new(live));
    let code = run_cleaned(
        &command,
        Arc::new(move |line| {
            let mut live = live.lock().unwrap_or_else(PoisonError::into_inner);
            let masked = live.with(|v| masker.mask_output(v, line, output_form, &seen));
            // Always a new string: the raw bytes must never pass.
            Some(masked.unwrap_or_else(|e| format!("wyatt withheld a line: {e}\n")))
        }),
        true,
    );
    settle(state_dir, &job, &before, table).context("hiding what the command wrote")?;
    code
}
