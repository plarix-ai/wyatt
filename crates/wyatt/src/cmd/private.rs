//! Private values where a person meets them: typed prompts, the screen,
//! `wyatt show`, `wyatt label` and `wyatt private`. A command of the agent's
//! cannot get a value this way: the sandbox hides the vault.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde_json::json;
use wyatt_core::labels::{Cells, Form, Masker, Seen, Vault, as_is};

use crate::audit::Audit;
use crate::config::{self, Config};
use crate::paths;
use crate::state::State;

pub fn open() -> anyhow::Result<State> {
    let dir = paths::state_dir();
    State::open(&dir).with_context(|| format!("opening {}", dir.display()))
}

/// The project of an agent's event, chosen as the session does.
pub fn project(state: &State, session: &str, named: Option<PathBuf>, cwd: &Path) -> anyhow::Result<PathBuf> {
    let project = match named {
        Some(p) => p,
        None => state.session(session)?.project.unwrap_or_else(|| cwd.to_path_buf()),
    };
    if !project.is_absolute() {
        bail!("the event names no project directory");
    }
    Ok(paths::canonical(&project))
}

/// The project a person is in: the nearest directory that has labels or an
/// `.agentprivate`, else the one they are in.
fn here(state: &State) -> anyhow::Result<PathBuf> {
    let cwd = paths::canonical(&std::env::current_dir()?);
    for dir in cwd.ancestors() {
        if dir.join(".agentprivate").exists() || !state.vault(dir)?.is_empty() {
            return Ok(dir.to_path_buf());
        }
    }
    Ok(cwd)
}

fn config(project: &Path) -> anyhow::Result<Config> {
    config::load(&paths::config_dir(), &paths::canonical(&paths::home()), project)
}

pub fn has_private_files(project: &Path) -> anyhow::Result<bool> {
    Ok(!config(project)?.private_files()?.is_empty())
}

/// What the private tables among `files` hold.
fn cells(files: &[PathBuf]) -> anyhow::Result<Cells> {
    let mut cells = Cells::default();
    for file in files {
        let name = file.to_string_lossy();
        let ext = file.extension().unwrap_or_default().to_ascii_lowercase();
        if ["csv", "tsv", "json", "jsonl", "ndjson"].iter().any(|t| ext == *t) {
            let text = fs::read_to_string(file).with_context(|| format!("reading the private file {name}"))?;
            cells.read(&name, &text);
        }
    }
    Ok(cells)
}

/// Runs a masker over the project's vault and saves the labels it made.
fn masked(
    state: &State,
    project: &Path,
    cells: &Cells,
    mask: impl Fn(&Masker, &mut Vault) -> String,
) -> anyhow::Result<String> {
    let run = |vault: &mut Vault| mask(&Masker::new(cells, vault), vault);
    let mut out = String::new();
    state.update_vault(project, |vault| out = run(vault))?;
    Ok(out)
}

/// The labeled version of a typed prompt that holds a known value.
pub fn check_prompt(state: &State, project: &Path, prompt: &str) -> anyhow::Result<Option<String>> {
    let files = config(project)?.private_files()?;
    let mut vault = state.vault(project)?;
    if files.is_empty() && vault.is_empty() {
        return Ok(None);
    }
    let cells = cells(&files)?;
    // Most prompts hold nothing, and then nothing is locked or written.
    if Masker::new(&cells, &vault).mask(&mut vault, prompt) == prompt {
        return Ok(None);
    }
    masked(state, project, &cells, |m, v| m.mask(v, prompt).into_owned()).map(Some)
}

/// What the person reads above the labeled prompt.
pub const BLOCKED: &str = "wyatt: this prompt holds private values, so it was not sent. Send this instead:";

/// Logs a blocked prompt, without what it said.
pub fn record_block(state: &State, agent: &str, session: &str) -> anyhow::Result<()> {
    let record = json!({ "event": "prompt", "verdict": "deny", "agent": agent, "session": session });
    Audit::open(state.dir())?.append("hook", record.as_object().cloned().unwrap_or_default())?;
    Ok(())
}

/// `text` with its values, if it holds a label. No walk and no lock: this runs
/// for every piece of a reply.
pub fn display(state: &State, project: &Path, text: &str) -> anyhow::Result<Option<String>> {
    let shown = state.vault(project)?.reveal(text, as_is).into_owned();
    Ok((shown != text).then_some(shown))
}

fn stdin() -> anyhow::Result<String> {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).context("reading standard input")?;
    Ok(text)
}

fn print(text: &str) -> anyhow::Result<()> {
    Ok(io::stdout().write_all(text.as_bytes())?)
}

pub fn show(file: Option<&Path>) -> anyhow::Result<()> {
    let state = open()?;
    let vault = state.vault(&here(&state)?)?;
    let text = match file {
        Some(f) => fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
        None => stdin()?,
    };
    print(&vault.reveal(&text, as_is))
}

pub fn label(as_text: bool, as_table: bool) -> anyhow::Result<()> {
    let state = open()?;
    let project = here(&state)?;
    let input = stdin()?;
    let mut cells = cells(&config(&project)?.private_files()?)?;
    if as_table {
        // Its own header names the columns, which stay readable.
        let name = if input.trim_start().starts_with(['{', '[']) { "stdin.jsonl" } else { "stdin.csv" };
        cells.read(name, &input);
    }
    let out = masked(&state, &project, &cells, |m, v| match (as_text, as_table) {
        (_, true) => m.mask_output(v, &input, Form::Table, &Seen::default()),
        (true, _) => m.text(v, &input),
        _ => m.mask(v, &input).into_owned(),
    })?;
    print(&out)
}

pub fn add(value: &str) -> anyhow::Result<()> {
    let value = value.trim();
    if value.is_empty() {
        bail!("an empty value cannot be private");
    }
    let kind = if value.contains('@') {
        "EMAIL"
    } else if value.chars().any(|c| c.is_ascii_digit()) {
        "VALUE"
    } else {
        "NAME"
    };
    let state = open()?;
    let project = here(&state)?;
    let mut label = String::new();
    state.update_vault(&project, |v| label = v.add(kind, value))?;
    println!("Added as {label} in {}", project.display());
    Ok(())
}

/// The labels of the vault by column. The vault keeps its map to itself, so it
/// is read through its saved form.
fn by_column(vault: &Vault) -> anyhow::Result<BTreeMap<String, Vec<(u32, String)>>> {
    let saved = serde_json::to_value(vault)?;
    let mut columns: BTreeMap<String, Vec<(u32, String)>> = BTreeMap::new();
    for label in saved["labels"].as_object().into_iter().flatten().map(|(k, _)| k) {
        let (column, n) = label.rsplit_once('_').context("a label without a number")?;
        columns.entry(column.into()).or_default().push((n.parse()?, format!("[[{label}]]")));
    }
    columns.values_mut().for_each(|labels| labels.sort());
    Ok(columns)
}

pub fn list(show: bool) -> anyhow::Result<()> {
    let state = open()?;
    let project = here(&state)?;
    for file in config(&project)?.private_files()? {
        println!("{}", file.display());
    }
    let vault = state.vault(&project)?;
    for (column, labels) in by_column(&vault)? {
        if show {
            println!("{column}");
            labels.iter().for_each(|(_, l)| println!("    {l}  {}", vault.reveal(l, as_is)));
        } else {
            let labels: Vec<&str> = labels.iter().map(|(_, l)| l.as_str()).collect();
            println!("{column}  {}", labels.join(" "));
        }
    }
    Ok(())
}
