//! `wyatt init codex` and `wyatt uninstall codex`.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Serialize;
use serde_json::Value;

use crate::cmd::init;
use crate::paths;

/// What ends the command of every Codex hook Wyatt installs.
pub const HOOK_ARGS: &str = "hook codex";
/// The events that are hooked. All of them must be there.
pub const EVENTS: &[&str] = &["PreToolUse", "PostToolUse", "SessionStart", "SessionEnd", "UserPromptSubmit"];
const MARKER: &str = "# Added by `wyatt init codex`: commands Wyatt wraps need its state directory.";

pub fn home() -> PathBuf {
    env::var_os("CODEX_HOME").filter(|v| !v.is_empty()).map_or_else(|| paths::home().join(".codex"), PathBuf::from)
}

/// The hooks file every user is bound by.
pub fn managed_hooks() -> PathBuf {
    PathBuf::from("/etc/codex/hooks.json")
}

fn read_config(path: &Path) -> anyhow::Result<String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).context(format!("reading {}", path.display())),
    }
}

fn writable_roots() -> anyhow::Result<String> {
    let state = std::path::absolute(paths::state_dir())?;
    let state = serde_json::to_string(state.to_str().context("the state directory is not UTF-8")?)?;
    Ok(format!("[sandbox_workspace_write]\nwritable_roots = [{state}]\n"))
}

/// Codex's `workspace-write` sandbox runs the wrapped command, which has to
/// write to Wyatt's state directory. A table that is already there is left to
/// the person.
fn open_state(dry_run: bool) -> anyhow::Result<()> {
    let path = home().join("config.toml");
    let old = read_config(&path)?;
    let block = writable_roots()?;
    if old.contains(&block) {
        return Ok(());
    }
    if old.contains("sandbox_workspace_write") {
        println!("Add Wyatt's state directory to your own setting in {}:\n{block}", path.display());
    } else if dry_run {
        println!("{}:\n+{MARKER}\n+{}", path.display(), block.trim_end().replace('\n', "\n+"));
    } else {
        let gap = if old.is_empty() || old.ends_with('\n') { "" } else { "\n" };
        init::write(&path, &old, &format!("{old}{gap}\n{MARKER}\n{block}"), false)?;
    }
    Ok(())
}

fn close_state(dry_run: bool) -> anyhow::Result<()> {
    let path = home().join("config.toml");
    let old = read_config(&path)?;
    let added = format!("\n{MARKER}\n{}", writable_roots()?);
    if !old.contains(&added) {
        return Ok(());
    }
    let new = old.replacen(&added, "", 1);
    if dry_run {
        println!("{}: would remove{added}", path.display());
    } else {
        init::write(&path, &old, &new, false)?;
    }
    Ok(())
}

fn hooks_path(settings: Option<PathBuf>, managed: bool) -> PathBuf {
    settings.unwrap_or_else(|| if managed { managed_hooks() } else { home().join("hooks.json") })
}

fn need_root(path: &Path, managed: bool, dry_run: bool, verb: &str) -> anyhow::Result<()> {
    if managed && !dry_run && path == managed_hooks() && !init::root() {
        let exe = env::current_exe()?;
        bail!(
            "{} needs root, so nothing was written. Run:\n  sudo {} {verb} codex --managed",
            path.display(),
            exe.display()
        );
    }
    Ok(())
}

pub fn install(settings: Option<PathBuf>, managed: bool, dry_run: bool) -> anyhow::Result<()> {
    let path = hooks_path(settings, managed);
    let exe = env::current_exe()?;
    if managed {
        init::check_managed_binary(&exe)?;
    }
    need_root(&path, managed, dry_run, "init")?;
    let exe_text = exe.to_str().context("the path of the wyatt binary is not UTF-8")?;
    let command = format!("'{}' {HOOK_ARGS}", exe_text.replace('\'', r"'\''"));
    let (old, before) = init::read(&path)?;
    if !dry_run {
        init::prove_sandbox(&exe)?;
    }
    let mut after = before.clone();
    if !init::installed(&after, EVENTS, &command) {
        init::strip(&mut after, HOOK_ARGS, None);
        init::add_hooks(&mut after, EVENTS, &command, 3)?;
    }
    let changed = init::apply(&path, &old, &before, &after, managed, dry_run)?;
    if !managed {
        open_state(dry_run)?;
    }
    if !dry_run {
        let what = if changed { "Installed in" } else { "Already installed in" };
        println!("{what} {}.", path.display());
    }
    if managed {
        println!(
            "So that no config can switch hooks off, put this in /etc/codex/requirements.toml:\n\
             [features]\nhooks = true\n\
             Each user who runs Codex in its sandbox also needs, in ~/.codex/config.toml:\n{}",
            writable_roots()?
        );
    } else {
        println!("Next: start codex, type /hooks and trust Wyatt's hooks. Codex skips them until you do.");
    }
    println!(
        "Codex web search does not pass through hooks. To close that gap, put `web_search = \"disabled\"` at the\n\
         top of config.toml."
    );
    Ok(())
}

pub fn remove(settings: Option<PathBuf>, managed: bool, dry_run: bool) -> anyhow::Result<()> {
    let path = hooks_path(settings, managed);
    need_root(&path, managed, dry_run, "uninstall")?;
    let (old, before) = init::read(&path)?;
    let mut after = before.clone();
    init::strip(&mut after, HOOK_ARGS, None);
    let changed = init::apply(&path, &old, &before, &after, managed, dry_run)?;
    if !managed {
        close_state(dry_run)?;
    }
    if !dry_run {
        let what = if changed { "Removed from" } else { "Wyatt was not in" };
        println!("{what} {}", path.display());
    }
    Ok(())
}

/// What `wyatt scan` reports about Codex.
#[derive(Serialize, Default)]
pub struct Status {
    pub installed: bool,
    pub complete: bool,
    pub managed: bool,
    /// The hooks files that hold Wyatt's hooks.
    pub files: Vec<PathBuf>,
}

/// Something wrong with how Codex is set up: (worst, title, fix).
pub type Problem = (bool, String, String);

fn hooks_file(path: &Path) -> Value {
    fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// Every hooked command for `event` in a group that sees all tools.
fn commands<'a>(file: &'a Value, event: &str) -> impl Iterator<Item = &'a str> {
    let groups = file["hooks"][event].as_array().into_iter().flatten();
    let all = groups.filter(|g| matches!(g["matcher"].as_str(), None | Some("" | "*")));
    all.flat_map(|g| g["hooks"].as_array().into_iter().flatten()).filter_map(|h| h["command"].as_str())
}

fn is_ours(command: &str) -> bool {
    command.ends_with(HOOK_ARGS) && command.contains("wyatt")
}

fn switched_off(config: &Path) -> bool {
    let text = fs::read_to_string(config).unwrap_or_default();
    text.lines().any(|line| {
        let line: String = line.split('#').next().unwrap_or("").split_whitespace().collect();
        ["hooks=false", "codex_hooks=false", "features.hooks=false"].contains(&line.as_str())
    })
}

/// Looks at Codex's files and only reads them. `None` if there is no Codex.
pub fn status(codex_home: &Path, managed: &Path, project: &Path) -> Option<(Status, Vec<Problem>)> {
    if !codex_home.is_dir() && !managed.is_file() {
        return None;
    }
    let mut problems = Vec::new();
    let user = codex_home.join("hooks.json");
    let mut status = Status::default();
    let mut covered = Vec::new();
    for (path, is_managed) in [(managed, true), (user.as_path(), false)] {
        let file = hooks_file(path);
        let here: Vec<&str> = EVENTS.iter().copied().filter(|e| commands(&file, e).any(is_ours)).collect();
        if here.is_empty() {
            continue;
        }
        status.files.push(path.to_path_buf());
        status.managed |= is_managed && here.len() == EVENTS.len();
        // Codex skips a user's own hook until it is trusted with `/hooks`.
        let key = format!("{}:pre_tool_use:", path.display());
        let config = fs::read_to_string(codex_home.join("config.toml")).unwrap_or_default();
        if !is_managed && !config.contains(&key) {
            problems.push((
                true,
                "Codex has not been told to trust Wyatt's hook, so it skips it".into(),
                "Start codex, type /hooks and trust it".into(),
            ));
        } else {
            covered.extend(here);
        }
    }
    status.installed = !status.files.is_empty();
    status.complete = EVENTS.iter().all(|e| covered.contains(e));
    for config in [codex_home.join("config.toml"), project.join(".codex/config.toml")] {
        if switched_off(&config) {
            status.complete = false;
            let title = format!("{} turns off Codex hooks, Wyatt's too", config.display());
            problems.push((true, title, "Remove `hooks = false` from the file".into()));
        }
    }
    let project_hooks = project.join(".codex/hooks.json");
    if project_hooks != user && project_hooks.is_file() {
        let title = format!("{} adds hooks that run outside any sandbox", project_hooks.display());
        problems.push((false, title, "Read them and remove what you do not trust".into()));
    }
    if !status.complete && problems.iter().all(|p| !p.0) {
        problems.push((true, "Codex runs without Wyatt's hook".into(), "wyatt init codex".into()));
    }
    Some((status, problems))
}
