//! `wyatt hook claude-code`: one short process per hook event. It looks up what
//! the guard needs, records the decision and answers in Claude Code's JSON.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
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

use anyhow::{Context, anyhow};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use wyatt_core::dlp::{Dlp, Findings, is_high_confidence};
use wyatt_core::{Policy, Verdict};

use crate::audit::Audit;
use crate::cmd::init::HOOK_ARGS;
use crate::config::{self, Config, SKIP_DIRS};
use crate::guard::{self, Facts, Run};
use crate::state::{self, Ledger, SECRET, Session, Stamp, State, UNTRUSTED};
use crate::{broker, clock, paths, sandbox, secrets, spec};

const BLOCK: u8 = 2;

const CONTEXT: &str = "Wyatt is on. Shell commands run in a sandbox where secret files such as .env and SSH keys \
    are hidden and writes go only to the project, temp and package caches. If a test or dev server needs the env \
    files, run it as `wyatt-secrets <command>`: it has no network and their values are redacted. When Wyatt blocks \
    something, do not work around it; tell the user.";

const MEMORY_NAMES: &[&str] = &["CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md"];
const CLAUDE_MEMORY_DIRS: &[&str] = &["commands", "skills", "agents", "rules"];
const HOME_STARTUP: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".config/fish",
    ".gitconfig",
    ".config/git",
    ".claude.json",
];
const CLAUDE_CONTROL: &[&str] = &["settings.json", "settings.local.json", "hooks", "plugins", "managed-settings.json"];

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Event {
    session_id: String,
    hook_event_name: String,
    cwd: PathBuf,
    scratchpad_dir: Option<PathBuf>,
    permission_mode: String,
    tool_name: String,
    tool_input: Value,
    tool_response: Value,
    error: Value,
    source: String,
    file_path: Option<PathBuf>,
    transcript_path: Option<PathBuf>,
}

/// Returns the process exit code: 0, or 2 to block a tool call.
pub fn claude_code() -> u8 {
    match run() {
        Ok(Some(answer)) => {
            println!("{answer}");
            0
        }
        Ok(None) => 0,
        Err(e) => {
            eprintln!("wyatt blocked this because it could not decide: {e:#}");
            BLOCK
        }
    }
}

fn run() -> anyhow::Result<Option<Value>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).context("reading the event")?;
    let event: Event = serde_json::from_str(&input).context("the event is not valid JSON")?;
    let hook = Hook::open(event)?;
    match hook.event.hook_event_name.as_str() {
        "PreToolUse" => hook.pre().map(Some),
        "PostToolUse" | "PostToolUseFailure" => hook.post(),
        "SessionStart" => hook.session_start().map(Some),
        "InstructionsLoaded" => hook.instructions().map(|()| None),
        "ConfigChange" => hook.config_change(),
        "SessionEnd" => hook.sweep().map(|()| None),
        _ => Ok(None),
    }
}

struct Hook {
    event: Event,
    state: State,
    session: Session,
    state_dir: PathBuf,
    config_dir: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

/// The secret paths of this machine and project.
struct Secrets {
    hide: Vec<PathBuf>,
}

/// The settings files that hold Wyatt's hooks right now.
fn hooked_settings(project: &Path) -> Vec<PathBuf> {
    let mut dirs = paths::claude_dirs();
    dirs.push(project.join(".claude"));
    dirs.iter()
        .flat_map(|d| ["settings.json", "settings.local.json"].map(|f| paths::canonical(&d.join(f))))
        .filter(|f| fs::read_to_string(f).is_ok_and(|t| t.contains(HOOK_ARGS)))
        .collect()
}

impl Hook {
    fn open(event: Event) -> anyhow::Result<Hook> {
        let state_dir = paths::canonical(&std::path::absolute(paths::state_dir())?);
        let state = State::open(&state_dir).with_context(|| format!("opening {}", state_dir.display()))?;
        let mut session = state.session(&event.session_id)?;
        // The working directory moves with `cd`; the project does not.
        let project = std::env::var_os("CLAUDE_PROJECT_DIR")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .or_else(|| session.project.clone())
            .unwrap_or_else(|| event.cwd.clone());
        if !project.is_absolute() {
            return Err(anyhow!("the event names no project directory"));
        }
        let project = paths::canonical(&project);
        if session.project.is_none() {
            let hooked = hooked_settings(&project);
            session = state.update_session(&event.session_id, |s| {
                s.project.get_or_insert_with(|| project.clone());
                s.hooked = hooked;
            })?;
        }
        let config_dir = paths::canonical(&std::path::absolute(paths::config_dir())?);
        let home = paths::canonical(&paths::home());
        Ok(Hook { event, state, session, state_dir, config_dir, home, project })
    }

    fn config(&self) -> anyhow::Result<Config> {
        config::load(&self.config_dir, &self.home, &self.project)
    }

    fn secrets(&self, config: &Config, ledger: &Ledger) -> anyhow::Result<Secrets> {
        let mut hide: Vec<PathBuf> = secrets::find(&self.home, &self.project)
            .context("looking for secret files")?
            .into_iter()
            .map(|s| s.path)
            .collect();
        hide.extend(ledger.iter().filter(|(_, l)| l.contains_key(SECRET)).map(|(p, _)| PathBuf::from(p)));
        for p in &config.hide {
            p.expand(&mut hide)?;
        }
        hide.retain(|p| !config.show.iter().any(|s| s.covers(p)));
        hide.push(self.config_dir.clone());
        Ok(Secrets { hide: hide.iter().map(|p| paths::canonical(p)).collect() })
    }

    fn holds_secret(&self, path: &Path, config: &Config, secrets: &Secrets) -> bool {
        let environ = path.starts_with("/proc") && path.ends_with("environ");
        if environ || path.starts_with(&self.state_dir) || path.starts_with(&self.config_dir) {
            return true;
        }
        let named = secrets::classify(path, &self.home).is_some() || config.hide.iter().any(|h| h.covers(path));
        secrets.hide.iter().any(|h| path.starts_with(h)) || (named && !config.show.iter().any(|s| s.covers(path)))
    }

    /// Settings, hooks, startup files and Wyatt's own files.
    fn controls(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = HOME_STARTUP.iter().map(|f| self.home.join(f)).collect();
        for dir in paths::claude_dirs() {
            out.extend(CLAUDE_CONTROL.iter().map(|f| dir.join(f)));
            out.push(dir.join(".claude.json"));
        }
        out.extend([paths::managed_settings(), self.state_dir.clone(), self.config_dir.clone()]);
        out.extend(std::env::current_exe().ok());
        out.iter().map(|p| paths::canonical(p)).collect()
    }

    fn is_protected(&self, path: &Path) -> bool {
        let parts: Vec<&OsStr> = path.iter().collect();
        let control_name = parts.windows(2).any(|w| {
            (w[0] == ".claude" && CLAUDE_CONTROL.iter().any(|c| w[1] == *c))
                || (w[0] == ".git" && (w[1] == "hooks" || w[1] == "config"))
        });
        control_name || path.ends_with(".mcp.json") || self.controls().iter().any(|c| path.starts_with(c))
    }

    /// Where Claude Code puts the large outputs of this session, which it then
    /// asks the model to read. The rest of the transcripts stays hidden.
    fn tool_results(&self) -> Option<PathBuf> {
        let transcript = self.event.transcript_path.as_ref()?;
        if transcript.file_stem()? != self.event.session_id.as_str() {
            return None;
        }
        let dir = paths::canonical(&transcript.with_extension("").join("tool-results"));
        let projects = |d: PathBuf| paths::canonical(&d.join("projects"));
        paths::claude_dirs().into_iter().any(|d| dir.starts_with(projects(d))).then_some(dir)
    }

    /// Every path a tool input names: as written, and as the tool would open it.
    fn named_paths(&self) -> Vec<(PathBuf, PathBuf)> {
        fn strings<'a>(v: &'a Value, key: &str, out: &mut Vec<(&'a str, bool)>) {
            match v {
                Value::String(s) if s.len() < 4096 && !s.contains(['\n', '\0']) => {
                    out.push((s, key.contains("path") || key.contains("file")));
                }
                Value::Array(a) => a.iter().for_each(|v| strings(v, key, out)),
                Value::Object(m) => m.iter().for_each(|(k, v)| strings(v, k, out)),
                _ => {}
            }
        }
        // The text being written or searched for is not a path.
        let mut input = self.event.tool_input.clone();
        if let Some(map) = input.as_object_mut() {
            for key in ["content", "old_string", "new_string", "new_source", "edits", "prompt", "description"] {
                map.remove(key);
            }
            if self.event.tool_name == "Grep" {
                map.remove("pattern");
            }
        }
        let mut found = Vec::new();
        strings(&input, "", &mut found);
        found
            .into_iter()
            .filter_map(|(s, is_path)| {
                let s = s.strip_prefix("file://").unwrap_or(s);
                let path = match s.strip_prefix("~/") {
                    Some(rest) => self.home.join(rest),
                    None if s.starts_with('/') || is_path => self.event.cwd.join(s),
                    None => return None,
                };
                Some((paths::lexical(&path), paths::canonical(&path)))
            })
            .collect()
    }

    fn facts(&self, config: &Config, ledger: &Ledger, secrets: &Secrets) -> anyhow::Result<Facts> {
        let tool = self.event.tool_name.as_str();
        let untrusted: Vec<&Path> =
            ledger.iter().filter(|(_, l)| l.contains_key(UNTRUSTED)).map(|(p, _)| Path::new(p)).collect();
        let shown = |p: &Path| Some(p.display().to_string());
        let mut facts = Facts::default();
        if let Some(command) = guard::shell_command(tool, &self.event.tool_input) {
            facts.brokered = broker::parse_in(command, &self.home, &self.event.cwd).is_some();
            let mentions = |p: &&&Path| {
                let relative = p.strip_prefix(&self.project).unwrap_or(p);
                command.contains(&*relative.to_string_lossy())
            };
            facts.reads_untrusted = untrusted.iter().find(mentions).and_then(|p| shown(p));
        } else {
            let mut named = self.named_paths();
            if tool == "Grep" {
                if named.is_empty() {
                    named.push((self.event.cwd.clone(), paths::canonical(&self.event.cwd)));
                }
                // A search reads everything below its root.
                let inside = |p: &Path| named.iter().any(|n| p.starts_with(&n.1));
                facts.secret_path = secrets.hide.iter().find(|h| h.exists() && inside(h)).and_then(|h| shown(h));
                facts.reads_untrusted = untrusted.iter().find(|p| inside(p)).and_then(|p| shown(p));
            }
            let results = self.tool_results().filter(|_| tool == "Read");
            for (written, path) in &named {
                let own_output = results.as_ref().is_some_and(|r| path.starts_with(r));
                let secret = |p: &PathBuf| self.holds_secret(p, config, secrets);
                if !own_output && (secret(written) || secret(path)) {
                    facts.secret_path = shown(path);
                }
                if self.is_protected(written) || self.is_protected(path) {
                    facts.protected_path = shown(path);
                }
                if tool == "Read" && untrusted.contains(&path.as_path()) {
                    facts.reads_untrusted = shown(path);
                }
            }
        }
        facts.extra = self.extra_rule()?;
        Ok(facts)
    }

    fn extra_rule(&self) -> anyhow::Result<Option<wyatt_core::Overlay>> {
        let file = self.config_dir.join("policy.yaml");
        let text = match fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context(format!("reading {}", file.display())),
        };
        let policy = Policy::from_yaml(&text).map_err(|e| anyhow!("{} is not valid: {e}", file.display()))?;
        let labels: BTreeSet<String> = self.session.labels.keys().cloned().collect();
        let e = &self.event;
        Ok(wyatt_core::overlay(&policy, &e.tool_name, &e.tool_input, &labels, clock::now_ms()))
    }

    fn pre(mut self) -> anyhow::Result<Value> {
        let config = self.config()?;
        self.sweep()?;
        let ledger = self.state.ledger()?;
        let secrets = self.secrets(&config, &ledger)?;
        let facts = self.facts(&config, &ledger, &secrets)?;
        let e = &self.event;
        let decision = guard::decide(&e.tool_name, &e.tool_input, &self.session, &config, &facts);

        let mut updated = None;
        if decision.verdict != Verdict::Deny {
            // First, so this very call already runs under its own labels.
            if !decision.labels.is_empty() {
                self.label(&decision.labels)?;
            }
            if decision.run != Run::AsIs {
                let mut input = self.event.tool_input.clone();
                input["command"] = self.wrap(&decision.run, &config, &secrets)?.into();
                updated = Some(input);
            }
            self.label_written_memory()?;
        }
        self.record(json!({ "verdict": decision.verdict, "reason": decision.reason }))?;

        let mut out = Map::new();
        out.insert("hookEventName".into(), "PreToolUse".into());
        // Allowing these would answer the question meant for the person.
        let asks_user = matches!(self.event.tool_name.as_str(), "AskUserQuestion" | "ExitPlanMode" | "EnterPlanMode");
        let verdict = match decision.verdict {
            Verdict::Allow if asks_user || self.event.permission_mode == "plan" => None,
            Verdict::Allow => Some("allow"),
            Verdict::Approve => Some("ask"),
            Verdict::Deny => Some("deny"),
        };
        if let Some(v) = verdict {
            out.insert("permissionDecision".into(), v.into());
            out.insert("permissionDecisionReason".into(), format!("wyatt: {}", decision.reason).into());
        }
        if let Some(u) = updated {
            out.insert("updatedInput".into(), u);
        }
        Ok(json!({ "hookSpecificOutput": out }))
    }

    /// Adds labels to the session. The first `untrusted` also remembers the
    /// memory files, so that later changes to them can be seen.
    fn label(&mut self, labels: &[(&str, String)]) -> anyhow::Result<()> {
        let taints = labels.iter().any(|l| l.0 == UNTRUSTED) && self.session.memory.is_none();
        let memory = if taints { Some(self.memory_stamps()?) } else { None };
        self.session = self.state.update_session(&self.event.session_id, |s| {
            for (name, reason) in labels {
                state::add(&mut s.labels, name, reason);
            }
            if s.memory.is_none() {
                s.memory = memory;
            }
        })?;
        Ok(())
    }

    fn is_memory(&self, path: &Path) -> bool {
        let named = path.file_name().is_some_and(|n| MEMORY_NAMES.iter().any(|m| n == *m));
        let in_claude = paths::claude_dirs().iter().map(|d| paths::canonical(d)).any(|dir| {
            path.strip_prefix(&dir).is_ok_and(|rest| {
                let top = rest.iter().next().unwrap_or_default();
                let auto = top == "projects" && rest.iter().nth(2).is_some_and(|c| c == "memory");
                auto || CLAUDE_MEMORY_DIRS.iter().any(|d| top == *d)
            })
        });
        let project_claude = path.strip_prefix(&self.project).is_ok_and(|rest| rest.iter().any(|c| c == ".claude"));
        named || in_claude || project_claude
    }

    /// The directory where Claude Code keeps what it remembers about a project.
    fn auto_memory(&self, claude: &Path) -> PathBuf {
        let project = self.project.to_string_lossy();
        let slug: String = project.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        claude.join("projects").join(slug).join("memory")
    }

    /// The memory a shell command could write: the files, and the agent
    /// directories that hold some. Everything outside the project is read-only
    /// for commands anyway.
    fn project_memory(&self) -> anyhow::Result<(Vec<PathBuf>, Vec<PathBuf>)> {
        let (mut files, mut dirs) = (Vec::new(), Vec::new());
        for dir in self.project.ancestors().skip(1) {
            files.extend(MEMORY_NAMES.iter().map(|n| dir.join(n)).filter(|f| f.is_file()));
        }
        config::walk(&self.project, &mut |path, is_dir| {
            if is_dir && path.file_name().is_some_and(|n| n == ".claude") {
                dirs.push(path.to_path_buf());
            } else if !is_dir && self.is_memory(path) {
                files.push(path.to_path_buf());
            }
            true
        })?;
        Ok((files.iter().map(|p| paths::canonical(p)).collect(), dirs))
    }

    fn memory_stamps(&self) -> anyhow::Result<BTreeMap<String, Stamp>> {
        let mut out = BTreeMap::new();
        let nanos = |s: i64, n: i64| s.saturating_mul(1_000_000_000).saturating_add(n);
        for path in self.project_memory()?.0 {
            // A command may remove a file between the walk and here.
            let Ok(m) = fs::metadata(&path) else { continue };
            let stamp = Stamp(nanos(m.mtime(), m.mtime_nsec()), nanos(m.ctime(), m.ctime_nsec()), m.len());
            out.insert(path.to_string_lossy().into_owned(), stamp);
        }
        Ok(out)
    }

    /// Labels memory files that changed while the session was untrusted. This
    /// also catches commands that run in the background.
    fn sweep(&self) -> anyhow::Result<()> {
        let Some(before) = &self.session.memory else { return Ok(()) };
        let now = self.memory_stamps()?;
        let changed: Vec<&String> = now.iter().filter(|(p, s)| before.get(*p) != Some(s)).map(|(p, _)| p).collect();
        if changed.is_empty() {
            return Ok(());
        }
        let reason = format!("changed while session {} was untrusted", self.event.session_id);
        self.label_files(&changed, UNTRUSTED, &reason)?;
        self.state.update_session(&self.event.session_id, |s| s.memory = Some(now.clone()))?;
        Ok(())
    }

    fn label_files(&self, files: &[&String], label: &str, reason: &str) -> anyhow::Result<()> {
        self.state.update_ledger(|l| {
            for file in files {
                state::add(l.entry((*file).clone()).or_default(), label, reason);
            }
        })?;
        for file in files {
            self.audit("label", json!({ "file": file, "label": label, "reason": reason }))?;
        }
        Ok(())
    }

    /// A memory file written by an untrusted session stays untrusted on disk.
    fn label_written_memory(&self) -> anyhow::Result<()> {
        if !self.session.has(UNTRUSTED) || !matches!(self.event.tool_name.as_str(), "Write" | "Edit" | "NotebookEdit") {
            return Ok(());
        }
        let memory: Vec<String> = self
            .named_paths()
            .iter()
            .filter(|p| self.is_memory(&p.1))
            .map(|p| p.1.to_string_lossy().into_owned())
            .collect();
        let reason = format!("written by untrusted session {}", self.event.session_id);
        self.label_files(&memory.iter().collect::<Vec<_>>(), UNTRUSTED, &reason)
    }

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
        out.extend(self.event.scratchpad_dir.iter().filter(|d| d.starts_with("/tmp")).cloned());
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
            let dot_claude = self.project.join(".claude");
            if fs::symlink_metadata(&dot_claude).is_err() {
                fs::create_dir(&dot_claude)?;
            }
            let git = self.project.join(".git");
            if git.is_dir() && !git.join("hooks").exists() {
                fs::create_dir(git.join("hooks"))?;
            }
        }
        out.extend([".claude", ".mcp.json", ".git/hooks", ".git/config"].map(|p| self.project.join(p)));
        // Always: the command that brings hostile text in could write it there
        // at once. The agent changes memory with Write and Edit, which label it.
        let (files, dirs) = self.project_memory()?;
        out.extend(files.into_iter().chain(dirs));
        // The rest cannot be written anyway, and every path lengthens the line.
        out.retain(|p| writable.iter().any(|w| p.starts_with(w)));
        Ok(outermost(out))
    }

    /// The shell line that runs the command inside `wyatt exec`.
    fn wrap(&self, run: &Run, config: &Config, secrets: &Secrets) -> anyhow::Result<String> {
        let exe = std::env::current_exe()?;
        let command = self.event.tool_input["command"].as_str().unwrap_or_default();
        let writable = self.writable(config)?;
        let mut hide = outermost(secrets.hide.clone());
        if let Some(results) = self.tool_results() {
            hide = open_up(hide, &results)?;
        }
        let mut keep_env = config.keep_env.clone();
        let mut net = !self.session.has(SECRET);
        let mut env_files = Vec::new();
        let brokered = match run {
            Run::Brokered => broker::parse_in(command, &self.home, &self.event.cwd),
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

    fn post(mut self) -> anyhow::Result<Option<Value>> {
        let mut output = if self.event.tool_response.is_null() {
            self.event.error.clone()
        } else {
            self.event.tool_response.clone()
        };
        let mut found = Findings::new();
        dlp()?.redact_value(&mut output, &mut found);
        let high: Vec<&str> = found.keys().map(String::as_str).filter(|n| is_high_confidence(n)).collect();
        if !high.is_empty() {
            let why = format!("{} showed up in the output of {}", high.join(", "), self.event.tool_name);
            self.label(&[(SECRET, why)])?;
        }
        self.sweep()?;
        if !found.is_empty() {
            self.record(json!({ "redacted": found }))?;
        }
        // Only a successful call's output can be replaced.
        let replace = !found.is_empty() && self.event.hook_event_name == "PostToolUse";
        Ok(replace
            .then(|| json!({ "hookSpecificOutput": { "hookEventName": "PostToolUse", "updatedToolOutput": output } })))
    }

    /// Whether a memory file is one that loads for this project.
    fn loads(&self, path: &Path) -> bool {
        if !self.is_memory(path) {
            return false;
        }
        let global = paths::claude_dirs().iter().map(|d| paths::canonical(d)).any(|d| {
            let rest = path.strip_prefix(&d);
            rest.is_ok_and(|r| !r.starts_with("projects")) || path.starts_with(self.auto_memory(&d))
        });
        let above = path.parent().is_some_and(|p| self.project.starts_with(p));
        global || above || path.starts_with(&self.project)
    }

    fn session_start(mut self) -> anyhow::Result<Value> {
        let ledger = self.state.ledger()?;
        let tainted: Vec<(&str, String)> = ledger
            .iter()
            .filter(|(p, l)| l.contains_key(UNTRUSTED) && Path::new(p).exists() && self.loads(Path::new(p)))
            .map(|(p, _)| (UNTRUSTED, format!("loaded {p}, which is labelled untrusted")))
            .collect();
        if !tainted.is_empty() {
            self.label(&tainted)?;
        }
        self.record(json!({ "source": self.event.source }))?;
        Ok(json!({ "hookSpecificOutput": { "hookEventName": "SessionStart", "additionalContext": CONTEXT } }))
    }

    fn instructions(mut self) -> anyhow::Result<()> {
        let Some(file) = &self.event.file_path else { return Ok(()) };
        let file = paths::canonical(file).to_string_lossy().into_owned();
        if self.state.ledger()?.get(&file).is_some_and(|l| l.contains_key(UNTRUSTED)) {
            self.label(&[(UNTRUSTED, format!("loaded {file}, which is labelled untrusted"))])?;
        }
        Ok(())
    }

    /// Refuses a settings change that would switch Wyatt off mid-session.
    fn config_change(self) -> anyhow::Result<Option<Value>> {
        let Some(file) = &self.event.file_path else { return Ok(None) };
        let text = fs::read_to_string(file).unwrap_or_default();
        let settings: Value = serde_json::from_str(&text).unwrap_or_default();
        let disabled = settings["disableAllHooks"] == true;
        let removed = self.session.hooked.contains(&paths::canonical(file)) && !text.contains(HOOK_ARGS);
        if !disabled && !removed {
            return Ok(None);
        }
        let reason = "wyatt: this settings change would switch Wyatt off, so it is not applied";
        self.record(json!({ "verdict": "deny", "reason": reason, "file": file }))?;
        Ok(Some(json!({ "decision": "block", "reason": reason })))
    }

    fn audit(&self, kind: &str, record: Value) -> anyhow::Result<()> {
        let Value::Object(mut record) = record else { return Ok(()) };
        record.insert("session".into(), self.event.session_id.clone().into());
        Audit::open(&self.state_dir)?.append(kind, record).context("writing the audit log")?;
        Ok(())
    }

    /// One audit record for this event, with secrets cut from the input.
    fn record(&self, extra: Value) -> anyhow::Result<()> {
        let mut record = extra;
        record["event"] = self.event.hook_event_name.clone().into();
        record["tool"] = self.event.tool_name.clone().into();
        record["labels"] = self.session.labels.keys().cloned().collect::<Vec<_>>().into();
        if !self.event.tool_input.is_null() {
            let text = self.event.tool_input.to_string();
            let text = dlp()?.redact_str(&text, &mut Findings::new()).into_owned();
            record["input"] = text.chars().take(2000).collect::<String>().into();
        }
        self.audit("hook", record)
    }
}

fn dlp() -> anyhow::Result<Dlp> {
    Dlp::new(None, &[]).map_err(|e| anyhow!("redactor: {e}"))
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
