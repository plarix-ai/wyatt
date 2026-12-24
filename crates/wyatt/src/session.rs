//! One event of one agent's session, whatever agent it is. State, labels, the
//! sandbox line, redaction and the audit log are all handled here; an adapter
//! only translates its agent's JSON into an [`Event`] and a [`Reply`] back.

mod commit;
mod line;
mod memory;
mod private;
mod pump;
mod runs;

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, anyhow};
use serde_json::{Value, json};
use wyatt_core::dlp::{Dlp, Findings, is_high_confidence};
use wyatt_core::{Policy, Verdict};

pub use crate::guard::Kind;
pub use line::clean_run;
pub(crate) use private::cells;
pub use private::private_run;

use self::private::Private;
use crate::agents::{self, Agent};
use crate::audit::Audit;
use crate::config::{self, Config};
use crate::guard::{self, Facts, Run};
use crate::state::{self, Ledger, SECRET, Session, State, UNTRUSTED};
use crate::{broker, clock, disguise, paths, secrets, spec};

const CONTEXT: &str = "Wyatt is on. Shell commands run in a sandbox where secret files such as SSH keys are hidden \
    and writes go only to the project, temp and package caches. In env files such as .env every secret is replaced by \
    a made-up value of the same shape, so apps, tests and curl work as usual: on the way to the site a key belongs to, \
    Wyatt puts the real one in. Do not ask the user to paste a key into this chat; to add one, they run \
    `wyatt add NAME` in their own terminal. When Wyatt blocks something, do not work around it; tell the user.";

const QUARANTINED: &str = "Wyatt moved an instruction or settings file that a shell command created in the project \
into its state directory. A command may not create such a file.";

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
];
/// Where an event comes from.
#[derive(Debug)]
pub struct Context {
    pub agent: &'static Agent,
    pub session_id: String,
    pub cwd: PathBuf,
    /// The project, if the agent names it. Otherwise the first `cwd` is.
    pub project: Option<PathBuf>,
    /// More directories a shell command may write, such as a scratch folder.
    pub scratch: Vec<PathBuf>,
    /// Where the agent puts large outputs of this session for the model to read.
    pub own_output: Option<PathBuf>,
}

/// One tool call. A shell call holds its command in `input["command"]`.
#[derive(Debug)]
pub struct Call {
    pub kind: Kind,
    /// The agent's name for the tool, used by policy rules and the log.
    pub name: String,
    pub input: Value,
}

#[derive(Debug)]
pub enum Event {
    /// The session began or was resumed.
    Start {
        source: String,
    },
    /// The agent loaded an instruction file.
    Loaded {
        file: PathBuf,
    },
    /// A settings file is about to take effect.
    SettingsChanged {
        file: PathBuf,
    },
    Before(Call),
    /// What a call returned, or its error.
    After {
        call: Call,
        output: Value,
    },
    End,
}

/// The answer. Everything is empty when there is nothing to say.
#[derive(Debug, Default)]
pub struct Reply {
    pub verdict: Option<Verdict>,
    pub reason: String,
    /// The input to run the call with instead.
    pub input: Option<Value>,
    /// The output with secrets cut out, to show the model instead.
    pub output: Option<Value>,
    /// Text for the model to read.
    pub note: Option<String>,
}

/// An error means nothing could be decided: the adapter must block the call.
pub fn handle(ctx: Context, event: Event) -> anyhow::Result<Reply> {
    let turn = Turn::open(ctx)?;
    match event {
        Event::Start { source } => turn.start(&source),
        Event::Loaded { file } => turn.loaded(&file),
        Event::SettingsChanged { file } => turn.settings_changed(&file),
        Event::Before(call) => turn.before(&call),
        Event::After { call, output } => turn.after(&call, output),
        Event::End => turn.end(),
    }
}

struct Turn {
    ctx: Context,
    state: State,
    session: Session,
    state_dir: PathBuf,
    config_dir: PathBuf,
    home: PathBuf,
    project: PathBuf,
    /// The commands this event stopped, because the session got a secret.
    stopped: Vec<String>,
    home_memory: OnceCell<Vec<PathBuf>>,
    projects: OnceCell<Vec<PathBuf>>,
}

/// The secret paths of this machine and project.
struct Secrets {
    hide: Vec<PathBuf>,
}

/// The settings files that hold Wyatt's hooks right now.
fn hooked_settings(agent: &Agent, project: &Path) -> Vec<PathBuf> {
    let mut dirs = agent.home_dirs();
    dirs.push(project.join(agent.dir));
    dirs.iter()
        .flat_map(|d| agent.settings.iter().map(|f| paths::canonical(&d.join(f))))
        .filter(|f| fs::read_to_string(f).is_ok_and(|t| t.contains(agent.hook_marker)))
        .collect()
}

impl Turn {
    fn open(ctx: Context) -> anyhow::Result<Turn> {
        let state_dir = paths::canonical(&std::path::absolute(paths::state_dir())?);
        let state = State::open(&state_dir).with_context(|| format!("opening {}", state_dir.display()))?;
        let mut session = state.session(&ctx.session_id)?;
        // The working directory moves with `cd`; the project does not.
        let project = ctx.project.clone().or_else(|| session.project.clone()).unwrap_or_else(|| ctx.cwd.clone());
        if !project.is_absolute() {
            return Err(anyhow!("the event names no project directory"));
        }
        let project = paths::canonical(&project);
        if session.project.is_none() {
            let hooked = hooked_settings(ctx.agent, &project);
            session = state.update_session(&ctx.session_id, |s| {
                s.project.get_or_insert_with(|| project.clone());
                s.hooked = hooked;
            })?;
        }
        let config_dir = paths::canonical(&std::path::absolute(paths::config_dir())?);
        let home = paths::canonical(&paths::home());
        Ok(Turn {
            ctx,
            state,
            session,
            state_dir,
            config_dir,
            home,
            project,
            stopped: Vec::new(),
            home_memory: OnceCell::new(),
            projects: OnceCell::new(),
        })
    }

    fn config(&self) -> anyhow::Result<Config> {
        config::load(&self.config_dir, &self.home, &self.project)
    }

    fn secrets(&self, config: &Config) -> anyhow::Result<Secrets> {
        let mut hide: Vec<PathBuf> = secrets::find(&self.home, &self.project)
            .context("looking for secret files")?
            .into_iter()
            .map(|s| s.path)
            .collect();
        for p in &config.hide {
            p.expand(&mut hide)?;
        }
        hide.retain(|p| !config.show.iter().any(|s| s.covers(p)));
        config.ignored.expand(&mut hide)?;
        hide.extend(config.private_files()?);
        hide.push(self.config_dir.clone());
        Ok(Secrets { hide: hide.iter().map(|p| paths::canonical(p)).collect() })
    }

    fn holds_secret(&self, path: &Path, config: &Config, secrets: &Secrets) -> bool {
        let environ = path.starts_with("/proc") && path.ends_with("environ");
        if environ || path.starts_with(&self.state_dir) || path.starts_with(&self.config_dir) {
            return true;
        }
        if config.ignored.covers(path) || config.is_private(path) {
            return true;
        }
        let named = secrets::classify(path, &self.home).is_some() || config.hide.iter().any(|h| h.covers(path));
        secrets.hide.iter().any(|h| path.starts_with(h)) || (named && !config.show.iter().any(|s| s.covers(path)))
    }

    /// Settings, hooks, startup files and Wyatt's own files.
    fn controls(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = HOME_STARTUP.iter().map(|f| self.home.join(f)).collect();
        for agent in agents::ALL {
            out.extend(agent.home_control.iter().map(|f| self.home.join(f)));
            for dir in agent.home_dirs() {
                out.extend(agent.control.iter().map(|f| dir.join(f)));
            }
        }
        out.extend([paths::managed_settings(), self.state_dir.clone(), self.config_dir.clone()]);
        out.extend(std::env::current_exe().ok());
        out.iter().map(|p| paths::canonical(p)).collect()
    }

    fn is_protected(&self, path: &Path) -> bool {
        let parts: Vec<&OsStr> = path.iter().collect();
        let control_name = parts.windows(2).any(|w| {
            agents::ALL.iter().any(|a| w[0] == a.dir && a.control.iter().any(|c| w[1] == *c))
                || (w[0] == ".git" && (w[1] == "hooks" || w[1] == "config"))
        });
        let project_file = agents::ALL.iter().flat_map(|a| a.project_control).any(|f| path.ends_with(f));
        let ignore_file = config::IGNORE_FILES.iter().any(|f| path == self.project.join(f));
        control_name || project_file || ignore_file || self.controls().iter().any(|c| path.starts_with(c))
    }

    /// Every path a tool input names: as written, and as the tool would open it.
    fn named_paths(&self, call: &Call) -> Vec<(PathBuf, PathBuf)> {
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
        let mut input = call.input.clone();
        if let Some(map) = input.as_object_mut() {
            for key in ["content", "old_string", "new_string", "new_source", "edits", "prompt", "description"] {
                map.remove(key);
            }
            if call.kind == Kind::Search {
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
                    None if s.starts_with('/') || is_path => self.ctx.cwd.join(s),
                    None => return None,
                };
                Some((paths::lexical(&path), paths::canonical(&path)))
            })
            .collect()
    }

    fn facts(
        &self,
        call: &Call,
        config: &Config,
        ledger: &Ledger,
        secrets: &Secrets,
        private: &Private,
    ) -> anyhow::Result<Facts> {
        let untrusted: Vec<&Path> =
            ledger.iter().filter(|(_, l)| l.contains_key(UNTRUSTED)).map(|(p, _)| Path::new(p)).collect();
        let shown = |p: &Path| Some(p.display().to_string());
        let mut facts = Facts::default();
        if call.kind == Kind::Shell {
            let command = guard::command(&call.input).unwrap_or_default();
            // The broker pins programs in a private /dev/shm, which only Linux has.
            facts.brokered =
                cfg!(target_os = "linux") && broker::parse_in(command, &self.home, &self.ctx.cwd).is_some();
            let mentions = |p: &&&Path| {
                let relative = p.strip_prefix(&self.project).unwrap_or(p);
                command.contains(&*relative.to_string_lossy())
            };
            facts.reads_untrusted = untrusted.iter().find(mentions).and_then(|p| shown(p));
            facts.private_files = private.named(command, &self.project, &self.ctx.cwd, &self.home);
            facts.holds_label = self.state.vault(&self.project)?.holds_label(command);
        } else {
            let mut named = self.named_paths(call);
            if call.kind == Kind::Search {
                if named.is_empty() {
                    named.push((self.ctx.cwd.clone(), paths::canonical(&self.ctx.cwd)));
                }
                // A search reads everything below its root.
                let inside = |p: &Path| named.iter().any(|n| p.starts_with(&n.1));
                let found = |h: &&PathBuf| h.exists() && inside(h);
                facts.private_path = private.open.iter().find(found).and_then(|h| shown(h));
                let hidden = secrets.hide.iter().filter(|h| !private.open.contains(h));
                facts.secret_path = hidden.into_iter().find(found).and_then(|h| shown(h));
                facts.reads_untrusted = untrusted.iter().find(|p| inside(p)).and_then(|p| shown(p));
            }
            let results = self.ctx.own_output.as_ref().filter(|_| call.kind == Kind::Read);
            let results = results.map(|r| paths::canonical(r));
            for (written, path) in &named {
                let own_output = results.as_ref().is_some_and(|r| path.starts_with(r));
                let secret = |p: &PathBuf| self.holds_secret(p, config, secrets);
                if !own_output && (private.covers(config, written) || private.covers(config, path)) {
                    facts.private_path = shown(path);
                } else if !own_output && (secret(written) || secret(path)) {
                    facts.secret_path = shown(path);
                }
                if self.is_protected(written) || self.is_protected(path) {
                    facts.protected_path = shown(path);
                }
                if call.kind == Kind::Read && untrusted.contains(&path.as_path()) {
                    facts.reads_untrusted = shown(path);
                }
            }
            if call.kind == Kind::Write {
                facts.holds_label = self.state.vault(&self.project)?.holds_label(&call.input.to_string());
            }
        }
        facts.extra = self.extra_rule(call)?;
        Ok(facts)
    }

    /// The env file a file tool wants, with stand-ins.
    fn env_file_as_shown(&self, facts: &Facts, config: &Config, secrets: &Secrets) -> anyhow::Result<Option<String>> {
        let Some(path) = facts.secret_path.as_ref().map(PathBuf::from) else { return Ok(None) };
        let files = self.shown(&secrets.hide, config);
        if !files.contains(&path) {
            return Ok(None);
        }
        disguise::remember(&self.state_dir, &self.config_dir, &self.project, &files)?;
        let maker = disguise::Maker::open(&self.state_dir, &self.config_dir, &self.project)?;
        Ok(maker.sort(&path)?.map(|sorted| maker.show(&sorted).text))
    }

    fn extra_rule(&self, call: &Call) -> anyhow::Result<Option<wyatt_core::Overlay>> {
        let file = self.config_dir.join("policy.yaml");
        let text = match fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context(format!("reading {}", file.display())),
        };
        let policy = Policy::from_yaml(&text).map_err(|e| anyhow!("{} is not valid: {e}", file.display()))?;
        let labels: BTreeSet<String> = self.session.labels.keys().cloned().collect();
        Ok(wyatt_core::overlay(&policy, &call.name, &call.input, &labels, clock::now_ms()))
    }

    fn before(mut self, call: &Call) -> anyhow::Result<Reply> {
        let mut config = self.config()?;
        self.sweep()?;
        let ledger = self.state.ledger()?;
        let (secrets, private) = self.hidden(&mut config, &ledger)?;
        let mut facts = self.facts(call, &config, &ledger, &secrets, &private)?;
        if call.kind == Kind::Read && cfg!(target_os = "linux") {
            facts.shown = self.env_file_as_shown(&facts, &config, &secrets)?;
        }
        let decision = guard::decide(&call.kind, &call.input, &self.session, &config, &facts);

        let mut reply = Reply::default();
        if decision.verdict != Verdict::Deny {
            // First, so this very call already runs under its own labels.
            if !decision.labels.is_empty() {
                self.label(&decision.labels)?;
            }
            if decision.run != Run::AsIs {
                let command = guard::command(&call.input).unwrap_or_default();
                self.watch_absent()?;
                let (line, networked) = self.wrap(command, &decision.run, &config, &secrets, &private)?;
                if let Some(id) = networked {
                    self.remember_run(id, command)?;
                }
                spec::expect_line(&self.state_dir, &line)?;
                let mut input = call.input.clone();
                input["command"] = line.into();
                reply.input = Some(input);
            }
            self.label_written_memory(call)?;
        }
        self.record("before", Some(call), json!({ "verdict": decision.verdict, "reason": decision.reason }))?;
        reply.verdict = Some(decision.verdict);
        reply.reason = decision.reason;
        reply.note = self.stopped_note();
        Ok(reply)
    }

    /// Redacts what a call returned and labels the session by it.
    fn after(mut self, call: &Call, mut output: Value) -> anyhow::Result<Reply> {
        let mut found = Findings::new();
        let stand_ins = disguise::made(&self.state_dir, &self.project).stand_ins;
        dlp()?.with_safe(stand_ins).redact_value(&mut output, &mut found);
        let high: Vec<&str> = found.keys().map(String::as_str).filter(|n| is_high_confidence(n)).collect();
        if !high.is_empty() {
            let why = format!("{} showed up in the output of {}", high.join(", "), call.name);
            self.label(&[(SECRET, why)])?;
        }
        let moved = self.quarantine(call.kind == Kind::Shell)?;
        self.sweep()?;
        if !found.is_empty() {
            self.record("after", Some(call), json!({ "redacted": found }))?;
        }
        let masked = self.mask_private(&mut output);
        let output = (masked || !found.is_empty()).then_some(output);
        let notes: Vec<String> =
            moved.then(|| QUARANTINED.to_string()).into_iter().chain(self.stopped_note()).collect();
        let note = (!notes.is_empty()).then(|| notes.join("\n"));
        Ok(Reply { output, note, ..Reply::default() })
    }

    fn end(self) -> anyhow::Result<Reply> {
        self.quarantine(false)?;
        self.sweep()?;
        Ok(Reply::default())
    }

    fn remember_run(&mut self, id: String, command: &str) -> anyhow::Result<()> {
        let shown = dlp()?.redact_str(command, &mut Findings::new()).chars().take(80).collect();
        self.session = self.state.update_session(&self.ctx.session_id, |s| {
            s.runs.insert(id.clone(), shown);
        })?;
        // A call running beside this one may have brought a secret in since the
        // sandbox was built with the network.
        if self.session.has(SECRET) {
            spec::remove(&self.state_dir, &id)?;
            return Err(anyhow!("the session got a secret while this command was prepared; run it again"));
        }
        Ok(())
    }

    fn stopped_note(&self) -> Option<String> {
        let list: Vec<String> = self.stopped.iter().map(|c| format!("`{c}`")).collect();
        (!list.is_empty()).then(|| {
            format!(
                "Wyatt stopped these commands and everything they started, because this session now holds a \
                 secret and they still had the network: {}",
                list.join(", ")
            )
        })
    }

    /// Adds labels to the session. The first `untrusted` also remembers the
    /// memory files, so that later changes to them can be seen.
    fn label(&mut self, labels: &[(&str, String)]) -> anyhow::Result<()> {
        let taints = labels.iter().any(|l| l.0 == UNTRUSTED) && self.session.memory.is_none();
        let memory = if taints { Some(self.memory_stamps()?) } else { None };
        let mut runs = BTreeMap::new();
        self.session = self.state.update_session(&self.ctx.session_id, |s| {
            for (name, reason) in labels {
                state::add(&mut s.labels, name, reason);
            }
            if s.memory.is_none() {
                s.memory = memory;
            }
            if s.has(SECRET) {
                runs = std::mem::take(&mut s.runs);
            }
        })?;
        self.stopped.extend(runs::stop(&self.state_dir, &runs)?);
        Ok(())
    }

    fn start(mut self, source: &str) -> anyhow::Result<Reply> {
        let ledger = self.state.ledger()?;
        let tainted: Vec<(&str, String)> = ledger
            .iter()
            .filter(|(p, l)| l.contains_key(UNTRUSTED) && Path::new(p).exists() && self.loads(Path::new(p)))
            .map(|(p, _)| (UNTRUSTED, format!("loaded {p}, which is labelled untrusted")))
            .collect();
        if !tainted.is_empty() {
            self.label(&tainted)?;
        }
        self.record("start", None, json!({ "source": source }))?;
        let mut config = self.config()?;
        let (_, private) = self.hidden(&mut config, &ledger)?;
        let note = if private.files.is_empty() { CONTEXT.into() } else { format!("{CONTEXT}\n\n{}", private::CONTEXT) };
        Ok(Reply { note: Some(note), ..Reply::default() })
    }

    fn loaded(mut self, file: &Path) -> anyhow::Result<Reply> {
        let file = paths::canonical(file).to_string_lossy().into_owned();
        if self.state.ledger()?.get(&file).is_some_and(|l| l.contains_key(UNTRUSTED)) {
            self.label(&[(UNTRUSTED, format!("loaded {file}, which is labelled untrusted"))])?;
        }
        Ok(Reply::default())
    }

    /// Refuses a settings change that would switch Wyatt off mid-session.
    fn settings_changed(self, file: &Path) -> anyhow::Result<Reply> {
        let agent = self.ctx.agent;
        let text = fs::read_to_string(file).unwrap_or_default();
        let settings: Value = serde_json::from_str(&text).unwrap_or_default();
        let disabled = agent.off_key.is_some_and(|k| settings[k] == true);
        let removed = self.session.hooked.contains(&paths::canonical(file)) && !text.contains(agent.hook_marker);
        if !disabled && !removed {
            return Ok(Reply::default());
        }
        let reason = "this settings change would switch Wyatt off, so it is not applied";
        self.record("settings", None, json!({ "verdict": "deny", "reason": reason, "file": file }))?;
        Ok(Reply { verdict: Some(Verdict::Deny), reason: reason.into(), ..Reply::default() })
    }

    fn audit(&self, kind: &str, record: Value) -> anyhow::Result<()> {
        let Value::Object(mut record) = record else { return Ok(()) };
        record.insert("session".into(), self.ctx.session_id.clone().into());
        record.insert("agent".into(), self.ctx.agent.name.into());
        Audit::open(&self.state_dir)?.append(kind, record).context("writing the audit log")?;
        Ok(())
    }

    /// One audit record for this event, with secrets cut from the input.
    fn record(&self, event: &str, call: Option<&Call>, extra: Value) -> anyhow::Result<()> {
        let mut record = extra;
        record["event"] = event.into();
        record["labels"] = self.session.labels.keys().cloned().collect::<Vec<_>>().into();
        if let Some(call) = call {
            record["tool"] = call.name.clone().into();
            let text = call.input.to_string();
            let text = dlp()?.redact_str(&text, &mut Findings::new()).into_owned();
            record["input"] = text.chars().take(2000).collect::<String>().into();
        }
        self.audit("hook", record)
    }
}

fn dlp() -> anyhow::Result<Dlp> {
    Dlp::new(None, &[]).map_err(|e| anyhow!("redactor: {e}"))
}
