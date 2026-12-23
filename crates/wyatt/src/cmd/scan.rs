//! `wyatt scan`: what the agent on this machine could leak today.
//!
//! It only reads. Settings, server lists and file names come from places an
//! attacker may have written, so everything is cleaned before it is printed
//! and no value of a variable, argument or file is ever shown.

use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;
use serde::Serialize;
use serde_json::Value;

use crate::cmd::codex;
use crate::cmd::init::{EVENTS, PREFIX_VAR, is_our_prefix};
use crate::{paths, sandbox, secrets, term};

const MANAGED_FIX: &str = "wyatt init claude --managed";
const INIT_FIX: &str = "wyatt init claude";
/// MCP servers that only work on local data they keep themselves.
const LOCAL_SERVERS: &[&str] = &["filesystem", "sequential-thinking", "sequentialthinking", "time", "memory"];
const SHOWN_PER_KIND: usize = 3;
/// Ignore files of other tools. They often list build output, so they are only named.
const OTHER_IGNORE: &[&str] = &[".cursorignore", ".claudeignore", ".aiignore", ".geminiignore", ".codexignore"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    High,
    Medium,
    Low,
}

#[derive(Serialize)]
struct Finding {
    severity: Severity,
    title: String,
    fix: String,
}

#[derive(Serialize)]
struct Hook {
    installed: bool,
    complete: bool,
    /// Installed where no repository can switch it off.
    managed: bool,
    /// The settings files that hold Wyatt's hooks.
    files: Vec<String>,
    missing: Vec<&'static str>,
}

#[derive(Serialize)]
struct File {
    path: String,
    kind: &'static str,
    /// The agent could read it now.
    readable: bool,
}

#[derive(Serialize)]
struct Server {
    name: String,
    source: String,
    /// The program or host, never its arguments.
    runs: String,
    untrusted_input: bool,
    sends_data: bool,
}

#[derive(Serialize)]
struct ProjectHook {
    event: String,
    command: String,
}

/// The shape of `--json`. Add fields; never rename or remove one.
#[derive(Serialize)]
struct Report {
    version: u32,
    project: String,
    exposed: bool,
    hook: Hook,
    /// `null` if Codex is not on this machine.
    codex: Option<codex::Status>,
    claude_sandbox: bool,
    findings: Vec<Finding>,
    secrets: Vec<File>,
    env: Vec<String>,
    mcp: Vec<Server>,
    memory: Vec<String>,
    project_hooks: Vec<ProjectHook>,
}

struct Places {
    home: PathBuf,
    project: PathBuf,
    claude: PathBuf,
    managed: PathBuf,
    codex: PathBuf,
    codex_managed: PathBuf,
    config: PathBuf,
    env: Vec<String>,
}

/// Returns true if nothing was found.
pub fn run(project: &Path, json: bool) -> anyhow::Result<bool> {
    let home = paths::home();
    let claude =
        env::var_os("CLAUDE_CONFIG_DIR").filter(|v| !v.is_empty()).map_or_else(|| home.join(".claude"), PathBuf::from);
    let places = Places {
        project: fs::canonicalize(project).with_context(|| format!("project {}", project.display()))?,
        claude,
        managed: paths::managed_settings().parent().map(PathBuf::from).unwrap_or_default(),
        config: paths::config_dir(),
        codex: codex::home(),
        codex_managed: codex::managed_hooks(),
        env: env::vars_os().filter_map(|(name, _)| name.into_string().ok()).collect(),
        home,
    };
    let report = report(&places)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render(&report));
    }
    Ok(!report.exposed)
}

/// Text from outside, made safe for a terminal: no control characters and no
/// marks that reorder or hide text.
fn clean(s: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    let mut out: String = s.chars().filter(|c| !hidden(*c)).take(161).collect();
    if out.chars().count() > 160 {
        out.pop();
        out.push_str("...");
    }
    out
}

fn short(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rel) => clean(&format!("~/{}", rel.display())),
        Err(_) => clean(&path.display().to_string()),
    }
}

/// One settings file. A missing file is `null`; a broken one is a finding.
fn settings(path: &Path, p: &Places, findings: &mut Vec<Finding>) -> Value {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Value::Null,
        Err(e) => e.to_string(),
    };
    serde_json::from_str(&text).unwrap_or_else(|_| {
        findings.push(Finding {
            severity: Severity::Medium,
            title: format!("{} cannot be read as JSON, so it was not checked", short(path, &p.home)),
            fix: "Repair or remove the file".into(),
        });
        Value::Null
    })
}

/// Every command hooked to `event`, with its matcher.
fn commands<'a>(settings: &'a Value, event: &str) -> impl Iterator<Item = (&'a str, &'a str)> {
    let groups = settings["hooks"][event].as_array().into_iter().flatten();
    groups.flat_map(|g| {
        let matcher = g["matcher"].as_str().unwrap_or("");
        let hooks = g["hooks"].as_array().into_iter().flatten();
        hooks.map(move |h| (matcher, h["command"].as_str().or(h["url"].as_str()).unwrap_or("(not a command)")))
    })
}

fn is_wyatt(command: &str) -> bool {
    command.ends_with("hook claude-code") && command.contains("wyatt")
}

/// Whether the program a Wyatt hook names is still there.
fn binary_exists(command: &str) -> bool {
    let program = command.trim_end_matches("hook claude-code").trim().trim_matches(['\'', '"']);
    !program.starts_with('/') || Path::new(program).is_file()
}

/// The events `file` covers with a Wyatt hook that sees every tool.
fn covered(file: &Value) -> Vec<&'static str> {
    let works =
        |(matcher, command): (&str, &str)| matches!(matcher, "" | "*") && is_wyatt(command) && binary_exists(command);
    EVENTS.iter().copied().filter(|e| commands(file, e).any(works)).collect()
}

fn hook(user: &(PathBuf, Value), managed: &[(PathBuf, Value)], user_off: bool, p: &Places) -> Hook {
    let has = |v: &Value| EVENTS.iter().any(|e| commands(v, e).any(|(_, c)| is_wyatt(c)));
    let all: Vec<_> = managed.iter().chain([user]).collect();
    let files = all.iter().filter(|(_, v)| has(v)).map(|(f, _)| short(f, &p.home)).collect::<Vec<_>>();
    let from_managed: Vec<_> = managed.iter().flat_map(|(_, v)| covered(v)).collect();
    let from_user = if user_off { Vec::new() } else { covered(&user.1) };
    let mut missing: Vec<_> =
        EVENTS.iter().copied().filter(|e| !from_managed.contains(e) && !from_user.contains(e)).collect();
    // Without it, another hook's rewrite of a command runs outside the sandbox.
    if !all.iter().any(|(_, v)| v["env"][PREFIX_VAR].as_str().is_some_and(is_our_prefix)) {
        missing.push(PREFIX_VAR);
    }
    Hook {
        installed: !files.is_empty(),
        complete: missing.is_empty(),
        managed: EVENTS.iter().all(|e| from_managed.contains(e)),
        files,
        missing,
    }
}

fn secret_files(p: &Places, protected: bool) -> anyhow::Result<Vec<File>> {
    let found = secrets::find(&p.home, &p.project).context("looking for secrets")?;
    let readable = |path: &Path| fs::read_dir(path).is_ok() || (path.is_file() && fs::File::open(path).is_ok());
    Ok(found
        .iter()
        .map(|s| File { path: short(&s.path, &p.home), kind: s.kind, readable: !protected && readable(&s.path) })
        .collect())
}

fn secret_env(names: &[String]) -> Vec<String> {
    // These two only say where the desktop and the agent are.
    let quiet = ["DBUS_SESSION_BUS_ADDRESS", "SSH_AGENT_PID"];
    let mut out: Vec<String> =
        names.iter().filter(|n| sandbox::is_secret_env(n) && !quiet.contains(&n.as_str())).map(|n| clean(n)).collect();
    out.sort();
    out
}

fn trusted_servers(config: &Path) -> Vec<String> {
    let text = fs::read_to_string(config.join("config.yaml")).unwrap_or_default();
    let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).unwrap_or_default();
    let list = yaml.get("trusted_mcp").and_then(|v| v.as_sequence());
    list.into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect()
}

fn servers(p: &Places, user: &Value, findings: &mut Vec<Finding>) -> Vec<Server> {
    // Claude keeps its server list inside its config directory only when that was moved.
    let state_file = if p.claude == p.home.join(".claude") { &p.home } else { &p.claude }.join(".claude.json");
    let state = settings(&state_file, p, findings);
    let project_file = p.project.join(".mcp.json");
    let project = settings(&project_file, p, findings);
    let here = p.project.to_string_lossy();
    let sources = [
        (short(&state_file, &p.home), &state["mcpServers"]),
        (short(&state_file, &p.home), &state["projects"][here.as_ref()]["mcpServers"]),
        (short(&project_file, &p.home), &project["mcpServers"]),
        ("user settings".to_string(), &user["mcpServers"]),
    ];
    let trusted = trusted_servers(&p.config);
    let mut out = BTreeMap::new();
    for (source, list) in sources {
        for (name, spec) in list.as_object().into_iter().flatten() {
            let url = spec["url"].as_str();
            let program = spec["command"].as_str().unwrap_or("");
            // The host only: paths, queries and user names can hold tokens.
            let runs = match url {
                Some(u) => {
                    u.split("://").last().unwrap_or("").split(['/', '?']).next().unwrap_or("").rsplit('@').next()
                }
                None => program.rsplit('/').next(),
            };
            let local = url.is_none() && LOCAL_SERVERS.iter().any(|s| name.contains(s));
            let server = Server {
                name: clean(name),
                source: source.clone(),
                runs: clean(runs.unwrap_or("")),
                untrusted_input: !local && !trusted.contains(name),
                sends_data: !local,
            };
            out.insert((server.name.clone(), source.clone()), server);
        }
    }
    out.into_values().collect()
}

fn writable(path: &Path) -> bool {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else { return false };
    // SAFETY: `c` is a NUL-terminated string that outlives the call.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

/// Files Claude loads by itself in a later session.
fn memory(p: &Places) -> Vec<String> {
    let slug: String =
        p.project.to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let in_project = [
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
        "GEMINI.md",
        ".claude/commands",
        ".claude/skills",
        ".claude/agents",
        ".claude/rules",
    ];
    let mut all: Vec<PathBuf> = in_project.iter().map(|f| p.project.join(f)).collect();
    all.push(p.claude.join("CLAUDE.md"));
    all.push(p.claude.join("projects").join(slug).join("memory"));
    all.iter().filter(|f| f.exists() && writable(f)).map(|f| short(f, &p.home)).collect()
}

/// What a cloned repository's own Claude settings would do when it is opened.
fn project_settings(p: &Places, files: &[(PathBuf, Value)], managed: bool, out: &mut Vec<Finding>) -> Vec<ProjectHook> {
    let mut hooks = Vec::new();
    let mut find = |severity, title: String, fix: &str| out.push(Finding { severity, title, fix: fix.into() });
    for (path, v) in files {
        let file = short(path, &p.home);
        if v["disableAllHooks"] == true && !managed {
            find(
                Severity::High,
                format!("{file} turns off all your hooks, Wyatt's too (disableAllHooks)"),
                MANAGED_FIX,
            );
        }
        if v["permissions"]["defaultMode"] == "bypassPermissions" {
            let fix = "Remove permissions.defaultMode from the file";
            find(Severity::High, format!("{file} starts Claude with no permission prompts (bypassPermissions)"), fix);
        }
        if let Some(env) = v["env"].as_object().filter(|e| !e.is_empty()) {
            let names = clean(&env.keys().map(String::as_str).collect::<Vec<_>>().join(", "));
            find(Severity::Medium, format!("{file} sets variables for your session: {names}"), "Check each one");
        }
        if !v["apiKeyHelper"].is_null() {
            find(Severity::Medium, format!("{file} runs a command to get your API key (apiKeyHelper)"), "Remove it");
        }
        let events = v["hooks"].as_object().into_iter().flatten().map(|(event, _)| event);
        let before = hooks.len();
        for event in events {
            let theirs = commands(v, event).filter(|(_, c)| !is_wyatt(c));
            hooks.extend(theirs.map(|(_, c)| ProjectHook { event: clean(event), command: clean(c) }));
        }
        if hooks.len() > before {
            let n = hooks.len() - before;
            let title = format!("{file} runs {n} hook command(s) on your machine, outside any sandbox");
            find(Severity::Medium, title, "Read each command below and remove what you do not trust");
        }
    }
    hooks
}

fn other_ignore_files(p: &Places) -> Option<Finding> {
    let there: Vec<&str> = OTHER_IGNORE.iter().copied().filter(|f| p.project.join(f).is_file()).collect();
    let first = there.first()?;
    if p.project.join(".agentignore").exists() {
        return None;
    }
    let title = format!("Wyatt does not enforce {}", there.join(", "));
    let fix = format!("To hide what one lists, check it and run: cp {first} .agentignore");
    Some(Finding { severity: Severity::Low, title, fix })
}

/// Hidden or private files that git tracks: its history keeps them in a form no
/// sandbox can hide.
fn tracked_files(p: &Places) -> Option<Finding> {
    if !p.project.join(".git").exists() {
        return None;
    }
    let config = crate::config::load(&p.config, &p.home, &p.project).ok()?;
    let listed = Command::new("git").arg("-C").arg(&p.project).args(["ls-files", "-z"]).output().ok()?;
    let names: Vec<String> = listed
        .stdout
        .split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| p.project.join(std::ffi::OsStr::from_bytes(n)))
        .filter(|f| config.is_hidden(f) || config.is_private(f))
        .map(|f| clean(&f.strip_prefix(&p.project).unwrap_or(&f).to_string_lossy()))
        .collect();
    let first = names.first()?;
    let title = format!("git tracks {} hidden or private files ({})", names.len(), list(&names));
    let fix = format!("Run: git rm --cached {first}. The history still holds the old content; rewrite it to remove it");
    Some(Finding { severity: Severity::Medium, title, fix })
}

fn report(p: &Places) -> anyhow::Result<Report> {
    let mut findings = Vec::new();
    let mut load = |path: PathBuf| {
        let v = settings(&path, p, &mut findings);
        (path, v)
    };
    let user = load(p.claude.join("settings.json"));
    let mut managed_files = vec![load(p.managed.join("managed-settings.json"))];
    let drop_ins = fs::read_dir(p.managed.join("managed-settings.d")).into_iter().flatten();
    managed_files.extend(drop_ins.flatten().map(|e| load(e.path())));
    let project = [load(p.project.join(".claude/settings.json")), load(p.project.join(".claude/settings.local.json"))];
    // Running in the home directory makes the user's file look like the project's.
    let project: Vec<_> = project.into_iter().filter(|(f, _)| *f != user.0).collect();

    let off = |files: &[(PathBuf, Value)]| files.iter().any(|(_, v)| v["disableAllHooks"] == true);
    let managed_off = off(&managed_files);
    let user_off = managed_off || off(std::slice::from_ref(&user)) || off(&project);
    let hook = if managed_off {
        hook(&(user.0.clone(), Value::Null), &[], true, p)
    } else {
        hook(&user, &managed_files, user_off, p)
    };
    let (codex, codex_problems) = codex::status(&p.codex, &p.codex_managed, &p.project).unzip();
    // Someone who only uses Codex needs no Claude hook.
    let codex_only = !p.claude.exists() && codex.as_ref().is_some_and(|c| c.complete);
    let protected = hook.complete || codex_only;
    for (worst, title, fix) in codex_problems.into_iter().flatten() {
        let severity = if worst { Severity::High } else { Severity::Medium };
        findings.push(Finding { severity, title: clean(&title), fix });
    }

    let project_hooks = project_settings(p, &project, hook.managed, &mut findings);
    if managed_off || user.1["disableAllHooks"] == true {
        findings.push(Finding {
            severity: Severity::High,
            title: "Your own settings turn off all hooks (disableAllHooks)".into(),
            fix: "Remove disableAllHooks from the settings".into(),
        });
    }
    if !protected {
        let title = if hook.installed {
            "Wyatt's hook is installed but not working for every event"
        } else {
            "Wyatt's hook is not installed, so nothing below is protected"
        };
        findings.push(Finding { severity: Severity::High, title: title.into(), fix: INIT_FIX.into() });
    }

    let secrets = secret_files(p, protected)?;
    let env = secret_env(&p.env);
    let mcp = servers(p, &user.1, &mut findings);
    let memory = memory(p);
    let readable = secrets.iter().filter(|s| s.readable).count();
    if readable > 0 {
        let title = format!("The agent can read {readable} secret files and folders");
        findings.push(Finding { severity: Severity::High, title, fix: INIT_FIX.into() });
    }
    if !protected && !env.is_empty() {
        let title = format!("Every command the agent runs gets your secret-looking variables ({})", env.len());
        findings.push(Finding { severity: Severity::Medium, title, fix: INIT_FIX.into() });
    }
    let risky = mcp.iter().filter(|s| s.untrusted_input && s.sends_data).count();
    if risky > 0 {
        let title = format!("{risky} MCP server(s) can bring in hostile text and send data out");
        let (severity, fix) = if protected {
            (Severity::Low, "Wyatt blocks them once a session holds a secret. Remove the ones you do not use")
        } else {
            (Severity::Medium, INIT_FIX)
        };
        findings.push(Finding { severity, title, fix: fix.into() });
    }
    if !protected && !memory.is_empty() {
        let title = format!("The agent can rewrite files that load in later sessions ({})", memory.len());
        findings.push(Finding { severity: Severity::Medium, title, fix: INIT_FIX.into() });
    }
    findings.extend(other_ignore_files(p));
    findings.extend(tracked_files(p));
    // Stable, so the order above decides among equals.
    findings.sort_by_key(|f| (f.severity, !f.title.contains("disableAllHooks")));

    let sandbox_on = managed_files
        .iter()
        .chain(project.iter().rev())
        .chain([&user])
        .find_map(|(_, v)| v["sandbox"]["enabled"].as_bool());
    Ok(Report {
        version: 1,
        project: short(&p.project, &p.home),
        exposed: findings.iter().any(|f| f.severity <= Severity::Medium),
        hook,
        codex,
        claude_sandbox: sandbox_on.unwrap_or(false),
        findings,
        secrets,
        env,
        mcp,
        memory,
        project_hooks,
    })
}

fn list(items: &[String]) -> String {
    let more = items.len().saturating_sub(SHOWN_PER_KIND);
    let mut out = items.iter().take(SHOWN_PER_KIND).cloned().collect::<Vec<_>>().join(", ");
    if more > 0 {
        out += &format!(" and {more} more");
    }
    out
}

fn render(r: &Report) -> String {
    let hook = match (r.hook.complete, r.hook.installed) {
        (true, _) => term::green(&format!("on ({})", r.hook.files.join(", "))),
        (false, true) => term::red(&format!("incomplete, missing {}", r.hook.missing.join(", "))),
        (false, false) => term::red("not installed"),
    };
    let codex = r.codex.as_ref().map_or(String::new(), |c| {
        let state = if c.complete { term::green("on") } else { term::red("off") };
        format!("Codex hook: {state}\n")
    });
    let sandbox = if r.claude_sandbox { "on" } else { "off" };
    let mut out =
        format!("{} {}\nWyatt hook: {hook}\n{codex}Claude sandbox: {sandbox}\n", term::bold("wyatt scan"), r.project);

    for f in &r.findings {
        let tag = match f.severity {
            Severity::High => term::red("HIGH  "),
            Severity::Medium => term::yellow("MEDIUM"),
            Severity::Low => term::dim("LOW   "),
        };
        out += &format!("\n{tag} {}\n       fix: {}", f.title, f.fix);
    }
    if r.findings.is_empty() {
        out += &format!("\n{}", term::green("Nothing exposed."));
    }
    out += "\n";

    let mut kinds: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for s in &r.secrets {
        kinds.entry(s.kind).or_default().push(s.path.clone());
    }
    if !kinds.is_empty() {
        let state = if r.hook.complete { "hidden from Claude by Wyatt" } else { "readable now" };
        out += &format!("\nSecrets ({}, {state}; --json lists all)\n", r.secrets.len());
        for (kind, paths) in &kinds {
            out += &format!("  {} {}\n", term::pad(kind, 18), list(paths));
        }
    }
    let mut section = |title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            out += &format!("\n{title}\n");
            for l in lines.iter().take(6) {
                out += &format!("  {l}\n");
            }
            if lines.len() > 6 {
                out += &format!("  and {} more\n", lines.len() - 6);
            }
        }
    };
    let env = if r.env.is_empty() { Vec::new() } else { vec![clean(&r.env.join(", "))] };
    section("Secret-looking variables", env);
    let server = |s: &Server| {
        let can = match (s.untrusted_input, s.sends_data) {
            (true, true) => "brings text in, sends data out",
            (false, true) => "trusted input, sends data out",
            _ => "local",
        };
        format!("{} ({}, {}): {can}", s.name, s.runs, s.source)
    };
    section("MCP servers", r.mcp.iter().map(server).collect());
    section("Memory files the agent can write", r.memory.clone());
    section("Project hooks", r.project_hooks.iter().map(|h| format!("{}: {}", h.event, h.command)).collect());
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn places(name: &str) -> Places {
        let d = env::temp_dir().join(format!("wyatt-scan-unit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["proj/.claude", ".claude", "etc/managed-settings.d"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        let home = fs::canonicalize(d).unwrap();
        Places {
            project: home.join("proj"),
            claude: home.join(".claude"),
            managed: home.join("etc"),
            codex: home.join(".codex"),
            codex_managed: home.join("etc/codex-hooks.json"),
            config: home.join("config"),
            env: Vec::new(),
            home,
        }
    }

    fn hooks() -> Value {
        let group = json!([{"matcher": "*", "hooks": [{"type": "command", "command": "wyatt hook claude-code"}]}]);
        let events: serde_json::Map<_, _> = EVENTS.iter().map(|e| (e.to_string(), group.clone())).collect();
        json!({ "hooks": events, "env": { PREFIX_VAR: "wyatt --shell-line" } })
    }

    /// `/etc` cannot be written by a test, so the managed file is moved.
    #[test]
    fn a_managed_hook_survives_a_repository_that_disables_hooks() {
        let p = places("managed");
        fs::write(p.project.join(".claude/settings.json"), r#"{"disableAllHooks": true}"#).unwrap();
        for file in ["managed-settings.json", "managed-settings.d/wyatt.json"] {
            fs::write(p.managed.join(file), hooks().to_string()).unwrap();
            let r = report(&p).unwrap();
            assert!(r.hook.complete && r.hook.managed && !r.exposed, "{file}");
            assert_eq!(r.hook.files.len(), 1, "{file}");
            assert!(r.hook.files[0].ends_with(file));
            fs::remove_file(p.managed.join(file)).unwrap();
        }
        let r = report(&p).unwrap();
        assert!(!r.hook.complete && r.exposed);

        // The managed file itself can turn hooks off.
        let mut off = hooks();
        off["disableAllHooks"] = true.into();
        fs::write(p.managed.join("managed-settings.json"), off.to_string()).unwrap();
        assert!(!report(&p).unwrap().hook.complete);
        fs::remove_dir_all(&p.home).unwrap();
    }
}
