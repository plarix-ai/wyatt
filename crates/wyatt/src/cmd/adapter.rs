//! `wyatt hook json` and `wyatt hook codex`: other agents' events, put into the
//! shape the guard reads, and its answers put back into theirs.
//! The protocol is in docs/ADAPTERS.md.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::cmd::codex;
use crate::paths;

const BLOCK: u8 = 2;

/// One call, in the names the guard uses.
struct Event<'a> {
    /// `PreToolUse`, `PostToolUse`, `SessionStart` or `SessionEnd`.
    name: &'a str,
    session: &'a str,
    cwd: &'a str,
    tool: String,
    input: Value,
    output: Value,
}

#[derive(Debug, Default, PartialEq)]
struct Answer {
    /// `allow`, `ask` or `deny`.
    decision: String,
    reason: String,
    /// The input to run instead.
    input: Option<Value>,
    /// The output to show instead, with secrets cut.
    output: Option<Value>,
    /// Text for the model.
    note: Option<String>,
}

/// Asks the guard. It runs as its own process, the same way Claude Code runs
/// it, so there is one place that decides.
fn guard(event: Event) -> anyhow::Result<Answer> {
    let request = json!({
        "hook_event_name": event.name,
        "session_id": event.session,
        "cwd": event.cwd,
        "tool_name": event.tool,
        "tool_input": event.input,
        "tool_response": event.output,
    });
    let mut child = Command::new(std::env::current_exe()?)
        .args(["hook", "claude-code"])
        .env_remove("CLAUDE_PROJECT_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting the guard")?;
    child.stdin.take().context("guard stdin")?.write_all(request.to_string().as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let mut reply: Value = if out.stdout.is_empty() { Value::Null } else { serde_json::from_slice(&out.stdout)? };
    let mut reply = reply["hookSpecificOutput"].take();
    let text = |v: &Value| v.as_str().map(String::from);
    let take = |v: &mut Value| (!v.is_null()).then(|| v.take());
    Ok(Answer {
        decision: text(&reply["permissionDecision"]).unwrap_or_else(|| "allow".into()),
        reason: text(&reply["permissionDecisionReason"]).unwrap_or_default(),
        note: text(&reply["additionalContext"]),
        input: take(&mut reply["updatedInput"]),
        output: take(&mut reply["updatedToolOutput"]),
    })
}

fn read_stdin() -> anyhow::Result<String> {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).context("reading the event")?;
    Ok(text)
}

/// Prints the reply, or blocks: an error is never an allow.
fn finish(reply: anyhow::Result<Option<Value>>) -> u8 {
    match reply {
        Ok(reply) => {
            if let Some(r) = reply {
                println!("{r}");
            }
            0
        }
        Err(e) => {
            eprintln!("wyatt blocked this because it could not decide: {e:#}");
            BLOCK
        }
    }
}

#[derive(Deserialize)]
struct Request {
    event: String,
    session: String,
    cwd: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    input: Value,
    #[serde(default)]
    output: Value,
}

/// The guard's tool name for a kind of call, after checking that the input
/// holds what the guard needs to judge it.
fn tool_name(kind: &str, tool: &str, input: &Value) -> anyhow::Result<String> {
    let has_path = input["path"].is_string() || input["paths"].as_array().is_some_and(|a| !a.is_empty());
    Ok(match kind {
        "shell" if input["command"].is_string() => "Bash".into(),
        "read" if has_path => "Read".into(),
        "write" if has_path => "Write".into(),
        "search" => "Grep".into(),
        "fetch" => "WebFetch".into(),
        "mcp" if tool.trim_start_matches("mcp__").contains("__") => {
            format!("mcp__{}", tool.trim_start_matches("mcp__"))
        }
        "other" => format!("other:{tool}"),
        "shell" => bail!("a `shell` call needs `input.command`"),
        "read" | "write" => bail!("a `{kind}` call needs `input.path` or `input.paths`"),
        "mcp" => bail!("an `mcp` call needs `tool` as `server__tool`"),
        _ => bail!("unknown kind {kind:?}"),
    })
}

fn json_reply(text: &str) -> anyhow::Result<Value> {
    let r: Request = serde_json::from_str(text).context("the event is not a valid request")?;
    let name = match r.event.as_str() {
        "before" => "PreToolUse",
        "after" => "PostToolUse",
        "start" => "SessionStart",
        "end" => "SessionEnd",
        other => bail!("unknown event {other:?}"),
    };
    let tool = match r.event.as_str() {
        "before" | "after" => tool_name(&r.kind, &r.tool, &r.input)?,
        _ => String::new(),
    };
    // An agent may leave `cwd` relative; the guard needs a real place.
    if !Path::new(&r.cwd).is_absolute() {
        bail!("`cwd` must be an absolute path");
    }
    let event = Event { name, session: &r.session, cwd: &r.cwd, tool, input: r.input, output: r.output };
    let a = guard(event)?;
    let mut reply = json!({ "decision": a.decision, "reason": a.reason });
    for (key, value) in [("input", a.input), ("output", a.output), ("note", a.note.map(Value::from))] {
        if let Some(v) = value {
            reply[key] = v;
        }
    }
    Ok(reply)
}

pub fn json_hook() -> u8 {
    finish(read_stdin().and_then(|t| json_reply(&t)).map(Some))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CodexEvent {
    hook_event_name: String,
    session_id: String,
    cwd: String,
    tool_name: String,
    tool_input: Value,
    tool_response: Value,
}

/// The files an `apply_patch` call touches.
fn patched_files(patch: &str) -> Vec<&str> {
    const HEADERS: [&str; 4] = ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "];
    patch.lines().filter_map(|l| HEADERS.iter().find_map(|h| l.trim_start().strip_prefix(h))).map(str::trim).collect()
}

/// Codex's own settings, which the guard does not know about.
fn controls_codex(cwd: &str, file: &str) -> bool {
    let path = paths::canonical(&Path::new(cwd).join(file));
    let home = paths::canonical(&codex::home());
    let own: [PathBuf; 3] = [home.join("hooks.json"), home.join("config.toml"), "/etc/codex".into()];
    own.iter().any(|o| path.starts_with(o)) || path.iter().any(|part| part == ".codex")
}

fn codex_call(e: &CodexEvent) -> anyhow::Result<(String, Value)> {
    Ok(match e.tool_name.as_str() {
        "Bash" => ("Bash".into(), e.tool_input.clone()),
        "apply_patch" => {
            let patch = e.tool_input["command"].as_str().context("apply_patch holds no patch")?;
            let files = patched_files(patch);
            if files.is_empty() {
                bail!("no file could be read from the patch");
            }
            ("Write".into(), json!({ "paths": files }))
        }
        "view_image" => ("Read".into(), e.tool_input.clone()),
        t if t.starts_with("mcp__") => (t.into(), e.tool_input.clone()),
        t => (format!("other:{t}"), e.tool_input.clone()),
    })
}

fn deny(reason: &str) -> Value {
    json!({ "hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }})
}

fn codex_reply(text: &str) -> anyhow::Result<Option<Value>> {
    let e: CodexEvent = serde_json::from_str(text).context("the event is not valid JSON")?;
    let name = e.hook_event_name.as_str();
    let (tool, input) = match name {
        "PreToolUse" | "PostToolUse" => codex_call(&e)?,
        "SessionStart" | "SessionEnd" => (String::new(), Value::Null),
        _ => return Ok(None),
    };
    if name == "PreToolUse" && e.tool_name == "apply_patch" {
        let files = input["paths"].as_array().into_iter().flatten().filter_map(Value::as_str);
        if let Some(file) = files.into_iter().find(|f| controls_codex(&e.cwd, f)) {
            return Ok(Some(deny(&format!("wyatt: {file} controls Codex, so you may not change it"))));
        }
    }
    let event = Event { name, session: &e.session_id, cwd: &e.cwd, tool, input, output: e.tool_response.clone() };
    let a = guard(event)?;
    Ok(match name {
        // Codex cannot ask from this hook, and takes an `ask` as "go on".
        "PreToolUse" if a.decision == "ask" => Some(deny(&format!(
            "{}. This needs a person to approve it, which Codex hooks cannot ask for. Ask the user to run it.",
            a.reason
        ))),
        "PreToolUse" if a.decision != "allow" => Some(deny(&a.reason)),
        // Codex rejects a bare `allow`, so without a rewrite there is no answer.
        "PreToolUse" => a.input.map(|input| {
            json!({ "hookSpecificOutput": {
                "hookEventName": name,
                "permissionDecision": "allow",
                "updatedInput": input,
            }})
        }),
        // A block after the call replaces what the model sees.
        "PostToolUse" => a.output.map(|output| {
            let text = output.as_str().map_or_else(|| output.to_string(), String::from);
            json!({ "decision": "block", "reason": format!("wyatt removed secrets from this output:\n{text}") })
        }),
        "SessionStart" => a.note.map(|note| {
            json!({ "hookSpecificOutput": { "hookEventName": name, "additionalContext": note } })
        }),
        _ => None,
    })
}

pub fn codex_hook() -> u8 {
    finish(read_stdin().and_then(|t| codex_reply(&t)))
}
