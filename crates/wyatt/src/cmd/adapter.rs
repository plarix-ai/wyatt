//! `wyatt hook json` and `wyatt hook codex`: other agents' events, turned into
//! the session's own and back. Nothing is decided here. The protocol is in
//! docs/ADAPTERS.md.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use wyatt_core::Verdict;

use crate::agents::{Agent, CODEX};
use crate::cmd::private;
use crate::session::{self, Call, Context, Event, Kind, Reply};

const BLOCK: u8 = 2;

/// Any agent that speaks the JSON protocol. It has no files of its own.
const OTHER: Agent = Agent {
    name: "json",
    dir: ".agents",
    home_var: None,
    also: None,
    control: &[],
    memory: &[],
    memory_names: &[],
    project_control: &[],
    home_control: &[],
    settings: &[],
    hook_marker: "hook json",
    off_key: None,
};

fn context(agent: &'static Agent, session_id: String, cwd: PathBuf) -> anyhow::Result<Context> {
    if !cwd.is_absolute() {
        bail!("`cwd` must be an absolute path");
    }
    Ok(Context { agent, session_id, cwd, project: None, scratch: Vec::new(), own_output: None })
}

/// `allow`, `ask` or `deny`.
fn word(reply: &Reply) -> &'static str {
    match reply.verdict {
        None | Some(Verdict::Allow) => "allow",
        Some(Verdict::Approve) => "ask",
        Some(Verdict::Deny) => "deny",
    }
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
    cwd: PathBuf,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    input: Value,
    #[serde(default)]
    output: Value,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

/// The call of a `before` or `after` event, after checking that the input holds
/// what is needed to judge it.
fn call(kind: &str, tool: String, input: Value) -> anyhow::Result<Call> {
    let has_path = input["path"].is_string() || input["paths"].as_array().is_some_and(|a| !a.is_empty());
    let kind = match kind {
        "shell" if input["command"].is_string() => Kind::Shell,
        "read" if has_path => Kind::Read,
        "write" if has_path => Kind::Write,
        "search" => Kind::Search,
        "fetch" => Kind::Fetch,
        "mcp" => match tool.split_once("__") {
            Some((server, _)) if !server.is_empty() => Kind::Mcp(server.into()),
            _ => bail!("an `mcp` call needs `tool` as `server__tool`"),
        },
        "other" => Kind::Other,
        "shell" => bail!("a `shell` call needs `input.command`"),
        "read" | "write" => bail!("a `{kind}` call needs `input.path` or `input.paths`"),
        _ => bail!("unknown kind {kind:?}"),
    };
    Ok(Call { kind, name: tool, input })
}

/// The labeled version of a typed prompt that holds a private value.
fn check_prompt(agent: &str, session: &str, cwd: &Path, prompt: &str) -> anyhow::Result<Option<String>> {
    let state = private::open()?;
    let project = private::project(&state, session, None, cwd)?;
    let labeled = private::check_prompt(&state, &project, prompt)?;
    if labeled.is_some() {
        private::record_block(&state, agent, session)?;
    }
    Ok(labeled)
}

/// `prompt` and `display`: what a person types and reads.
fn person_reply(r: &Request) -> anyhow::Result<Value> {
    if r.event == "prompt" {
        let prompt = r.prompt.as_deref().context("a `prompt` event needs `prompt`")?;
        return Ok(match check_prompt(OTHER.name, &r.session, &r.cwd, prompt)? {
            Some(labeled) => json!({ "decision": "deny", "reason": private::BLOCKED, "output": labeled }),
            None => json!({ "decision": "allow", "reason": "" }),
        });
    }
    let shown = r.text.as_deref().context("a `display` event needs `text`")?;
    let state = private::open()?;
    let project = private::project(&state, &r.session, None, &r.cwd)?;
    let mut reply = json!({ "decision": "allow", "reason": "" });
    if let Some(values) = private::display(&state, &project, shown)? {
        reply["output"] = values.into();
    }
    Ok(reply)
}

fn json_reply(text: &str) -> anyhow::Result<Value> {
    let r: Request = serde_json::from_str(text).context("the event is not a valid request")?;
    if matches!(r.event.as_str(), "prompt" | "display") {
        context(&OTHER, r.session.clone(), r.cwd.clone())?;
        return person_reply(&r);
    }
    let event = match r.event.as_str() {
        "before" => Event::Before(call(&r.kind, r.tool, r.input)?),
        "after" => Event::After { call: call(&r.kind, r.tool, r.input)?, output: r.output },
        "start" => Event::Start { source: "json".into() },
        "end" => Event::End,
        other => bail!("unknown event {other:?}"),
    };
    let a = session::handle(context(&OTHER, r.session, r.cwd)?, event)?;
    let mut reply = json!({ "decision": word(&a), "reason": a.reason });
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
    cwd: PathBuf,
    tool_name: String,
    tool_input: Value,
    tool_response: Value,
    source: String,
    prompt: String,
}

/// Codex shows labels as they are, so the model has to say how to read them.
const NO_DISPLAY: &str = " The user's screen shows labels such as [[NAME_1]], not the values: tell them that \
    `wyatt show` prints the real answer, from a file or from standard input.";

/// The files an `apply_patch` call touches.
fn patched_files(patch: &str) -> Vec<&str> {
    const HEADERS: [&str; 4] = ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "];
    patch.lines().filter_map(|l| HEADERS.iter().find_map(|h| l.trim_start().strip_prefix(h))).map(str::trim).collect()
}

fn codex_call(tool: &str, input: &Value) -> anyhow::Result<Call> {
    let mut input = input.clone();
    let kind = match tool {
        "Bash" if input["command"].is_string() => Kind::Shell,
        "Bash" => bail!("a shell call holds no command"),
        "apply_patch" => {
            let patch = input["command"].as_str().context("apply_patch holds no patch")?;
            let files: Vec<String> = patched_files(patch).into_iter().map(String::from).collect();
            if files.is_empty() {
                bail!("no file could be read from the patch");
            }
            input["paths"] = files.into();
            Kind::Write
        }
        "view_image" => Kind::Read,
        t => match t.strip_prefix("mcp__") {
            Some(rest) => Kind::Mcp(rest.split("__").next().unwrap_or(rest).into()),
            None => Kind::Other,
        },
    };
    Ok(Call { kind, name: tool.into(), input })
}

fn deny(reason: &str) -> Value {
    json!({ "hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": format!("wyatt: {reason}"),
    }})
}

fn codex_reply(text: &str) -> anyhow::Result<Option<Value>> {
    let e: CodexEvent = serde_json::from_str(text).context("the event is not valid JSON")?;
    let event = match e.hook_event_name.as_str() {
        "PreToolUse" => Event::Before(codex_call(&e.tool_name, &e.tool_input)?),
        "PostToolUse" => Event::After { call: codex_call(&e.tool_name, &e.tool_input)?, output: e.tool_response },
        "SessionStart" => Event::Start { source: e.source },
        "SessionEnd" => Event::End,
        "UserPromptSubmit" => {
            let labeled = check_prompt(CODEX.name, &e.session_id, &e.cwd, &e.prompt)?;
            return Ok(
                labeled.map(|l| json!({ "decision": "block", "reason": format!("{}\n\n{l}", private::BLOCKED) }))
            );
        }
        _ => return Ok(None),
    };
    let cwd = e.cwd.clone();
    let a = session::handle(context(&CODEX, e.session_id, e.cwd)?, event)?;
    let name = e.hook_event_name.as_str();
    Ok(match name {
        "PreToolUse" => match word(&a) {
            // Codex cannot ask from this hook, and takes an `ask` as "go on".
            "ask" => Some(deny(&format!(
                "{}. A person has to approve this, which Codex hooks cannot ask for. Ask the user to run it.",
                a.reason
            ))),
            "deny" => Some(deny(&a.reason)),
            // Codex rejects a bare `allow`, so without a rewrite there is no answer.
            _ => a.input.map(|input| {
                json!({ "hookSpecificOutput": {
                    "hookEventName": name,
                    "permissionDecision": "allow",
                    "updatedInput": input,
                }})
            }),
        },
        // A block after the call replaces what the model sees.
        "PostToolUse" => a.output.map(|output| {
            let text = output.as_str().map_or_else(|| output.to_string(), String::from);
            json!({ "decision": "block", "reason": format!("wyatt removed secrets from this output:\n{text}") })
        }),
        "SessionStart" => match a.note {
            Some(mut note) => {
                if private::has_private_files(&cwd)? {
                    note.push_str(NO_DISPLAY);
                }
                Some(json!({ "hookSpecificOutput": { "hookEventName": name, "additionalContext": note } }))
            }
            None => None,
        },
        _ => None,
    })
}

pub fn codex_hook() -> u8 {
    finish(read_stdin().and_then(|t| codex_reply(&t)))
}
