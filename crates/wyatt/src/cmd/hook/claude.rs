//! Claude Code's hook JSON. Nothing is decided here.

use std::io::{self, Read};
use std::path::PathBuf;

use anyhow::Context as _;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use wyatt_core::Verdict;

use crate::agents::CLAUDE;
use crate::cmd::private;
use crate::paths;
use crate::session::{self, Call, Context, Event, Kind, Reply};

const BLOCK: u8 = 2;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Input {
    session_id: String,
    hook_event_name: String,
    cwd: PathBuf,
    scratchpad_dir: Option<PathBuf>,
    transcript_path: Option<PathBuf>,
    permission_mode: String,
    tool_name: String,
    tool_input: Value,
    tool_response: Value,
    error: Value,
    source: String,
    file_path: Option<PathBuf>,
    prompt: String,
    delta: String,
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

fn kind(tool: &str, input: &Value) -> Kind {
    match tool {
        "Bash" => Kind::Shell,
        // Watches the output of a command it runs.
        "Monitor" if input["command"].is_string() => Kind::Shell,
        "Read" => Kind::Read,
        "Edit" | "Write" | "NotebookEdit" => Kind::Write,
        "Grep" => Kind::Search,
        "WebFetch" | "WebSearch" => Kind::Fetch,
        "Artifact" => Kind::Publish,
        "ListMcpResourcesTool" | "ReadMcpResourceTool" => Kind::Mcp(input["server"].as_str().unwrap_or("").into()),
        _ => match tool.strip_prefix("mcp__") {
            Some(rest) => Kind::Mcp(rest.split("__").next().unwrap_or(rest).into()),
            None => Kind::Other,
        },
    }
}

/// Where Claude Code puts the large outputs of this session, which it then
/// asks the model to read. The rest of the transcripts stays hidden.
fn tool_results(input: &Input) -> Option<PathBuf> {
    let transcript = input.transcript_path.as_ref()?;
    if transcript.file_stem()? != input.session_id.as_str() {
        return None;
    }
    let dir = paths::canonical(&transcript.with_extension("").join("tool-results"));
    let projects = |d: PathBuf| paths::canonical(&d.join("projects"));
    CLAUDE.home_dirs().into_iter().any(|d| dir.starts_with(projects(d))).then_some(dir)
}

fn event(input: &Input) -> Option<Event> {
    let call = || Call {
        kind: kind(&input.tool_name, &input.tool_input),
        name: input.tool_name.clone(),
        input: input.tool_input.clone(),
    };
    Some(match input.hook_event_name.as_str() {
        "PreToolUse" => Event::Before(call()),
        "PostToolUse" => Event::After { call: call(), output: input.tool_response.clone() },
        "PostToolUseFailure" => Event::After { call: call(), output: input.error.clone() },
        "SessionStart" => Event::Start { source: input.source.clone() },
        "InstructionsLoaded" => Event::Loaded { file: input.file_path.clone()? },
        "ConfigChange" => Event::SettingsChanged { file: input.file_path.clone()? },
        "SessionEnd" => Event::End,
        _ => return None,
    })
}

fn answer(input: &Input, reply: Reply) -> Option<Value> {
    let name = input.hook_event_name.as_str();
    let mut out = Map::new();
    match name {
        "PreToolUse" => {
            // Allowing these would answer the question meant for the person.
            let asks_user = matches!(input.tool_name.as_str(), "AskUserQuestion" | "ExitPlanMode" | "EnterPlanMode");
            let decision = match reply.verdict? {
                Verdict::Allow if asks_user || input.permission_mode == "plan" => None,
                Verdict::Allow => Some("allow"),
                Verdict::Approve => Some("ask"),
                Verdict::Deny => Some("deny"),
            };
            if let Some(d) = decision {
                out.insert("permissionDecision".into(), d.into());
                out.insert("permissionDecisionReason".into(), format!("wyatt: {}", reply.reason).into());
            }
            if let Some(new) = reply.input {
                out.insert("updatedInput".into(), new);
            }
            if let Some(n) = reply.note {
                out.insert("additionalContext".into(), n.into());
            }
        }
        // Only a successful call's output can be replaced.
        "PostToolUse" | "PostToolUseFailure" => {
            if let Some(o) = reply.output.filter(|_| name == "PostToolUse") {
                out.insert("updatedToolOutput".into(), o);
            }
            if let Some(n) = reply.note {
                out.insert("additionalContext".into(), n.into());
            }
            if out.is_empty() {
                return None;
            }
        }
        "SessionStart" => drop(out.insert("additionalContext".into(), reply.note?.into())),
        "ConfigChange" => {
            return reply.verdict.map(|_| json!({ "decision": "block", "reason": format!("wyatt: {}", reply.reason) }));
        }
        _ => return None,
    }
    out.insert("hookEventName".into(), name.into());
    Some(json!({ "hookSpecificOutput": out }))
}

fn project_dir() -> Option<PathBuf> {
    std::env::var_os("CLAUDE_PROJECT_DIR").filter(|p| !p.is_empty()).map(PathBuf::from)
}

/// The values of the labels in a piece of a reply, for the screen only. A label
/// holds no newline and a piece is whole lines, so none is ever cut in two. A
/// failure leaves the labels on the screen, so it is not reported.
fn display(input: &Input) -> Option<Value> {
    if !input.delta.contains("[[") {
        return None;
    }
    let state = private::open().ok()?;
    let project = private::project(&state, &input.session_id, project_dir(), &input.cwd).ok()?;
    let shown = private::display(&state, &project, &input.delta).ok()??;
    Some(json!({ "hookSpecificOutput": { "hookEventName": "MessageDisplay", "displayContent": shown } }))
}

/// Blocks a prompt that holds a private value and hands the person the labeled
/// one. The reason is shown to them and never enters the context.
fn check_prompt(input: &Input) -> anyhow::Result<Option<Value>> {
    let state = private::open()?;
    let project = private::project(&state, &input.session_id, project_dir(), &input.cwd)?;
    // Claude Code's marks around pasted text are not for sending again.
    let mark = |l: &str| l.starts_with("<pasted_content id=") || l.starts_with("</pasted_content id=");
    let prompt = input.prompt.lines().filter(|l| !mark(l)).collect::<Vec<_>>().join("\n");
    let Some(labeled) = private::check_prompt(&state, &project, &prompt)? else { return Ok(None) };
    private::record_block(&state, CLAUDE.name, &input.session_id)?;
    Ok(Some(json!({
        "decision": "block",
        "reason": format!("{}\n\n{labeled}", private::BLOCKED),
        "hookSpecificOutput": { "hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true },
    })))
}

fn run() -> anyhow::Result<Option<Value>> {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).context("reading the event")?;
    let input: Input = serde_json::from_str(&text).context("the event is not valid JSON")?;
    match input.hook_event_name.as_str() {
        "MessageDisplay" => return Ok(display(&input)),
        "UserPromptSubmit" => return check_prompt(&input),
        _ => {}
    }
    let Some(event) = event(&input) else { return Ok(None) };
    let ctx = Context {
        agent: &CLAUDE,
        session_id: input.session_id.clone(),
        cwd: input.cwd.clone(),
        project: project_dir(),
        scratch: input.scratchpad_dir.iter().filter(|d| d.starts_with("/tmp")).cloned().collect(),
        own_output: tool_results(&input),
    };
    Ok(answer(&input, session::handle(ctx, event)?))
}
