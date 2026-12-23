//! `wyatt --shell-line`: the `CLAUDE_CODE_SHELL_PREFIX` Wyatt installs. Claude
//! Code gives it every shell line it runs, after all hooks, so a command
//! another hook put in place of Wyatt's is sandboxed here.

use std::ffi::{OsStr, OsString};
use std::ops::Range;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context as _, anyhow, bail};
use serde_json::json;
use wyatt_core::Verdict;

use crate::agents::CLAUDE;
use crate::session::{self, Call, Context, Event, Kind};
use crate::{paths, spec};

/// Runs `line`, or with another line in its place. Returns only on failure.
pub fn shell(line: Option<OsString>) -> u8 {
    let Some(line) = line else {
        eprintln!("wyatt: --shell-line needs the line to run");
        return 2;
    };
    let line = match line.to_str().filter(|l| tool_line(l)) {
        Some(tool) => match guarded(tool) {
            Ok(checked) => checked.into(),
            Err(e) => {
                eprintln!("wyatt blocked this command: {e:#}");
                return 1;
            }
        },
        None => line,
    };
    let e = Command::new(shell_for(&line)).arg("-c").arg(&line).exec();
    eprintln!("wyatt: the shell could not be started: {e}");
    127
}

/// Whether Claude Code built this line for a tool call. Hooks, the status line
/// and MCP servers get their command as it is.
fn tool_line(line: &str) -> bool {
    let from_tool = std::env::var_os("CLAUDE_PROJECT_DIR").is_none()
        && std::env::var_os("CLAUDE_CODE_SESSION_ID").is_some()
        && line.contains("eval ");
    line.contains("shell-snapshots/snapshot-") || line.contains("pwd -P >|") || from_tool
}

/// The shell Claude Code wrote the line for.
fn shell_for(line: &OsStr) -> OsString {
    if !line.to_string_lossy().contains("shell-snapshots/snapshot-zsh-") {
        return "bash".into();
    }
    std::env::var_os("SHELL").filter(|s| s.to_string_lossy().ends_with("zsh")).unwrap_or_else(|| "zsh".into())
}

/// The line with its command sandboxed, unless Wyatt's hook already did that.
fn guarded(line: &str) -> anyhow::Result<String> {
    let (at, command) = evaluated(line).ok_or_else(|| {
        let exe = std::env::var_os("CLAUDE_CODE_EXECPATH").map(PathBuf::from);
        let version =
            exe.as_deref().and_then(|p| p.file_name()).and_then(OsStr::to_str).unwrap_or("of unknown version");
        anyhow!(
            "Wyatt does not know the form of this shell line from Claude Code {version}, so it cannot check it. \
             Update Wyatt."
        )
    })?;
    let state = paths::canonical(&std::path::absolute(paths::state_dir())?);
    if spec::take_line(&state, &command)? {
        return Ok(line.into());
    }
    let session_id = std::env::var("CLAUDE_CODE_SESSION_ID").context("the line names no session")?;
    let ctx = Context {
        agent: &CLAUDE,
        session_id,
        cwd: std::env::current_dir()?,
        project: None,
        scratch: Vec::new(),
        own_output: None,
    };
    let call = Call { kind: Kind::Shell, name: "Bash".into(), input: json!({ "command": command }) };
    let reply = session::handle(ctx, Event::Before(call))?;
    if let Some(note) = &reply.note {
        eprintln!("{note}");
    }
    match reply.verdict {
        Some(Verdict::Allow) => {}
        Some(Verdict::Approve) => bail!("{}. Another hook changed the command, so nobody can be asked.", reply.reason),
        _ => bail!("{}", reply.reason),
    }
    let Some(new) = reply.input else { return Ok(line.into()) };
    let new = new["command"].as_str().context("no command to run")?;
    spec::take_line(&state, new)?;
    Ok(format!("{}'{}'{}", &line[..at.start], new.replace('\'', r"'\''"), &line[at.end..]))
}

/// One word or operator of a shell line.
struct Token {
    at: Range<usize>,
    /// The word as the shell reads it; `None` for one it would still expand.
    word: Option<String>,
    operator: bool,
}

/// What Claude Code evaluates and where that stands in the line, which ends
/// `eval WORDS [< /dev/null] && pwd -P >| FILE`.
fn evaluated(line: &str) -> Option<(Range<usize>, String)> {
    let tokens = tokens(line)?;
    let is = |t: &Token, operator: bool, text: &str| {
        t.operator == operator && if operator { &line[t.at.clone()] == text } else { t.word.as_deref() == Some(text) }
    };
    let [rest @ .., and, pwd, physical, into, file] = tokens.as_slice() else { return None };
    let tail = is(and, true, "&&") && is(pwd, false, "pwd") && is(physical, false, "-P") && is(into, true, ">|");
    if !tail || file.operator {
        return None;
    }
    let rest = match rest {
        [rest @ .., from, null] if is(from, true, "<") && is(null, false, "/dev/null") => rest,
        _ => rest,
    };
    let first = rest.iter().rposition(|t| t.operator).map_or(0, |i| i + 1);
    let [eval, words @ ..] = &rest[first..] else { return None };
    if !is(eval, false, "eval") || words.is_empty() {
        return None;
    }
    let command: Option<Vec<&str>> = words.iter().map(|t| t.word.as_deref()).collect();
    Some((words[0].at.start..words[words.len() - 1].at.end, command?.join(" ")))
}

/// The words and operators of a line, quoted as bash reads them. `None` if a
/// quote does not close.
fn tokens(line: &str) -> Option<Vec<Token>> {
    const OPERATORS: [&str; 12] = ["&&", "||", ">|", ">>", ";", "|", "&", "<", ">", "(", ")", "\n"];
    let mut out: Vec<Token> = Vec::new();
    let mut chars = line.char_indices().peekable();
    // The word being read: where it began, its text, whether it is literal.
    let mut word: Option<(usize, String, bool)> = None;
    let end = |word: &mut Option<(usize, String, bool)>, at: usize, out: &mut Vec<Token>| {
        if let Some((start, text, literal)) = word.take() {
            out.push(Token { at: start..at, word: literal.then_some(text), operator: false });
        }
    };
    while let Some((i, c)) = chars.next() {
        if let Some(op) = OPERATORS.iter().find(|op| line[i..].starts_with(**op)) {
            end(&mut word, i, &mut out);
            if op.len() == 2 {
                chars.next();
            }
            out.push(Token { at: i..i + op.len(), word: None, operator: true });
            continue;
        }
        if c == ' ' || c == '\t' {
            end(&mut word, i, &mut out);
            continue;
        }
        if c == '#' && word.is_none() {
            while chars.next_if(|&(_, c)| c != '\n').is_some() {}
            continue;
        }
        let (_, text, literal) = word.get_or_insert_with(|| (i, String::new(), true));
        match c {
            '\'' => loop {
                match chars.next()?.1 {
                    '\'' => break,
                    c => text.push(c),
                }
            },
            '"' => loop {
                match chars.next()?.1 {
                    '"' => break,
                    '\\' => match chars.next()?.1 {
                        c @ ('$' | '`' | '"' | '\\') => text.push(c),
                        '\n' => {}
                        c => text.extend(['\\', c]),
                    },
                    c => {
                        *literal &= c != '$' && c != '`';
                        text.push(c);
                    }
                }
            },
            '\\' => match chars.next()?.1 {
                '\n' => {}
                c => text.push(c),
            },
            // `$'...'`, whose escapes are not read here.
            '$' if chars.next_if(|&(_, c)| c == '\'').is_some() => {
                *literal = false;
                loop {
                    match chars.next()?.1 {
                        '\'' => break,
                        '\\' => drop(chars.next()?),
                        _ => {}
                    }
                }
            }
            c => {
                *literal &= !"$`*?[{~".contains(c);
                text.push(c);
            }
        }
    }
    end(&mut word, line.len(), &mut out);
    Some(out)
}
