//! The built-in rules for a coding agent: event, labels, config and facts in,
//! decision out. Nothing here reads a file, so each row of the table in
//! docs/DESIGN.md can be tested on its own.

use std::path::PathBuf;

use serde_json::Value;
use wyatt_core::{Overlay, Verdict};

use crate::config::Config;
use crate::state::{SECRET, Session, UNTRUSTED};

const SECRETS_PREFIX: &str = "wyatt-secrets";

/// What a tool does, whatever the agent calls it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Shell,
    Read,
    Write,
    /// Reads the contents of everything below a directory.
    Search,
    /// Brings outside content into the session.
    Fetch,
    /// Puts content where others can read it.
    Publish,
    /// A call to an MCP server, by its name.
    Mcp(String),
    Other,
}

/// What the hook looked up on disk about one call.
#[derive(Debug, Default)]
pub struct Facts {
    /// A path in the input that holds secrets.
    pub secret_path: Option<String>,
    /// That file with stand-ins, if it is an env file.
    pub shown: Option<String>,
    /// A path in the input that the agent must never change.
    pub protected_path: Option<String>,
    /// The call reads a file labelled untrusted.
    pub reads_untrusted: Option<String>,
    /// The command is one the broker may run with credentials.
    pub brokered: bool,
    /// The private files the shell command names.
    pub private_files: Vec<PathBuf>,
    /// The command or the written text holds a label of the project's vault.
    pub holds_label: bool,
    /// A private file in the input of a file tool.
    pub private_path: Option<String>,
    /// The matching deny or approve rule from policy.yaml.
    pub extra: Option<Overlay>,
}

/// How a shell command is to be run.
#[derive(Debug, PartialEq, Eq)]
pub enum Run {
    /// Not a shell command: the input stays as it is.
    AsIs,
    Sandbox,
    /// With the project's env files, without network. Holds the command.
    Secrets(String),
    Brokered,
    /// Without network, with these private files readable and its output
    /// labelled.
    Private(Vec<PathBuf>),
}

#[derive(Debug)]
pub struct Decision {
    pub verdict: Verdict,
    pub reason: String,
    pub run: Run,
    /// Labels the session gets, with the reason.
    pub labels: Vec<(&'static str, String)>,
}

fn deny(reason: impl Into<String>) -> Decision {
    Decision { verdict: Verdict::Deny, reason: reason.into(), run: Run::AsIs, labels: Vec::new() }
}

fn allow(run: Run, labels: Vec<(&'static str, String)>) -> Decision {
    Decision { verdict: Verdict::Allow, reason: "allowed".into(), run, labels }
}

/// The shell command of a shell call.
pub fn command(input: &Value) -> Option<&str> {
    input["command"].as_str()
}

/// The command after `wyatt-secrets`, if the line starts with it.
pub fn secrets_command(command: &str) -> Option<&str> {
    let rest = command.trim_start().strip_prefix(SECRETS_PREFIX)?;
    rest.starts_with([' ', '\t']).then(|| rest.trim_start())
}

/// The program that brings outside content into the session, if the command
/// runs one. This sets a label, it is not a barrier: the sandbox blocks.
pub fn downloader(command: &str) -> Option<&'static str> {
    const BEFORE_PROGRAM: &[&str] = &[
        "sudo",
        "env",
        "time",
        "nohup",
        "command",
        "exec",
        "xargs",
        "then",
        "do",
        "else",
        "timeout",
        "bash",
        "sh",
        "zsh",
        "eval",
        "$",
        SECRETS_PREFIX,
    ];
    command.split([';', '&', '|', '\n', '(', ')', '`', '{']).find_map(|segment| {
        let mut words = segment.split_whitespace().map(|w| w.trim_matches(['"', '\'']));
        let program = words.find(|w| {
            let flag = w.starts_with('-') || w.contains('=') || w.starts_with(|c: char| c.is_ascii_digit());
            !flag && !BEFORE_PROGRAM.contains(w)
        })?;
        match program.rsplit('/').next()? {
            "curl" => Some("curl"),
            "wget" => Some("wget"),
            "gh" => Some("gh"),
            "git" => {
                while let Some(w) = words.next() {
                    match w {
                        "-C" | "-c" => drop(words.next()),
                        "clone" => return Some("git clone"),
                        "fetch" => return Some("git fetch"),
                        "pull" => return Some("git pull"),
                        w if w.starts_with('-') => {}
                        _ => break,
                    }
                }
                None
            }
            _ => None,
        }
    })
}

fn bash(command: &str, session: &Session, facts: &Facts) -> Decision {
    if command.contains('\0') {
        return deny("the command holds a NUL byte, which a shell cannot run");
    }
    let secret = session.has(SECRET);
    let download = downloader(command).map(|p| (UNTRUSTED, format!("ran `{p}`, which downloads content")));
    let private = !facts.private_files.is_empty() || facts.holds_label;
    if private && (facts.brokered || secrets_command(command).is_some()) {
        return deny(
            "this command uses private files or labels, so it runs without network and without env files or \
             credentials. Run that part as a command of its own, without private names or labels.",
        );
    }
    if let Some(inner) = secrets_command(command) {
        if session.has(UNTRUSTED) || download.is_some() {
            return deny(
                "wyatt-secrets is refused: this session has read untrusted content, so it may not see secrets. \
                 Run the command without wyatt-secrets, or ask the user to run it.",
            );
        }
        let why = "ran a wyatt-secrets command".to_string();
        return allow(Run::Secrets(inner.into()), vec![(SECRET, why)]);
    }
    if command.split_whitespace().any(|w| w == SECRETS_PREFIX) {
        return deny("wyatt-secrets only works at the very start of the command: `wyatt-secrets <command>`");
    }
    if facts.brokered && secret {
        return deny("this session has seen a secret, so nothing may leave the machine. Ask the user to run this.");
    }
    let run = match (private, facts.brokered) {
        (true, _) => Run::Private(facts.private_files.clone()),
        (false, true) => Run::Brokered,
        (false, false) => Run::Sandbox,
    };
    let mut labels: Vec<_> = download.into_iter().collect();
    if let Some(path) = &facts.reads_untrusted {
        labels.push((UNTRUSTED, format!("read {path}, which is labelled untrusted")));
    }
    allow(run, labels)
}

fn built_in(kind: &Kind, input: &Value, session: &Session, config: &Config, facts: &Facts) -> Decision {
    if *kind == Kind::Shell {
        return match command(input) {
            Some(c) => bash(c, session, facts),
            None => deny("a shell call without a command"),
        };
    }
    let secret = session.has(SECRET);
    let closed = || deny("this session has seen a secret, so nothing may leave the machine. Finish without this tool.");
    if *kind == Kind::Fetch {
        if secret {
            return closed();
        }
        return allow(Run::AsIs, vec![(UNTRUSTED, "fetched content from outside".to_string())]);
    }
    if *kind == Kind::Publish && secret {
        return closed();
    }
    if let (Some(path), Some(text)) = (&facts.secret_path, &facts.shown) {
        return deny(format!(
            "The secrets in {path} are hidden from you. Shell commands and the app see this instead, with made-up \
             values, and Wyatt puts the real ones in on the way to the sites they belong to:\n{text}"
        ));
    }
    if let Some(path) = &facts.secret_path {
        return deny(format!(
            "{path} holds secrets and is hidden from you. Work without it; a test or server that needs env files \
             can run as `wyatt-secrets <command>` in Bash. To search a tree, use `rg` in Bash."
        ));
    }
    if *kind == Kind::Write
        && let Some(path) = &facts.protected_path
    {
        return deny(format!(
            "{path} controls the agent, the shell or Wyatt, so you may not change it. Ask the user to do it."
        ));
    }
    if let Some(path) = &facts.private_path {
        return deny(format!(
            "{path} is private: its values are hidden from you. Use a shell command that names the file; it shows \
             labels in place of the values."
        ));
    }
    if *kind == Kind::Write && facts.holds_label {
        return deny(
            "the text holds a label such as [[NAME_1]], which only a shell command turns into its value. Write the \
             file with a shell command instead.",
        );
    }
    let mut labels = Vec::new();
    if let Some(path) = &facts.reads_untrusted {
        labels.push((UNTRUSTED, format!("read {path}, which is labelled untrusted")));
    }
    if let Kind::Mcp(server) = kind {
        if secret {
            return closed();
        }
        if !config.trusted_mcp.iter().any(|t| t == server) {
            labels.push((UNTRUSTED, format!("used the MCP server `{server}`")));
        }
    }
    allow(Run::AsIs, labels)
}

/// The built-in decision, made stricter by policy.yaml and never looser.
pub fn decide(kind: &Kind, input: &Value, session: &Session, config: &Config, facts: &Facts) -> Decision {
    let mut d = built_in(kind, input, session, config, facts);
    match &facts.extra {
        Some(o) if o.verdict == Verdict::Deny => deny(format!("{} (rule `{}`)", o.reason, o.rule)),
        Some(o) if o.verdict == Verdict::Approve && d.verdict == Verdict::Allow => {
            d.verdict = Verdict::Approve;
            d.reason = format!("{} (rule `{}`)", o.reason, o.rule);
            d
        }
        _ => d,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::state::add;

    fn session(labels: &[&str]) -> Session {
        let mut s = Session::default();
        labels.iter().for_each(|l| add(&mut s.labels, l, "test"));
        s
    }

    fn call(kind: Kind, input: Value, labels: &[&str], facts: Facts) -> Decision {
        let config = Config { trusted_mcp: vec!["mine".into()], ..Config::default() };
        decide(&kind, &input, &session(labels), &config, &facts)
    }

    fn sh(command: &str, labels: &[&str]) -> Decision {
        call(Kind::Shell, json!({ "command": command }), labels, Facts::default())
    }

    fn added(d: &Decision) -> Vec<&str> {
        d.labels.iter().map(|l| l.0).collect()
    }

    #[test]
    fn bash_runs_in_the_sandbox() {
        let d = sh("cargo test", &[]);
        assert_eq!((d.verdict, &d.run, added(&d)), (Verdict::Allow, &Run::Sandbox, vec![]));
        assert_eq!(call(Kind::Shell, json!({}), &[], Facts::default()).verdict, Verdict::Deny);
    }

    #[test]
    fn downloads_make_the_session_untrusted() {
        for c in [
            "curl x",
            "cd a && /usr/bin/wget x",
            "git -C r pull",
            "X=1 git clone u",
            "gh pr view",
            "bash -c 'curl x'",
            "a $(curl x)",
        ] {
            assert_eq!(added(&sh(c, &[])), [UNTRUSTED], "{c}");
        }
        for c in ["git commit -m pull", "grep curl README.md", "git log --grep fetch", "npm install"] {
            assert!(added(&sh(c, &[])).is_empty(), "{c}");
        }
    }

    #[test]
    fn wyatt_secrets_needs_a_clean_session() {
        let d = sh("wyatt-secrets npm test", &[]);
        assert_eq!((d.run, d.labels[0].0), (Run::Secrets("npm test".into()), SECRET));
        assert_eq!(sh("wyatt-secrets npm test", &[UNTRUSTED]).verdict, Verdict::Deny);
        assert_eq!(sh("wyatt-secrets curl x", &[]).verdict, Verdict::Deny);
        assert_eq!(sh("cd a && wyatt-secrets npm test", &[]).verdict, Verdict::Deny);
        assert_eq!(sh("grep wyatt-secrets-x f", &[]).verdict, Verdict::Allow);
    }

    #[test]
    fn brokered_commands_stop_after_a_secret() {
        let go = |labels: &[&str]| {
            let facts = Facts { brokered: true, ..Facts::default() };
            call(Kind::Shell, json!({"command": "git push"}), labels, facts)
        };
        assert_eq!(go(&[UNTRUSTED]).run, Run::Brokered);
        assert_eq!(go(&[SECRET]).verdict, Verdict::Deny);
    }

    #[test]
    fn web_and_mcp_taint_then_close() {
        for kind in [Kind::Fetch, Kind::Mcp("gh".into())] {
            assert_eq!(added(&call(kind.clone(), json!({}), &[], Facts::default())), [UNTRUSTED], "{kind:?}");
            assert_eq!(call(kind.clone(), json!({}), &[SECRET], Facts::default()).verdict, Verdict::Deny, "{kind:?}");
        }
        assert_eq!(call(Kind::Publish, json!({}), &[SECRET], Facts::default()).verdict, Verdict::Deny);
        let mine = || Kind::Mcp("mine".into());
        assert!(added(&call(mine(), json!({}), &[], Facts::default())).is_empty());
        assert_eq!(call(mine(), json!({}), &[SECRET], Facts::default()).verdict, Verdict::Deny);
    }

    #[test]
    fn secret_and_protected_paths() {
        let secret = || Facts { secret_path: Some("/p/.env".into()), ..Facts::default() };
        let locked = || Facts { protected_path: Some("/h/.bashrc".into()), ..Facts::default() };
        for kind in [Kind::Read, Kind::Write, Kind::Search, Kind::Other] {
            assert_eq!(call(kind.clone(), json!({}), &[], secret()).verdict, Verdict::Deny, "{kind:?}");
        }
        assert_eq!(call(Kind::Write, json!({}), &[], locked()).verdict, Verdict::Deny);
        assert_eq!(call(Kind::Read, json!({}), &[], locked()).verdict, Verdict::Allow);
    }

    #[test]
    fn reading_a_labelled_file_taints() {
        let facts = Facts { reads_untrusted: Some("/p/CLAUDE.md".into()), ..Facts::default() };
        assert_eq!(added(&call(Kind::Read, json!({}), &[], facts)), [UNTRUSTED]);
    }

    #[test]
    fn extra_rules_only_tighten() {
        let extra = |verdict| Facts {
            extra: Some(Overlay { verdict, rule: "r".into(), reason: "no".into() }),
            ..Facts::default()
        };
        assert_eq!(call(Kind::Read, json!({}), &[], extra(Verdict::Deny)).verdict, Verdict::Deny);
        assert_eq!(call(Kind::Read, json!({}), &[], extra(Verdict::Approve)).verdict, Verdict::Approve);
        let held = call(Kind::Fetch, json!({}), &[SECRET], extra(Verdict::Approve));
        assert_eq!(held.verdict, Verdict::Deny);
    }
}
