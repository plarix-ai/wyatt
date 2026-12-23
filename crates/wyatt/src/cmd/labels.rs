//! `wyatt labels` and `wyatt trust`: for the person, never for the agent. The
//! sandbox hides the state directory, so a command of the agent's cannot use
//! either of them.

use std::path::Path;

use anyhow::{Context, bail};
use serde_json::{Map, json};

use crate::audit::Audit;
use crate::state::{Labels, State};
use crate::term::{ago, bold, dim, yellow};
use crate::{clock, paths};

fn open() -> anyhow::Result<State> {
    let dir = paths::state_dir();
    State::open(&dir).with_context(|| format!("opening {}", dir.display()))
}

fn print(name: &str, labels: &Labels) {
    println!("  {}", bold(name));
    for (label, l) in labels {
        let age = ago(clock::now_ms().saturating_sub(l.time) / 1000);
        println!("      {}  {}  {}", yellow(label), l.reason, dim(&format!("{age} ago")));
    }
}

pub fn list(as_json: bool) -> anyhow::Result<()> {
    let state = open()?;
    let mut sessions = state.sessions()?;
    sessions.retain(|(_, s)| !s.labels.is_empty());
    let files = state.ledger()?;
    if as_json {
        let sessions: Map<_, _> = sessions.into_iter().map(|(id, s)| (id, json!(s.labels))).collect();
        println!("{}", json!({ "sessions": sessions, "files": files }));
        return Ok(());
    }
    if sessions.is_empty() && files.is_empty() {
        println!("Nothing carries a label.");
        return Ok(());
    }
    if !sessions.is_empty() {
        println!("Sessions");
        sessions.iter().for_each(|(id, s)| print(id, &s.labels));
    }
    if !files.is_empty() {
        println!("Files");
        files.iter().for_each(|(path, labels)| print(path, labels));
    }
    println!("{}", dim("After you checked one: wyatt trust <path or session id>"));
    Ok(())
}

pub fn trust(target: &str) -> anyhow::Result<()> {
    let state = open()?;
    let is_session = state.sessions()?.iter().any(|(id, s)| id == target && !s.labels.is_empty());
    let (what, removed) = if is_session {
        let labels = state.session(target)?.labels;
        state.update_session(target, |s| {
            s.labels.clear();
            s.memory = None;
        })?;
        (target.to_string(), labels)
    } else {
        let path = paths::canonical(&std::path::absolute(Path::new(target))?).to_string_lossy().into_owned();
        let mut labels = None;
        state.update_ledger(|l| labels = l.remove(&path))?;
        match labels {
            Some(l) => (path, l),
            None => bail!("{target} carries no label; `wyatt labels` lists what does"),
        }
    };
    let names: Vec<&str> = removed.keys().map(String::as_str).collect();
    let record = json!({ "target": what, "removed": names });
    Audit::open(&paths::state_dir())?.append("trust", record.as_object().cloned().unwrap_or_default())?;
    println!("Removed {} from {what}", names.join(", "));
    Ok(())
}
