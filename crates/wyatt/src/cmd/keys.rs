//! `wyatt keys` and `wyatt add`: what a person sees and decides about the keys
//! of a project. An agent's command cannot do it: the sandbox hides the rules.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use wyatt_core::envfile::parse;
use wyatt_core::keys::{Key, Rule, Speaks, Use, sort};

use crate::disguise::{self, Maker};
use crate::term::{bold, dim, green, pad, printable, yellow};
use crate::{cmd, paths, sandbox, secrets};

struct Place {
    state: PathBuf,
    config: PathBuf,
    project: PathBuf,
    env_files: Vec<PathBuf>,
}

fn place() -> anyhow::Result<Place> {
    let here = paths::canonical(&std::env::current_dir()?);
    let home = paths::canonical(&paths::home());
    let project = disguise::root(&here, &home);
    let config = cmd::private::config(&project)?;
    let found = secrets::find(&home, &project).context("looking for env files")?;
    let shown = |p: &PathBuf| p.starts_with(&project) && disguise::can_show(p) && !config.is_hidden(p);
    Ok(Place {
        state: paths::canonical(&paths::state_dir()),
        config: paths::config_dir(),
        env_files: found.into_iter().map(|s| s.path).filter(shown).collect(),
        project,
    })
}

fn hosts_of(hosts: &[String]) -> String {
    match hosts {
        [] => "no site".into(),
        [one] => one.clone(),
        [one, two] => format!("{one} and {two}"),
        [one, two, rest @ ..] => format!("{one}, {two} and {} more", rest.len()),
    }
}

/// What happens to a key, in words.
fn fate(key: &Key, production: bool, ruled: bool) -> String {
    let name = &key.name;
    match &key.used {
        Use::Plain => "shown to the agent, as you said".into(),
        Use::Here => "opens only this computer, works as before".into(),
        Use::Sites { hosts, .. } if production && !ruled => {
            format!("hidden and closed, as it is for production. To open: wyatt keys allow {name} {}", hosts[0])
        }
        Use::Sites { hosts, .. } => format!("hidden, goes only to {}", hosts_of(hosts)),
        Use::Stays if ruled => "hidden, goes nowhere, as you said".into(),
        Use::Stays => "hidden, the app uses a made-up one on this computer".into(),
        Use::Login(s) if s.host.is_empty() => {
            format!("hidden, no server is named for it. If it is on this computer: wyatt keys show {name}")
        }
        Use::Login(s) if production && !ruled => {
            format!("hidden and closed, as it is for production. To open: wyatt keys allow {name} {}", s.host)
        }
        Use::Login(s) if s.speaks != Speaks::Other && s.host.parse::<std::net::IpAddr>().is_err() => {
            format!("hidden, Wyatt logs in to {} for the app", s.host)
        }
        Use::Login(s) => {
            format!("hidden, so {} refuses the login. If the agent may have it: wyatt keys show {name}", s.host)
        }
        Use::Signs(hosts) if production && !ruled && !hosts.is_empty() => {
            format!("hidden and closed, as it is for production. To open: wyatt keys allow {name}")
        }
        Use::Signs(hosts) if !hosts.is_empty() => {
            format!("hidden, Wyatt signs requests to {} with it", hosts_of(hosts))
        }
        Use::Signs(_) => {
            format!(
                "hidden, the app signs with a made-up one, which others refuse. If the agent may have it: wyatt keys show {name}"
            )
        }
        Use::Unknown => "hidden, Wyatt asks you once a program wants to send it".into(),
    }
}

fn ago(time: std::time::SystemTime) -> String {
    let minutes = time.elapsed().map_or(0, |t| t.as_secs() / 60);
    match minutes {
        0 => "just now".into(),
        1..60 => format!("{minutes} min ago"),
        60..2880 => format!("{} h ago", minutes / 60),
        _ => format!("{} days ago", minutes / 1440),
    }
}

/// Reads one line from the terminal. No terminal, no answer.
fn ask(question: &str) -> anyhow::Result<bool> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Ok(false);
    }
    print!("{question} [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// `wyatt keys`.
pub fn list(test: bool) -> anyhow::Result<()> {
    // `wyatt keys | head` ends quietly.
    // SAFETY: the default action of a signal needs no handler.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let at = place()?;
    let maker = Maker::open(&at.state, &at.config, &at.project)?;
    if at.env_files.is_empty() {
        println!("No env file in {}. To add a key: wyatt add NAME", at.project.display());
    }
    let mut sorted = Vec::new();
    for path in &at.env_files {
        sorted.extend(maker.sort(path)?);
    }
    let names = sorted.iter().flat_map(|s| &s.keys).filter(|k| k.used != Use::Plain).map(|k| k.name.chars().count());
    let width = names.max().unwrap_or(0) + 2;
    for file in &sorted {
        if sorted.len() > 1 {
            println!("{}", bold(&file.path.strip_prefix(&at.project).unwrap_or(&file.path).display().to_string()));
        }
        let production = disguise::is_production(&file.path);
        let mut plain: Vec<&str> = Vec::new();
        for key in file.keys.iter().filter(|k| !k.comment) {
            let ruled = maker.rules.contains_key(&key.name);
            if key.used == Use::Plain && !ruled {
                plain.push(&key.name);
                continue;
            }
            println!("{}{}", pad(&printable(&key.name), width), printable(&fate(key, production, ruled)));
        }
        if !plain.is_empty() {
            println!("{}", dim(&printable(&format!("Not secrets, shown as they are: {}", plain.join(", ")))));
        }
    }
    let real: Vec<String> = sorted
        .iter()
        .flat_map(|s| s.keys.iter().flat_map(|k| &k.hidden).map(|r| s.text[r.clone()].to_string()))
        .collect();
    if !real.is_empty() && cfg!(target_os = "linux") {
        println!("\n{}", prove(&at, &real)?);
    }
    exported(&maker);
    if test {
        try_keys(&at, &sorted)?;
    }
    answer_wanted(&at)?;
    if !cfg!(target_os = "linux") {
        println!("\nOn this system Wyatt hides env files completely: an app the agent starts gets no key.");
    }
    if cmd::init::is_installed()? {
        return Ok(());
    }
    if ask("\nClaude Code does not run through Wyatt yet. Turn it on?")? {
        return cmd::init::install(None, false, false);
    }
    println!("\n{} wyatt init claude", yellow("Not on yet. To turn it on for Claude Code:"));
    Ok(())
}

/// Reads the env files the way an agent's command does and looks for a real value.
fn prove(at: &Place, real: &[String]) -> anyhow::Result<String> {
    let mut c = Command::new(std::env::current_exe()?);
    c.arg("exec").arg("--no-net").arg("--").arg("cat").args(&at.env_files);
    let out = c.current_dir(&at.project).stdin(Stdio::null()).output()?;
    if !out.status.success() {
        bail!("the test command did not run: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let seen = real.iter().filter(|r| r.len() >= 8 && text.contains(r.as_str())).count();
    if seen > 0 {
        bail!("{seen} values still show in the sandbox. Please report this: https://github.com/plarix-ai/wyatt/issues");
    }
    let files = if at.env_files.len() == 1 { "file" } else { "files" };
    Ok(format!(
        "{} a command in the sandbox read the env {files} and got 0 of {} secrets.",
        green("Tested:"),
        real.len()
    ))
}

/// Exported secrets do not reach a command, which can surprise.
fn exported(maker: &Maker) {
    let dlp = maker.dlp();
    let mut out = Vec::new();
    for (name, value) in std::env::vars_os().filter_map(|(n, v)| Some((n.into_string().ok()?, v.into_string().ok()?))) {
        let of_agent = ["CLAUDE", "CODEX_"].iter().any(|p| name.starts_with(p));
        if of_agent || !sandbox::is_secret_env(&name) || maker.rules.contains_key(&name) {
            continue;
        }
        let text = format!("{name}={value}");
        let sorted = sort(&text, &parse(&text), &maker.rules, dlp);
        if let Some(Key { used: Use::Sites { hosts, .. }, .. }) = sorted.first() {
            out.push(format!("  wyatt keys allow {name} {}", hosts[0]));
        }
    }
    if !out.is_empty() {
        println!(
            "\nExported in your shell, and not passed to the agent's commands. To let one work:\n{}",
            out.join("\n")
        );
    }
}

/// What programs wanted to send and nobody has decided about.
fn answer_wanted(at: &Place) -> anyhow::Result<()> {
    let dir = disguise::notes_dir(&at.state);
    for (w, note, time) in disguise::wanted(&dir, &at.project) {
        let (name, host) = (printable(&w.name), printable(&w.host));
        println!("\n{} a program wanted to send {name} to {host}, {}.", yellow("Waiting for you:"), ago(time));
        if ask(&format!("Does {name} belong to {host}?"))? {
            allow(&w.name, std::slice::from_ref(&w.host))?;
        } else {
            println!("If it belongs there: wyatt keys allow {name} {host}");
            continue;
        }
        let _ = fs::remove_file(note);
    }
    Ok(())
}

/// A host as people write it: with a scheme, a path or a port too.
fn host_of(text: &str) -> anyhow::Result<String> {
    let rest = text.split_once("://").map_or(text, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("").split(':').next().unwrap_or("").to_ascii_lowercase();
    let name = host.strip_prefix("*.").unwrap_or(&host);
    let ok = name.contains('.') && name.split('.').all(|p| !p.is_empty()) && !name.starts_with('-');
    if !ok || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
        bail!("`{text}` is not a site; write it like api.example.com");
    }
    Ok(host)
}

fn check_name(name: &str) -> anyhow::Result<()> {
    let ok = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-';
    if name.is_empty() || !name.chars().all(ok) || name.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
        bail!("`{name}` is not a name of a variable; write it like ACME_TOKEN");
    }
    Ok(())
}

/// The keys with this name, from the env files and the shell.
fn named(at: &Place, name: &str) -> anyhow::Result<Vec<Key>> {
    let maker = Maker::open(&at.state, &at.config, &at.project)?;
    let mut out = Vec::new();
    for path in &at.env_files {
        out.extend(maker.sort(path)?.into_iter().flat_map(|s| s.keys).filter(|k| k.name == name));
    }
    if let Ok(value) = std::env::var(name) {
        let text = format!("{name}={value}");
        out.extend(sort(&text, &parse(&text), &maker.rules, maker.dlp()));
    }
    Ok(out)
}

fn save(at: &Place, name: &str, rule: Option<Rule>) -> anyhow::Result<bool> {
    let mut all = disguise::all_rules(&at.config)?;
    let of_project = all.entry(at.project.clone()).or_default();
    let had = match rule {
        Some(rule) => of_project.insert(name.into(), rule).is_some(),
        None => of_project.remove(name).is_some(),
    };
    all.retain(|_, rules| !rules.is_empty());
    disguise::save_rules(&at.config, &all).context("only a person can decide this, in a terminal of their own")?;
    Ok(had)
}

/// `wyatt keys allow NAME [SITE...]`.
pub fn allow(name: &str, sites: &[String]) -> anyhow::Result<()> {
    check_name(name)?;
    let at = place()?;
    let keys = named(&at, name)?;
    if keys.is_empty() {
        println!("Note: no env file here has {name} yet. To add it: wyatt add {name}");
    }
    // Sites it goes to already stay.
    let known = keys.iter().filter_map(|k| match &k.used {
        Use::Sites { hosts, .. } => Some(hosts.clone()),
        Use::Login(s) => (!s.host.is_empty()).then(|| vec![s.host.clone()]),
        Use::Signs(hosts) => Some(hosts.clone()),
        _ => None,
    });
    let mut hosts: Vec<String> = known.flatten().collect();
    for site in sites {
        hosts.push(host_of(site)?);
    }
    let mut seen = std::collections::BTreeSet::new();
    hosts.retain(|h| seen.insert(h.clone()));
    if hosts.is_empty() {
        bail!("name the site too: wyatt keys allow {name} api.example.com");
    }
    save(&at, name, Some(Rule::Sites(hosts.clone())))?;
    for (w, note, _) in disguise::wanted(&disguise::notes_dir(&at.state), &at.project) {
        if w.name == name && hosts.contains(&w.host) {
            let _ = fs::remove_file(note);
        }
    }
    println!("{name} may go to {}, from the next command on.", hosts.join(", "));
    Ok(())
}

pub fn show(name: &str) -> anyhow::Result<()> {
    check_name(name)?;
    save(&place()?, name, Some(Rule::Show))?;
    println!("The agent sees the real {name} from the next command on. To take it back: wyatt keys forget {name}");
    Ok(())
}

pub fn hide(name: &str) -> anyhow::Result<()> {
    check_name(name)?;
    save(&place()?, name, Some(Rule::Hide))?;
    println!("{name} is hidden and goes to no site. To take it back: wyatt keys forget {name}");
    Ok(())
}

pub fn forget(name: &str) -> anyhow::Result<()> {
    check_name(name)?;
    let had = save(&place()?, name, None)?;
    println!("{}", if had { "Your rule is gone." } else { "There was no rule for it in this project." });
    Ok(())
}

/// Questions that change nothing and need only the key.
const HARMLESS: &[(&str, &str, &[&str])] = &[
    ("api.stripe.com", "/v1/balance", &["Authorization: Bearer {}"]),
    ("api.openai.com", "/v1/models", &["Authorization: Bearer {}"]),
    ("api.anthropic.com", "/v1/models", &["x-api-key: {}", "anthropic-version: 2023-06-01"]),
    ("api.github.com", "/user", &["Authorization: Bearer {}", "User-Agent: wyatt"]),
    ("api.resend.com", "/domains", &["Authorization: Bearer {}"]),
    ("api.groq.com", "/openai/v1/models", &["Authorization: Bearer {}"]),
    ("api.mistral.ai", "/v1/models", &["Authorization: Bearer {}"]),
    ("openrouter.ai", "/api/v1/key", &["Authorization: Bearer {}"]),
    ("api.replicate.com", "/v1/account", &["Authorization: Bearer {}"]),
    ("api.sendgrid.com", "/v3/scopes", &["Authorization: Bearer {}"]),
];

/// `--test`: the same request twice from the sandbox, with and without the proxy.
fn try_keys(at: &Place, sorted: &[disguise::Sorted]) -> anyhow::Result<()> {
    let mut done = BTreeMap::new();
    println!();
    for file in sorted.iter().filter(|s| !disguise::is_production(&s.path)) {
        for key in file.keys.iter().filter(|k| !k.comment) {
            let Use::Sites { hosts, .. } = &key.used else { continue };
            let Some((host, path, headers)) = HARMLESS.iter().find(|(h, _, _)| hosts.iter().any(|x| x == h)) else {
                continue;
            };
            if done.insert(key.name.clone(), ()).is_some() {
                continue;
            }
            // The shell reads the stand-in from the file, as a program would.
            let headers: Vec<String> =
                headers.iter().map(|h| format!("-H \"{}\"", h.replace("{}", &format!("${}", key.name)))).collect();
            let ask =
                format!("curl -sS -m 15 -o /dev/null -w '%{{http_code}}' https://{host}{path} {}", headers.join(" "));
            let script = format!("set -a; . \"$1\"; {ask}; echo; HTTPS_PROXY= https_proxy= {ask}");
            let mut c = Command::new(std::env::current_exe()?);
            c.args(["exec", "--", "bash", "-c", &script, "wyatt"]).arg(&file.path);
            let out = c.current_dir(&at.project).stdin(Stdio::null()).output()?;
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let mut codes = text.split_whitespace();
            let (with, without) = (codes.next().unwrap_or("none"), codes.next().unwrap_or("none"));
            println!("{host} answered {with} to the app and {without} to the {} the agent sees.", key.name);
        }
    }
    if done.is_empty() {
        println!("No key here belongs to a site Wyatt knows a harmless question for.");
    }
    println!("{}", dim("200 = accepted, 401 = refused."));
    Ok(())
}

/// Reads a value without showing it.
fn read_secret(name: &str) -> anyhow::Result<String> {
    let mut input = io::stdin();
    let mut text = String::new();
    if !input.is_terminal() {
        input.read_to_string(&mut text)?;
        return Ok(text);
    }
    eprint!("{name} (what you type stays hidden): ");
    io::stderr().flush()?;
    // SAFETY: a zeroed termios is a valid buffer for tcgetattr, which fills it.
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: standard input is a terminal and `old` is valid.
    if unsafe { libc::tcgetattr(0, &mut old) } != 0 {
        return Err(io::Error::last_os_error()).context("reading the terminal's settings");
    }
    let mut quiet = old;
    quiet.c_lflag &= !libc::ECHO;
    // SAFETY: as above.
    if unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &quiet) } != 0 {
        return Err(io::Error::last_os_error()).context("hiding what you type");
    }
    let read = input.lock().read_line(&mut text);
    // SAFETY: as above.
    unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &old) };
    eprintln!();
    read?;
    Ok(text)
}

/// A value as env files spell it.
fn quoted(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.:/+=@%,~".contains(c);
    if value.chars().all(plain) {
        value.into()
    } else if !value.contains('\'') {
        format!("'{value}'")
    } else {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('`', "\\`");
        format!("\"{escaped}\"")
    }
}

/// `text` with `name` set to `value`: in its place, or on a new last line.
fn with_value(text: &str, name: &str, value: &str) -> String {
    let value = quoted(value);
    let file = parse(text);
    if let Some(e) = file.entries.iter().rev().find(|e| e.name == name && !e.comment) {
        // The quotes around the old value go with it.
        let (mut start, mut end) = (e.value.start, e.value.end);
        let quote = |at: Option<char>| at.filter(|c| "\"'`".contains(*c));
        if let (Some(a), Some(b)) = (quote(text[..start].chars().next_back()), quote(text[end..].chars().next()))
            && a == b
        {
            (start, end) = (start - 1, end + 1);
        }
        return format!("{}{value}{}", &text[..start], &text[end..]);
    }
    let gap = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
    format!("{text}{gap}{name}={value}\n")
}

/// `wyatt add NAME`: writes a key into the project's env file.
pub fn add(name: &str, file: Option<PathBuf>) -> anyhow::Result<()> {
    check_name(name)?;
    let here = paths::canonical(&std::env::current_dir()?);
    let has = |p: &&PathBuf| fs::read_to_string(p).is_ok_and(|t| parse(&t).entries.iter().any(|e| e.name == name));
    let usual = [".env.local", ".env", ".dev.vars"].map(|f| here.join(f));
    let there = || usual.iter().find(has).or_else(|| usual[1..2].iter().chain(&usual).find(|p| p.exists())).cloned();
    let file = file.map(|f| here.join(f)).or_else(there).unwrap_or_else(|| here.join(".env"));
    let text = read_secret(name)?;
    let value = text.trim_end_matches(['\n', '\r']);
    if value.trim().is_empty() {
        bail!("nothing was typed, so nothing changed");
    }
    if value.contains('\0') {
        bail!("this is not text");
    }
    let old = match fs::read_to_string(&file) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    // In place: a link stays a link, and the file keeps its rights.
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&file)?;
    f.write_all(with_value(&old, name, value).as_bytes())?;
    drop(f);
    let shown = file.strip_prefix(&here).unwrap_or(&file).display().to_string();
    println!("{name} is in {shown}.");
    let ignored = Command::new("git").args(["check-ignore", "-q"]).arg(&file).current_dir(&here).status();
    // 1: in a repository, and not ignored.
    if ignored.is_ok_and(|s| s.code() == Some(1)) {
        println!("{} git does not ignore {shown}. Add it to .gitignore before you commit.", yellow("Careful:"));
    }
    let at = place()?;
    let maker = Maker::open(&at.state, &at.config, &at.project)?;
    if let Some(sorted) = maker.sort(&file)?
        && let Some(key) = sorted.keys.iter().rev().find(|k| k.name == name && !k.comment)
    {
        println!("For the agent: {}.", fate(key, disguise::is_production(&file), maker.rules.contains_key(name)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_takes_the_place_of_the_old_one() {
        assert_eq!(with_value("", "A", "x"), "A=x\n");
        assert_eq!(with_value("B=1", "A", "x"), "B=1\nA=x\n");
        assert_eq!(with_value("A=\"old\" # note\nB=1\n", "A", "new"), "A=new # note\nB=1\n");
        assert_eq!(with_value("# A=old\nA=\n", "A", "a b"), "# A=old\nA='a b'\n");
        assert_eq!(with_value("A=1\n", "A", "it's $5"), "A=\"it's \\$5\"\n");
        for v in ["simple", "a b", "it's $5 `x` \"q\" \\", "#x"] {
            let text = with_value("Z=1\n", "A", v);
            let out = Command::new("bash").args(["-c", &format!("{text}\nprintf %s \"$A\"")]).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout), v, "{text}");
        }
    }

    #[test]
    fn sites_as_people_write_them() {
        assert_eq!(host_of("https://API.acme.com:443/v1?x=1").unwrap(), "api.acme.com");
        assert_eq!(host_of("*.acme.com").unwrap(), "*.acme.com");
        for bad in ["*", "acme", "", "a b.com", "*.com.", "-x.com", "a..b"] {
            assert!(host_of(bad).is_err(), "{bad}");
        }
    }
}
