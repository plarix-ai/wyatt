//! `wyatt init` and `wyatt uninstall`: merge Wyatt's hooks into Claude Code's
//! settings and take exactly those out again. Every other key, hook and the
//! order of keys stay as they were.

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

use crate::{clock, paths};

pub const EVENTS: &[&str] = &[
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "SessionStart",
    "InstructionsLoaded",
    "ConfigChange",
    "SessionEnd",
    "UserPromptSubmit",
    "MessageDisplay",
];

/// What ends the command of every hook Wyatt installs.
pub const HOOK_ARGS: &str = "hook claude-code";

/// The setting that names the program Claude Code runs every shell line with.
pub const PREFIX_VAR: &str = "CLAUDE_CODE_SHELL_PREFIX";
/// The only argument of that program. Claude Code splits a prefix at its last
/// ` -`, so it has to be one flag.
pub const SHELL_FLAG: &str = "--shell-line";

const NOT_COVERED: &str = "Not covered: a repository whose settings set \"disableAllHooks\" turns these hooks off, or \
    changes CLAUDE_CODE_SHELL_PREFIX; `wyatt init claude --managed` installs settings it cannot change.";

/// JSON that remembers the order of its keys, so a settings file reads the
/// same after a change.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    Scalar(serde_json::Value),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Json, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Json;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Scalar(serde_json::Value::Null))
            }
            fn visit_bool<E>(self, v: bool) -> Result<Json, E> {
                Ok(Json::Scalar(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Json, E> {
                Ok(Json::Scalar(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Json, E> {
                Ok(Json::Scalar(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Json, E> {
                Ok(Json::Scalar(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> Result<Json, E> {
                Ok(Json::Scalar(v.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = a.next_element()? {
                    out.push(v);
                }
                Ok(Json::Array(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut out = Vec::new();
                while let Some(entry) = a.next_entry()? {
                    out.push(entry);
                }
                Ok(Json::Object(out))
            }
        }
        d.deserialize_any(V)
    }
}

impl Serialize for Json {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Json::Scalar(v) => v.serialize(s),
            Json::Array(a) => a.serialize(s),
            Json::Object(o) => {
                let mut m = s.serialize_map(Some(o.len()))?;
                for (k, v) in o {
                    m.serialize_entry(k, v)?;
                }
                m.end()
            }
        }
    }
}

impl Json {
    fn str(s: &str) -> Json {
        Json::Scalar(s.into())
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            Json::Scalar(v) => v.as_str(),
            _ => None,
        }
    }

    /// The value at `key`, made from `empty` if absent.
    fn entry(&mut self, key: &str, empty: Json) -> anyhow::Result<&mut Json> {
        let Json::Object(o) = self else { bail!("the settings hold something other than an object above `{key}`") };
        let i = match o.iter().position(|(k, _)| k == key) {
            Some(i) => i,
            None => {
                o.push((key.into(), empty));
                o.len() - 1
            }
        };
        Ok(&mut o[i].1)
    }
}

/// `args` is what ends the command of the hooks Wyatt installs for one agent.
fn is_ours(hook: &Json, args: &str) -> bool {
    hook.get("command").and_then(Json::text).is_some_and(|c| c.ends_with(args) && c.contains("wyatt"))
}

pub fn is_our_prefix(prefix: &str) -> bool {
    prefix.ends_with(SHELL_FLAG) && prefix.contains("wyatt")
}

fn prefix_of(settings: &Json) -> Option<&str> {
    settings.get("env")?.get(PREFIX_VAR)?.text()
}

/// Sets the shell prefix. One of the user's own is not replaced.
fn set_prefix(settings: &mut Json, prefix: &str) -> anyhow::Result<()> {
    let env = settings.entry("env", Json::Object(Vec::new()))?;
    let value = env.entry(PREFIX_VAR, Json::str(prefix))?;
    if value.text() != Some(prefix) && !value.text().is_some_and(is_our_prefix) {
        refuse_prefix()?;
    }
    *value = Json::str(prefix);
    Ok(())
}

fn refuse_prefix() -> anyhow::Result<()> {
    bail!(
        "{PREFIX_VAR} is already set, and Wyatt needs it to sandbox every command. Nothing was written. \
         Remove your prefix and run `wyatt init claude` again."
    )
}

fn strip_prefix(settings: &mut Json, original: Option<&Json>) {
    let Json::Object(top) = settings else { return };
    let Some(at) = top.iter().position(|(k, _)| k == "env") else { return };
    let Json::Object(env) = &mut top[at].1 else { return };
    let before = env.len();
    env.retain(|(k, v)| k != PREFIX_VAR || !v.text().is_some_and(is_our_prefix));
    if env.is_empty() && before > 0 && original.and_then(|o| o.get("env")).is_none() {
        top.remove(at);
    }
}

/// Takes Wyatt's hooks out, and whatever only held them, unless `original`
/// shows it was there before.
pub(crate) fn strip(settings: &mut Json, args: &str, original: Option<&Json>) {
    if args == HOOK_ARGS {
        strip_prefix(settings, original);
    }
    let had = original.and_then(|o| o.get("hooks"));
    let Json::Object(top) = settings else { return };
    let Some(at) = top.iter().position(|(k, _)| k == "hooks") else { return };
    let Json::Object(events) = &mut top[at].1 else { return };
    let mut removed = false;
    events.retain_mut(|(event, groups)| {
        let Json::Array(groups) = groups else { return true };
        let mut emptied = false;
        groups.retain_mut(|group| {
            let Json::Object(fields) = group else { return true };
            let Some((_, Json::Array(hooks))) = fields.iter_mut().find(|(k, _)| k == "hooks") else { return true };
            let before = hooks.len();
            hooks.retain(|h| !is_ours(h, args));
            let ours_only = hooks.is_empty() && before > 0;
            emptied |= ours_only;
            removed |= before != hooks.len();
            !ours_only
        });
        !(groups.is_empty() && emptied) || had.and_then(|h| h.get(event)).is_some()
    });
    if events.is_empty() && removed && had.is_none() {
        top.remove(at);
    }
}

/// `end_timeout` is the SessionEnd limit: Codex allows 3 seconds at most.
pub(crate) fn add_hooks(settings: &mut Json, events: &[&str], command: &str, end_timeout: u64) -> anyhow::Result<()> {
    let hooks = settings.entry("hooks", Json::Object(Vec::new()))?;
    for event in events {
        // The screen is never blocked: a failure there leaves the labels.
        let shows = *event == "MessageDisplay";
        let timeout = match *event {
            "SessionEnd" => end_timeout,
            "MessageDisplay" => 10,
            _ => 30,
        };
        let mut fields = vec![
            ("type".into(), Json::str("command")),
            ("command".into(), Json::str(command)),
            ("timeout".into(), Json::Scalar(timeout.into())),
        ];
        if !shows {
            fields.push(("onFailure".into(), Json::str("block")));
        }
        let hook = Json::Object(fields);
        let group = Json::Object(vec![("matcher".into(), Json::str("*")), ("hooks".into(), Json::Array(vec![hook]))]);
        let Json::Array(groups) = hooks.entry(event, Json::Array(Vec::new()))? else {
            bail!("`hooks.{event}` in the settings is not a list");
        };
        groups.push(group);
    }
    Ok(())
}

/// Whether the file already holds exactly these hooks, wherever they sit.
pub(crate) fn installed(settings: &Json, events: &[&str], command: &str) -> bool {
    events.iter().all(|event| {
        let Some(Json::Array(groups)) = settings.get("hooks").and_then(|h| h.get(event)) else { return false };
        groups.iter().any(|g| {
            let Some(Json::Array(hooks)) = g.get("hooks") else { return false };
            g.get("matcher").and_then(Json::text) == Some("*")
                && hooks.iter().any(|h| h.get("command").and_then(Json::text) == Some(command))
        })
    })
}

fn matches_bash(matcher: &str) -> bool {
    // Anything with regex syntax counts: better to warn once too often.
    matcher.is_empty()
        || matcher.split('|').any(|m| m == "Bash" || m.contains(['*', '.', '^', '$', '(', '[', '+', '?']))
}

/// Other PreToolUse hooks that see Bash calls. One of them that also rewrites
/// the command could undo the sandbox.
fn rivals(settings: &Json) -> Vec<String> {
    let Some(Json::Array(groups)) = settings.get("hooks").and_then(|h| h.get("PreToolUse")) else { return Vec::new() };
    groups
        .iter()
        .filter(|g| matches_bash(g.get("matcher").and_then(Json::text).unwrap_or("")))
        .filter_map(|g| match g.get("hooks") {
            Some(Json::Array(h)) => Some(h),
            _ => None,
        })
        .flatten()
        .filter(|h| !is_ours(h, HOOK_ARGS))
        .map(|h| h.get("command").or(h.get("url")).and_then(Json::text).unwrap_or("(not a command)").to_string())
        .collect()
}

fn warn_about_rivals(settings: &Json) {
    let mut all = rivals(settings);
    for file in [".claude/settings.json", ".claude/settings.local.json"] {
        if let Ok((_, project)) = read(Path::new(file)) {
            all.extend(rivals(&project));
            if prefix_of(&project).is_some_and(|p| !is_our_prefix(p)) {
                println!("warning: {file} sets {PREFIX_VAR}, which replaces Wyatt's here.");
            }
        }
    }
    for command in all {
        println!(
            "warning: another PreToolUse hook also sees Bash commands: {command}\n         \
             What it puts in place of a command still runs in Wyatt's sandbox."
        );
    }
}

/// The text of the file and what it holds. A missing or empty file holds `{}`.
pub(crate) fn read(path: &Path) -> anyhow::Result<(String, Json)> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).context(format!("reading {}", path.display())),
    };
    if text.trim().is_empty() {
        return Ok((text, Json::Object(Vec::new())));
    }
    let json: Json = serde_json::from_str(&text)
        .with_context(|| format!("{} is not valid JSON, so it is left as it is", path.display()))?;
    if !matches!(json, Json::Object(_)) {
        bail!("{} does not hold a JSON object, so it is left as it is", path.display());
    }
    Ok((text, json))
}

/// The lines that differ, with `-` and `+`.
fn diff(old: &str, new: &str) -> String {
    let (a, b): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let mut common = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            common[i][j] = if a[i] == b[j] { common[i + 1][j + 1] + 1 } else { common[i + 1][j].max(common[i][j + 1]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, String::new());
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            out += &format!(" {}\n", a[i]);
            (i, j) = (i + 1, j + 1);
        } else if j == b.len() || (i < a.len() && common[i + 1][j] >= common[i][j + 1]) {
            out += &format!("-{}\n", a[i]);
            i += 1;
        } else {
            out += &format!("+{}\n", b[j]);
            j += 1;
        }
    }
    out
}

fn render(json: &Json) -> anyhow::Result<String> {
    Ok(format!("{}\n", serde_json::to_string_pretty(json)?))
}

/// Where the settings file really is, and the name its copies start with.
fn target(path: &Path) -> anyhow::Result<(PathBuf, String)> {
    let target = paths::canonical(&std::path::absolute(path)?);
    let name = target.file_name().and_then(OsStr::to_str).context("the settings file has no name")?.to_string();
    Ok((target, name))
}

/// Left beside a settings file that `init` had to create.
fn created_mark(path: &Path) -> anyhow::Result<PathBuf> {
    let (target, name) = target(path)?;
    Ok(target.with_file_name(format!("{name}.wyatt-created")))
}

/// The copies of the file that hold no Wyatt hooks, newest first: what it was
/// before an `init`.
fn originals(path: &Path) -> anyhow::Result<Vec<(String, Json)>> {
    let (target, name) = target(path)?;
    let dir = target.parent().context("the settings path has no directory")?;
    let prefix = format!("{name}.wyatt-backup");
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let file = entry.file_name();
        let Some(rest) = file.to_str().and_then(|f| f.strip_prefix(&prefix)) else { continue };
        // The first copy has no time in its name and is the oldest.
        found.push((rest.trim_start_matches('-').parse().unwrap_or(0), entry.path()));
    }
    found.sort_by(|a, b| b.cmp(a));
    let clean = |(_, file): (u64, PathBuf)| {
        let (text, json) = read(&file).ok()?;
        let mut stripped = json.clone();
        strip(&mut stripped, HOOK_ARGS, None);
        (stripped == json).then_some((text, json))
    };
    Ok(found.into_iter().filter_map(clean).collect())
}

/// The command of the Wyatt hook in these settings.
fn installed_command(settings: &Json) -> Option<&str> {
    let Some(Json::Array(groups)) = settings.get("hooks").and_then(|h| h.get("PreToolUse")) else { return None };
    let hooks = groups.iter().filter_map(|g| g.get("hooks"));
    hooks
        .filter_map(|h| match h {
            Json::Array(h) => Some(h),
            _ => None,
        })
        .flatten()
        .find(|h| is_ours(h, HOOK_ARGS))?
        .get("command")?
        .text()
}

/// Whether `text` is exactly what `init` makes of `original`, so that nobody
/// has edited the file since.
fn untouched(text: &str, original: &Json, command: &str, prefix: Option<&str>) -> bool {
    let mut made = original.clone();
    strip(&mut made, HOOK_ARGS, None);
    add_hooks(&mut made, EVENTS, command, 30).is_ok()
        && prefix.is_none_or(|p| set_prefix(&mut made, p).is_ok())
        && render(&made).is_ok_and(|m| m == text)
}

/// Writes through a symlink, keeps a copy of what was there and keeps the
/// file's mode. A managed file must be readable by the user who runs Claude.
pub(crate) fn write(path: &Path, old: &str, new: &str, managed: bool) -> anyhow::Result<()> {
    let (target, name) = target(path)?;
    let dir = target.parent().context("the settings path has no directory")?;
    fs::DirBuilder::new().recursive(true).mode(if managed { 0o755 } else { 0o700 }).create(dir)?;
    let mode = fs::metadata(&target).map_or(if managed { 0o644 } else { 0o600 }, |m| m.permissions().mode() & 0o777);
    // An empty file is copied too: it must come back as an empty file.
    if target.exists() {
        let mut backup = dir.join(format!("{name}.wyatt-backup"));
        if backup.exists() {
            backup = dir.join(format!("{name}.wyatt-backup-{}", clock::now_ms()));
        }
        let mut f = OpenOptions::new().write(true).create_new(true).mode(mode).open(&backup)?;
        f.write_all(old.as_bytes())?;
        println!("Backup: {}", backup.display());
    }
    let tmp = dir.join(format!(".{name}.wyatt-{}", std::process::id()));
    fs::write(&tmp, new)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, &target).with_context(|| format!("writing {}", target.display()))
}

fn settings_path(settings: Option<PathBuf>, managed: bool) -> PathBuf {
    settings.unwrap_or_else(|| {
        if managed {
            return paths::managed_settings();
        }
        let dirs = paths::claude_dirs();
        dirs[dirs.len() - 1].join("settings.json")
    })
}

pub(crate) fn root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Runs `wyatt exec` for real. Under sudo it runs as the person who will use
/// it, because what root may do says nothing about them.
pub(crate) fn prove_sandbox(exe: &Path) -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join(format!("wyatt-proof-{}-{}", std::process::id(), clock::now_ms()));
    let mut c = Command::new(exe);
    c.arg("exec").arg("--state").arg(&dir).args(["--no-net", "--expose-secrets", "--", "true"]);
    let id = |name| std::env::var(name).ok().and_then(|v| v.parse::<u32>().ok());
    if let (true, Some(uid), Some(gid)) = (root(), id("SUDO_UID"), id("SUDO_GID")) {
        c.uid(uid).gid(gid);
    }
    let out = c.output().context("running `wyatt exec`")?;
    let _ = fs::remove_dir_all(&dir);
    if out.status.success() {
        return Ok(());
    }
    bail!(
        "the sandbox does not work on this machine, so nothing was installed.\n{}\n\
         Fix: on Ubuntu 23.10 or later run\n  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0\n\
         and add the line to /etc/sysctl.d/ to keep it. Wyatt also needs Linux 5.13 or later with Landlock, \
         and does not work inside a container that forbids user namespaces.",
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

/// The managed file is run by everyone, so the agent must not be able to swap
/// the program it names.
pub(crate) fn check_managed_binary(exe: &Path) -> anyhow::Result<()> {
    let in_home = exe.starts_with("/home") || exe.starts_with(paths::canonical(&paths::home()));
    if in_home && fs::metadata(exe)?.uid() != 0 {
        bail!(
            "{} is in your home directory, where the agent could replace it. First run\n  \
             sudo install -m 755 {} /usr/local/bin/wyatt\nand then\n  sudo /usr/local/bin/wyatt init claude --managed",
            exe.display(),
            exe.display()
        );
    }
    Ok(())
}

fn hook_command(exe: &Path) -> anyhow::Result<String> {
    let exe = exe.to_str().context("the path of the wyatt binary is not UTF-8")?;
    Ok(format!("'{}' {HOOK_ARGS}", exe.replace('\'', r"'\''")))
}

/// The prefix is written bare: Claude Code does the quoting, and not in every
/// place, so the path must not need any.
fn shell_prefix(exe: &Path) -> anyhow::Result<String> {
    let exe = exe.to_str().context("the path of the wyatt binary is not UTF-8")?;
    if exe.contains(|c: char| c.is_whitespace() || "'\"\\$`&|;<>()*?[]{}#~!".contains(c)) {
        bail!("the path {exe} has a space or a shell character. Move the wyatt binary and run init from there.");
    }
    Ok(format!("{exe} {SHELL_FLAG}"))
}

/// The one file that needs root: says how to get it and writes nothing.
fn need_root(path: &Path, managed: bool, dry_run: bool, verb: &str) -> anyhow::Result<()> {
    if managed && !dry_run && path == paths::managed_settings() && !root() {
        let exe = std::env::current_exe()?;
        bail!(
            "{} needs root, so nothing was written. Run:\n  sudo {} {verb} claude --managed",
            path.display(),
            exe.display()
        );
    }
    Ok(())
}

/// Compares, shows or writes the change. Returns false if there is none.
pub(crate) fn apply(
    path: &Path,
    old: &str,
    before: &Json,
    after: &Json,
    managed: bool,
    dry_run: bool,
) -> anyhow::Result<bool> {
    if before == after {
        return Ok(false);
    }
    replace(path, old, &render(after)?, managed, dry_run)?;
    Ok(true)
}

fn replace(path: &Path, old: &str, new: &str, managed: bool, dry_run: bool) -> anyhow::Result<()> {
    if dry_run {
        print!("{}:\n{}", path.display(), diff(old, new));
        return Ok(());
    }
    write(path, old, new, managed)
}

/// Whether Claude Code's settings of this user hold Wyatt's hooks.
pub fn is_installed() -> anyhow::Result<bool> {
    let (_, settings) = read(&settings_path(None, false))?;
    Ok(installed_command(&settings).is_some())
}

pub fn install(settings: Option<PathBuf>, managed: bool, dry_run: bool) -> anyhow::Result<()> {
    let path = settings_path(settings, managed);
    let exe = std::env::current_exe()?;
    if managed {
        check_managed_binary(&exe)?;
    }
    need_root(&path, managed, dry_run, "init")?;
    let command = hook_command(&exe)?;
    let prefix = shell_prefix(&exe)?;
    let (old, before) = read(&path)?;
    // One from the environment would be overridden without a word.
    if std::env::var(PREFIX_VAR).is_ok_and(|p| !p.is_empty() && !is_our_prefix(&p)) {
        refuse_prefix()?;
    }
    if !dry_run {
        prove_sandbox(&exe)?;
    }
    let mut after = before.clone();
    if !installed(&after, EVENTS, &command) || prefix_of(&after) != Some(&prefix) {
        strip(&mut after, HOOK_ARGS, None);
        add_hooks(&mut after, EVENTS, &command, 30)?;
        set_prefix(&mut after, &prefix)?;
    }
    let new_file = !path.exists();
    let changed = apply(&path, &old, &before, &after, managed, dry_run)?;
    if !dry_run {
        let mark = created_mark(&path)?;
        if new_file {
            fs::write(mark, "")?;
        } else if changed {
            let _ = fs::remove_file(mark);
        }
        let what = if changed { "Installed in" } else { "Already installed in" };
        println!("{what} {}. Restart Claude Code to use it.", path.display());
    }
    warn_about_rivals(&after);
    if !managed {
        println!("{NOT_COVERED}");
    }
    Ok(())
}

pub fn remove(settings: Option<PathBuf>, managed: bool, dry_run: bool) -> anyhow::Result<()> {
    let path = settings_path(settings, managed);
    need_root(&path, managed, dry_run, "uninstall")?;
    let (old, before) = read(&path)?;
    let originals = originals(&path)?;
    let mark = created_mark(&path)?;
    let command = installed_command(&before);
    let prefix = prefix_of(&before).filter(|p| is_our_prefix(p));
    let unedited = |original: &Json| command.is_some_and(|c| untouched(&old, original, c, prefix));
    let changed = if mark.exists() && unedited(&Json::Object(Vec::new())) {
        if dry_run {
            print!("{}:\n{}", path.display(), diff(&old, ""));
        } else {
            fs::remove_file(target(&path)?.0).with_context(|| format!("removing {}", path.display()))?;
        }
        true
    } else if let Some((original, _)) = originals.iter().find(|(_, json)| unedited(json)) {
        replace(&path, &old, original, managed, dry_run)?;
        true
    } else {
        let mut after = before.clone();
        strip(&mut after, HOOK_ARGS, originals.first().map(|o| &o.1));
        apply(&path, &old, &before, &after, managed, dry_run)?
    };
    if !dry_run {
        let _ = fs::remove_file(mark);
        let what = if changed { "Removed from" } else { "Wyatt was not in" };
        println!("{what} {}", path.display());
    }
    Ok(())
}
