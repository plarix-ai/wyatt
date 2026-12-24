//! Env files the way a sandboxed command sees them: every secret in them is a
//! stand-in of the same shape. Who holds the real values is the proxy.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, anyhow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wyatt_core::dlp::{Dlp, Findings};
use wyatt_core::envfile::{Entry, EnvFile, parse};
use wyatt_core::keys::{Key, Rule, Rules, Server, Speaks, Use, sort};
use wyatt_core::private_key;
use wyatt_core::standin::stand_in;
use wyatt_core::swap::Swap;

use crate::{files, sandbox, secrets};

/// Where a person's own decisions are, in the configuration directory.
const RULES: &str = "keys.yaml";
/// An env file is written by hand. What is larger stays hidden.
const LIMIT: u64 = 1 << 20;
/// A shorter text turns up in an answer by chance.
const ECHO: usize = 8;

/// A real value and the sites it belongs to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub name: String,
    pub stand_in: String,
    pub real: String,
    pub hosts: Vec<String>,
    pub body: bool,
    /// It signs requests and is never in one itself.
    pub signs: bool,
    /// Whether it may go there. If not, a request that carries its stand-in is
    /// stopped. Without sites, that is at any site.
    pub open: bool,
}

/// A password of a server that does not speak HTTP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Login {
    pub name: String,
    pub server: Server,
    pub stand_in: String,
    pub real: String,
}

/// What a program wanted and did not get.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Wanted {
    pub project: PathBuf,
    pub name: String,
    pub host: String,
}

/// What a person decided, by project directory.
pub type AllRules = BTreeMap<PathBuf, Rules>;

pub fn all_rules(config_dir: &Path) -> anyhow::Result<AllRules> {
    let file = config_dir.join(RULES);
    match fs::read_to_string(&file) {
        Ok(text) => {
            let rules: Option<AllRules> =
                serde_yaml_ng::from_str(&text).with_context(|| format!("{} is not valid", file.display()))?;
            Ok(rules.unwrap_or_default())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(AllRules::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", file.display())),
    }
}

/// The rules of a project and of the directories it is in. The nearest counts.
pub fn rules(config_dir: &Path, project: &Path) -> anyhow::Result<Rules> {
    let mut all = all_rules(config_dir)?;
    let mut out = Rules::new();
    for dir in project.ancestors() {
        for (name, rule) in all.remove(dir).unwrap_or_default() {
            out.entry(name).or_insert(rule);
        }
    }
    Ok(out)
}

pub fn save_rules(config_dir: &Path, all: &AllRules) -> anyhow::Result<()> {
    fs::create_dir_all(config_dir)?;
    let text = format!(
        "# Written by `wyatt keys`. Per project: a list of sites a key may go to, `show`, or `hide`.\n{}",
        serde_yaml_ng::to_string(all)?
    );
    files::write_new(&config_dir.join(RULES), text.as_bytes()).context("writing the rules")
}

pub fn keys_dir(state: &Path) -> PathBuf {
    state.join("keys")
}

/// Where the proxy notes what programs wanted.
pub fn notes_dir(state: &Path) -> PathBuf {
    keys_dir(state).join("notes")
}

/// What programs in this project wanted to send, newest first.
pub fn wanted(notes: &Path, project: &Path) -> Vec<(Wanted, PathBuf, SystemTime)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(notes).into_iter().flatten().flatten() {
        let named = entry.file_name().to_string_lossy().starts_with("wanted-");
        let time = entry.metadata().and_then(|m| m.modified()).ok();
        if let (true, Some(time), Ok(text)) = (named, time, fs::read(entry.path()))
            && let Ok(w) = serde_json::from_slice::<Wanted>(&text)
            && (w.project.starts_with(project) || project.starts_with(&w.project))
        {
            out.push((w, entry.path(), time));
        }
    }
    out.sort_by_key(|(_, _, time)| std::cmp::Reverse(*time));
    out
}

fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// The secret of this computer that every stand-in is made from.
fn machine_key(state: &Path) -> io::Result<[u8; 32]> {
    let dir = keys_dir(state);
    private_dir(&dir)?;
    let file = dir.join("seed");
    if !file.exists() {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
        files::create(&file, &bytes)?;
    }
    fs::read(&file)?.try_into().map_err(|_| io::Error::other(format!("{} is damaged", file.display())))
}

/// The directory whose env files belong to work in `project`: the top of its
/// repository, which can be above it. Never the home directory.
pub fn root(project: &Path, home: &Path) -> PathBuf {
    let top = project.ancestors().find(|d| d.join(".git").exists());
    top.filter(|t| !home.starts_with(t)).unwrap_or(project).to_path_buf()
}

/// A regular env file that can be shown with stand-ins.
pub fn can_show(path: &Path) -> bool {
    let named = path.file_name().and_then(|n| n.to_str()).is_some_and(secrets::is_env_name);
    named && fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() <= LIMIT)
}

/// Keys of the live service: they are used only when a person says so.
pub fn is_production(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    name.split('.').any(|part| part == "production" || part == "prod")
}

/// One env file, sorted.
pub struct Sorted {
    pub path: PathBuf,
    pub text: String,
    pub file: EnvFile,
    pub keys: Vec<Key>,
}

pub struct Maker {
    seed: [u8; 32],
    dlp: Dlp,
    pub rules: Rules,
}

#[derive(Default)]
/// What a file looks like in the sandbox, and what its stand-ins stand for.
pub struct Shown {
    pub text: String,
    pub secrets: Vec<Secret>,
    pub logins: Vec<Login>,
    /// Every stand-in, also those nothing is swapped for.
    pub made: Vec<String>,
}

impl Maker {
    pub fn dlp(&self) -> &Dlp {
        &self.dlp
    }

    pub fn open(state: &Path, config_dir: &Path, project: &Path) -> anyhow::Result<Maker> {
        let dlp = Dlp::new(None, &[]).map_err(|e| anyhow!("redactor: {e}"))?;
        Ok(Maker { seed: machine_key(state)?, dlp, rules: rules(config_dir, project)? })
    }

    /// `None` for a file that is not text.
    pub fn sort(&self, path: &Path) -> anyhow::Result<Option<Sorted>> {
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let Ok(text) = String::from_utf8(bytes) else { return Ok(None) };
        let file = parse(&text);
        let keys = sort(&text, &file, &self.rules, &self.dlp);
        Ok(Some(Sorted { path: path.to_path_buf(), text, file, keys }))
    }

    /// The exported variables a person has a rule for: name, value for the
    /// command, and the secret if a stand-in took its place.
    fn exported(&self, name: &str, value: &str) -> Option<(String, Option<Secret>)> {
        let rule = self.rules.get(name)?;
        let entry = Entry { name: name.into(), value: 0..value.len(), comment: false };
        let file = EnvFile { entries: vec![entry], rest: Vec::new() };
        let key = sort(value, &file, &self.rules, &self.dlp).pop()?;
        match rule {
            Rule::Show => Some((value.to_string(), None)),
            Rule::Hide => None,
            Rule::Sites(_) => {
                let mut out = Out::default();
                self.replace(value, &key, false, &mut out);
                out.shown.push_str(&value[out.at..]);
                Some((out.shown, out.secrets.pop()))
            }
        }
    }

    fn replace(&self, text: &str, key: &Key, production: bool, out: &mut Out) {
        for range in &key.hidden {
            let real = &text[range.clone()];
            // Nothing is ever swapped for a key that signs here, so all of a kind
            // can share one.
            let valid = matches!(&key.used, Use::Signs(h) if h.is_empty()).then(|| private_key::stand_in(real));
            let made = valid.flatten().unwrap_or_else(|| stand_in(&self.seed, real));
            out.shown.push_str(&text[out.at..range.start]);
            out.shown.push_str(&made);
            out.at = range.end;
            out.made.push(made.clone());
            let ruled = matches!(self.rules.get(&key.name), Some(Rule::Sites(_)));
            let signs = matches!(&key.used, Use::Signs(_));
            let (hosts, body) = match &key.used {
                Use::Signs(hosts) if !hosts.is_empty() => (hosts.clone(), false),
                Use::Login(server) if !key.comment && (ruled || !production) => {
                    self.log_in(key, server, real, made, out);
                    continue;
                }
                Use::Sites { hosts, body, .. } => (hosts.clone(), *body),
                Use::Unknown => (Vec::new(), false),
                _ => continue,
            };
            if key.comment || real.len() < 6 {
                continue;
            }
            let open = !hosts.is_empty() && (ruled || !production);
            out.secrets.push(Secret {
                name: key.name.clone(),
                stand_in: made,
                real: real.into(),
                hosts,
                body,
                signs,
                open,
            });
        }
    }

    /// The proxy logs in for the program where it knows how.
    fn log_in(&self, key: &Key, server: &Server, real: &str, made: String, out: &mut Out) {
        // Neon's driver also sends the whole address in a header over HTTPS.
        if let Some((_, rest)) = server.host.split_once('.').filter(|_| server.host.ends_with(".neon.tech")) {
            let hosts = vec![server.host.clone(), format!("api.{rest}")];
            let (name, stand_in, real) = (key.name.clone(), made.clone(), real.to_string());
            out.secrets.push(Secret { name, stand_in, real, hosts, body: false, signs: false, open: true });
        }
        // An address is not looked up, so nothing can send the program here.
        let by_name = server.host.parse::<std::net::IpAddr>().is_err();
        if server.speaks != Speaks::Other && by_name {
            let real = percent_decoded(real);
            out.logins.push(Login { name: key.name.clone(), server: server.clone(), stand_in: made, real });
        }
    }

    pub fn show(&self, sorted: &Sorted) -> Shown {
        let text = &sorted.text;
        let production = is_production(&sorted.path);
        // Keys and the text between them, in the order of the file.
        let mut out = Out::default();
        let mut rest = sorted.file.rest.iter().peekable();
        let mut keys = sorted.keys.iter().filter(|k| !k.hidden.is_empty()).peekable();
        loop {
            let next_key = keys.peek().map_or(usize::MAX, |k| k.hidden[0].start);
            match rest.next_if(|r| r.start < next_key) {
                Some(r) => {
                    // A token somebody noted down in a comment.
                    let clean = self.dlp.redact_str(&text[r.clone()], &mut Findings::new()).into_owned();
                    out.shown.push_str(&text[out.at..r.start]);
                    out.shown.push_str(&clean);
                    out.at = r.end;
                }
                None => match keys.next() {
                    Some(k) => self.replace(text, k, production, &mut out),
                    None => break,
                },
            }
        }
        out.shown.push_str(&text[out.at..]);
        // The same value under a name that did not look like a secret.
        let pairs: Vec<(&str, String)> = sorted
            .keys
            .iter()
            .flat_map(|k| &k.hidden)
            .map(|r| &text[r.clone()])
            .filter(|real| real.len() >= ECHO)
            .map(|real| (real, stand_in(&self.seed, real)))
            .collect();
        let again = Swap::new(pairs.iter().map(|(real, made)| (*real, made.as_str())), false);
        let shown = String::from_utf8(again.all(out.shown.as_bytes())).unwrap_or(out.shown);
        Shown { text: shown, secrets: out.secrets, logins: out.logins, made: out.made }
    }
}

#[derive(Default)]
struct Out {
    shown: String,
    at: usize,
    secrets: Vec<Secret>,
    logins: Vec<Login>,
    made: Vec<String>,
}

/// A password as the server knows it: in an address, some letters are escaped.
fn percent_decoded(text: &str) -> String {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, more @ ..] = rest {
        let code = more.get(..2).filter(|_| *first == b'%').and_then(|c| hex::decode(c).ok());
        out.push(code.as_ref().map_or(*first, |c| c[0]));
        rest = if code.is_some() { &more[2..] } else { more };
    }
    String::from_utf8(out).unwrap_or_else(|_| text.into())
}

/// Everything one sandboxed command needs.
#[derive(Default)]
pub struct Disguise {
    /// A real file and what lies over it.
    pub cover: Vec<(PathBuf, PathBuf)>,
    pub secrets: Vec<Secret>,
    pub logins: Vec<Login>,
    /// Exported variables with the value the command gets.
    pub env: Vec<(String, String)>,
}

/// The same value may stand in several files; it goes where any of them says.
fn merge(all: Vec<Secret>) -> Vec<Secret> {
    let mut out: Vec<Secret> = Vec::new();
    for s in all {
        match out.iter_mut().find(|o| o.real == s.real) {
            None => out.push(s),
            Some(o) if s.open && !o.open => *o = s,
            Some(o) if s.open == o.open => {
                o.body |= s.body;
                let new: Vec<String> = s.hosts.into_iter().filter(|h| !o.hosts.contains(h)).collect();
                o.hosts.extend(new);
            }
            Some(_) => {}
        }
    }
    out
}

pub fn make(state: &Path, config_dir: &Path, project: &Path, files: &[PathBuf]) -> anyhow::Result<Disguise> {
    let maker = Maker::open(state, config_dir, project)?;
    let mut out = Disguise::default();
    let mut all = Vec::new();
    for path in files {
        let shown = match maker.sort(path)? {
            Some(sorted) => maker.show(&sorted),
            None => Shown::default(),
        };
        let file = keep_shown(state, &shown.text)?;
        out.cover.push((path.clone(), file));
        all.extend(shown.secrets);
        out.logins.extend(shown.logins);
    }
    for (name, value) in std::env::vars_os() {
        let (Ok(name), Ok(value)) = (name.into_string(), value.into_string()) else { continue };
        if sandbox::is_secret_env(&name)
            && let Some((value, secret)) = maker.exported(&name, &value)
        {
            out.env.push((name, value));
            all.extend(secret);
        }
    }
    out.secrets = merge(all);
    Ok(out)
}

/// A file with this text for a sandbox to show, named after what is in it.
pub fn keep_shown(state: &Path, text: &str) -> io::Result<PathBuf> {
    let dir = keys_dir(state).join("shown");
    private_dir(&dir)?;
    remove_old(&dir)?;
    let file = dir.join(hex::encode(Sha256::digest(text)));
    // Read again: the name says what is in it only if nobody cut it short.
    if fs::read(&file).ok().as_deref() == Some(text.as_bytes()) {
        fs::File::open(&file)?.set_modified(SystemTime::now())?;
    } else {
        files::write_new(&file, text.as_bytes())?;
    }
    Ok(file)
}

fn remove_old(dir: &Path) -> io::Result<()> {
    const OLD: Duration = Duration::from_secs(7 * 24 * 3600);
    for entry in fs::read_dir(dir)?.flatten() {
        let age = entry.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.is_some_and(|a| a > OLD) {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// What the redactor has to know about a project: its env files, and every
/// stand-in that was made for it. Neither is a secret.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Made {
    pub files: Vec<PathBuf>,
    pub stand_ins: Vec<String>,
}

fn made_file(state: &Path, project: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let name = hex::encode(&Sha256::digest(project.as_os_str().as_bytes())[..16]);
    keys_dir(state).join("made").join(name)
}

pub fn made(state: &Path, project: &Path) -> Made {
    fs::read(made_file(state, project)).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default()
}

/// Remembers the stand-ins of these files before a command can print one.
pub fn remember(state: &Path, config_dir: &Path, project: &Path, files: &[PathBuf]) -> anyhow::Result<()> {
    const MOST: usize = 2000;
    let old = made(state, project);
    if files.is_empty() && old.files.is_empty() {
        return Ok(());
    }
    let maker = Maker::open(state, config_dir, project)?;
    let mut new = Made { files: files.to_vec(), stand_ins: Vec::new() };
    for path in files {
        if let Some(sorted) = maker.sort(path)? {
            new.stand_ins.extend(maker.show(&sorted).made);
        }
    }
    for (name, value) in std::env::vars_os() {
        if let (Ok(name), Ok(value)) = (name.into_string(), value.into_string())
            && let Some((_, Some(secret))) = maker.exported(&name, &value)
        {
            new.stand_ins.push(secret.stand_in);
        }
    }
    // A command that still runs may print one of before.
    new.stand_ins.extend(old.stand_ins.iter().cloned());
    let mut seen = std::collections::HashSet::new();
    new.stand_ins.retain(|s| seen.insert(s.clone()));
    new.stand_ins.truncate(MOST);
    if new != old {
        let file = made_file(state, project);
        private_dir(&keys_dir(state).join("made"))?;
        files::write_new(&file, &serde_json::to_vec(&new)?)?;
    }
    Ok(())
}

/// Turns real values that show up in output anyway into their stand-ins, such
/// as a key a program wrote to its log before Wyatt was there.
pub fn scrubber(state: &Path, config_dir: &Path, project: &Path) -> anyhow::Result<Swap> {
    const SURE: usize = 16;
    let maker = Maker::open(state, config_dir, project)?;
    let mut pairs = Vec::new();
    for path in made(state, project).files.iter().filter(|p| p.exists()) {
        let Some(sorted) = maker.sort(path)? else { continue };
        for real in sorted.keys.iter().flat_map(|k| &k.hidden).map(|r| &sorted.text[r.clone()]) {
            if real.len() >= SURE {
                pairs.push((real.to_string(), stand_in(&maker.seed, real)));
            }
        }
    }
    Ok(Swap::new(pairs.iter().map(|(a, b)| (a.as_str(), b.as_str())), false))
}
