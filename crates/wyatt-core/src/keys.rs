//! What each value of an env file is for: shown as it is, or replaced by a
//! stand-in, and if so at which sites the real one may take its place again.

use std::collections::BTreeMap;
use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::dlp::{Dlp, Findings, is_high_confidence};
use crate::envfile::EnvFile;
use crate::sites::{self, has_words};
use crate::standin::{is_token, prefix};

/// What a person decided about one variable of a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Written", into = "Written")]
pub enum Rule {
    /// The agent sees the real value.
    Show,
    /// Hidden, and never sent anywhere.
    Hide,
    /// Hidden, and sent to these hosts only.
    Sites(Vec<String>),
}

/// A rule in a file: `show`, `hide` or a list of sites.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum Written {
    Word(String),
    Sites(Vec<String>),
}

impl TryFrom<Written> for Rule {
    type Error = String;

    fn try_from(w: Written) -> Result<Rule, String> {
        match w {
            Written::Word(w) if w == "show" => Ok(Rule::Show),
            Written::Word(w) if w == "hide" => Ok(Rule::Hide),
            Written::Word(w) => Err(format!("`{w}` is not `show`, `hide` or a list of sites")),
            Written::Sites(hosts) => Ok(Rule::Sites(hosts)),
        }
    }
}

impl From<Rule> for Written {
    fn from(r: Rule) -> Written {
        match r {
            Rule::Show => Written::Word("show".into()),
            Rule::Hide => Written::Word("hide".into()),
            Rule::Sites(hosts) => Written::Sites(hosts),
        }
    }
}

pub type Rules = BTreeMap<String, Rule>;

/// The protocol of a server, as far as it matters for a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Speaks {
    Postgres,
    Redis,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub speaks: Speaks,
    /// The program asked for a check of the server's certificate.
    pub strict: bool,
}

impl Server {
    fn new(host: String, port: Option<u16>, speaks: Speaks, strict: bool) -> Server {
        let usual = match speaks {
            Speaks::Postgres => 5432,
            Speaks::Redis => 6379,
            Speaks::Other => 0,
        };
        Server { host, port: port.unwrap_or(usual), speaks, strict }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Use {
    /// Not a secret.
    Plain,
    /// A password for something on this computer: the app needs it, and it
    /// opens nothing outside.
    Here,
    /// Hidden; the real value goes to these hosts only.
    Sites { service: Option<&'static str>, hosts: Vec<String>, body: bool },
    /// Hidden; the program uses it by itself and sends it nowhere, such as the
    /// secret that signs sessions.
    Stays,
    /// Hidden; opens this server, which does not speak HTTP.
    Login(Server),
    /// Hidden; signs requests to these hosts on this computer, so nothing can be
    /// swapped in them. Without hosts nobody knows what it signs.
    Signs(Vec<String>),
    /// Hidden; nobody knows yet where it belongs.
    Unknown,
}

impl Use {
    pub fn is_hidden(&self) -> bool {
        !matches!(self, Use::Plain | Use::Here)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub name: String,
    pub used: Use,
    /// The parts of the text a stand-in replaces. Empty if nothing is hidden.
    pub hidden: Vec<Range<usize>>,
    pub comment: bool,
}

const PUBLIC_NAMES: &[&str] = &[
    "NEXT_PUBLIC_",
    "NUXT_PUBLIC_",
    "VITE_",
    "REACT_APP_",
    "EXPO_PUBLIC_",
    "PUBLIC_",
    "GATSBY_",
    "STORYBOOK_",
    "VUE_APP_",
];
const PUBLIC_WORDS: &[&str] = &["PUBLISHABLE", "PUBLIC", "ANON", "SENTRY_DSN", "SITE_KEY"];
/// Keys made to be put into a web page.
const PUBLIC_STARTS: &[&str] = &["pk_test_", "pk_live_", "phc_", "sb_publishable_", "pk-lf-", "pk.eyJ"];

/// The last word of a name that says the value is a setting about a secret.
const SETTING_ENDS: &[&str] = &[
    "ALG",
    "ALGORITHM",
    "AUDIENCE",
    "BUCKET",
    "COUNT",
    "DAYS",
    "DIR",
    "DOMAIN",
    "ENDPOINT",
    "METHOD",
    "MS",
    "EMAIL",
    "ENABLED",
    "EXPIRATION",
    "EXPIRES",
    "EXPIRY",
    "FILE",
    "FROM",
    "HEADER",
    "HOST",
    "HOSTNAME",
    "ID",
    "IN",
    "ISSUER",
    "LENGTH",
    "LIMIT",
    "MINUTES",
    "MODE",
    "MODEL",
    "NAME",
    "PATH",
    "PORT",
    "PROVIDER",
    "REGION",
    "SCOPE",
    "SCOPES",
    "SECONDS",
    "SIZE",
    "TTL",
    "TYPE",
    "URI",
    "URL",
    "USER",
    "USERNAME",
    "VERSION",
];

/// Secrets a program checks or signs with by itself.
const OWN: &[&str] = &[
    "AUTH_SECRET",
    "NEXTAUTH",
    "JWT",
    "SESSION",
    "COOKIE",
    "COOKIES",
    "ENCRYPTION",
    "ENCRYPT",
    "APP_KEY",
    "APP_SECRET",
    "SECRET_KEY_BASE",
    "SALT",
    "CRON",
    "SIGNING",
    "SIGN",
    "WEBHOOK",
    "HASH",
    "PEPPER",
    "CSRF",
    "REVALIDATE",
    "REVALIDATION",
    "INTERNAL",
    "ADMIN",
    "PRIVATE_KEY",
    "PASSPHRASE",
    "PREVIEW",
    "AUTH_PASSWORD",
    "DEFAULT_PASSWORD",
    "INTERACTION",
];
const OWN_EXACT: &[&str] = &[
    "SECRET",
    "SECRET_KEY",
    "MASTER_KEY",
    "RAILS_MASTER_KEY",
    "DJANGO_SECRET_KEY",
    "FLASK_SECRET_KEY",
    "KEY",
    "PASSWORD",
];

const SERVERS: &[&str] = &[
    "DB",
    "DATABASE",
    "POSTGRES",
    "POSTGRESQL",
    "PG",
    "PGPASSWORD",
    "MYSQL",
    "MARIADB",
    "MSSQL",
    "MONGO",
    "MONGODB",
    "REDIS",
    "VALKEY",
    "CLICKHOUSE",
    "RABBITMQ",
    "NEO4J",
    "ELASTIC",
    "ELASTICSEARCH",
    "SMTP",
    "MAIL",
    "EMAIL",
    "FTP",
    "SFTP",
    "IMAP",
];
const MAIL: &[&str] = &["SMTP", "MAIL", "EMAIL", "FTP", "SFTP", "IMAP"];
const PASSWORD_WORDS: &[&str] = &["PASSWORD", "PASS", "PASSWD", "PWD", "PGPASSWORD"];

/// Stores that take signed requests in the manner of AWS.
const SIGNED: &[&str] = &["AWS", "S3", "R2", "MINIO", "SPACES", "WASABI", "B2", "OSS", "COS"];
/// Where those that are not Amazon's are.
const STORES: &[(&str, &str)] = &[
    ("R2", "*.r2.cloudflarestorage.com"),
    ("SPACES", "*.digitaloceanspaces.com"),
    ("WASABI", "*.wasabisys.com"),
    ("B2", "*.backblazeb2.com"),
];

fn any(name: &str, words: &[&str]) -> bool {
    words.iter().any(|w| has_words(name, w))
}

/// Whether a variable's name says that it holds a credential.
pub fn is_secret_name(name: &str) -> bool {
    const PARTS: &[&str] =
        &["TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "APIKEY", "PGPASSWORD"];
    const PAIRS: &[&str] = &["API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "AUTH_KEY", "ENCRYPTION_KEY", "SIGNING_KEY"];
    let n = name.to_ascii_uppercase();
    n.split('_').any(|w| PARTS.iter().any(|p| w.strip_suffix('S').unwrap_or(w) == *p))
        || PAIRS.iter().any(|p| n.contains(p))
}

/// Whether a host is this computer or its own network.
pub fn is_local(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let part = |i: usize| host.split('.').nth(i).and_then(|p| p.parse::<u8>().ok());
    let is_v4 = host.split('.').count() == 4 && host.split('.').all(|p| p.parse::<u8>().is_ok());
    if is_v4 {
        let second = part(1).unwrap_or(0);
        return matches!(part(0), Some(0 | 10 | 127))
            || (part(0) == Some(192) && second == 168)
            || (part(0) == Some(172) && (16..32).contains(&second));
    }
    !host.contains('.') || [".local", ".localhost", ".docker.internal"].iter().any(|s| host.ends_with(s))
}

/// The pieces of a URL, as ranges of the value.
#[derive(Debug, PartialEq, Eq)]
struct Url {
    http: bool,
    user: Range<usize>,
    password: Option<Range<usize>>,
    host: String,
    port: Option<u16>,
    /// Path and query.
    rest: Range<usize>,
}

fn url(value: &str) -> Option<Url> {
    let (scheme, after) = value.split_once("://")?;
    let word = |c: char| c.is_ascii_alphanumeric() || "+.-".contains(c);
    if scheme.is_empty() || !scheme.chars().all(word) || value.contains(char::is_whitespace) {
        return None;
    }
    let start = scheme.len() + 3;
    let mut end = after.find(['/', '?', '#']).unwrap_or(after.len());
    // A password with a slash in it that nobody escaped: `u:pa/ss@host`.
    if !after[..end].contains('@')
        && let (Some((_, port)), Some(at)) = (after[..end].rsplit_once(':'), after.rfind('@'))
        && port.parse::<u16>().is_err()
    {
        end = at + after[at..].find(['/', '?', '#']).unwrap_or(after.len() - at);
    }
    let authority = &after[..end];
    let at = authority.rfind('@');
    let place = &authority[at.map_or(0, |a| a + 1)..];
    let login = start..start + at.unwrap_or(0);
    let colon = value[login.clone()].find(':').map(|c| login.start + c);
    // A list of servers counts as its first one.
    let place = place.split(',').next().unwrap_or(place);
    let host = match place.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => place.split(':').next().unwrap_or(place),
    };
    Some(Url {
        http: ["http", "https", "ws", "wss", "libsql"].iter().any(|s| scheme.eq_ignore_ascii_case(s)),
        user: login.start..colon.unwrap_or(login.end),
        password: colon.map(|c| c + 1..login.end),
        port: place.rsplit(':').next().and_then(|p| p.parse().ok()),
        host: host.to_ascii_lowercase(),
        rest: start + end..value.len(),
    })
}

/// `${NAME}` and `$NAME` stand for another value and hold nothing themselves.
fn is_reference(v: &str) -> bool {
    let name = |n: &str| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || "_:-".contains(c));
    let braced = v.strip_prefix("${").and_then(|v| v.strip_suffix('}'));
    braced.or_else(|| v.strip_prefix('$')).is_some_and(name)
}

fn is_plain_word(v: &str) -> bool {
    const PLAIN: &[&str] =
        &["true", "false", "yes", "no", "on", "off", "null", "none", "development", "production", "test"];
    PLAIN.iter().any(|p| v.eq_ignore_ascii_case(p)) || (v.len() < 10 && v.parse::<f64>().is_ok())
}

/// Tokens in the path or the query of a URL, such as a webhook address.
fn tokens_in(value: &str, rest: Range<usize>, whole_name: &str) -> Vec<Range<usize>> {
    let hook = has_words(whole_name, "WEBHOOK") || value.contains("/webhooks/") || value.contains("hooks.slack.com");
    let mut out = Vec::new();
    let mut at = rest.start;
    for piece in value[rest].split_inclusive(['/', '?', '&', '=', '#']) {
        let word = piece.trim_end_matches(['/', '?', '&', '=', '#']);
        let letters = word.len() >= 16 && word.chars().any(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
        if is_token(word) || (hook && letters) {
            out.push(at..at + word.len());
        }
        at += piece.len();
    }
    out
}

/// The password in `host=x password=y` or `Server=x;Password=y`, and the host.
fn pairs(value: &str) -> Option<(Range<usize>, Server)> {
    let (mut password, mut host, mut at) = (None, String::new(), 0);
    let (mut port, mut speaks) = (None, Speaks::Other);
    for piece in value.split_inclusive([';', ' ']) {
        if let Some((name, v)) = piece.trim_end_matches([';', ' ']).split_once('=') {
            let name = name.trim().to_ascii_lowercase();
            if matches!(name.as_str(), "password" | "pwd") && !v.is_empty() {
                let from = at + piece.find('=').unwrap_or(0) + 1;
                password = Some(from..from + v.len());
            } else if matches!(name.as_str(), "host" | "server" | "data source" | "hostaddr") {
                let mut place = v.trim_start_matches("tcp:").split([',', ':']);
                host = place.next().unwrap_or("").to_ascii_lowercase();
                port = port.or(place.next().and_then(|p| p.parse().ok()));
                if name.starts_with("host") {
                    speaks = Speaks::Postgres;
                }
            } else if name == "port" {
                port = v.parse().ok();
            }
        }
        at += piece.len();
    }
    let strict = value.to_ascii_lowercase().replace(' ', "").contains("sslmode=verify");
    Some((password?, Server::new(host, port, speaks, strict)))
}

struct Sorter<'a> {
    text: &'a str,
    file: &'a EnvFile,
    dlp: &'a Dlp,
}

fn upper(name: &str) -> String {
    let mut n = name.to_ascii_uppercase().replace(['-', '.'], "_");
    // The names Postgres programs read by themselves.
    if matches!(n.as_str(), "PGHOST" | "PGPORT" | "PGPASSWORD" | "PGSSLMODE") {
        n.insert(2, '_');
    }
    match PUBLIC_NAMES.iter().find_map(|p| n.strip_prefix(p)) {
        Some(rest) => rest.to_string(),
        None => n,
    }
}

impl Sorter<'_> {
    /// The host of the variable next to this one that names an address:
    /// `ACME_URL` for `ACME_TOKEN`, but not for `ACME_FIGMA_SECRET`, which is
    /// about something else. The one that shares most words wins.
    fn neighbour(&self, name: &str) -> Option<String> {
        const ENDS: &[&str] =
            &["URL", "URI", "HOST", "HOSTNAME", "ENDPOINT", "DOMAIN", "BASE", "SERVER", "ADDR", "ADDRESS", "ISSUER"];
        // Where a browser is sent back to, not where the key is sent,
        // or where the program itself listens.
        const BACK: &[&str] = &[
            "REDIRECT", "CALLBACK", "RETURN", "WEBHOOK", "SUCCESS", "CANCEL", "LOGOUT", "SITE", "BIND", "LISTEN",
            "ALLOWED", "TRUSTED",
        ];
        // What a name says about a key, apart from whose it is.
        const KIND: &[&str] = &[
            "ACCESS", "ACCOUNT", "ADMIN", "ANON", "API", "APP", "AUTH", "BEARER", "CLIENT", "DEFAULT", "ID", "KEY",
            "MASTER", "PASS", "PASSWD", "PASSWORD", "PAT", "PRIVATE", "PROJECT", "PWD", "READ", "ROLE", "ROOT",
            "SECRET", "SERVICE", "TOKEN", "USER", "WRITE",
        ];
        const WAY: &[&str] =
            &["CONNECTION", "GRAPHQL", "HTTP", "HTTPS", "INTERNAL", "LOCAL", "REMOTE", "REST", "S3", "V1"];
        let words: Vec<&str> = name.split('_').collect();
        if matches!(words[0], "APP" | "SITE" | "SECRET" | "PASSWORD" | "TOKEN") {
            return None;
        }
        let mut best: Option<(usize, String)> = None;
        for e in self.file.entries.iter().filter(|e| !e.comment) {
            let other = upper(&e.name);
            let value = &self.text[e.value.clone()];
            let end = other.rsplit('_').next().unwrap_or("");
            if other == name
                || !ENDS.contains(&end)
                || any(&other, BACK)
                || value.is_empty()
                || value.contains(char::is_whitespace)
            {
                continue;
            }
            let shared = other.split('_').zip(&words).take_while(|(a, b)| a == *b).count();
            let about = |w: &&str| KIND.contains(w) || ENDS.contains(w) || WAY.contains(w);
            if !words[shared..].iter().all(|w| KIND.contains(w)) || !other.split('_').skip(shared).all(|w| about(&w)) {
                continue;
            }
            let host = match url(value) {
                Some(u) => u.host,
                None if value.contains(['/', '@', '$']) => continue,
                None => value.split(':').next().unwrap_or("").to_ascii_lowercase(),
            };
            // `AWS_USE_PATH_STYLE_ENDPOINT=false` names no address.
            if matches!(host.as_str(), "true" | "false" | "null" | "none" | "yes" | "no" | "on" | "off")
                || host.bytes().all(|b| b.is_ascii_digit())
            {
                continue;
            }
            if shared > 0 && !host.is_empty() && best.as_ref().is_none_or(|(n, _)| shared > *n) {
                best = Some((shared, host));
            }
        }
        best.map(|(_, host)| host)
    }

    /// Whether an address in the file uses this password on this computer.
    fn opens_here(&self, password: &str) -> bool {
        self.file.entries.iter().filter(|e| !e.comment).any(|e| {
            let value = &self.text[e.value.clone()];
            url(value).is_some_and(|u| is_local(&u.host) && u.password.is_some_and(|p| &value[p] == password))
        })
    }

    /// The server a password alone belongs to, by the variables around it.
    fn server(&self, name: &str, host: String) -> Server {
        let first = name.split('_').next().unwrap_or(name);
        let around = |ends: &[&str]| {
            let mut entries = self.file.entries.iter().filter(|e| !e.comment);
            let entry = entries.find(|e| {
                let n = upper(&e.name);
                n.split('_').next() == Some(first) && ends.contains(&n.rsplit('_').next().unwrap_or(""))
            });
            entry.map(|e| self.text[e.value.clone()].to_ascii_lowercase())
        };
        let port: Option<u16> = around(&["PORT"]).and_then(|p| p.parse().ok());
        let kind = around(&["CONNECTION", "TYPE", "DRIVER", "CLIENT", "DIALECT", "ENGINE"]).unwrap_or_default();
        let speaks = if any(name, &["REDIS", "VALKEY"]) {
            Speaks::Redis
        } else if any(name, &["POSTGRES", "POSTGRESQL", "PG", "PGPASSWORD"])
            || kind.contains("postgres")
            || kind.starts_with("pg")
        {
            Speaks::Postgres
        } else {
            match port {
                Some(5432 | 6543) => Speaks::Postgres,
                _ => Speaks::Other,
            }
        };
        let strict = around(&["SSLMODE"]).is_some_and(|m| m.starts_with("verify"));
        Server::new(host, port, speaks, strict)
    }

    /// Whether the text itself is a known kind of secret.
    fn is_known_secret(&self, value: &str) -> bool {
        if PUBLIC_STARTS.iter().any(|p| value.starts_with(p)) {
            return false;
        }
        let mut found = Findings::new();
        self.dlp.redact_str(value, &mut found);
        found.keys().any(|k| is_high_confidence(k)) || (!prefix(value).is_empty() && is_token(value))
    }

    fn sort(&self, name: &str, value: &str) -> (Use, Vec<Range<usize>>) {
        let whole = std::iter::once(0..value.len()).collect();
        let plain = (Use::Plain, Vec::new());
        let n = upper(name);
        // `PASSWORD_MIN_LENGTH` is not one.
        let password = PASSWORD_WORDS.contains(&n.rsplit('_').next().unwrap_or(""));
        if value.is_empty() || is_reference(value) || (is_plain_word(value) && !password) {
            return plain;
        }
        if let Some(u) = url(value) {
            return self.sort_url(&n, value, &u);
        }
        if let Some((hidden, server)) = pairs(value) {
            return if is_local(&server.host) { (Use::Here, Vec::new()) } else { (Use::Login(server), vec![hidden]) };
        }
        // `MII` is how a key starts that is written without its frame.
        let bare = n.ends_with("PRIVATE_KEY") && value.starts_with("MII") && value.len() > 200;
        if bare || (value.contains("-----BEGIN ") && value.contains("PRIVATE KEY")) {
            return (Use::Signs(Vec::new()), whole);
        }
        let list = if password { None } else { self.list(value) };
        let known = self.is_known_secret(value);
        if !known {
            let all = name.to_ascii_uppercase();
            let public = PUBLIC_NAMES.iter().any(|p| all.starts_with(p)) || any(&n, PUBLIC_WORDS);
            let public = public || PUBLIC_STARTS.iter().any(|p| value.starts_with(p));
            let end = n.rsplit('_').next().unwrap_or("");
            let one = if list.is_some() { end.strip_suffix('S').unwrap_or(end) } else { end };
            let setting = SETTING_ENDS.contains(&end) || SETTING_ENDS.contains(&one);
            let named = is_secret_name(&n) || password || (n.ends_with("KEY") && value.len() >= 8) || list.is_some();
            if public || setting || !(named || is_token(value)) || (value.len() < 6 && !password) {
                return plain;
            }
        }
        let used = self.sort_secret(&n, value, password);
        if used.is_hidden() { (used, list.unwrap_or(whole)) } else { (used, Vec::new()) }
    }

    /// The keys in a list, each by itself: `a,b`, `id:a,id:b` or the same as
    /// JSON. An app takes the list apart and sends one of them, or checks that a
    /// key with a name of its own is in it. `None` if this is no list of keys.
    fn list(&self, value: &str) -> Option<Vec<Range<usize>>> {
        let trim = |r: Range<usize>| {
            let text = value[r.clone()].trim_matches(|c: char| c.is_whitespace() || "[]{}\"'\\".contains(c));
            let from = r.start + value[r].find(text).unwrap_or(0);
            from..from + text.len()
        };
        let twice = |key: &str| self.file.entries.iter().any(|e| !e.comment && self.text[e.value.clone()] == *key);
        // One byte each, which `at` counts on.
        let ends = |c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';' | '|');
        let many = value.contains(ends);
        // `Bearer <key>`, or a command line with a key in it.
        let words = !value.contains([',', ';', '|']);
        let json = value.starts_with(['[', '{']);
        let (mut keys, mut sure, mut at) = (Vec::new(), false, 0);
        for item in value.split(ends) {
            let mut part = trim(at..at + item.len());
            at += item.len() + 1;
            let mut secret = !words && value[part.clone()].len() >= 8;
            if let Some((id, _)) = value[part.clone()].split_once(':') {
                let key = trim(part.start + id.len() + 1..part.end);
                let token = !is_token(id) && is_token(&value[key.clone()]);
                sure |= token && twice(&value[key.clone()]);
                if json || (token && (many || sure)) {
                    // `"alg":"RS256"` next to a key: the app needs it as it is.
                    secret = is_secret_name(id.trim_end_matches(['"', '\\'])) && !key.is_empty();
                    part = key;
                }
            }
            let token = is_token(&value[part.clone()]);
            sure |= many && token;
            if token || secret {
                keys.push(part);
            }
        }
        sure.then_some(keys)
    }

    fn sort_url(&self, n: &str, value: &str, u: &Url) -> (Use, Vec<Range<usize>>) {
        let plain = (Use::Plain, Vec::new());
        let mut hidden: Vec<Range<usize>> = u.password.clone().into_iter().collect();
        if hidden.is_empty() && !u.user.is_empty() && is_token(&value[u.user.clone()]) && !n.contains("DSN") {
            hidden.push(u.user.clone());
        }
        hidden.retain(|h| !h.is_empty() && !is_reference(&value[h.clone()]));
        hidden.extend(tokens_in(value, u.rest.clone(), n));
        if hidden.is_empty() || u.host.is_empty() {
            return plain;
        }
        if is_local(&u.host) {
            return (Use::Here, Vec::new());
        }
        if !u.http {
            let scheme = value.split([':', '+']).next().unwrap_or("").to_ascii_lowercase();
            let speaks = match scheme.as_str() {
                "postgres" | "postgresql" => Speaks::Postgres,
                "redis" | "rediss" | "valkey" | "valkeys" => Speaks::Redis,
                _ => Speaks::Other,
            };
            let strict = value[u.rest.clone()].contains("sslmode=verify");
            return (Use::Login(Server::new(u.host.clone(), u.port, speaks, strict)), hidden);
        }
        (Use::Sites { service: None, hosts: vec![u.host.clone()], body: false }, hidden)
    }

    fn sort_secret(&self, n: &str, value: &str, password: bool) -> Use {
        let site = sites::find(n, value);
        let by_start = site.filter(|s| s.issued(value));
        let signed = any(n, SIGNED);
        // `AWS_SESSION_TOKEN` has nothing to do with sessions of the app.
        let own = !signed && (any(n, OWN) || OWN_EXACT.contains(&n));
        if value.starts_with("whsec_") || (by_start.is_none() && own) {
            return Use::Stays;
        }
        let neighbour = self.neighbour(n);
        if signed || value.starts_with("AKIA") || value.starts_with("ASIA") {
            if neighbour.as_ref().is_some_and(|h| is_local(h)) {
                return Use::Here;
            }
            let usual = STORES.iter().find(|(word, _)| has_words(n, word)).map_or("*.amazonaws.com", |(_, host)| host);
            let mut hosts = vec![usual.to_string()];
            // `bucket.host` is a way to name a bucket.
            hosts.extend(neighbour.into_iter().flat_map(|h| [format!("*.{h}"), h]));
            return Use::Signs(hosts);
        }
        if password && any(n, SERVERS) {
            return match neighbour {
                Some(host) if is_local(&host) => Use::Here,
                Some(host) => Use::Login(self.server(n, host)),
                // Without a host, databases are looked for on this computer,
                // but a long random password is seldom for that one.
                None if !any(n, MAIL) && (!is_token(value) || self.opens_here(value)) => Use::Here,
                None => Use::Login(Server::new(String::new(), None, Speaks::Other, false)),
            };
        }
        if let Some(s) = by_start.or(site) {
            let mut hosts: Vec<String> = s.hosts.iter().map(|h| (*h).to_string()).collect();
            // A gateway the project uses in place of the site itself.
            let known = |h: &String| s.hosts.iter().any(|p| sites::matches(p, h));
            hosts.extend(neighbour.filter(|h| !is_local(h) && !known(h)));
            return Use::Sites { service: Some(s.name), hosts, body: s.body };
        }
        match neighbour {
            Some(host) if is_local(&host) => Use::Here,
            Some(host) => Use::Sites { service: None, hosts: vec![host], body: has_words(n, "CLIENT_SECRET") },
            // `UPDATE_SECRET`: one the program made up itself.
            None if n.ends_with("_SECRET") && !any(n, &["CLIENT_SECRET", "API_SECRET"]) => Use::Stays,
            None => Use::Unknown,
        }
    }
}

/// Sorts every value of an env file.
pub fn sort(text: &str, file: &EnvFile, rules: &Rules, dlp: &Dlp) -> Vec<Key> {
    let sorter = Sorter { text, file, dlp };
    let one = |e: &crate::envfile::Entry| {
        let value = &text[e.value.clone()];
        let (mut used, mut hidden) = sorter.sort(&e.name, value);
        match rules.get(&e.name) {
            _ if value.is_empty() => {}
            None => {}
            Some(Rule::Show) => (used, hidden) = (Use::Plain, Vec::new()),
            Some(rule) => {
                if hidden.is_empty() {
                    hidden.push(0..value.len());
                }
                used = match rule {
                    // The login a person opened, such as one of production.
                    Rule::Sites(hosts) if matches!(&used, Use::Login(s) if hosts.contains(&s.host)) => used,
                    // A key that signs is never sent, wherever it may be used.
                    Rule::Sites(hosts) if matches!(&used, Use::Signs(h) if !h.is_empty()) => Use::Signs(hosts.clone()),
                    Rule::Sites(hosts) => Use::Sites { service: None, hosts: hosts.clone(), body: true },
                    _ => Use::Stays,
                };
            }
        }
        for h in &mut hidden {
            *h = e.value.start + h.start..e.value.start + h.end;
        }
        Key { name: e.name.clone(), used, hidden, comment: e.comment }
    };
    file.entries.iter().map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envfile::{Entry, parse};

    /// Made up. In two parts, so that nobody's scanner takes it for a real one.
    const LIVE: &str = concat!("sk_", "live_aB3dE6gH9jK2mN5pQ8sT1vW4");

    fn dlp() -> Dlp {
        Dlp::new(None, &[]).unwrap()
    }

    fn all(text: &str, rules: &Rules) -> Vec<(String, Use, String)> {
        let keys = sort(text, &parse(text), rules, &dlp());
        let hidden = |k: &Key| k.hidden.iter().map(|h| &text[h.clone()]).collect::<Vec<_>>().join("|");
        keys.iter().map(|k| (k.name.clone(), k.used.clone(), hidden(k))).collect()
    }

    fn one(line: &str) -> (Use, String) {
        let (_, used, hidden) = all(line, &Rules::new()).remove(0);
        (used, hidden)
    }

    fn hosts(line: &str) -> Vec<String> {
        match one(line).0 {
            Use::Sites { hosts, .. } => hosts,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn settings_stay_as_they_are() {
        for line in [
            "PORT=3000",
            "MAX_TOKENS=4096",
            "JWT_EXPIRES_IN=7d-and-a-bit",
            "JWT_ALGORITHM=HS256-long",
            "OPENAI_MODEL=gpt-4o-mini-2024-07-18",
            "NEXT_PUBLIC_API_KEY=abcdefgh12345678abcd",
            "STRIPE_PUBLISHABLE_KEY=pk_test_aB3dE6gH9jK2mN5pQ8sT",
            "SUPABASE_ANON_KEY=abcdefgh12345678abcd",
            "SENTRY_DSN=https://0123456789abcdef0123456789abcdef@o1.ingest.sentry.io/42",
            "GOOGLE_CLIENT_ID=1234567890-abcdefghijklmnop1234.apps.googleusercontent.com",
            "APP_URL=http://localhost:3000",
            "NODE_ENV=production",
            "DATABASE_URL=file:./dev.db",
            "OPENAI_API_KEY=",
            "OPENAI_API_KEY=${MY_KEY}",
            "DATABASE_URL=postgres://u:${DB_PASSWORD}@db.example.com/x",
        ] {
            assert_eq!(one(line), (Use::Plain, String::new()), "{line}");
        }
    }

    #[test]
    fn a_real_key_is_hidden_under_a_public_name_too() {
        assert!(one(&format!("NEXT_PUBLIC_KEY={LIVE}")).0.is_hidden());
    }

    #[test]
    fn known_services_get_their_site() {
        assert_eq!(hosts("OPENAI_API_KEY=anything-at-all")[0], "api.openai.com");
        assert_eq!(hosts(&format!("PAY={LIVE}"))[0], "api.stripe.com");
        assert_eq!(hosts("TELEGRAM_BOT_TOKEN=123456789:AAabcdefghijklmnopqrstuvwxyz1234567")[0], "api.telegram.org");
        let gateway = "OPENAI_API_KEY=abcdefgh1234\nOPENAI_BASE_URL=https://llm.example.com/v1\n";
        let Use::Sites { hosts, .. } = &all(gateway, &Rules::new())[0].1 else { panic!() };
        assert_eq!(hosts.last().unwrap(), "llm.example.com");
    }

    #[test]
    fn an_unknown_key_takes_its_site_from_the_address_next_to_it() {
        let text = "ACME_TOKEN=abcdefgh1234\nACME_API_URL=https://api.acme.com/v2\nOTHER_TOKEN=abcdefgh1234\n\
                    SUPABASE_SERVICE_ROLE_KEY=abcdefgh1234\nNEXT_PUBLIC_SUPABASE_URL=https://xyz.supabase.co\n\
                    MEILI_MASTER=x\nQDRANT_API_KEY=abcdefgh1234\nQDRANT_URL=http://localhost:6333\n";
        let got = all(text, &Rules::new());
        let used = |n: &str| got.iter().find(|g| g.0 == n).unwrap().1.clone();
        let to = |h: &str| Use::Sites { service: None, hosts: vec![h.into()], body: false };
        assert_eq!(used("ACME_TOKEN"), to("api.acme.com"));
        assert_eq!(used("SUPABASE_SERVICE_ROLE_KEY"), to("xyz.supabase.co"));
        assert_eq!(used("QDRANT_API_KEY"), Use::Here);
        assert_eq!(used("OTHER_TOKEN"), Use::Unknown);
    }

    #[test]
    fn a_private_key_without_its_frame_signs_too() {
        let line = format!("SAML_PRIVATE_KEY=MII{}", "aB3dE6gH9jK2mN5pQ8sT".repeat(20));
        assert_eq!(one(&line).0, Use::Signs(Vec::new()));
    }

    #[test]
    fn each_key_of_a_list_stands_for_itself() {
        let (a, b) = ("aB3dE6gH9jK2mN5pQ8sT", "Zy9Xw8Vu7Ts6Rq5Po4Nm");
        let hidden = |line: &str| {
            let (_, used, hidden) = all(line, &Rules::new()).pop().unwrap();
            assert!(used.is_hidden(), "{line}: {used:?}");
            hidden
        };
        let both = format!("{a}|{b}");
        for line in [
            format!("DECRYPTION_KEYS={a},{b}"),
            format!("GEMINI_API_KEYS={a}, {b}"),
            format!("DECRYPTION_KEYS='{a};{b}'"),
            format!("DECRYPTION_KEYS='{a} {b}'"),
            format!("DECRYPTION_KEYS='ключ:{a},\u{3000}\u{a0}{b}\u{3000}'"),
            format!("DECRYPTION_KEYS=abc:{a},old:{b}"),
            format!(r#"DECRYPTION_KEYS='["{a}","{b}"]'"#),
            format!(r#"DECRYPTION_KEYS='{{"abc":"{a}","old":"{b}"}}'"#),
        ] {
            assert_eq!(hidden(&line), both, "{line}");
        }
        assert_eq!(hidden(&format!("ENCRYPTION_KEY={a}\nDECRYPTION_KEYS=abc:{a}")), a);
        assert_eq!(hidden(&format!(r#"JWT_KEYS='[{{"kty":"oct","alg":"RSA-OAEP-256","k":"{a}"}}]'"#)), a);
        assert_eq!(hidden(&format!(r#"LOGIN_JSON='{{"id":"{a}","password":"hunter2"}}'"#)), format!("{a}|hunter2"));
        assert_eq!(hidden(&format!("UPSTREAM='Bearer {a}'")), a);
        assert_eq!(hidden(&format!("START='node server.js --id {a}'")), a);
        // A password may hold anything, also a comma.
        assert_eq!(hidden(&format!("SMTP_PASSWORD={a},x")), format!("{a},x"));
        assert_eq!(hidden(&format!("TELEGRAM_TOKEN=123456789:{a}")), format!("123456789:{a}"));
        for line in [
            "MODELS=gpt-4o-mini-2024-07-18,claude-sonnet-5-5-20260101",
            "HOSTS=api.example.com,example.org",
            "HI='Hello wide world'",
        ] {
            assert_eq!(one(line).0, Use::Plain, "{line}");
        }
    }

    #[test]
    fn any_list_can_be_taken_apart() {
        let parts =
            ["aB3dE6gH9jK2mN5pQ8sT", "id", ":", ",", ";", " ", "\"", "[", "}", "\\", "\u{3000}", "é", "password", "="];
        let (dlp, mut n) = (dlp(), 7u64);
        for _ in 0..20_000 {
            let mut value = String::new();
            for _ in 0..12 {
                n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                value.push_str(parts[(n >> 33) as usize % parts.len()]);
            }
            let file = EnvFile {
                entries: vec![Entry { name: "KEYS".into(), value: 0..value.len(), comment: false }],
                rest: Vec::new(),
            };
            for key in sort(&value, &file, &Rules::new(), &dlp) {
                let mut end = 0;
                for r in key.hidden {
                    assert!(r.start >= end && !value[r.clone()].is_empty(), "{value}");
                    end = r.end;
                }
            }
        }
    }

    /// Found in the example files of real projects, where these were shown.
    #[test]
    fn what_is_only_near_an_address_of_this_computer_stays_hidden() {
        let near = "AUTH_API_HOST=localhost\nAUTH_SITE_URL=http://localhost:3000\n\
                    AUTH_FIGMA_REDIRECT_URI=http://localhost:9999/callback\nAUTH_URL=http://localhost:1\n\
                    ACME_DATABASE_URL=postgres://u@localhost/x\nACME_PUBLIC_HOST=localhost\nACME_BIND_HOST=0.0.0.0\n";
        for line in [
            "AUTH_FIGMA_SECRET=aB3dE6gH9jK2mN5pQ8sT",
            "AUTH_SMS_API_KEY=aB3dE6gH9jK2mN5pQ8sT",
            "ACME_TOKEN=aB3dE6gH9jK2mN5pQ8sT",
        ] {
            assert!(one(&format!("{line}\n{near}")).0.is_hidden(), "{line}");
        }
        let laravel = "AWS_SECRET_ACCESS_KEY=aB3dE6gH9jK2mN5pQ8sT\nAWS_USE_PATH_STYLE_ENDPOINT=false";
        assert!(one(laravel).0.is_hidden());
        for line in ["SMTP_PASS=hunter22", "MAIL_PASSWORD=aB3dE6gH9jK2mN5pQ8sT", "DB_PASSWORD=aB3dE6gH9jK2mN5pQ8sT"] {
            assert!(matches!(one(line).0, Use::Login(s) if s.host.is_empty()), "{line}");
        }
        for text in [
            "DB_PASSWORD=devpass",
            "MAIL_PASSWORD=aB3dE6gH9jK2mN5pQ8sT\nMAIL_HOST=127.0.0.1",
            "MEILI_MASTER_KEY=aB3dE6gH9jK2mN5pQ8sT\nMEILI_HOST=http://localhost:7700",
            "POSTGRES_PASSWORD=aB3dE6gH9jK2mN5pQ8sT\nDATABASE_URL=postgres://u:aB3dE6gH9jK2mN5pQ8sT@localhost/x",
        ] {
            assert_eq!(all(text, &Rules::new())[0].1, Use::Here, "{text}");
        }
    }

    #[test]
    fn databases_here_and_far_away() {
        for line in [
            "DATABASE_URL=postgres://app:pw1234@localhost:5432/x",
            "DATABASE_URL=postgresql://app:pw1234@db/x",
            "REDIS_URL=redis://:pw1234@127.0.0.1:6379",
            "POSTGRES_PASSWORD=12345",
            "DB=host=localhost password=abc123",
        ] {
            assert_eq!(one(line), (Use::Here, String::new()), "{line}");
        }
        let far = |h: &str, port, speaks| Use::Login(Server { host: h.into(), port, speaks, strict: false });
        let neon = "DATABASE_URL=\"postgresql://me:npg_a1B2@ep-x.eu.aws.neon.tech/db?sslmode=require\"";
        assert_eq!(one(neon), (far("ep-x.eu.aws.neon.tech", 5432, Speaks::Postgres), "npg_a1B2".into()));
        assert_eq!(one("M=mongodb+srv://u:p%40ss@c0.ab.mongodb.net/x").1, "p%40ss");
        let odd = "D=postgresql+asyncpg://u:pa/ss@h.example.com:6543/x";
        assert_eq!(one(odd), (far("h.example.com", 6543, Speaks::Postgres), "pa/ss".into()));
        let redis = "R=rediss://default:abc123@eu1.upstash.io:6380";
        assert_eq!(one(redis).0, far("eu1.upstash.io", 6380, Speaks::Redis));
        assert_eq!(one("D=Server=tcp:x.example.net,1433;Password=Abc123;").1, "Abc123");
        let libpq = "D=host=h.example.com port=5433 password=abc123 sslmode=verify-full";
        let Use::Login(server) = one(libpq).0 else { panic!() };
        assert_eq!((server.port, server.strict, server.speaks), (5433, true, Speaks::Postgres));
        for (split, port, speaks) in [
            ("DB_PASSWORD=abc123\nDB_HOST=db.example.com\nDB_PORT=6543\n", 6543, Speaks::Postgres),
            ("DB_PASSWORD=abc123\nDB_HOST=db.example.com\nDB_CONNECTION=pgsql\n", 5432, Speaks::Postgres),
            ("REDIS_PASSWORD=abc123\nREDIS_HOST=db.example.com\n", 6379, Speaks::Redis),
            ("PGPASSWORD=abc123\nPGHOST=db.example.com\n", 5432, Speaks::Postgres),
        ] {
            assert_eq!(all(split, &Rules::new())[0].1, far("db.example.com", port, speaks), "{split}");
        }
    }

    #[test]
    fn what_a_program_signs_with_stays() {
        for line in [
            "JWT_SECRET=supersecret",
            "NEXTAUTH_SECRET=0123456789abcdef0123456789abcdef",
            "STRIPE_WEBHOOK_SECRET=whsec_aB3dE6gH9jK2",
            "SLACK_SIGNING_SECRET=0123456789abcdef0123456789abcdef",
            "SECRET_KEY=django-insecure-abc",
            "APP_KEY=base64:q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=",
        ] {
            assert_eq!(one(line).0, Use::Stays, "{line}");
        }
        for line in [
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "X=AKIAIOSFODNN7EXAMPLE",
            "AWS_SESSION_TOKEN=FwoGZXIvYXdzEJr12345",
        ] {
            assert_eq!(one(line).0, Use::Signs(vec!["*.amazonaws.com".into()]), "{line}");
        }
        let r2 = "R2_SECRET_ACCESS_KEY=abcdefgh12345678\nR2_ENDPOINT=https://files.example.com\n";
        let hosts = ["*.r2.cloudflarestorage.com", "*.files.example.com", "files.example.com"].map(String::from);
        assert_eq!(all(r2, &Rules::new())[0].1, Use::Signs(hosts.into()));
        let local = "MINIO_SECRET_KEY=minioadmin\nMINIO_ENDPOINT=localhost:9000\n";
        assert_eq!(all(local, &Rules::new())[0].1, Use::Here);
    }

    #[test]
    fn addresses_with_a_token_in_them() {
        let (used, hidden) =
            one("SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXXXXXX");
        assert_eq!(hidden, "XXXXXXXXXXXXXXXXXXXXXXXX");
        assert!(matches!(used, Use::Sites { hosts, .. } if hosts == ["hooks.slack.com"]));
        assert_eq!(one("RPC=https://eth.g.alchemy.com/v2/aB3dE6gH9jK2mN5pQ8sT").1, "aB3dE6gH9jK2mN5pQ8sT");
        assert_eq!(one("HOOK=https://example.com/api/v1/things").0, Use::Plain);
    }

    #[test]
    fn a_person_has_the_last_word() {
        let rules = Rules::from([
            ("A".into(), Rule::Show),
            ("B".into(), Rule::Sites(vec!["b.example.com".into()])),
            ("C".into(), Rule::Hide),
        ]);
        let got = all(&format!("A={LIVE}\nB=x\nC=PORT\n"), &rules);
        assert_eq!((&got[0].1, got[0].2.as_str()), (&Use::Plain, ""));
        assert!(matches!(&got[1].1, Use::Sites { hosts, body: true, .. } if hosts == &["b.example.com"]));
        assert_eq!((&got[2].1, got[2].2.as_str()), (&Use::Stays, "PORT"));
    }

    #[test]
    fn local_hosts() {
        for h in ["localhost", "db", "127.0.0.1", "10.1.2.3", "172.20.0.2", "192.168.1.5", "::1", "x.local"] {
            assert!(is_local(h), "{h}");
        }
        for h in ["example.com", "8.8.8.8", "172.32.0.1", "10.evil.com", "localhost.evil.com", "2001.db"] {
            assert!(!is_local(h), "{h}");
        }
    }
}
