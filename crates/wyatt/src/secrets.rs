//! Which files are secrets: by name, by place, and by looking for them.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    pub path: PathBuf,
    /// A short name for people, such as "SSH key" or "env file".
    pub kind: &'static str,
}

const SSH: &str = "SSH key";
const CLOUD: &str = "cloud credentials";
const TOKEN: &str = "token file";
const ENV: &str = "env file";
const KEY: &str = "private key";
const PASSWORDS: &str = "password store";
const BROWSER: &str = "browser profile";
const WALLET: &str = "crypto wallet";
const HISTORY: &str = "history";
const AGENT: &str = "agent credentials";

/// Files and directories under `home` that are secret whatever they hold.
const PLACES: &[(&str, &str)] = &[
    (".ssh", SSH),
    (".aws", CLOUD),
    (".config/gcloud", CLOUD),
    (".azure", CLOUD),
    (".kube", CLOUD),
    (".config/doctl", CLOUD),
    (".fly/config.yml", CLOUD),
    (".vercel/auth.json", CLOUD),
    (".config/vercel", CLOUD),
    (".local/share/com.vercel.cli", CLOUD),
    (".netlify/config.json", CLOUD),
    (".config/netlify", CLOUD),
    (".wrangler/config", CLOUD),
    (".config/.wrangler", CLOUD),
    (".cloudflared", CLOUD),
    (".cloudflare", CLOUD),
    (".terraform.d/credentials.tfrc.json", CLOUD),
    (".terraformrc", CLOUD),
    (".okta", CLOUD),
    (".oci", CLOUD),
    (".databrickscfg", CLOUD),
    (".s3cfg", CLOUD),
    (".boto", CLOUD),
    (".config/rclone/rclone.conf", CLOUD),
    (".vault-token", TOKEN),
    (".config/gh/hosts.yml", TOKEN),
    (".config/hub", TOKEN),
    (".config/glab-cli", TOKEN),
    (".config/git/credentials", TOKEN),
    (".cargo/credentials", TOKEN),
    (".cargo/credentials.toml", TOKEN),
    (".gem/credentials", TOKEN),
    (".local/share/gem/credentials", TOKEN),
    (".pgpass", TOKEN),
    (".my.cnf", TOKEN),
    (".gnupg", PASSWORDS),
    (".password-store", PASSWORDS),
    (".local/share/keyrings", PASSWORDS),
    (".local/share/kwalletd", PASSWORDS),
    (".config/op", PASSWORDS),
    (".config/1Password", PASSWORDS),
    (".config/Bitwarden", PASSWORDS),
    (".config/Bitwarden CLI", PASSWORDS),
    (".config/google-chrome", BROWSER),
    (".config/google-chrome-beta", BROWSER),
    (".config/chromium", BROWSER),
    (".config/BraveSoftware", BROWSER),
    (".config/microsoft-edge", BROWSER),
    (".config/vivaldi", BROWSER),
    (".config/opera", BROWSER),
    (".config/zen", BROWSER),
    (".mozilla", BROWSER),
    (".zen", BROWSER),
    (".librewolf", BROWSER),
    (".thunderbird", BROWSER),
    ("snap/firefox", BROWSER),
    (".var/app/org.mozilla.firefox", BROWSER),
    (".var/app/com.google.Chrome", BROWSER),
    (".var/app/org.chromium.Chromium", BROWSER),
    (".var/app/com.brave.Browser", BROWSER),
    (".bitcoin", WALLET),
    (".electrum", WALLET),
    (".monero", WALLET),
    (".ethereum/keystore", WALLET),
    (".foundry/keystores", WALLET),
    (".config/solana", WALLET),
    (".sui", WALLET),
    (".aptos", WALLET),
    (".config/Exodus", WALLET),
    (".bash_history", HISTORY),
    (".zsh_history", HISTORY),
    (".zsh_sessions", HISTORY),
    (".local/share/fish/fish_history", HISTORY),
    (".local/share/atuin", HISTORY),
    (".python_history", HISTORY),
    (".node_repl_history", HISTORY),
    (".irb_history", HISTORY),
    (".psql_history", HISTORY),
    (".mysql_history", HISTORY),
    (".sqlite_history", HISTORY),
    (".rediscli_history", HISTORY),
    (".dbshell", HISTORY),
    (".mongosh", HISTORY),
    (".claude.json", AGENT),
    (".codex/auth.json", AGENT),
    (".codex/sessions", AGENT),
    (".codex/history.jsonl", AGENT),
    (".gemini/oauth_creds.json", AGENT),
    (".gemini/tmp", AGENT),
    (".config/anthropic", AGENT),
    (".config/github-copilot", AGENT),
    (".local/share/opencode/auth.json", AGENT),
];

/// Inside a Claude config directory (`~/.claude*`, `$CLAUDE_CONFIG_DIR`).
const CLAUDE: &[&str] =
    &[".credentials.json", ".claude.json", "projects", "history.jsonl", "paste-cache", "file-history", "backups"];

/// Variables that move a credential somewhere else: name, file inside it, kind.
const MOVED: &[(&str, &str, &str)] = &[
    ("GH_CONFIG_DIR", "hosts.yml", TOKEN),
    ("CODEX_HOME", "auth.json", AGENT),
    ("CODEX_HOME", "sessions", AGENT),
    ("CODEX_HOME", "history.jsonl", AGENT),
    ("CARGO_HOME", "credentials", TOKEN),
    ("CARGO_HOME", "credentials.toml", TOKEN),
    ("DOCKER_CONFIG", "config.json", TOKEN),
    ("NPM_CONFIG_USERCONFIG", "", TOKEN),
    ("AWS_SHARED_CREDENTIALS_FILE", "", CLOUD),
    ("AWS_CONFIG_FILE", "", CLOUD),
    ("GOOGLE_APPLICATION_CREDENTIALS", "", CLOUD),
    ("CLOUDSDK_CONFIG", "", CLOUD),
    ("KUBECONFIG", "", CLOUD),
    ("GNUPGHOME", "", PASSWORDS),
];

/// Directories the walk does not enter: dependencies, build output, caches.
const SKIP: &[&str] = &[".git", "node_modules", "target", ".venv", "venv", "__pycache__", ".cache"];

/// Entries the walk looks at before it gives up. Big monorepos stay under it.
const WALK_LIMIT: usize = 500_000;

/// What kind of secret this path is, judged by its name and place alone.
/// `path` is absolute and has no `.` or `..` in it. The file may not exist.
///
/// A few names (`.npmrc`, `*.pem`, `.docker/config.json`) are secret only if
/// they hold one, so those files are opened.
pub fn classify(path: &Path, home: &Path) -> Option<&'static str> {
    if let Ok(rel) = path.strip_prefix(home) {
        if let Some((_, kind)) = PLACES.iter().find(|(p, _)| rel.starts_with(p)) {
            return Some(kind);
        }
        let mut parts = rel.components();
        let first = parts.next().and_then(|c| c.as_os_str().to_str()).unwrap_or("");
        if first.starts_with(".claude.json") {
            return Some(AGENT);
        }
        if first.starts_with(".claude") && in_claude_dir(parts.as_path()) {
            return Some(AGENT);
        }
    }
    if let Some(dir) = env_path("CLAUDE_CONFIG_DIR", home)
        && path.strip_prefix(&dir).is_ok_and(in_claude_dir)
    {
        return Some(AGENT);
    }
    for (p, kind) in moved(home) {
        // Content-checked names fall through to `by_name` below.
        if path.starts_with(&p) && (kind != TOKEN || has_token(path)) {
            return Some(kind);
        }
    }
    by_name(path)
}

fn in_claude_dir(rest: &Path) -> bool {
    let mut parts = rest.components().map(|c| c.as_os_str().to_str().unwrap_or(""));
    let Some(first) = parts.next() else { return false };
    // Claude reads and writes its own memory with Read and Edit.
    if first == "projects" && parts.nth(1) == Some("memory") {
        return false;
    }
    CLAUDE.contains(&first) || first.starts_with(".claude.json")
}

fn env_path(name: &str, home: &Path) -> Option<PathBuf> {
    let p = PathBuf::from(env::var_os(name)?);
    // A variable that names home or a parent of it would hide everything.
    (p.is_absolute() && !home.starts_with(&p)).then_some(p)
}

/// Places named by environment variables, including a moved `~/.config`.
fn moved(home: &Path) -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    for (var, file, kind) in MOVED {
        let Some(value) = env::var_os(var) else { continue };
        // KUBECONFIG may be a list.
        for p in env::split_paths(&value).filter(|p| p.is_absolute() && !home.starts_with(p)) {
            out.push((if file.is_empty() { p } else { p.join(file) }, *kind));
        }
    }
    if let Some(config) = env_path("XDG_CONFIG_HOME", home).filter(|c| *c != home.join(".config")) {
        out.extend(PLACES.iter().filter_map(|(p, k)| Some((config.join(p.strip_prefix(".config/")?), *k))));
    }
    out
}

pub fn is_env_name(name: &str) -> bool {
    let env = name == ".env" || name == ".envrc" || name == ".dev.vars";
    let env = env || name.starts_with(".env.") || name.ends_with(".env");
    env && ![".example", ".sample", ".template", ".dist"].iter().any(|s| name.ends_with(s))
}

/// Rules that hold wherever the file is.
fn by_name(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    let parent = || path.parent().and_then(Path::file_name).and_then(|n| n.to_str()).unwrap_or("");
    if is_env_name(name) {
        // `.env` is also a common name for a Python virtual environment.
        return (!path.join("pyvenv.cfg").exists()).then_some(ENV);
    }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    match (name, ext) {
        ("id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" | "id_ecdsa_sk" | "id_ed25519_sk", _) => Some(SSH),
        (_, "p12" | "pfx" | "jks" | "keystore" | "ppk") => Some(KEY),
        (_, "kdbx") => Some(PASSWORDS),
        (_, "pem") => holds(path, |b| contains(b, b"PRIVATE KEY")).then_some(KEY),
        (_, "key") => holds(path, is_private_key_file).then_some(KEY),
        ("wallet.dat", _) => Some(WALLET),
        (".netrc" | "_netrc" | ".git-credentials", _) => Some(TOKEN),
        (".npmrc" | ".yarnrc.yml" | ".pypirc", _) => has_token(path).then_some(TOKEN),
        ("config.json", _) if parent() == ".docker" => has_token(path).then_some(TOKEN),
        (_, "json") if ["service-account", "service_account", "serviceaccount"].iter().any(|s| name.contains(s)) => {
            holds(path, |b| contains(b, b"PRIVATE KEY")).then_some(CLOUD)
        }
        _ if parent() == ".env" && !path.with_file_name("pyvenv.cfg").exists() => Some(ENV),
        _ => None,
    }
}

/// Looks at the first 64 KB of a regular file. A file that exists but cannot be
/// read counts as a secret; a missing one does not.
fn holds(path: &Path, test: impl FnOnce(&[u8]) -> bool) -> bool {
    match fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return false,
        Err(e) => return !matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory),
    }
    let mut head = Vec::new();
    match fs::File::open(path).and_then(|f| f.take(64 * 1024).read_to_end(&mut head)) {
        Ok(_) => test(&head),
        Err(_) => true,
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// `.key` files are often raw keys with no header. Public PEM blocks and zip
/// archives (Keynote) are the common ones that are not secrets.
fn is_private_key_file(b: &[u8]) -> bool {
    contains(b, b"PRIVATE KEY") || !(contains(b, b"-----BEGIN ") || b.starts_with(b"PK\x03\x04"))
}

/// Whether a package manager or Docker config holds a credential itself, not a
/// reference to a variable or a credential helper.
fn has_token(path: &Path) -> bool {
    holds(path, |bytes| {
        if path.extension().is_some_and(|e| e == "json") {
            return docker_has_token(bytes);
        }
        String::from_utf8_lossy(bytes).lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])).any(|l| {
            // `=` first: an npm key such as `//host/:_authToken` contains colons.
            let Some((key, value)) = l.split_once('=').or_else(|| l.split_once(':')) else { return false };
            let key = key.to_ascii_lowercase();
            let value = value.trim().trim_matches(['"', '\'']);
            ["_auth", "_password", "password", "npmauthtoken", "npmauthident"].iter().any(|k| key.contains(k))
                && !value.is_empty()
                && !value.starts_with("${")
        })
    })
}

fn docker_has_token(bytes: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) else { return true };
    let set = |o: &serde_json::Value, k: &str| o[k].as_str().is_some_and(|s| !s.is_empty());
    let auths = v["auths"].as_object().into_iter().flat_map(|a| a.values());
    auths.into_iter().any(|a| ["auth", "identitytoken", "password"].iter().any(|k| set(a, k)))
        || v["HttpHeaders"]["Authorization"].is_string()
}

type Found = BTreeMap<PathBuf, &'static str>;

/// Records the real file behind `path`, if there is one.
fn add(found: &mut Found, path: &Path, kind: &'static str) -> io::Result<()> {
    let real = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(()),
        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    };
    // A link to /dev/null or a socket holds nothing and must not be covered.
    let m = fs::metadata(&real)?;
    if m.is_file() || m.is_dir() {
        found.entry(real).or_insert(kind);
    }
    Ok(())
}

/// The secrets directly inside one directory.
fn shallow(found: &mut Found, dir: &Path, home: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let path = entry?.path();
        if let Some(kind) = classify(&path, home) {
            add(found, &path, kind)?;
        }
    }
    Ok(())
}

fn walk(found: &mut Found, project: &Path, limit: usize) -> io::Result<()> {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let mut dirs = vec![project.to_path_buf()];
    let mut seen = 0;
    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound && dir != project => continue,
            // Someone else's directory is closed to the agent too. Our own
            // could be opened again with chmod, so that one is an error.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && owner(&dir).is_some_and(|o| o != uid) => continue,
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", dir.display()))),
        };
        for entry in entries {
            let entry = entry?;
            seen += 1;
            if seen > limit {
                return Err(io::Error::other(format!(
                    "{} has more than {limit} files, too many to check for secrets",
                    project.display()
                )));
            }
            let path = entry.path();
            let is_dir = entry.file_type()?.is_dir();
            if is_dir && entry.file_name().to_str().is_some_and(|n| SKIP.contains(&n)) {
                continue;
            }
            match by_name(&path) {
                Some(kind) => add(found, &path, kind)?,
                None if is_dir => dirs.push(path),
                None => {}
            }
        }
    }
    Ok(())
}

fn owner(path: &Path) -> Option<u32> {
    fs::symlink_metadata(path).ok().map(|m| std::os::unix::fs::MetadataExt::uid(&m))
}

/// Every secret that exists now: the known places in `home`, plus env files
/// and keys found by walking `project`. Paths are real paths, links resolved.
pub fn find(home: &Path, project: &Path) -> io::Result<Vec<Secret>> {
    find_within(home, project, WALK_LIMIT)
}

fn find_within(home: &Path, project: &Path, limit: usize) -> io::Result<Vec<Secret>> {
    let mut found = Found::new();
    for (place, kind) in PLACES {
        add(&mut found, &home.join(place), kind)?;
    }
    for (place, kind) in moved(home) {
        if kind != TOKEN || has_token(&place) || place.ends_with("hosts.yml") {
            add(&mut found, &place, kind)?;
        }
    }
    let mut claude: Vec<PathBuf> = env_path("CLAUDE_CONFIG_DIR", home).into_iter().collect();
    for entry in fs::read_dir(home)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(|n| n.starts_with(".claude") && !n.starts_with(".claude.json")) {
            claude.push(entry.path());
        }
    }
    for dir in &claude {
        for item in CLAUDE {
            add(&mut found, &dir.join(item), AGENT)?;
        }
    }
    // Loose files in home: .npmrc, .netrc, .env, .claude.json.backup and so on.
    shallow(&mut found, home, home)?;
    add_if_token(&mut found, &home.join(".docker/config.json"))?;
    let project = fs::canonicalize(project)?;
    // A command in a subdirectory can still read the env file above it.
    for parent in project.ancestors().skip(1).take_while(|p| p.starts_with(home) && *p != home) {
        shallow(&mut found, parent, home)?;
    }
    walk(&mut found, &project, limit)?;
    Ok(found.into_iter().map(|(path, kind)| Secret { path, kind }).collect())
}

fn add_if_token(found: &mut Found, path: &Path) -> io::Result<()> {
    if has_token(path) { add(found, path, TOKEN) } else { Ok(()) }
}
