//! Which files count as secrets, on real files in a throwaway home.

#[path = "../src/secrets.rs"]
mod secrets;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let d = std::env::temp_dir().join(format!("wyatt-secrets-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("proj")).unwrap();
        Home(fs::canonicalize(d).unwrap())
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn write(&self, p: &str, text: &str) {
        let p = self.path(p);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn kind(&self, p: &str) -> Option<&'static str> {
        secrets::classify(&self.path(p), &self.0)
    }

    /// Paths found, relative to home. Entries from the real machine's
    /// environment variables are left out.
    fn found(&self) -> Vec<String> {
        let all = secrets::find(&self.0, &self.path("proj")).unwrap();
        all.iter().filter_map(|s| s.path.strip_prefix(&self.0).ok()).map(|p| p.to_string_lossy().into_owned()).collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const PRIVATE: &str = "-----BEGIN RSA PRIVATE KEY-----\nfake\n";
const CERT: &str = "-----BEGIN CERTIFICATE-----\nfake\n";

/// Everything Claude Code's own sandbox preset hides, so we are never weaker.
/// <https://code.claude.com/docs/en/sandbox-reference>
#[test]
fn covers_the_claude_code_sandbox_preset() {
    let h = Home::new("preset");
    for p in [
        ".ssh/id_x",
        ".aws/credentials",
        ".config/gcloud/credentials.db",
        ".azure/msal_token_cache.json",
        ".okta/token",
        ".vault-token",
        ".terraform.d/credentials.tfrc.json",
        ".terraformrc",
        ".gnupg/private-keys-v1.d/a",
        ".claude/.credentials.json",
    ] {
        assert!(h.kind(p).is_some(), "{p}");
    }
}

#[test]
fn names_and_places() {
    let h = Home::new("names");
    let secret = [
        ".ssh",
        ".ssh/known_hosts",
        ".kube/config",
        ".fly/config.yml",
        ".config/gh/hosts.yml",
        ".cargo/credentials.toml",
        ".netrc",
        ".git-credentials",
        ".bash_history",
        ".psql_history",
        ".mozilla/firefox/x/logins.json",
        ".config/chromium/Default/Cookies",
        ".config/solana/id.json",
        ".local/share/keyrings/login.keyring",
        ".claude.json",
        ".claude.json.backup",
        ".claude-2/.credentials.json",
        ".claude-2/.claude.json",
        ".claude/projects",
        ".claude/projects/p/abc.jsonl",
        ".codex/auth.json",
        "proj/.env",
        "proj/.env.local",
        "proj/prod.env",
        "proj/.envrc",
        "proj/.env/production",
        "proj/id_ed25519",
        "proj/store.p12",
        "proj/vault.kdbx",
        "proj/wallet.dat",
        "elsewhere/.netrc",
    ];
    for p in secret {
        assert!(h.kind(p).is_some(), "not a secret: {p}");
    }
    let plain = [
        "",
        "proj/.env.example",
        "proj/.env.sample",
        "proj/.env.local.template",
        "proj/.env.dist",
        "proj/src/env.rs",
        "proj/id_ed25519.pub",
        "proj/.claude/settings.json",
        ".claude/settings.json",
        ".claude/CLAUDE.md",
        ".claude/projects/p/memory/MEMORY.md",
        ".fly/bin/fly",
        ".config/gh/config.yml",
        ".npmrc",
        ".docker/config.json",
    ];
    for p in plain {
        assert_eq!(h.kind(p), None, "{p}");
    }
}

#[test]
fn some_files_are_secret_only_if_they_hold_one() {
    let h = Home::new("content");
    let cases = [
        (".npmrc", "registry=https://r.example\n//r.example/:_authToken=${NPM_TOKEN}\n", false),
        (".npmrc", "//r.example/:_authToken=npm_fake\n", true),
        (".pypirc", "[pypi]\nusername = __token__\n", false),
        (".pypirc", "[pypi]\npassword = pypi-fake\n", true),
        (".yarnrc.yml", "npmAuthToken: \"fake\"\n", true),
        (".docker/config.json", r#"{"credsStore":"desktop","auths":{"ghcr.io":{}}}"#, false),
        (".docker/config.json", r#"{"auths":{"ghcr.io":{"auth":"ZmFrZQ=="}}}"#, true),
        (".docker/config.json", "not json", true),
        ("proj/ca.pem", CERT, false),
        ("proj/both.pem", &format!("{CERT}{PRIVATE}"), true),
        ("proj/tls.key", PRIVATE, true),
        ("proj/master.key", "0123456789abcdef0123456789abcdef", true),
        ("proj/pub.key", "-----BEGIN PUBLIC KEY-----\n", false),
        ("proj/slides.key", "PK\x03\x04zip", false),
        ("proj/my-service-account.json", r#"{"private_key":"-----BEGIN PRIVATE KEY-----"}"#, true),
    ];
    for (p, text, secret) in cases {
        h.write(p, text);
        assert_eq!(h.kind(p).is_some(), secret, "{p}: {text}");
    }
    h.write("proj/locked.pem", CERT);
    fs::set_permissions(h.path("proj/locked.pem"), fs::Permissions::from_mode(0o000)).unwrap();
    assert!(h.kind("proj/locked.pem").is_some(), "unreadable must count as secret");
}

#[test]
fn find_lists_what_exists() {
    let h = Home::new("find");
    for p in [
        ".ssh/id_rsa",
        ".aws/credentials",
        ".claude-2/.credentials.json",
        ".claude-2/projects/p/s.jsonl",
        ".claude-2/settings.json",
        "proj/.env",
        "proj/a/b/.env.local",
        "proj/.env.example",
        "proj/node_modules/x/.env",
        "proj/target/.env",
        "proj/.git/.env",
        "proj/.venv/.env",
        "shared/real-env",
    ] {
        h.write(p, "fake");
    }
    h.write(".npmrc", "registry=x\n");
    h.write("proj/api/.env/pyvenv.cfg", "home = /usr");
    symlink(h.path("shared/real-env"), h.path("proj/linked.env")).unwrap();
    symlink("/dev/null", h.path("proj/null.env")).unwrap();
    symlink(h.path("gone"), h.path("proj/dangling.env")).unwrap();
    symlink(h.path(".aws"), h.path("proj/dir-link")).unwrap();
    assert_eq!(
        h.found(),
        [
            ".aws",
            ".claude-2/.credentials.json",
            ".claude-2/projects",
            ".ssh",
            "proj/.env",
            "proj/a/b/.env.local",
            "shared/real-env",
        ]
    );
}

#[test]
fn find_looks_above_the_project_up_to_home() {
    let h = Home::new("above");
    h.write("code/.env", "fake");
    h.write(".env", "fake");
    h.write("code/repo/pkg/main.rs", "");
    let all = secrets::find(&h.0, &h.path("code/repo/pkg")).unwrap();
    let mine: Vec<&Path> = all.iter().filter_map(|s| s.path.strip_prefix(&h.0).ok()).collect();
    assert_eq!(mine, [Path::new(".env"), Path::new("code/.env")]);
}

#[test]
fn a_symlinked_secret_directory_is_reported_by_its_real_path() {
    let h = Home::new("dotfiles");
    h.write("dotfiles/ssh/id_rsa", "fake");
    symlink(h.path("dotfiles/ssh"), h.path(".ssh")).unwrap();
    assert_eq!(h.found(), ["dotfiles/ssh"]);
}

#[test]
fn a_tree_that_cannot_be_checked_is_an_error() {
    let h = Home::new("closed");
    fs::create_dir_all(h.path("proj/locked")).unwrap();
    fs::set_permissions(h.path("proj/locked"), fs::Permissions::from_mode(0o000)).unwrap();
    let r = secrets::find(&h.0, &h.path("proj"));
    fs::set_permissions(h.path("proj/locked"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err(), "{r:?}");
    assert!(secrets::find(&h.0, &h.path("no-such-project")).is_err());
}

#[test]
fn find_is_fast_on_a_normal_repo() {
    let h = Home::new("speed");
    for d in 0..100 {
        for f in 0..10 {
            h.write(&format!("proj/src{d}/file{f}.ts"), "x");
        }
    }
    let t = (0..5).map(|_| {
        let t = Instant::now();
        h.found();
        t.elapsed()
    });
    let best = t.min().unwrap();
    eprintln!("find, 1100 entries: {best:?}");
    // Debug build; the release figure is far lower.
    assert!(best.as_millis() < 50, "{best:?}");
}
