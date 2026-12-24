//! Git prints a file it tracks in `git diff`, `git log -p` and the like, from
//! its own copy. Marking the hidden and private files `-diff` makes git say
//! "Binary files differ" instead. The marks go in an attributes file that git
//! reads through `core.attributesFile`, kept where the command cannot change it.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::paths;

const KEY: &str = "core.attributesFile";
const NAME: &str = "wyatt-attributes";

/// The attributes file for the git repository the current directory is in, if
/// something in `hide` is in it. Adds it to `protect` and returns the entries
/// to add to the command's `GIT_CONFIG_COUNT` variables.
pub fn prepare(hide: &[PathBuf], protect: &mut Vec<PathBuf>) -> io::Result<Vec<(OsString, OsString)>> {
    // `put` needs /proc to write through a handle.
    if !cfg!(target_os = "linux") {
        return Ok(Vec::new());
    }
    let here = std::env::current_dir()?;
    // A link is not a repository: the command may have made it. Nor is an empty
    // directory, which Codex puts where there is none.
    let is_repo =
        |a: &&Path| fs::symlink_metadata(a.join(".git")).is_ok_and(|m| m.is_dir()) && a.join(".git/HEAD").exists();
    let Some(top) = here.ancestors().find(is_repo) else { return Ok(Vec::new()) };
    let top = fs::canonicalize(top)?;
    let mut lines = String::new();
    for path in hide {
        let Ok(rel) = path.strip_prefix(&top) else { continue };
        let Ok(meta) = fs::symlink_metadata(path) else { continue };
        if rel.as_os_str().is_empty() || rel.starts_with(".git") {
            continue;
        }
        let rule = pattern(rel.as_os_str().as_bytes(), meta.is_dir());
        let _ = writeln!(lines, "{rule} -diff");
    }
    if lines.is_empty() {
        return Ok(Vec::new());
    }
    let (entries, own) = existing();
    let mut text = own.map(|f| fs::read_to_string(f).unwrap_or_default()).unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&lines);
    let mut dir = top.join(".git");
    match put(&dir, &text) {
        // Codex keeps `.git` read-only.
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => {
            let id = hex::encode(&Sha256::digest(top.as_os_str().as_bytes())[..16]);
            dir = std::env::temp_dir().join(format!("wyatt-git-{id}"));
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
            put(&dir, &text)?;
        }
        done => done?,
    }
    let file = dir.join(NAME);
    protect.push(file.clone());
    let n = entries.len();
    Ok(vec![
        ("GIT_CONFIG_COUNT".into(), (n + 1).to_string().into()),
        (format!("GIT_CONFIG_KEY_{n}").into(), KEY.into()),
        (format!("GIT_CONFIG_VALUE_{n}").into(), file.into()),
    ])
}

/// Writes the attributes file in `git_dir`. A command can write there, so the
/// directory is opened without following a link and everything goes through that
/// handle, and the file is made new and moved into place: a link planted under
/// its name or the name of the new file is replaced or refused, never written through.
fn put(git_dir: &Path, text: &str) -> io::Result<()> {
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(git_dir)?;
    let at = |name: &str| PathBuf::from(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()));
    let old = at(NAME);
    let same =
        fs::symlink_metadata(&old).is_ok_and(|m| m.is_file()) && fs::read_to_string(&old).is_ok_and(|t| t == text);
    if same {
        return Ok(());
    }
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let new = at(&format!("{NAME}.{}", hex::encode(random)));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&new)
        .and_then(|mut f| f.write_all(text.as_bytes()));
    written.and_then(|()| fs::rename(&new, &old)).inspect_err(|_| {
        let _ = fs::remove_file(&new);
    })
}

/// The `GIT_CONFIG_COUNT` entries the command was started with, and the file
/// that `core.attributesFile` names for it now.
fn existing() -> (Vec<(String, String)>, Option<PathBuf>) {
    let var = |name: String| std::env::var(name).ok();
    let count = var("GIT_CONFIG_COUNT".into()).and_then(|n| n.parse::<usize>().ok()).unwrap_or(0);
    let entries: Vec<(String, String)> = (0..count)
        .filter_map(|i| Some((var(format!("GIT_CONFIG_KEY_{i}"))?, var(format!("GIT_CONFIG_VALUE_{i}"))?)))
        .collect();
    let home = paths::home();
    let named =
        entries.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case(KEY)).map(|(_, v)| match v.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None => PathBuf::from(v),
        });
    if named.is_some() || entries.len() != count {
        return (entries, named);
    }
    let configured = Command::new("git").args(["config", "--path", "--get", KEY]).output().ok();
    let configured = configured.filter(|o| o.status.success()).map(|o| {
        let line = String::from_utf8_lossy(&o.stdout).trim().to_string();
        PathBuf::from(line)
    });
    let default = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map_or_else(|| home.join(".config"), PathBuf::from)
        .join("git/attributes");
    (entries, configured.or(Some(default)).filter(|f| f.is_file()))
}

/// A path as a pattern of a git attributes file: at the top of the repository,
/// without glob characters, and quoted if it holds anything else than plain
/// characters. A directory takes everything below it.
fn pattern(path: &[u8], dir: bool) -> String {
    let mut plain = true;
    let mut out = String::from("/");
    for &b in path {
        match b {
            b'*' | b'?' | b'[' | b']' | b'\\' => {
                plain = false;
                out.push_str(&format!("\\\\{}", b as char));
            }
            b'"' => {
                plain = false;
                out.push_str("\\\"");
            }
            b if b.is_ascii_alphanumeric() || b"._-/+@,=:%~".contains(&b) => out.push(b as char),
            b => {
                plain = false;
                let _ = write!(out, "\\{b:03o}");
            }
        }
    }
    if dir {
        out.push_str("/**");
    }
    if plain { out } else { format!("\"{out}\"") }
}

#[cfg(test)]
mod tests {
    use super::pattern;

    #[test]
    fn names_are_written_the_way_git_reads_them() {
        assert_eq!(pattern(b"a/b.csv", false), "/a/b.csv");
        assert_eq!(pattern(b"d", true), "/d/**");
        assert_eq!(pattern(b"my list*.csv", false), r#""/my\040list\\*.csv""#);
        assert_eq!(pattern("\u{fc}.csv".as_bytes(), false), r#""/\303\274.csv""#);
        assert_eq!(pattern(b"q\"x", false), r#""/q\"x""#);
    }
}
