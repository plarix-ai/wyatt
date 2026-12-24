//! The sandbox spec of one command, kept in the state directory. The lists can
//! be longer than a command line may be.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sandbox::Spec;

/// A spec that no command picked up in this time never will be.
const STALE: Duration = Duration::from_secs(24 * 3600);

/// Paths are bytes: a file name need not be UTF-8.
#[derive(Serialize, Deserialize)]
struct Stored {
    hide: Vec<Vec<u8>>,
    protect: Vec<Vec<u8>>,
    write: Vec<Vec<u8>>,
    net: bool,
    keep_env: Vec<String>,
    keep: bool,
    env_files: Vec<Vec<u8>>,
    project: Vec<u8>,
}

fn pack(paths: &[PathBuf]) -> Vec<Vec<u8>> {
    paths.iter().map(|p| AsRef::<OsStr>::as_ref(p).as_bytes().to_vec()).collect()
}

fn unpack(paths: Vec<Vec<u8>>) -> Vec<PathBuf> {
    paths.into_iter().map(|b| PathBuf::from(OsString::from_vec(b))).collect()
}

/// Ids are 32 hex digits made here, so one can never name another file.
fn file(state: &Path, id: &str) -> io::Result<PathBuf> {
    let ok = id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !ok {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a sandbox spec id"));
    }
    Ok(state.join("spec").join(format!("{id}.json")))
}

pub fn remove_stale(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let age = entry.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.is_some_and(|a| a > STALE) {
            // Another hook may have removed it already.
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// Returns the id to take it with.
pub fn save(state: &Path, spec: &Spec, keep_env: &[String]) -> io::Result<String> {
    let dir = state.join("spec");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    remove_stale(&dir)?;
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    let id = hex::encode(bytes);
    let stored = Stored {
        hide: pack(&spec.hide),
        protect: pack(&spec.protect),
        write: pack(&spec.write),
        net: spec.net,
        keep_env: keep_env.to_vec(),
        keep: spec.keep,
        env_files: pack(&spec.env_files),
        project: spec.project.as_os_str().as_bytes().to_vec(),
    };
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(file(state, &id)?)?;
    f.write_all(&serde_json::to_vec(&stored)?)?;
    Ok(id)
}

/// A wrapped line as Claude Code runs it, stdin redirect or not.
fn line_file(state: &Path, line: &str) -> PathBuf {
    let line = line.trim();
    let line = line.strip_suffix("< /dev/null").unwrap_or(line).trim_end();
    state.join("lines").join(hex::encode(Sha256::digest(line.as_bytes())))
}

/// Remembers a line Wyatt wrote, so that its shell prefix can tell it from one
/// that only looks like it.
pub fn expect_line(state: &Path, line: &str) -> io::Result<()> {
    let dir = state.join("lines");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    remove_stale(&dir)?;
    fs::write(line_file(state, line), "")
}

/// Whether Wyatt wrote this line and it has not run yet. It counts once.
pub fn take_line(state: &Path, line: &str) -> io::Result<bool> {
    match fs::remove_file(line_file(state, line)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Takes back a spec no command has read yet. False if there is none.
pub fn remove(state: &Path, id: &str) -> io::Result<bool> {
    match fs::remove_file(file(state, id)?) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Reads a spec and removes it: each one is for one command.
pub fn take(state: &Path, id: &str) -> io::Result<(Spec, Vec<String>)> {
    let path = file(state, id)?;
    let bytes = fs::read(&path)?;
    fs::remove_file(&path)?;
    let s: Stored = serde_json::from_slice(&bytes)?;
    let (hide, protect, write) = (unpack(s.hide), unpack(s.protect), unpack(s.write));
    let env_files = unpack(s.env_files);
    let project = PathBuf::from(OsString::from_vec(s.project));
    let spec = Spec { hide, protect, write, net: s.net, keep: s.keep, env_files, project, ..Spec::default() };
    Ok((spec, s.keep_env))
}
