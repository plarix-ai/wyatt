//! What outlives one hook process: session labels and the file ledger.
//!
//! Hooks run at the same time, so every change holds one file lock, reads,
//! changes and replaces the file atomically. Labels are only ever added here,
//! except by `wyatt trust`.

use std::collections::BTreeMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wyatt_core::labels::Vault;

use crate::clock;

pub const UNTRUSTED: &str = "untrusted";
pub const SECRET: &str = "secret";
/// A file whose values the model may not see. Never a label of a session.
pub const PRIVATE: &str = "private";
/// A private file that a command on a private table wrote: its output is hidden
/// like the table's.
pub const PRIVATE_TABLE: &str = "private_table";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Label {
    pub reason: String,
    /// Milliseconds since 1970.
    pub time: u64,
}

pub type Labels = BTreeMap<String, Label>;

/// Adds a label, keeping the reason it was first given.
pub fn add(labels: &mut Labels, name: &str, reason: &str) {
    labels.entry(name.into()).or_insert_with(|| Label { reason: reason.into(), time: clock::now_ms() });
}

/// Enough of a file's metadata to see that it changed: modified, changed, size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp(pub i64, pub i64, pub u64);

impl Stamp {
    pub fn of(m: &Metadata) -> Stamp {
        let nanos = |s: i64, n: i64| s.saturating_mul(1_000_000_000).saturating_add(n);
        Stamp(nanos(m.mtime(), m.mtime_nsec()), nanos(m.ctime(), m.ctime_nsec()), m.len())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Session {
    #[serde(default)]
    pub project: Option<PathBuf>,
    /// The settings files that held Wyatt's hooks when the session began.
    #[serde(default)]
    pub hooked: Vec<PathBuf>,
    #[serde(default)]
    pub labels: Labels,
    /// The memory files as last seen, kept while the session is untrusted.
    #[serde(default)]
    pub memory: Option<BTreeMap<String, Stamp>>,
    /// The commands that were given the network: spec id to command line.
    #[serde(default)]
    pub runs: BTreeMap<String, String>,
    /// The project's settings files that were missing at its first command.
    #[serde(default)]
    pub absent: Option<Vec<PathBuf>>,
}

impl Session {
    pub fn has(&self, label: &str) -> bool {
        self.labels.contains_key(label)
    }
}

/// Labels of files, keyed by canonical path.
pub type Ledger = BTreeMap<String, Labels>;

pub struct State {
    dir: PathBuf,
}

/// Session ids come from outside, so only plain names become file names.
pub fn valid_id(id: &str) -> io::Result<&str> {
    let ok = !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
    if ok { Ok(id) } else { Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad session id {id:?}"))) }
}

fn read<T: DeserializeOwned + Default>(path: &Path) -> io::Result<T> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{} is damaged: {e}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

/// Readers see the old file or the new one, never half of one.
fn replace<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(&serde_json::to_vec(value)?)?;
    f.sync_data()?;
    fs::rename(&tmp, path)
}

impl State {
    pub fn open(dir: &Path) -> io::Result<State> {
        for d in [dir.to_path_buf(), dir.join("sessions"), dir.join("tmp"), dir.join("vault")] {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(d)?;
        }
        Ok(State { dir: dir.to_path_buf() })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn session_file(&self, id: &str) -> io::Result<PathBuf> {
        Ok(self.dir.join("sessions").join(format!("{}.json", valid_id(id)?)))
    }

    /// Released when the returned file is closed.
    fn lock(&self) -> io::Result<File> {
        let f = OpenOptions::new().create(true).append(true).mode(0o600).open(self.dir.join("state.lock"))?;
        // SAFETY: flock on a valid fd that `f` owns.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(f)
    }

    fn update<T: Serialize + DeserializeOwned + Default>(
        &self,
        path: &Path,
        change: impl FnOnce(&mut T),
    ) -> io::Result<T> {
        let _lock = self.lock()?;
        let mut value: T = read(path)?;
        change(&mut value);
        replace(path, &value)?;
        Ok(value)
    }

    pub fn session(&self, id: &str) -> io::Result<Session> {
        read(&self.session_file(id)?)
    }

    pub fn update_session(&self, id: &str, change: impl FnOnce(&mut Session)) -> io::Result<Session> {
        self.update(&self.session_file(id)?, change)
    }

    pub fn sessions(&self) -> io::Result<Vec<(String, Session)>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(self.dir.join("sessions"))? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "json") {
                let id = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                out.push((id, read(&path)?));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    pub fn ledger(&self) -> io::Result<Ledger> {
        read(&self.dir.join("files.json"))
    }

    fn vault_file(&self, project: &Path) -> PathBuf {
        let name = hex::encode(Sha256::digest(project.as_os_str().as_bytes()));
        self.dir.join("vault").join(format!("{}.json", &name[..32]))
    }

    /// The labels of a project's private values. The directory is one no
    /// sandboxed command can read.
    pub fn vault(&self, project: &Path) -> io::Result<Vault> {
        read(&self.vault_file(project))
    }

    pub fn update_vault(&self, project: &Path, change: impl FnOnce(&mut Vault)) -> io::Result<Vault> {
        self.update(&self.vault_file(project), change)
    }

    pub fn update_ledger(&self, change: impl FnOnce(&mut Ledger)) -> io::Result<Ledger> {
        self.update(&self.dir.join("files.json"), change)
    }
}
