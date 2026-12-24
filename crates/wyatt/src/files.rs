//! Files of Wyatt's own, readable only by the user.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Writes a file that must not exist yet. Another process may be first: then
/// its file stays.
pub fn create(path: &Path, text: &[u8]) -> io::Result<()> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    let temporary = path.with_extension(hex::encode(bytes));
    write_new(&temporary, text)?;
    let linked = fs::hard_link(&temporary, path);
    fs::remove_file(&temporary)?;
    linked.or_else(|e| if e.kind() == io::ErrorKind::AlreadyExists { Ok(()) } else { Err(e) })
}

/// Writes a file in one step: nobody ever sees half of it.
pub fn write_new(path: &Path, text: &[u8]) -> io::Result<()> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    let temporary = path.with_extension(hex::encode(bytes));
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    f.write_all(text)?;
    fs::rename(&temporary, path)
}
