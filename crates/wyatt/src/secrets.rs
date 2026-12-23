//! Which files are secrets: by name, by place, and by looking for them.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    pub path: PathBuf,
    /// A short name for people, such as "SSH key" or "env file".
    pub kind: &'static str,
}

/// What kind of secret this path is, judged by its name and place alone.
/// `path` is absolute and has no `.` or `..` in it. The file may not exist.
pub fn classify(_path: &Path, _home: &Path) -> Option<&'static str> {
    None
}

/// Every secret that exists now: the known places in `home`, plus env files
/// and keys found by walking `project`.
pub fn find(_home: &Path, _project: &Path) -> std::io::Result<Vec<Secret>> {
    Ok(Vec::new())
}
