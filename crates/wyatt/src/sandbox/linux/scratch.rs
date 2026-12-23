//! Writes into a layer of their own: thrown away when the command ends, or
//! left there for the caller to look at first.
//!
//! Each writable directory becomes an overlay whose changes land in the
//! scratch directory, and the temp directories become empty ones. Without an
//! overlay a directory stays read-only. It is never written through.

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{mount, path_handle, read_only_except};
use crate::sandbox::ctx;

/// The directory must be empty: what is in it could pass for changes.
pub fn check(dir: &Path) -> io::Result<()> {
    if fs::read_dir(dir).map_err(ctx(dir.display()))?.next().is_some() {
        return Err(io::Error::other(format!("the scratch directory {} is not empty", dir.display())));
    }
    Ok(())
}

pub fn temp_dirs() -> [PathBuf; 3] {
    ["/tmp".into(), std::env::temp_dir(), "/dev/shm".into()]
}

/// A path the kernel accepts in mount options whatever the real name holds.
fn by_handle(f: &fs::File) -> String {
    format!("/proc/self/fd/{}", f.as_raw_fd())
}

fn overlay(dir: &Path, changes: &Path) -> io::Result<()> {
    let (upper, work) = (changes.join("upper"), changes.join("work"));
    fs::create_dir_all(&upper)?;
    fs::create_dir_all(&work)?;
    // The overlay's own root takes its permissions from the upper one.
    fs::set_permissions(&upper, fs::metadata(dir)?.permissions())?;
    let (lower, upper, work) = (path_handle(dir)?, path_handle(&upper)?, path_handle(&work)?);
    let (l, u, w) = (by_handle(&lower), by_handle(&upper), by_handle(&work));
    let options = format!("lowerdir={l},upperdir={u},workdir={w},userxattr");
    mount(Path::new("overlay"), dir, "overlay", libc::MS_NOSUID | libc::MS_NODEV, &options)
}

/// An empty temp directory, with the paths the command needs from the shared
/// one put back.
fn private(temp: &Path, needed: &[&PathBuf]) -> io::Result<()> {
    let mut kept = Vec::new();
    for p in needed.iter().filter(|p| p.starts_with(temp) && **p != temp) {
        kept.push((*p, path_handle(p)?, p.is_dir()));
    }
    mount(Path::new("wyatt"), temp, "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, "mode=1777")?;
    kept.sort_by_key(|(p, ..)| p.to_path_buf());
    for (p, handle, is_dir) in &kept {
        if *is_dir {
            fs::create_dir_all(p)?;
        } else {
            fs::write(p, "")?;
        }
        mount(Path::new(&by_handle(handle)), p, "", libc::MS_BIND | libc::MS_REC, "")?;
    }
    Ok(())
}

/// Everything read-only, then the overlays and private directories on top.
/// Comes before the blanks: an overlay does not show what is mounted below the
/// directory it lies over. Returns a handle on the scratch directory, which the
/// blanks then cover, and the directories that stayed read-only. Those must get
/// no write rule: a pipe in them can be written to despite the mount.
pub fn mount_over(
    scratch: &Path,
    write: &[PathBuf],
    temps: &[PathBuf],
    cwd: &PathBuf,
    keep: bool,
) -> io::Result<(fs::File, Vec<PathBuf>)> {
    let mut read_only = Vec::new();
    let scratch = fs::canonicalize(scratch)?;
    read_only_except(std::slice::from_ref(&scratch))?;
    let handle = path_handle(&scratch)?;
    for (n, dir) in write.iter().enumerate() {
        if !dir.is_dir() {
            continue;
        }
        let changes = scratch.join(n.to_string());
        if let Err(e) = overlay(dir, &changes) {
            if keep {
                return Err(ctx(format_args!("no overlay for {}, so the command cannot run there", dir.display()))(e));
            }
            eprintln!("wyatt: {} is read-only for this command, no overlay here: {e}", dir.display());
            read_only.push(dir.clone());
        } else if keep {
            fs::write(changes.join("dir"), dir.as_os_str().as_bytes())?;
        }
    }
    let needed: Vec<&PathBuf> = write.iter().filter(|p| p.exists()).chain([cwd]).collect();
    temps.iter().try_for_each(|t| private(t, &needed))?;
    Ok((handle, read_only))
}

/// Empties the scratch directory once nothing runs any more. The overlay and
/// the command can both leave directories the caller could not remove, and
/// what was written may hold secrets. What cannot be removed is the caller's.
pub fn clear(scratch: &fs::File) {
    // SAFETY: a descriptor we own. It reaches the directory under the blank.
    if unsafe { libc::fchdir(scratch.as_raw_fd()) } == 0 {
        remove_contents(Path::new("."));
    }
}

fn remove_contents(dir: &Path) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        // `file_type` does not follow links, so nothing outside is touched.
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
            remove_contents(&path);
            let _ = fs::remove_dir(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}
