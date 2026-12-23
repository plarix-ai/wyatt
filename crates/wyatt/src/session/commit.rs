//! What a private command wrote lies in the upper layers of its overlays. This
//! reads it there and moves it into place.
//!
//! Commands with the network may run meanwhile and change the project, so
//! nothing is ever reached through a symlink: each step goes through a handle
//! on a directory that was opened without following one.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

enum What {
    Remove,
    Dir,
    /// The permissions of a directory, set once what is in it is there.
    Mode(u32),
    File(u32),
    Link(PathBuf),
}

struct Change {
    root: PathBuf,
    target: PathBuf,
    upper: PathBuf,
    /// The name a file or link has beside the target before it gets its own.
    temporary: PathBuf,
    what: What,
}

/// A file the command wrote, still in the upper layer.
pub struct Written<'a> {
    pub upper: &'a Path,
    pub target: &'a Path,
    pub temporary: PathBuf,
    pub mode: u32,
}

pub struct Changes(Vec<Change>);

impl Changes {
    /// Reads the layers in `scratch`. Each must belong to one of the `roots`.
    /// Nothing at or below a `kept` path is taken over.
    pub fn read(scratch: &Path, roots: &[PathBuf], kept: &[PathBuf]) -> io::Result<Changes> {
        let id = scratch.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let mut walk = Walk { kept, id, out: Vec::new() };
        for entry in fs::read_dir(scratch)? {
            let layer = entry?.path();
            let root = match fs::read(layer.join("dir")) {
                Ok(name) => PathBuf::from(OsString::from_vec(name)),
                // The sandbox failed before this layer was ready: nothing ran.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if !roots.contains(&root) {
                return Err(io::Error::other(format!("{} is not a place to write", root.display())));
            }
            walk.directory(&root, &layer.join("upper"), &root, false)?;
        }
        Ok(Changes(walk.out))
    }

    pub fn files(&self) -> impl Iterator<Item = Written<'_>> {
        self.0.iter().filter_map(|c| match c.what {
            What::File(mode) => {
                Some(Written { upper: &c.upper, target: &c.target, temporary: c.temporary.clone(), mode })
            }
            _ => None,
        })
    }

    /// Makes the project look as the command left it. What the command wrote
    /// wins over what changed there meanwhile.
    pub fn commit(&self) -> io::Result<()> {
        for change in self.0.iter().filter(|c| !matches!(c.what, What::Mode(_))) {
            change.apply()?;
        }
        // Inner ones first: a parent may close the way to them.
        for change in self.0.iter().rev().filter(|c| matches!(c.what, What::Mode(_))) {
            change.apply()?;
        }
        Ok(())
    }
}

struct Walk<'a> {
    kept: &'a [PathBuf],
    id: String,
    out: Vec<Change>,
}

/// Overlayfs marks a directory that replaces the one below instead of adding
/// to it.
#[cfg(target_os = "linux")]
fn is_opaque(dir: &Path) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    let mut value = [0u8; 1];
    // SAFETY: NUL-terminated strings and a buffer of the given length.
    let n = unsafe {
        libc::lgetxattr(path.as_ptr(), c"user.overlay.opaque".as_ptr(), value.as_mut_ptr().cast(), value.len())
    };
    Ok(n == 1 && value[0] == b'y')
}

/// Only Linux has overlays, and `wyatt exec` refuses the layers elsewhere.
#[cfg(not(target_os = "linux"))]
fn is_opaque(_: &Path) -> io::Result<bool> {
    Ok(false)
}

/// Lets the owner into what the command closed. Returns the mode it had.
fn open_up(path: &Path, meta: &Metadata, need: u32) -> io::Result<u32> {
    let mode = meta.mode() & 0o7777;
    if mode & need != need {
        fs::set_permissions(path, fs::Permissions::from_mode(mode | need))?;
    }
    Ok(mode)
}

fn same_text(a: &Path, b: &Path) -> io::Result<bool> {
    let open = |p: &Path| OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(p);
    let (mut a, mut b) = (open(a)?, open(b)?);
    let (mut x, mut y) = (Vec::new(), Vec::new());
    a.read_to_end(&mut x)?;
    b.read_to_end(&mut y)?;
    Ok(x == y)
}

impl Walk<'_> {
    /// `fresh` says that nothing of the directory as it was will be left.
    fn directory(&mut self, root: &Path, upper: &Path, target: &Path, fresh: bool) -> io::Result<()> {
        for entry in fs::read_dir(upper)? {
            let name = entry?.file_name();
            self.entry(root, &upper.join(&name), &target.join(&name), fresh)?;
        }
        Ok(())
    }

    fn push(&mut self, root: &Path, upper: &Path, target: &Path, what: What) {
        let temporary = target.with_file_name(format!(".wyatt-new-{}-{}", self.id, self.out.len()));
        let (root, target, upper) = (root.into(), target.into(), upper.into());
        self.out.push(Change { root, target, upper, temporary, what });
    }

    /// Whether removing `target` would take a kept path with it.
    fn holds_kept(&self, target: &Path) -> bool {
        self.kept.iter().any(|k| k.starts_with(target) && fs::symlink_metadata(k).is_ok())
    }

    fn entry(&mut self, root: &Path, upper: &Path, target: &Path, fresh: bool) -> io::Result<()> {
        if self.kept.iter().any(|k| target.starts_with(k)) {
            return Ok(());
        }
        let meta = fs::symlink_metadata(upper)?;
        let there = fs::symlink_metadata(target).ok().filter(|_| !fresh);
        let kind = meta.file_type();
        if kind.is_char_device() && meta.rdev() == 0 {
            // A whiteout: the command removed it.
            if there.is_some() && !self.holds_kept(target) {
                self.push(root, upper, target, What::Remove);
            }
        } else if kind.is_dir() {
            let mode = open_up(upper, &meta, 0o700)?;
            let old = there.filter(|t| t.is_dir());
            let replaced = old.is_none() || (is_opaque(upper)? && !self.holds_kept(target));
            if replaced {
                self.push(root, upper, target, What::Dir);
            }
            self.directory(root, upper, target, fresh || replaced)?;
            if replaced || old.is_some_and(|o| o.mode() & 0o7777 != mode) {
                self.push(root, upper, target, What::Mode(mode));
            }
        } else if kind.is_symlink() {
            let to = fs::read_link(upper)?;
            if fs::read_link(target).ok().as_ref() != Some(&to) || fresh {
                self.push(root, upper, target, What::Link(to));
            }
        } else if kind.is_file() {
            let mode = open_up(upper, &meta, 0o400)?;
            // Opening a file to write copies it here, changed or not.
            let same = match there {
                Some(t) if t.is_file() && t.len() == meta.len() && t.mode() & 0o7777 == mode => {
                    same_text(upper, target)?
                }
                _ => false,
            };
            if !same {
                self.push(root, upper, target, What::File(mode));
            }
        }
        Ok(())
    }
}

/// A directory below `root`, opened step by step without following a link.
fn open_below(root: &Path, dir: &Path) -> io::Result<File> {
    let open = |p: &Path| {
        OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(p)
    };
    let mut at = open(root)?;
    for step in dir.strip_prefix(root).map_err(io::Error::other)? {
        at = open(&inside(&at, step))?;
    }
    Ok(at)
}

/// The path of `name` in an opened directory, wherever that directory is now.
fn inside(dir: &File, name: &OsStr) -> PathBuf {
    Path::new("/proc/self/fd").join(dir.as_raw_fd().to_string()).join(name)
}

/// Removes a file, link or whole directory. A link is never followed.
fn remove(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl Change {
    fn apply(&self) -> io::Result<()> {
        let failed = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", self.target.display()));
        self.try_apply().map_err(failed)
    }

    fn try_apply(&self) -> io::Result<()> {
        let parent = self.target.parent().unwrap_or(&self.root);
        let dir = open_below(&self.root, parent)?;
        let name = self.target.file_name().unwrap_or_default();
        let path = inside(&dir, name);
        let temporary = inside(&dir, self.temporary.file_name().unwrap_or_default());
        match &self.what {
            What::Remove => remove(&path),
            What::Dir => {
                remove(&path)?;
                fs::create_dir(&path)
            }
            What::Mode(mode) => {
                let own = open_below(&self.root, &self.target)?;
                // Every later call must be able to look for secrets in it.
                own.set_permissions(fs::Permissions::from_mode(*mode | 0o500))
            }
            What::File(mode) => {
                let mut from = File::open(&self.upper)?;
                let mut to = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
                io::copy(&mut from, &mut to)?;
                to.set_modified(from.metadata()?.modified()?)?;
                to.set_permissions(fs::Permissions::from_mode(*mode))?;
                put(&temporary, &path)
            }
            What::Link(to) => {
                symlink(to, &temporary)?;
                put(&temporary, &path)
            }
        }
    }
}

/// Gives the new file or link its name.
fn put(temporary: &Path, path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        fs::remove_dir_all(path)?;
    }
    let renamed = fs::rename(temporary, path);
    if renamed.is_err() {
        let _ = fs::remove_file(temporary);
    }
    renamed
}
