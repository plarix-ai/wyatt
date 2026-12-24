//! The kernel side of Wyatt: confine this process, then exec the command.
//!
//! Kernel features do the work, and none of them needs root:
//!
//! - A mount namespace puts an unreadable blank over every hidden path, so
//!   the bytes are gone no matter which program asks for them. Landlock alone
//!   cannot do this: it only grants, so it cannot carve `.env` out of a
//!   project directory the command must read.
//! - The same namespace makes every mount read-only except the writable
//!   directories, and pins the directories above a hidden or protected path so
//!   they cannot be renamed out from under it.
//! - A PID namespace with its own /proc hides every outside process.
//! - Landlock limits writes to the listed directories, blocks connections to
//!   Unix sockets made outside the sandbox (ABI 9), and forbids every later
//!   mount or unmount, so the blanks cannot be taken off again.
//! - A network namespace with only a loopback device cuts the network: TCP,
//!   UDP, DNS and raw sockets at once.
//!
//! Any step that fails is an error, and the command does not run.

mod pidns;
mod scratch;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::{Spec, ctx, resolve};

/// Sockets that run commands or hand out credentials on behalf of the user.
/// Landlock blocks all outside sockets from ABI 9; these are hidden as well,
/// for older kernels.
const SOCKETS: &[&str] = &[
    "/run/dbus",
    "/run/docker.sock",
    "/run/containerd",
    "/run/podman",
    "/run/snapd.sock",
    "/run/WSL",
    "/tmp/.X11-unix",
];

/// Devices a normal command writes to. Terminals are left out: a command that
/// can write to the user's terminal can send it escape sequences.
const DEVICES: &[&str] = &["/dev/null", "/dev/zero", "/dev/full", "/dev/shm", "/dev/ptmx", "/dev/pts"];

const FS_WRITE_FILE: u64 = 1 << 1;
const FS_CREATE_AND_REMOVE: u64 = 0x1ff << 4; // remove_dir .. make_sym
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_RESOLVE_UNIX: u64 = 1 << 16;
const SCOPE_ABSTRACT_UNIX_AND_SIGNAL: u64 = 0b11;

#[repr(C)]
struct RulesetAttr {
    fs: u64,
    net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathRule {
    allowed: u64,
    fd: RawFd,
}

fn cvt(r: libc::c_long) -> io::Result<libc::c_long> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::other("path contains a NUL byte"))
}

fn mount(source: &Path, target: &Path, fstype: &str, flags: libc::c_ulong, data: &str) -> io::Result<()> {
    let (s, t) = (cstr(source)?, cstr(target)?);
    let (f, d) = (CString::new(fstype)?, CString::new(data)?);
    // SAFETY: all pointers are NUL-terminated strings that outlive the call.
    let r = unsafe { libc::mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), flags, d.as_ptr().cast()) };
    cvt(r.into()).map(drop).map_err(ctx(format_args!("mounting over {}", target.display())))
}

#[repr(C)]
struct MountAttr {
    set: u64,
    clear: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Turns the read-only flag of the mount at `p` on or off, in one call for its
/// submounts too when `recursive`.
fn set_read_only(p: &Path, on: bool, recursive: bool) -> io::Result<()> {
    const RDONLY: u64 = 1;
    let attr = MountAttr {
        set: if on { RDONLY } else { 0 },
        clear: if on { 0 } else { RDONLY },
        propagation: 0,
        userns_fd: 0,
    };
    let flags = if recursive { libc::AT_RECURSIVE } else { 0 };
    let c = cstr(p)?;
    // SAFETY: a NUL-terminated path and an initialised attribute of the given size.
    let r = unsafe {
        let size = std::mem::size_of::<MountAttr>();
        libc::syscall(libc::SYS_mount_setattr, libc::AT_FDCWD, c.as_ptr(), flags, &raw const attr, size)
    };
    cvt(r).map(drop).map_err(ctx(format_args!("read-only flag of {}", p.display())))
}

fn bind(p: &Path) -> io::Result<()> {
    mount(p, p, "", libc::MS_BIND | libc::MS_REC, "")
}

/// Makes every mount read-only except the writable paths.
fn read_only_except(write: &[PathBuf]) -> io::Result<()> {
    for p in write {
        bind(p)?;
    }
    set_read_only(Path::new("/"), true, true)?;
    for p in write {
        // A submount the user mounted read-only is locked that way and makes
        // the recursive call fail; so does a path that was read-only already.
        match set_read_only(p, false, true).or_else(|_| set_read_only(p, false, false)) {
            Err(e) if e.kind() != io::ErrorKind::PermissionDenied => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// Bind mounts a symlink onto itself, so it cannot be removed or replaced.
fn pin_link(p: &Path) -> io::Result<()> {
    const OPEN_TREE_CLONE: libc::c_uint = 1;
    const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 4;
    let c = cstr(p)?;
    let flags = OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint | libc::AT_SYMLINK_NOFOLLOW as libc::c_uint;
    // SAFETY: NUL-terminated paths; the returned descriptor is ours.
    unsafe {
        let fd = cvt(libc::syscall(libc::SYS_open_tree, libc::AT_FDCWD, c.as_ptr(), flags))?;
        let tree = OwnedFd::from_raw_fd(fd as RawFd);
        let (empty, to) = (c"".as_ptr(), c.as_ptr());
        let from = tree.as_raw_fd();
        cvt(libc::syscall(libc::SYS_move_mount, from, empty, libc::AT_FDCWD, to, MOVE_MOUNT_F_EMPTY_PATH))
    }
    .map(drop)
    .map_err(ctx(format_args!("pinning the link {}", p.display())))
}

/// What must become a mount point so that no hidden or protected path can be
/// renamed away: the directories above it that the command could rename, and
/// the symlinks on the way to it that it could replace.
fn pins(paths: &[&PathBuf], write: &[PathBuf]) -> io::Result<(BTreeSet<PathBuf>, BTreeSet<PathBuf>)> {
    let inside = |p: &Path| write.iter().any(|w| p != w && p.starts_with(w));
    let (mut dirs, mut links) = (BTreeSet::new(), BTreeSet::new());
    for p in paths {
        for part in p.ancestors() {
            if !fs::symlink_metadata(part).is_ok_and(|m| m.is_symlink()) {
                continue;
            }
            let (Some(parent), Some(name)) = (part.parent(), part.file_name()) else { continue };
            let link = fs::canonicalize(parent).map_err(ctx(parent.display()))?.join(name);
            if inside(&link) {
                dirs.extend(link.ancestors().skip(1).filter(|a| inside(a)).map(Path::to_path_buf));
                links.insert(link);
            }
        }
        for real in resolve(std::slice::from_ref(*p))? {
            dirs.extend(real.ancestors().skip(1).filter(|a| inside(a)).map(Path::to_path_buf));
        }
    }
    Ok((dirs, links))
}

/// A hard link is a second name no mount over the first one covers. Every name
/// of a hidden file must be in the list, or nothing runs.
fn refuse_hard_links(paths: &[PathBuf]) -> io::Result<()> {
    let mut seen: HashMap<(u64, u64), (u64, u64, PathBuf)> = HashMap::new();
    let mut note = |p: PathBuf, m: fs::Metadata| {
        if m.is_file() && m.nlink() > 1 {
            seen.entry((m.dev(), m.ino())).or_insert((m.nlink(), 0, p)).1 += 1;
        }
    };
    for p in paths {
        let m = fs::metadata(p).map_err(ctx(p.display()))?;
        if !m.is_dir() {
            note(p.clone(), m);
            continue;
        }
        // One level: the key files of ~/.ssh, ~/.aws and the like.
        for e in fs::read_dir(p).into_iter().flatten().flatten() {
            if let Ok(m) = e.metadata() {
                note(e.path(), m);
            }
        }
    }
    match seen.into_values().find(|(links, names, _)| links > names) {
        Some((_, _, p)) => Err(io::Error::other(format!(
            "{} has another hard link that cannot be hidden; delete the extra name (find / -samefile)",
            p.display()
        ))),
        None => Ok(()),
    }
}

/// A handle that names a file without opening it.
fn path_handle(p: &Path) -> io::Result<fs::File> {
    OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(p).map_err(ctx(p.display()))
}

/// The wrapper's file for the working directory is outside the sandbox, so
/// with throw-away writes it must not take any.
fn silence_descriptor_nine() -> io::Result<()> {
    // SAFETY: plain descriptor calls on a number nothing here holds.
    if unsafe { libc::fcntl(9, libc::F_GETFD) } < 0 {
        return Ok(());
    }
    let null = OpenOptions::new().write(true).open("/dev/null")?;
    cvt(unsafe { libc::dup2(null.as_raw_fd(), 9) }.into()).map(drop)
}

/// Where SSH agents listen. Landlock covers them from ABI 9 on.
fn agent_sockets() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from).into_iter().collect();
    let tmp = fs::read_dir("/tmp").into_iter().flatten().flatten();
    out.extend(tmp.filter(|e| e.file_name().as_bytes().starts_with(b"ssh-")).map(|e| e.path()));
    out
}

/// Keys the user's session holds are readable by every process in it.
fn new_session_keyring() -> io::Result<()> {
    const JOIN_SESSION_KEYRING: libc::c_int = 1;
    // SAFETY: a null name asks for a new anonymous keyring.
    let r = unsafe { libc::syscall(libc::SYS_keyctl, JOIN_SESSION_KEYRING, 0usize) };
    match cvt(r) {
        // No keyrings at all, or a container that blocks the call: nothing to read.
        Err(e) if !matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => Err(ctx("session keyring")(e)),
        _ => Ok(()),
    }
}

/// Only the standard streams and descriptor 9, where the hook's wrapper takes
/// the working directory, reach the command.
fn close_other_descriptors() -> io::Result<()> {
    const CLOEXEC: libc::c_uint = 4;
    for (first, last) in [(3u32, 8u32), (10, u32::MAX)] {
        // SAFETY: integer arguments only.
        cvt(unsafe { libc::syscall(libc::SYS_close_range, first, last, CLOEXEC) }).map_err(ctx("close_range"))?;
    }
    Ok(())
}

fn new_namespaces(net: bool) -> io::Result<()> {
    // SAFETY: getuid, getgid and unshare take no pointers. The process has one thread.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWPID;
    if !net {
        flags |= libc::CLONE_NEWNET;
    }
    cvt(unsafe { libc::unshare(flags) }.into()).map_err(ctx("creating a user namespace"))?;
    fs::write("/proc/self/setgroups", "deny").map_err(ctx("setgroups"))?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")).map_err(ctx("uid_map"))?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")).map_err(ctx("gid_map"))?;
    super::forbid_nested_userns()?;
    mount(Path::new("none"), Path::new("/"), "", libc::MS_REC | libc::MS_PRIVATE, "").map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "{e} (if this is Ubuntu, AppArmor blocks user namespaces: kernel.apparmor_restrict_unprivileged_userns)"
            ),
        )
    })
}

fn loopback_up() -> io::Result<()> {
    // SAFETY: ifreq is plain old data; the fd is owned and closed on drop.
    unsafe {
        let fd = cvt(libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0).into())?;
        let fd = OwnedFd::from_raw_fd(fd as RawFd);
        let mut req: libc::ifreq = std::mem::zeroed();
        req.ifr_name[0] = b'l' as libc::c_char;
        req.ifr_name[1] = b'o' as libc::c_char;
        req.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
        cvt(libc::ioctl(fd.as_raw_fd(), libc::SIOCSIFFLAGS as _, &req).into()).map(drop)
    }
}

/// An empty file nobody may open, used to cover hidden files.
fn blank(state: &Path) -> io::Result<PathBuf> {
    let p = state.join("blank");
    match OpenOptions::new().write(true).create_new(true).mode(0o000).open(&p) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let m = fs::symlink_metadata(&p)?;
            if !m.is_file() || m.len() != 0 {
                return Err(io::Error::other(format!("{} is not an empty file", p.display())));
            }
            fs::set_permissions(&p, fs::Permissions::from_mode(0o000))?;
        }
        Err(e) => return Err(ctx(p.display())(e)),
    }
    Ok(p)
}

fn landlock_abi() -> i64 {
    // SAFETY: the version query takes no pointers.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<RulesetAttr>(), 0usize, 1u32) }
}

fn landlock(write: &[PathBuf]) -> io::Result<()> {
    let abi = landlock_abi();
    if abi < 1 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "this kernel has no Landlock (needs Linux 5.13)"));
    }
    let mut writes = FS_WRITE_FILE | FS_CREATE_AND_REMOVE;
    if abi >= 2 {
        writes |= FS_REFER;
    }
    if abi >= 3 {
        writes |= FS_TRUNCATE;
    }
    let attr = RulesetAttr {
        fs: if abi >= 9 { writes | FS_RESOLVE_UNIX } else { writes },
        net: 0,
        scoped: if abi >= 6 { SCOPE_ABSTRACT_UNIX_AND_SIGNAL } else { 0 },
    };
    // Older kernels reject fields they do not know.
    let size: usize = match abi {
        1..=3 => 8,
        4 | 5 => 16,
        _ => std::mem::size_of::<RulesetAttr>(),
    };
    // SAFETY: attr is initialised and at least `size` bytes long.
    let fd = cvt(unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &raw const attr, size, 0u32) })?;
    // SAFETY: the kernel returned a new fd that we now own.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let devices = DEVICES.iter().map(Path::new).filter(|p| p.exists());
    for p in write.iter().map(PathBuf::as_path).chain(devices) {
        let f = path_handle(p).map_err(ctx("writable path"))?;
        let allowed = if f.metadata()?.is_dir() { writes } else { writes & (FS_WRITE_FILE | FS_TRUNCATE) };
        let rule = PathRule { allowed, fd: f.as_raw_fd() };
        // SAFETY: valid ruleset fd, rule type 1 (path beneath) and an initialised rule.
        cvt(unsafe { libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), 1u32, &raw const rule, 0u32) })
            .map_err(ctx(format_args!("Landlock rule for {}", p.display())))?;
    }
    // SAFETY: plain syscalls with integer arguments.
    unsafe {
        cvt(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into()).map_err(ctx("no_new_privs"))?;
        cvt(libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32)).map_err(ctx("Landlock"))?;
    }
    Ok(())
}

/// Confines the calling process for good. `state` is Wyatt's own directory; it
/// is always hidden, so a command cannot read the audit key or edit the log.
///
/// Returns in a child process: the caller of `wyatt exec` waits outside.
pub fn enter(spec: &mut Spec, state: &Path) -> io::Result<()> {
    let cwd = std::env::current_dir().map_err(ctx("current directory"))?;
    let blank = blank(state)?;
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };

    let mut hide = spec.hide.clone();
    hide.push(state.to_path_buf());
    hide.extend(spec.scratch.clone());
    hide.extend(SOCKETS.iter().map(PathBuf::from));
    hide.extend(agent_sockets());
    hide.extend([format!("/run/user/{uid}"), format!("/tmp/tmux-{uid}")].map(PathBuf::from));
    let given: Vec<&PathBuf> = hide.iter().chain(&spec.protect).chain(&spec.env_files).collect();
    let temps = match &spec.scratch {
        Some(dir) => scratch::check(dir).and_then(|()| resolve(&scratch::temp_dirs()))?,
        None => Vec::new(),
    };
    // A temp directory given as writable is not one here, and must not stand
    // for the project inside it.
    let is_temp = |p: &PathBuf| fs::canonicalize(p).is_ok_and(|p| temps.contains(&p));
    let writable: Vec<PathBuf> = spec.write.iter().filter(|p| !is_temp(p)).cloned().collect();
    let (hidden, protect, write) = (resolve(&hide)?, resolve(&spec.protect)?, resolve(&writable)?);
    if let Some(p) = hidden.iter().find(|p| cwd.starts_with(p)) {
        let msg = format!("the current directory is inside the hidden path {}", p.display());
        return Err(io::Error::other(msg));
    }
    let (pinned, links) = pins(&given, &write)?;
    refuse_hard_links(&[&hidden[..], &resolve(&spec.env_files)?].concat())?;

    new_namespaces(spec.net)?;
    if !spec.net {
        loopback_up().map_err(ctx("loopback"))?;
    }
    // Held open, from inside the namespace: its directory may be under a temp
    // directory that is about to be made private.
    let blank = path_handle(&blank)?;
    let blank_at = PathBuf::from(format!("/proc/self/fd/{}", blank.as_raw_fd()));
    // The same for the copies of env files. Only their directories are held:
    // there can be more copies than a process may open files.
    let mut covers = Vec::new();
    let mut homes: BTreeMap<&Path, fs::File> = BTreeMap::new();
    for (real, shown) in &spec.cover {
        let (Some(home), Some(name)) = (shown.parent(), shown.file_name()) else {
            return Err(io::Error::other(format!("{} is no file", shown.display())));
        };
        if !homes.contains_key(home) {
            homes.insert(home, path_handle(home)?);
        }
        match fs::canonicalize(real) {
            // A link: what lies at its end is covered.
            Ok(real) => covers.push((real, format!("/proc/self/fd/{}", homes[home].as_raw_fd()), name)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(ctx(real.display())(e)),
        }
    }
    let (changes, read_only) = match &spec.scratch {
        Some(dir) => {
            let (handle, read_only) = scratch::mount_over(dir, &write, &temps, &cwd, spec.keep)?;
            (Some(handle), read_only)
        }
        None => {
            read_only_except(&write)?;
            (None, Vec::new())
        }
    };
    // A private temp directory takes what was in the shared one out of reach.
    let there = |p: &&PathBuf| fs::symlink_metadata(p).is_ok();
    for p in pinned.iter().filter(there) {
        bind(p)?;
    }
    for p in links.iter().filter(there) {
        pin_link(p)?;
    }
    for p in protect.iter().filter(there) {
        bind(p)?;
        set_read_only(p, true, true)?;
    }
    for (real, home, name) in &covers {
        mount(&Path::new(home).join(name), real, "", libc::MS_BIND, "")?;
        set_read_only(real, true, false)?;
    }
    // Files first: the blank lives in the state directory, which is hidden too.
    let (dirs, files): (Vec<_>, Vec<_>) = hidden.iter().filter(there).partition(|p| p.is_dir());
    for p in files {
        mount(&blank_at, p, "", libc::MS_BIND, "")?;
        set_read_only(p, true, false)?;
    }
    for p in dirs {
        let flags = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        mount(Path::new("wyatt"), p, "tmpfs", flags, "mode=000,size=4k")?;
    }
    // Shared memory of its own, unless the work itself lives there.
    let shm = Path::new("/dev/shm");
    if spec.scratch.is_none() && shm.is_dir() && !write.iter().chain([&cwd]).any(|p| p.starts_with(shm)) {
        mount(Path::new("wyatt"), shm, "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, "mode=1777")?;
    }
    // A private set of terminals: the user's own ones disappear from /dev/pts.
    let pts = Path::new("/dev/pts");
    if pts.join("ptmx").exists() {
        mount(Path::new("devpts"), pts, "devpts", libc::MS_NOSUID | libc::MS_NOEXEC, "newinstance,ptmxmode=0666")?;
        mount(&pts.join("ptmx"), Path::new("/dev/ptmx"), "", libc::MS_BIND, "")?;
    }
    new_session_keyring()?;
    pidns::enter(changes, spec.keep, spec.life.take())?;
    // Step back in through the new mounts, not through the old directory handle.
    std::env::set_current_dir(&cwd).map_err(ctx(cwd.display()))?;
    close_other_descriptors()?;
    if spec.scratch.is_some() && !spec.keep {
        silence_descriptor_nine()?;
    }
    let mut writable = [&spec.write[..], &temps].concat();
    writable.retain(|p| !fs::canonicalize(p).is_ok_and(|p| read_only.contains(&p)));
    landlock(&writable)
}
