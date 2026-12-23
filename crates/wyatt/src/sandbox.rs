//! The kernel side of Wyatt: confine this process, then exec the command.
//!
//! Three kernel features do the work, and none of them needs root:
//!
//! - A mount namespace puts an unreadable blank over every hidden path, so
//!   the bytes are gone no matter which program asks for them. Landlock alone
//!   cannot do this: it only grants, so it cannot carve `.env` out of a
//!   project directory the command must read.
//! - Landlock limits writes to the listed directories, blocks connections to
//!   Unix sockets made outside the sandbox (ABI 9), and forbids every later
//!   mount or unmount, so the blanks cannot be taken off again.
//! - A network namespace with only a loopback device cuts the network: TCP,
//!   UDP, DNS and raw sockets at once.
//!
//! Any step that fails is an error, and the command does not run.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
pub struct Spec {
    /// Files and directories the command must not read. Missing ones are skipped.
    pub hide: Vec<PathBuf>,
    /// Paths inside a writable directory that must stay as they are.
    pub protect: Vec<PathBuf>,
    /// The only places the command may write.
    pub write: Vec<PathBuf>,
    /// Leave the network on.
    pub net: bool,
}

/// Sockets that run commands or hand out credentials on behalf of the user.
/// Landlock blocks all outside sockets from ABI 9; these are hidden as well,
/// for older kernels.
const SOCKETS: &[&str] =
    &["/run/dbus", "/run/docker.sock", "/run/containerd", "/run/podman", "/run/snapd.sock", "/tmp/.X11-unix"];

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

fn ctx(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{what}: {e}"))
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

/// Remounts the bind mount at `p` read-only. The kernel refuses to clear flags
/// the original mount had, so they are read back and kept.
fn remount_read_only(p: &Path) -> io::Result<()> {
    let c = cstr(p)?;
    // SAFETY: statvfs is plain old data, and `c` outlives the call.
    let now = unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        cvt(libc::statvfs(c.as_ptr(), &mut s).into())?;
        s.f_flag
    };
    let mut flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
    for (st, ms) in [
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_NOATIME, libc::MS_NOATIME),
        (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
        (libc::ST_RELATIME, libc::MS_RELATIME),
    ] {
        if now & st != 0 {
            flags |= ms;
        }
    }
    mount(Path::new("none"), p, "", flags, "")
}

/// Resolves symlinks and drops paths that do not exist or sit below another
/// path in the list. Any other failure is an error: a secret we cannot look at
/// is a secret we cannot promise to hide.
fn resolve(paths: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        match fs::canonicalize(p) {
            Ok(r) => out.push(r),
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {}
            Err(e) => return Err(ctx(p.display())(e)),
        }
    }
    out.sort();
    out.dedup_by(|b, a| b.starts_with(&*a));
    Ok(out)
}

fn new_namespaces(net: bool) -> io::Result<()> {
    // SAFETY: getuid, getgid and unshare take no pointers. The process has one thread.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWIPC;
    if !net {
        flags |= libc::CLONE_NEWNET;
    }
    cvt(unsafe { libc::unshare(flags) }.into()).map_err(ctx("creating a user namespace"))?;
    fs::write("/proc/self/setgroups", "deny").map_err(ctx("setgroups"))?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")).map_err(ctx("uid_map"))?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")).map_err(ctx("gid_map"))?;
    mount(Path::new("none"), Path::new("/"), "", libc::MS_REC | libc::MS_SLAVE, "").map_err(|e| {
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
        cvt(libc::ioctl(fd.as_raw_fd(), libc::SIOCSIFFLAGS, &req).into()).map(drop)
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
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(p)
            .map_err(ctx(format_args!("writable path {}", p.display())))?;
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
pub fn enter(spec: &Spec, state: &Path) -> io::Result<()> {
    let cwd = std::env::current_dir().map_err(ctx("current directory"))?;
    let blank = blank(state)?;
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };

    let mut hide = spec.hide.clone();
    hide.push(state.to_path_buf());
    hide.extend(SOCKETS.iter().map(PathBuf::from));
    hide.extend([format!("/run/user/{uid}"), format!("/tmp/tmux-{uid}")].map(PathBuf::from));
    let (hide, protect) = (resolve(&hide)?, resolve(&spec.protect)?);

    new_namespaces(spec.net)?;
    if !spec.net {
        loopback_up().map_err(ctx("loopback"))?;
    }
    for p in &protect {
        mount(p, p, "", libc::MS_BIND | libc::MS_REC, "")?;
        remount_read_only(p)?;
    }
    // Files first: the blank lives in the state directory, which is hidden too.
    let (dirs, files): (Vec<_>, Vec<_>) = hide.iter().partition(|p| p.is_dir());
    for p in files {
        mount(&blank, p, "", libc::MS_BIND, "")?;
        remount_read_only(p)?;
    }
    for p in dirs {
        let flags = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        mount(Path::new("wyatt"), p, "tmpfs", flags, "mode=000,size=4k")?;
    }
    // A private set of terminals: the user's own ones disappear from /dev/pts.
    let pts = Path::new("/dev/pts");
    if pts.join("ptmx").exists() {
        mount(Path::new("devpts"), pts, "devpts", libc::MS_NOSUID | libc::MS_NOEXEC, "newinstance,ptmxmode=0666")?;
        mount(&pts.join("ptmx"), Path::new("/dev/ptmx"), "", libc::MS_BIND, "")?;
    }
    // Step back in through the new mounts, not through the old directory handle.
    std::env::set_current_dir(&cwd).map_err(ctx(cwd.display()))?;
    landlock(&spec.write)
}

/// Whether an environment variable looks like it holds a credential, or leads
/// to a socket that does.
pub fn is_secret_env(name: &str) -> bool {
    const EXACT: &[&str] =
        &["SSH_AUTH_SOCK", "SSH_AGENT_PID", "DBUS_SESSION_BUS_ADDRESS", "DATABASE_URL", "PGPASSWORD"];
    const PARTS: &[&str] = &["TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "APIKEY"];
    const PAIRS: &[&str] = &["API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "AUTH_KEY", "ENCRYPTION_KEY", "SIGNING_KEY"];
    let n = name.to_ascii_uppercase();
    EXACT.contains(&n.as_str())
        || n.split('_').any(|w| PARTS.iter().any(|p| w.strip_suffix('S').unwrap_or(w) == *p))
        || PAIRS.iter().any(|p| n.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_env_names() {
        for n in
            ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY", "npm_config__authToken_TOKEN", "DB_PASSWORD"]
        {
            assert!(is_secret_env(n), "{n}");
        }
        for n in ["PATH", "HOME", "TOKENIZERS_PARALLELISM", "KEYBOARD", "MONKEY", "SSH_TTY"] {
            assert!(!is_secret_env(n), "{n}");
        }
    }

    #[test]
    fn resolve_skips_missing_and_nested() {
        let d = std::env::temp_dir().join(format!("wyatt-resolve-{}", std::process::id()));
        fs::create_dir_all(d.join("a/b")).unwrap();
        let d = fs::canonicalize(&d).unwrap();
        let got = resolve(&[d.join("a/b"), d.join("gone"), d.join("a"), d.join("a/../a")]).unwrap();
        assert_eq!(got, [d.join("a")]);
        fs::remove_dir_all(d).unwrap();
    }
}
