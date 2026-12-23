//! A process namespace of the command's own, so it sees no outside process:
//! not its command line, not its open files, nothing to signal or trace.
//!
//! Three processes run. The caller stays outside and reports the result. Its
//! child is PID 1 of the namespace and only reaps. The grandchild becomes the
//! command. PID 1 stays until the last background process is gone, because the
//! kernel kills the whole namespace when it exits.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};

use super::{cvt, mount};
use crate::sandbox::ctx;

/// Where a forwarded signal goes: PID 1 from outside, everyone from PID 1.
static TARGET: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(signal: libc::c_int) {
    // SAFETY: kill is async-signal-safe.
    unsafe { libc::kill(TARGET.load(Ordering::Relaxed), signal) };
}

/// Passes termination signals on. A signal the caller ignored stays ignored.
fn forward_signals(target: libc::pid_t) {
    TARGET.store(target, Ordering::Relaxed);
    let handler = forward as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGUSR1, libc::SIGUSR2] {
        // SAFETY: the handler only makes an async-signal-safe call.
        unsafe {
            if libc::signal(s, handler) == libc::SIG_IGN {
                libc::signal(s, libc::SIG_IGN);
            }
        }
    }
}

fn fork() -> io::Result<libc::pid_t> {
    // SAFETY: the process has one thread.
    let pid = unsafe { libc::fork() };
    cvt(pid.into()).map(|_| pid).map_err(ctx("fork"))
}

fn wait(pid: libc::pid_t) -> io::Result<(libc::pid_t, libc::c_int)> {
    let mut status = 0;
    loop {
        // SAFETY: status is a valid out pointer.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        match cvt(r.into()) {
            Ok(_) => return Ok((r, status)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Ends this process the way the command ended.
fn end_like(status: libc::c_int) -> ! {
    // SAFETY: plain calls with integer arguments.
    unsafe {
        if libc::WIFSIGNALED(status) {
            let signal = libc::WTERMSIG(status);
            // The command's crash must not dump this process's memory too.
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
            libc::_exit(128 + signal)
        }
        libc::_exit(libc::WEXITSTATUS(status))
    }
}

/// Splits into the three processes. Returns only in the one that runs the
/// command, which the caller must already have put in a new PID namespace.
pub fn enter() -> io::Result<()> {
    let mut ends: [RawFd; 2] = [0; 2];
    // SAFETY: pipe2 fills the two descriptors, which we then own.
    let (read, write) = unsafe {
        cvt(libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC).into()).map_err(ctx("pipe"))?;
        (File::from(OwnedFd::from_raw_fd(ends[0])), File::from(OwnedFd::from_raw_fd(ends[1])))
    };
    match fork()? {
        0 => {
            drop(read);
            init(write)
        }
        pid => {
            drop(write);
            report(pid, read)
        }
    }
}

fn report(init: libc::pid_t, mut read: File) -> ! {
    forward_signals(init);
    let mut status = [0; 4];
    if read.read_exact(&mut status).is_ok() {
        end_like(libc::c_int::from_ne_bytes(status));
    }
    // PID 1 ended without a result: its own end is the answer.
    match wait(init) {
        Ok((_, status)) => end_like(status),
        // SAFETY: _exit has no preconditions.
        Err(_) => unsafe { libc::_exit(125) },
    }
}

/// PID 1. Returns only in its child.
fn init(write: File) -> io::Result<()> {
    // SAFETY: plain calls; `poll` gets one valid entry.
    unsafe {
        // Whoever kills the caller kills the command with it.
        cvt(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0).into())?;
        let mut gone = libc::pollfd { fd: write.as_raw_fd(), events: 0, revents: 0 };
        if libc::poll(&mut gone, 1, 0) != 0 {
            libc::_exit(125);
        }
        // No controlling terminal, so no TIOCSTI and no /dev/tty.
        cvt(libc::setsid().into()).map_err(ctx("setsid"))?;
    }
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    mount(Path::new("proc"), Path::new("/proc"), "proc", flags, "")?;
    match fork()? {
        0 => {
            // A group of its own, so `kill 0` in the command spares PID 1.
            // SAFETY: setpgid takes no pointers.
            cvt(unsafe { libc::setpgid(0, 0) }.into()).map_err(ctx("setpgid"))?;
            Ok(())
        }
        child => reap(child, write),
    }
}

fn reap(command: libc::pid_t, write: File) -> ! {
    forward_signals(-1);
    let mut write = Some(write);
    while let Ok((pid, status)) = wait(-1) {
        if pid == command
            && let Some(mut w) = write.take()
        {
            detach(w.as_raw_fd());
            let _ = w.write_all(&status.to_ne_bytes());
        }
    }
    // SAFETY: _exit has no preconditions.
    unsafe { libc::_exit(0) }
}

/// Lets go of everything the caller of `wyatt exec` waits on, so it can
/// finish while background processes keep running.
fn detach(keep: RawFd) {
    let null = OpenOptions::new().read(true).write(true).open("/dev/null");
    // SAFETY: plain descriptor calls; nothing else in this process uses them.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, 0, 0, 0, 0);
        for fd in 0..3 {
            match &null {
                Ok(n) => libc::dup2(n.as_raw_fd(), fd),
                Err(_) => libc::close(fd),
            };
        }
        let keep = keep as libc::c_uint;
        drop(null);
        libc::syscall(libc::SYS_close_range, 3 as libc::c_uint, keep - 1, 0);
        libc::syscall(libc::SYS_close_range, keep + 1, libc::c_uint::MAX, 0);
    }
}
