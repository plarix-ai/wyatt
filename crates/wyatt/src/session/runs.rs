//! A command that was given the network keeps it for as long as anything it
//! started is alive. So when its session gets to know a secret, it is stopped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Context as _;

use crate::spec;

/// Stops these runs, spec id to command: one not yet started loses its spec,
/// a running one is killed with all it started. Returns what was stopped.
pub fn stop(state: &Path, runs: &BTreeMap<String, String>) -> anyhow::Result<Vec<String>> {
    let mut stopped = BTreeSet::new();
    for id in runs.keys() {
        if spec::remove(state, id).context("removing a sandbox spec")? {
            stopped.insert(id.as_str());
        }
    }
    #[cfg(target_os = "linux")]
    stopped.extend(linux::kill(runs).context("stopping the commands that still have the network")?);
    Ok(stopped.into_iter().filter_map(|id| runs.get(id)).cloned().collect())
}

/// Every process of a run that outlives its command is a fork of `wyatt exec`
/// with the same command line, and the first one of them is PID 1 of the
/// command's namespace: killing it ends everything the command started.
#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const WAIT_MS: libc::c_int = 5000;

    fn run_of(pid: libc::pid_t, runs: &BTreeMap<String, String>) -> Option<&str> {
        let line = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let mut args = line.split(|b| *b == 0).skip(1);
        if args.next()? != b"exec" {
            return None;
        }
        args.by_ref().take_while(|a| *a != b"--").find(|a| *a == b"--spec")?;
        let id = args.next()?;
        runs.keys().find(|k| k.as_bytes() == id).map(String::as_str)
    }

    fn open(pid: libc::pid_t) -> Option<OwnedFd> {
        // SAFETY: pidfd_open takes two integers and returns a new descriptor.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        // SAFETY: a descriptor that was just opened belongs to nobody else.
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
    }

    /// The end of a namespace's PID 1 is reported once everything in it is gone.
    fn end(process: &OwnedFd) -> io::Result<()> {
        let mut ended = libc::pollfd { fd: process.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: the pointer is to one valid entry.
        match unsafe { libc::poll(&mut ended, 1, WAIT_MS) } {
            1 => Ok(()),
            0 => Err(io::Error::other("a command did not end when killed")),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn kill(runs: &BTreeMap<String, String>) -> io::Result<Vec<&str>> {
        let mut killed = Vec::new();
        if runs.is_empty() {
            return Ok(killed);
        }
        // Again until none is left: one may fork while the list is read.
        loop {
            let mut found = Vec::new();
            for entry in fs::read_dir("/proc")? {
                let Some(pid) = entry?.file_name().to_str().and_then(|n| n.parse().ok()) else { continue };
                if run_of(pid, runs).is_none() {
                    continue;
                }
                // Looked at again once held, or the pid could be someone else's.
                let Some(process) = open(pid) else { continue };
                let Some(id) = run_of(pid, runs) else { continue };
                // SAFETY: a signal to the process the descriptor holds.
                unsafe { libc::syscall(libc::SYS_pidfd_send_signal, process.as_raw_fd(), libc::SIGKILL, 0, 0) };
                found.push((process, id));
            }
            if found.is_empty() {
                return Ok(killed);
            }
            for (process, id) in found {
                end(&process)?;
                killed.push(id);
            }
        }
    }
}
