//! Carries the output of a command to whoever reads it, through a cleaner, and
//! otherwise leaves the command as it would be without one: its stdin, exit
//! status, signals and background processes.

use std::fs::OpenOptions;
use std::io::{self, PipeReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

/// A line longer than this is cleaned and passed on in parts.
const LIMIT: usize = 64 * 1024;
/// What is held back of such a line: no value is longer.
const KEEP: usize = 8 * 1024;
/// After the command ended and all it left in the pipes is read, this long
/// without output, or this long in total, means the rest is from the background.
const QUIET: Duration = Duration::from_millis(50);
const DRAIN: Duration = Duration::from_millis(500);

/// What whole lines become; `None` leaves their bytes as they are.
pub type Cleaner<'a> = dyn Fn(&str) -> Option<String> + 'a;

struct Stream {
    from: PipeReader,
    to_stderr: bool,
    /// The part of a line that has not ended yet.
    pending: Vec<u8>,
    /// Bytes that were in the pipe when the command ended and are still to read.
    owed: usize,
}

impl Stream {
    /// Reads what is there. False once nothing more can come or be written.
    fn step(&mut self, clean: &Cleaner) -> bool {
        // All a full pipe holds, so that `clean` runs as rarely as it can.
        let mut chunk = vec![0; 64 * 1024];
        let n = match self.from.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return true,
            Err(_) => 0,
        };
        if n == 0 {
            self.flush(clean);
            return false;
        }
        self.owed = self.owed.saturating_sub(n);
        self.pending.extend_from_slice(&chunk[..n]);
        let mut out = Vec::new();
        // A `\r` ends a line too: progress bars write nothing else.
        if let Some(end) = self.pending.iter().rposition(|b| matches!(b, b'\n' | b'\r')) {
            out = cleaned(clean, &self.pending[..=end]);
            self.pending.drain(..=end);
        }
        if self.pending.len() > LIMIT {
            out.extend(self.cut(clean));
        }
        self.write(&out)
    }

    /// The front of a very long line, cut where no value lies across the cut:
    /// there both parts cleaned alone read like the whole cleaned at once.
    fn cut(&mut self, clean: &Cleaner) -> Vec<u8> {
        let whole = cleaned(clean, &self.pending);
        let changed = whole != self.pending;
        for back in (0..64).map(|i| KEEP + i * 97) {
            let mut at = self.pending.len() - back;
            while at > 0 && self.pending[at] & 0xc0 == 0x80 {
                at -= 1;
            }
            let front = cleaned(clean, &self.pending[..at]);
            if !changed || [front.as_slice(), &cleaned(clean, &self.pending[at..])].concat() == whole {
                self.pending.drain(..at);
                return front;
            }
        }
        self.pending.clear();
        b"[wyatt: part of a very long line could not be cleaned and was left out]\n".to_vec()
    }

    fn flush(&mut self, clean: &Cleaner) {
        if !self.pending.is_empty() {
            let out = cleaned(clean, &std::mem::take(&mut self.pending));
            self.write(&out);
        }
    }

    fn write(&self, out: &[u8]) -> bool {
        let written = if self.to_stderr {
            io::stderr().write_all(out)
        } else {
            io::stdout().write_all(out).and_then(|()| io::stdout().flush())
        };
        written.is_ok()
    }
}

fn cleaned(clean: &Cleaner, bytes: &[u8]) -> Vec<u8> {
    clean(&String::from_utf8_lossy(bytes)).map_or_else(|| bytes.to_vec(), String::into_bytes)
}

/// How much waits in a pipe.
fn buffered(pipe: &PipeReader) -> usize {
    let mut n: libc::c_int = 0;
    // SAFETY: FIONREAD writes one int.
    let ok = unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut n) } == 0;
    if ok { usize::try_from(n).unwrap_or(0) } else { 0 }
}

/// Waits for output and passes it on. False if none came in time. A stream that
/// ended is dropped, which closes its pipe.
fn turn(streams: &mut Vec<Stream>, clean: &Cleaner, wait: Duration) -> bool {
    let mut fds: Vec<libc::pollfd> =
        streams.iter().map(|s| libc::pollfd { fd: s.from.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
    let ms = libc::c_int::try_from(wait.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: the pointer and length describe `fds`.
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) } <= 0 {
        return false;
    }
    let mut ready = fds.iter().map(|f| f.revents != 0);
    streams.retain_mut(|s| !ready.next().unwrap_or(false) || s.step(clean));
    true
}

const SIGNALS: [libc::c_int; 6] =
    [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGUSR1, libc::SIGUSR2];

/// Where a forwarded signal goes.
static CHILD: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(signal: libc::c_int) {
    // SAFETY: kill is async-signal-safe.
    unsafe { libc::kill(CHILD.load(Ordering::Relaxed), signal) };
}

/// A signal sent here is meant for the command. One that was ignored stays so.
fn forward_signals(child: u32) {
    CHILD.store(child as libc::pid_t, Ordering::Relaxed);
    let handler = forward as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for s in SIGNALS {
        // SAFETY: the handler only makes an async-signal-safe call.
        unsafe {
            if libc::signal(s, handler) == libc::SIG_IGN {
                libc::signal(s, libc::SIG_IGN);
            }
        }
    }
}

/// Whether stdout and stderr are one file, as when an agent reads both at once.
fn same_output() -> bool {
    let id = |fd| {
        // SAFETY: an all-zero stat is a valid out value for fstat.
        let mut s: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `s` is a valid out pointer.
        (unsafe { libc::fstat(fd, &mut s) } == 0).then_some((s.st_dev, s.st_ino))
    };
    id(1).is_some() && id(1) == id(2)
}

/// Starts the command with its output in pipes. With one reader for both they
/// share a pipe, so their order stays.
fn start(command: &mut Command) -> io::Result<(std::process::Child, Vec<Stream>)> {
    let stream = |from, to_stderr| Stream { from, to_stderr, pending: Vec::new(), owed: 0 };
    let (out, out_end) = io::pipe()?;
    let mut streams = vec![stream(out, false)];
    if same_output() {
        command.stderr(out_end.try_clone()?);
    } else {
        let (err, err_end) = io::pipe()?;
        command.stderr(err_end);
        streams.push(stream(err, true));
    }
    command.stdout(out_end);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;

        // A group of its own, so a signal to ours reaches it once, through us;
        // and killing us outright kills it.
        command.process_group(0);
        // SAFETY: prctl is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                Ok(())
            });
        }
    }
    Ok((command.spawn()?, streams))
}

/// Lets the caller go on while what the command left behind still writes: a
/// copy of this process carries that output and then ends.
fn carry_on(streams: &mut Vec<Stream>, clean: &Cleaner, at_end: &dyn Fn()) {
    streams.iter_mut().for_each(|s| s.flush(clean));
    // SAFETY: the process has one thread.
    if unsafe { libc::fork() } != 0 {
        return;
    }
    // SAFETY: plain calls with no pointers but the descriptors.
    unsafe {
        // The command they were forwarded to is gone.
        for s in SIGNALS {
            libc::signal(s, libc::SIG_DFL);
        }
        libc::setsid();
        if let Ok(null) = OpenOptions::new().read(true).open("/dev/null") {
            libc::dup2(null.as_raw_fd(), 0);
        }
    }
    while !streams.is_empty() {
        turn(streams, clean, Duration::from_secs(3600));
    }
    at_end();
    // SAFETY: nothing of the parent's may be cleaned up twice.
    unsafe { libc::_exit(0) }
}

/// Runs `command` to its end and returns its exit code. `at_end` runs when the
/// output so far is out, and again if more follows from the background.
pub fn run(mut command: Command, clean: &Cleaner, at_end: &dyn Fn()) -> io::Result<u8> {
    let (mut child, mut streams) = start(&mut command)?;
    // It holds the write ends, which would keep the pipes open.
    drop(command);
    forward_signals(child.id());
    let status: ExitStatus = loop {
        if streams.is_empty() {
            break child.wait()?;
        }
        turn(&mut streams, clean, Duration::from_millis(20));
        if let Some(status) = child.try_wait()? {
            break status;
        }
    };
    // All the command wrote is read, however long cleaning it takes.
    streams.iter_mut().for_each(|s| s.owed = buffered(&s.from));
    while streams.iter().any(|s| s.owed > 0) {
        turn(&mut streams, clean, QUIET);
    }
    let ended = Instant::now();
    while !streams.is_empty() && ended.elapsed() < DRAIN && turn(&mut streams, clean, QUIET) {}
    at_end();
    if !streams.is_empty() {
        carry_on(&mut streams, clean, at_end);
    }
    Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8)
}
