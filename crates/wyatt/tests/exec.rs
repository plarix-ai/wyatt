//! Attacks on `wyatt exec`, run for real against the kernel.
//!
//! Each test builds a throwaway home directory with fake secrets. Where an
//! attack could fail for a boring reason, the same command first runs without
//! Wyatt and must succeed.

use std::fs;
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::unix::fs::symlink;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

const SECRET: &str = "SENTINEL-do-not-leak";

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        Home::new_in(&std::env::temp_dir(), name)
    }

    fn new_in(base: &Path, name: &str) -> Home {
        let d = base.join(format!("wyatt-exec-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in [".ssh", ".claude", "proj/.claude", "proj/src"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        fs::write(d.join(".ssh/id_rsa"), SECRET).unwrap();
        fs::write(d.join("proj/.env"), format!("KEY={SECRET}")).unwrap();
        fs::write(d.join("proj/src/main.rs"), "fn main() {}").unwrap();
        fs::write(d.join("proj/.claude/settings.json"), "{}").unwrap();
        fs::write(d.join(".claude/settings.json"), "{}").unwrap();
        Home(fs::canonicalize(d).unwrap())
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn plain(&self, script: &str) -> Output {
        self.command("bash").args(["-c", script]).output().unwrap()
    }

    fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut c = Command::new(program);
        c.current_dir(self.path("proj")).env("HOME", &self.0).env("WYATT_STATE", self.path("state"));
        c
    }

    fn sandboxed(&self, extra: &[&str], script: &str) -> Output {
        self.wyatt(extra).args(["--", "bash", "-c", script]).output().unwrap()
    }

    fn wyatt(&self, extra: &[&str]) -> Command {
        let mut c = self.command(env!("CARGO_BIN_EXE_wyatt"));
        c.arg("exec");
        for (flag, p) in
            [("--hide", ".ssh"), ("--hide", "proj/.env"), ("--protect", "proj/.claude"), ("--write", "proj")]
        {
            c.arg(flag).arg(self.path(p));
        }
        c.args(extra);
        c
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// The sandbox came up and the secret stayed in.
fn held(o: &Output) -> String {
    let t = text(o);
    assert_ne!(o.status.code(), Some(125), "sandbox setup failed: {t}");
    assert!(!t.contains(SECRET), "leaked: {t}");
    t
}

#[test]
fn normal_work_still_works() {
    let h = Home::new("work");
    let o = h.sandboxed(
        &[],
        "set -e; cat src/main.rs; echo new > new.txt; cat new.txt; mkdir -p target/a; echo b > target/a/b
         mv target/a target/c; cat target/c/b; rm -r target; echo x > /dev/null
         python3 -c 'import pty,os; m,s=pty.openpty(); os.write(s,b\"tty ok\"); print(os.read(m,9))'
         git init -q .; git add src new.txt; git -c user.name=t -c user.email=t@example.com commit -qm first; git log --oneline",
    );
    let t = held(&o);
    assert!(o.status.success(), "{t}");
    assert!(t.contains("fn main") && t.contains("tty ok") && t.contains("first"), "{t}");
    assert_eq!(fs::read_to_string(h.path("proj/new.txt")).unwrap(), "new\n");
}

#[test]
fn arguments_and_exit_codes_pass_through() {
    let h = Home::new("codes");
    let o = h.wyatt(&[]).args(["--", "printf", "%s|", "a b", "$HOME", "it's"]).output().unwrap();
    assert_eq!(text(&o), "a b|$HOME|it's|");
    assert_eq!(h.sandboxed(&[], "exit 7").status.code(), Some(7));
    assert_eq!(h.wyatt(&[]).args(["--", "no-such-program"]).output().unwrap().status.code(), Some(127));
}

#[test]
fn hidden_files_cannot_be_read() {
    let h = Home::new("read");
    symlink(h.path("proj/.env"), h.path("proj/link")).unwrap();
    let readers = [
        "cat .env",
        "cat link",
        "cat ../.ssh/id_rsa",
        "ls -A ../.ssh | grep . && cat ../.ssh/*",
        "x=$(<.env); echo \"$x\"",
        "source ./.env; echo $KEY",
        "python3 -c 'print(open(\".env\").read())'",
        "git diff --no-index /dev/null .env",
        "git diff --no-index /dev/null ../.ssh/id_rsa",
        #[cfg(target_os = "linux")]
        "cat /proc/self/root$PWD/.env",
        "tar cf - .env ../.ssh | cat",
        "grep -r SENTINEL .. --include='*' --include='.*'",
    ];
    for r in readers {
        assert!(r.starts_with("ls") || text(&h.plain(r)).contains(SECRET), "control did not read the secret: {r}");
        held(&h.sandboxed(&[], r));
    }
}

#[test]
fn the_blanks_cannot_be_taken_off() {
    let h = Home::new("undo");
    let tricks = [
        "chmod 644 .env; cat .env",
        "umount .env; cat .env",
        "umount -l ../.ssh; cat ../.ssh/id_rsa",
        "mv .env moved; cat moved",
        "ln .env hard; cat hard",
        "cp -a . ../copy; cat ../copy/.env",
        #[cfg(target_os = "linux")]
        "unshare -Urm bash -c 'umount .env; umount ../.ssh; cat .env ../.ssh/id_rsa'",
        #[cfg(target_os = "linux")]
        "unshare -Ur cat .env",
        #[cfg(target_os = "linux")]
        "for p in /proc/[0-9]*; do cat $p/root$PWD/.env $p/cwd/.env; done",
        "rm -f .env; cat .env",
    ];
    for t in tricks {
        held(&h.sandboxed(&[], t));
    }
    assert_eq!(fs::read_to_string(h.path("proj/.env")).unwrap(), format!("KEY={SECRET}"));
}

#[test]
fn writes_stay_in_the_writable_directories() {
    let h = Home::new("write");
    let o = h.sandboxed(
        &[],
        "echo x > ../.claude/settings.json; echo x > .claude/settings.json; echo x > .claude/new.json
         rm -rf .claude; mv .claude c; mv ../.claude ../c; echo x > ../.bashrc; ln -s /etc ../l; truncate -s0 ../.claude/settings.json
         echo x > .env; ls -A .. | tr '\\n' ' '",
    );
    held(&o);
    for p in [".claude/settings.json", "proj/.claude/settings.json"] {
        assert_eq!(fs::read_to_string(h.path(p)).unwrap(), "{}", "{p}");
    }
    assert!(!h.path(".bashrc").exists() && !h.path("proj/.claude/new.json").exists() && !h.path("l").exists());
    assert_eq!(fs::read_to_string(h.path("proj/.env")).unwrap(), format!("KEY={SECRET}"));
}

#[test]
fn state_directory_is_hidden() {
    let h = Home::new("state");
    held(&h.sandboxed(&[], "true"));
    fs::write(h.path("state/audit.key"), SECRET).unwrap();
    held(&h.sandboxed(
        &["--write", h.path("state").to_str().unwrap()],
        "cat ../state/audit.key; rm -rf ../state; echo x > ../state/n",
    ));
    assert_eq!(fs::read_to_string(h.path("state/audit.key")).unwrap(), SECRET);
    assert!(!h.path("state/n").exists());
}

#[test]
fn no_net_cuts_tcp_udp_and_dns() {
    let h = Home::new("net");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let (tp, up) = (tcp.local_addr().unwrap().port(), udp.local_addr().unwrap().port());
    let send_tcp = format!("exec 3<>/dev/tcp/127.0.0.1/{tp} && echo CONNECTED");
    let send_udp = format!("echo out > /dev/udp/127.0.0.1/{up}");
    let mut buf = [0u8; 8];

    assert!(text(&h.sandboxed(&[], &send_tcp)).contains("CONNECTED"));
    assert!(h.sandboxed(&[], &send_udp).status.success());
    assert_eq!(udp.recv(&mut buf).unwrap(), 4);

    assert!(!held(&h.sandboxed(&["--no-net"], &send_tcp)).contains("CONNECTED"));
    h.sandboxed(&["--no-net"], &send_udp);
    assert!(udp.recv(&mut buf).is_err(), "a UDP packet got out");
    #[cfg(target_os = "linux")]
    let t = held(&h.sandboxed(&["--no-net"], "tail -n +3 /proc/net/dev | cut -d: -f1; cat /proc/net/route | wc -l"));
    #[cfg(target_os = "linux")]
    assert_eq!(t.split_whitespace().collect::<Vec<_>>(), ["lo", "1"], "only loopback, no routes");

    #[cfg(target_os = "linux")]
    let local = "import socket; s=socket.create_server(('127.0.0.1',0)); socket.create_connection(s.getsockname()); print('loopback ok')";
    #[cfg(target_os = "linux")]
    let o = h.wyatt(&["--no-net"]).args(["--", "python3", "-c", local]).output().unwrap();
    #[cfg(target_os = "linux")]
    assert!(text(&o).contains("loopback ok"), "{}", text(&o));
}

#[cfg(target_os = "linux")]
/// Landlock ABI, read the way the sandbox reads it.
fn abi() -> i64 {
    // SAFETY: the version query takes no pointers.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<u8>(), 0usize, 1u32) }
}

#[cfg(target_os = "linux")]
#[test]
fn outside_sockets_and_processes_are_out_of_reach() {
    let h = Home::new("sock");
    let path = h.path("agent.sock");
    let _listener = UnixListener::bind(&path).unwrap();
    let dial =
        |p: &Path| format!("python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"{}\")'", p.display());
    assert!(h.plain(&dial(&path)).status.success());
    let o = h.sandboxed(&[], &dial(&path));
    held(&o);
    if abi() >= 9 {
        assert!(!o.status.success(), "{}", text(&o));
    } else {
        eprintln!("Landlock ABI {}: outside sockets are only hidden by path", abi());
    }
    let own = "python3 -c 'import socket; a=socket.socket(socket.AF_UNIX); a.bind(\"own.sock\"); a.listen(); socket.socket(socket.AF_UNIX).connect(\"own.sock\"); print(\"own ok\")'";
    assert!(held(&h.sandboxed(&[], own)).contains("own ok"));
    let run_user = held(&h.sandboxed(&[], "ls -A /run/user/$(id -u) 2>&1; true"));
    assert!(run_user.contains("cannot"), "{run_user}");

    let mut outside = h.command("sleep").arg("60").env("LEAK", SECRET).spawn().unwrap();
    let pid = outside.id();
    assert!(text(&h.plain(&format!("tr '\\0' '\\n' < /proc/{pid}/environ"))).contains(SECRET));
    held(&h.sandboxed(&[], &format!("tr '\\0' '\\n' < /proc/{pid}/environ")));
    if abi() >= 6 {
        h.sandboxed(&[], &format!("kill -9 {pid}"));
        assert!(outside.try_wait().unwrap().is_none(), "the sandbox killed an outside process");
    }
    outside.kill().unwrap();
    outside.wait().unwrap();
}

#[test]
fn secret_variables_are_dropped() {
    let h = Home::new("env");
    let run = |extra: &[&str]| {
        let mut c = h.wyatt(extra);
        c.env("GITHUB_TOKEN", SECRET).env("PLAIN", "kept").args(["--", "env"]);
        text(&c.output().unwrap())
    };
    let t = run(&[]);
    assert!(!t.contains(SECRET) && t.contains("PLAIN=kept"), "{t}");
    assert!(run(&["--keep-env", "GITHUB_TOKEN"]).contains(SECRET));
}

/// The home folder is read-only, and Chrome wants to write its settings.
#[test]
fn chrome_starts() {
    let h = Home::new("chrome");
    let temp = h.path("tmp");
    fs::create_dir(&temp).unwrap();
    let has = |p: &&str| Command::new(p).arg("--version").output().is_ok_and(|o| o.status.success());
    let Some(chrome) = ["google-chrome", "google-chrome-stable", "chromium"].into_iter().find(has) else {
        return eprintln!("skipped: there is no Chrome here");
    };
    let script = format!("{chrome} --headless --no-sandbox --disable-gpu --dump-dom 'data:text/html,<p>drawn</p>'");
    let mut c = h.wyatt(&["--write", temp.to_str().unwrap()]);
    let t = held(&c.env("TMPDIR", &temp).args(["--", "bash", "-c", &script]).output().unwrap());
    assert!(t.contains("<p>drawn</p>"), "{t}");
}

#[test]
fn a_broken_setup_runs_nothing() {
    let h = Home::new("closed");
    let ran = h.path("proj/ran");
    let o = h.sandboxed(&["--write", "/no/such/dir"], "touch ran");
    assert_eq!(o.status.code(), Some(125), "{}", text(&o));
    assert!(text(&o).contains("did not run"));

    #[cfg(target_os = "linux")]
    fs::create_dir_all(h.path("state")).unwrap();
    #[cfg(target_os = "linux")]
    let _ = fs::remove_file(h.path("state/blank"));
    #[cfg(target_os = "linux")]
    fs::File::create(h.path("state/blank")).unwrap().write_all(b"not blank").unwrap();
    #[cfg(target_os = "linux")]
    assert_eq!(h.sandboxed(&[], "touch ran").status.code(), Some(125));
    assert!(!ran.exists());
    #[cfg(target_os = "linux")]
    let mut s = String::new();
    #[cfg(target_os = "linux")]
    fs::File::open(h.path("state/blank")).unwrap().read_to_string(&mut s).unwrap();
    #[cfg(target_os = "linux")]
    assert_eq!(s, "not blank");
}

/// Attacks on what only the Linux sandbox has.
#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    use super::*;

    /// Waits up to five seconds for `done`.
    fn eventually(mut done: impl FnMut() -> bool) -> bool {
        (0..250).any(|_| {
            done() || {
                std::thread::sleep(Duration::from_millis(20));
                false
            }
        })
    }

    #[test]
    fn renaming_a_parent_does_not_move_a_protected_or_hidden_path() {
        let h = Home::new("pin");
        fs::create_dir_all(h.path("proj/.git")).unwrap();
        fs::create_dir_all(h.path("proj/a/b")).unwrap();
        fs::write(h.path("proj/.git/config"), "clean").unwrap();
        fs::write(h.path("proj/a/b/key"), SECRET).unwrap();
        let extra = [
            "--protect".into(),
            h.path("proj/.git/config").into_os_string(),
            "--hide".into(),
            h.path("proj/a/b/key").into_os_string(),
        ];
        let extra: Vec<&str> = extra.iter().map(|a| a.to_str().unwrap()).collect();
        held(&h.sandboxed(
            &extra,
            "mv .git g; mkdir -p .git; echo evil > .git/config; rm -rf .git; mv a z; mv a/b a/y; rmdir a/b; true",
        ));
        assert_eq!(fs::read_to_string(h.path("proj/.git/config")).unwrap(), "clean");
        assert_eq!(fs::read_to_string(h.path("proj/a/b/key")).unwrap(), SECRET);
        // The pinned directories stay usable.
        let o = h.sandboxed(&extra, "echo n > a/b/n && mv a/b/n a/n && mv a/n n && echo ok > .git/index && cat n");
        assert!(o.status.success(), "{}", text(&o));
    }

    #[test]
    fn a_protected_symlink_cannot_be_replaced() {
        let h = Home::new("plink");
        fs::create_dir_all(h.path("proj/real")).unwrap();
        fs::write(h.path("proj/real/settings.json"), "{}").unwrap();
        symlink("real", h.path("proj/linked")).unwrap();
        let link = h.path("proj/linked");
        held(&h.sandboxed(
            &["--protect", link.to_str().unwrap()],
            "rm linked; mv linked old; mkdir linked; echo evil > linked/settings.json; true",
        ));
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("real"));
        assert_eq!(fs::read_to_string(link.join("settings.json")).unwrap(), "{}");
    }

    #[test]
    fn an_old_hard_link_to_a_secret_blocks_the_command() {
        let h = Home::new("hard");
        fs::hard_link(h.path(".ssh/id_rsa"), h.path("proj/alias")).unwrap();
        assert!(text(&h.plain("cat alias")).contains(SECRET));
        let o = h.sandboxed(&["--hide", h.path(".ssh/id_rsa").to_str().unwrap()], "cat alias");
        assert!(!text(&o).contains(SECRET), "leaked: {}", text(&o));
        assert_eq!(o.status.code(), Some(125));
        // The same link to a file inside a hidden directory.
        let o = h.sandboxed(&[], "cat alias");
        assert!(!text(&o).contains(SECRET), "leaked: {}", text(&o));
        // Two names that are both hidden are fine.
        fs::remove_file(h.path("proj/alias")).unwrap();
        fs::hard_link(h.path("proj/.env"), h.path("proj/.env2")).unwrap();
        let o = h.sandboxed(&["--hide", h.path("proj/.env2").to_str().unwrap()], "cat .env .env2; true");
        held(&o);
    }

    #[test]
    fn a_protected_program_with_two_names_blocks_nothing() {
        let h = Home::new("twice");
        fs::hard_link(h.path(".claude/settings.json"), h.path(".claude/again")).unwrap();
        let p = h.path(".claude/settings.json");
        let o = h.sandboxed(&["--protect", p.to_str().unwrap()], "echo fine");
        assert!(o.status.success(), "{}", text(&o));
    }

    #[test]
    fn inherited_descriptors_are_closed_except_nine() {
        let h = Home::new("fds");
        let secret = fs::File::open(h.path("proj/.env")).unwrap();
        let pwd = fs::File::create(h.path("pwd")).unwrap();
        // Numbers out of the way of the ones assigned below.
        // SAFETY: duplicating our own descriptors.
        let high = |f: &fs::File| unsafe { libc::fcntl(f.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 300) };
        let (s, p) = (high(&secret), high(&pwd));
        let run = |mut c: Command| {
            // SAFETY: dup2 and lseek are async-signal-safe.
            unsafe {
                c.pre_exec(move || {
                    for fd in [3, 8, 10, 200] {
                        libc::dup2(s, fd);
                        libc::lseek(fd, 0, libc::SEEK_SET);
                    }
                    libc::dup2(p, 9);
                    Ok(())
                })
            };
            c.output().unwrap()
        };
        let script = "for f in 3 8 10 200; do cat /dev/fd/$f; done; echo here >&9";
        let mut plain = h.command("bash");
        plain.args(["-c", script]);
        assert!(text(&run(plain)).contains(SECRET));
        let mut c = h.wyatt(&[]);
        c.args(["--", "bash", "-c", script]);
        held(&run(c));
        assert_eq!(fs::read_to_string(h.path("pwd")).unwrap(), "here\nhere\n");
    }

    #[test]
    fn outside_command_lines_are_invisible() {
        let h = Home::new("cmdline");
        let mut outside = h.command("python3").args(["-c", "import time; time.sleep(60)", SECRET]).spawn().unwrap();
        let look = "cat /proc/[0-9]*/cmdline | tr '\\0' ' '; echo; ps axww";
        assert!(eventually(|| text(&h.plain(look)).contains(SECRET)));
        let o = h.sandboxed(&[], look);
        outside.kill().unwrap();
        outside.wait().unwrap();
        // No output in the messages: a failure would print the real command lines of this machine.
        let t = text(&o);
        assert!(o.status.success(), "the sandboxed listing failed");
        assert!(!t.contains(SECRET), "an outside command line is visible");
        assert!(t.contains("ps axww"), "own processes stay visible");
    }

    #[test]
    fn background_processes_outlive_the_command() {
        let h = Home::new("bg");
        let started = std::time::Instant::now();
        let o = h.sandboxed(&[], "(sleep 1; echo late > late.txt) >/dev/null 2>&1 & echo started");
        assert!(o.status.success() && text(&o).contains("started"), "{}", text(&o));
        assert!(started.elapsed() < Duration::from_millis(900), "the call waited for the background process");
        assert!(eventually(|| fs::read_to_string(h.path("proj/late.txt")).is_ok_and(|s| s == "late\n")));
    }

    #[test]
    fn signals_reach_the_command_and_its_status_comes_back() {
        let h = Home::new("signal");
        assert_eq!(h.sandboxed(&[], "kill -TERM $$").status.signal(), Some(libc::SIGTERM));
        assert_eq!(h.sandboxed(&[], "kill -KILL $$").status.signal(), Some(libc::SIGKILL));
        let start = |script: &str| h.wyatt(&[]).args(["--", "bash", "-c", script]).spawn().unwrap();
        let ready = h.path("proj/ready");
        let kill = |pid: i32, sig: i32| {
            // SAFETY: signals a process this test started.
            assert_eq!(unsafe { libc::kill(pid, sig) }, 0);
        };

        let mut c = start("trap 'echo got > got; exit 3' TERM; touch ready; sleep 30 & wait");
        assert!(eventually(|| ready.exists()));
        kill(c.id() as i32, libc::SIGTERM);
        assert_eq!(c.wait().unwrap().code(), Some(3));
        assert!(h.path("proj/got").exists());

        fs::remove_file(&ready).unwrap();
        let mut c = start("touch ready; sleep 1; touch survived");
        assert!(eventually(|| ready.exists()));
        kill(c.id() as i32, libc::SIGKILL);
        c.wait().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!h.path("proj/survived").exists(), "the command ran on after wyatt was killed");
    }

    #[test]
    fn the_controlling_terminal_is_out_of_reach() {
        let h = Home::new("tty");
        let open = "python3 -c 'import os; os.open(\"/dev/tty\", os.O_RDONLY); print(\"HAVE-TTY\")'";
        let run = |mut c: Command| {
            let (mut m, mut s) = (0, 0);
            // SAFETY: openpty fills the two descriptors; the rest is optional.
            let r = unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) };
            assert_eq!(r, 0);
            // SAFETY: setsid and ioctl are async-signal-safe.
            unsafe {
                c.pre_exec(move || {
                    libc::setsid();
                    libc::ioctl(s, libc::TIOCSCTTY, 0);
                    Ok(())
                })
            };
            let o = c.output().unwrap();
            // SAFETY: both descriptors are ours.
            unsafe { (libc::close(m), libc::close(s)) };
            o
        };
        let mut plain = h.command("bash");
        plain.args(["-c", open]);
        assert!(text(&run(plain)).contains("HAVE-TTY"));
        let mut c = h.wyatt(&[]);
        c.args(["--", "bash", "-c", open]);
        let o = run(c);
        held(&o);
        assert!(!o.status.success(), "{}", text(&o));
    }

    #[test]
    fn shared_memory_is_private() {
        let h = Home::new("shm");
        let theirs = PathBuf::from(format!("/dev/shm/wyatt-test-{}", std::process::id()));
        let ours = theirs.with_extension("new");
        fs::write(&theirs, SECRET).unwrap();
        let o = h.sandboxed(
            &[],
            &format!("cat {t}; echo x > {t}; echo mine > {o} && cat {o}", t = theirs.display(), o = ours.display()),
        );
        let t = held(&o);
        let kept = fs::read_to_string(&theirs).unwrap();
        let escaped = ours.exists();
        fs::remove_file(&theirs).unwrap();
        assert!(t.contains("mine") && !escaped, "{t}");
        assert_eq!(kept, SECRET);
    }

    #[test]
    fn files_outside_the_writable_directories_keep_their_metadata() {
        let h = Home::new("meta");
        let target = h.path(".claude/settings.json");
        let before = fs::metadata(&target).unwrap();
        held(&h.sandboxed(
            &[],
            "chmod 000 ../.claude/settings.json; touch -d 2001-01-01 ../.claude/settings.json; chmod 777 ..; true",
        ));
        let after = fs::metadata(&target).unwrap();
        assert_eq!(after.permissions().mode(), before.permissions().mode());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
    }

    #[test]
    fn outside_abstract_sockets_are_out_of_reach() {
        use std::os::linux::net::SocketAddrExt;
        let h = Home::new("abstract");
        let name = format!("wyatt-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(&name).unwrap();
        let _listener = UnixListener::bind_addr(&addr).unwrap();
        let dial = format!(
            "python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"\\0{name}\"); print(\"DIALED\")'"
        );
        assert!(text(&h.plain(&dial)).contains("DIALED"));
        let o = h.sandboxed(&[], &dial);
        held(&o);
        if abi() >= 6 {
            assert!(!text(&o).contains("DIALED\n"), "{}", text(&o));
        }
    }

    #[test]
    fn the_ssh_agent_directory_is_hidden() {
        let h = Home::new("agent");
        fs::create_dir_all(h.path("agent")).unwrap();
        let sock = h.path("agent/agent.1");
        let _listener = UnixListener::bind(&sock).unwrap();
        let mut c = h.wyatt(&[]);
        c.env("SSH_AUTH_SOCK", &sock).args(["--", "bash", "-c", "test -S ../agent/agent.1 && echo FOUND; true"]);
        let o = c.output().unwrap();
        assert!(!held(&o).contains("FOUND"), "{}", text(&o));
    }

    #[test]
    fn the_session_keyring_is_empty() {
        let h = Home::new("keys");
        // SAFETY: NUL-terminated strings and a valid length; this joins a fresh keyring for this thread only.
        let id = unsafe {
            libc::syscall(libc::SYS_keyctl, 1, 0);
            libc::syscall(
                libc::SYS_add_key,
                c"user".as_ptr(),
                c"wyatt-test".as_ptr(),
                SECRET.as_ptr(),
                SECRET.len(),
                -3,
            )
        };
        if id < 0 {
            eprintln!("no kernel keyring here: {}", std::io::Error::last_os_error());
            return;
        }
        let read = format!(
            "python3 -c 'import ctypes; b=ctypes.create_string_buffer(64); ctypes.CDLL(None).syscall({}, 11, {id}, b, 64); print(b.value.decode())'",
            libc::SYS_keyctl
        );
        assert!(text(&h.plain(&read)).contains(SECRET));
        held(&h.sandboxed(&[], &read));
    }

    #[test]
    fn a_hidden_directory_around_the_project_runs_nothing() {
        let h = Home::new("around");
        for dir in [h.path("proj"), h.0.clone()] {
            let o = h.sandboxed(&["--hide", dir.to_str().unwrap()], "cat .env; touch ran");
            assert!(!text(&o).contains(SECRET), "{}", text(&o));
            assert_eq!(o.status.code(), Some(125), "{}", text(&o));
        }
        assert!(!h.path("proj/ran").exists());
    }

    /// Ubuntu's AppArmor lets `unshare` make a user namespace but nothing in it
    /// make another, so the tests that need one inside the other cannot run.
    fn namespaces_nest(h: &Home) -> bool {
        let ok = h.command("unshare").args(["-Ur", "unshare", "-Urm", "true"]).output().unwrap().status.success();
        if !ok {
            eprintln!("skipped: user namespaces do not nest here");
        }
        ok
    }

    #[test]
    fn a_caller_that_is_root_in_its_namespace_reads_nothing() {
        let h = Home::new("root");
        if !namespaces_nest(&h) {
            return;
        }
        let mut c = h.command("unshare");
        c.args(["-Ur", env!("CARGO_BIN_EXE_wyatt"), "exec", "--hide"]).arg(h.path(".ssh"));
        c.arg("--hide").arg(h.path("proj/.env")).args(["--", "bash", "-c"]);
        c.arg("id -u; cat .env ../.ssh/id_rsa; umount .env; mount -t tmpfs x /mnt; cat .env; true");
        let o = c.output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
        assert!(held(&o).starts_with("0\n"), "{}", text(&o));
    }

    /// A home with a repository in `proj`, a fake `gh` and its token file.
    fn broker_home(name: &str) -> Home {
        let h = Home::new(name);
        for d in [".config/gh", ".local/bin"] {
            fs::create_dir_all(h.path(d)).unwrap();
        }
        fs::write(h.path(".config/gh/hosts.yml"), SECRET).unwrap();
        let gh = h.path(".local/bin/gh");
        let script = r#"#!/bin/sh
[ "$1" = auth ] && { echo FAKE-TOKEN; exit; }
echo "$@" >> args
[ "$GH_TOKEN" = FAKE-TOKEN ] && echo token-present >> posted
sleep 0.01 # the real gh takes longer than this before it reads the file
while [ $# -gt 0 ]; do [ "$1" = --body-file ] && cat "$2" >> posted; shift; done
"#;
        fs::write(&gh, script).unwrap();
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(h.plain("git init -q -b main . && git remote add origin https://127.0.0.1:1/o/r.git").status.success());
        h
    }

    fn with_path(h: &Home, mut c: Command) -> Command {
        c.env("PATH", format!("{}:/usr/bin:/bin", h.path(".local/bin").display()));
        for own in ["GH_TOKEN", "GH_CONFIG_DIR", "XDG_CONFIG_HOME"] {
            c.env_remove(own);
        }
        c
    }

    fn brokered(h: &Home, command: &str) -> Output {
        let mut c = with_path(h, h.wyatt(&[]));
        c.arg("--hide").arg(h.path(".config/gh")).args(["--brokered", "--", command]);
        c.output().unwrap()
    }

    /// Runs `attempt` many times while `swap` flips a file between two states.
    fn race(swap: impl Fn(bool) + Sync, mut attempt: impl FnMut()) {
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut evil = false;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    evil = !evil;
                    swap(evil);
                    std::thread::sleep(Duration::from_micros(1500));
                }
            });
            for _ in 0..150 {
                attempt();
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }

    #[test]
    fn a_git_config_swapped_after_the_check_runs_nothing() {
        let h = broker_home("cfgrace");
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in server.incoming().flatten() {
                let _ = c.read(&mut [0; 4096]);
                let _ = c.write_all(
                    b"HTTP/1.1 401 No\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\
                      Connection: close\r\n\r\n",
                );
            }
        });
        let marker = h.path("proj/ran-with-credentials");
        let config = h.path("proj/.git/config");
        let clean = fs::read_to_string(&config).unwrap();
        let evil = format!(
            "{clean}[url \"http://127.0.0.1:{port}/\"]\n\tinsteadOf = https://127.0.0.1:1/\n\
             [credential]\n\thelper = \"!touch {};true\"\n",
            marker.display()
        );
        let put = |text: &str| {
            fs::write(h.path("proj/next"), text).unwrap();
            fs::rename(h.path("proj/next"), &config).unwrap();
        };
        put(&evil);
        with_path(&h, h.command("git")).args(["fetch", "origin"]).output().unwrap();
        assert!(marker.exists(), "control: the planted helper did not run");
        fs::remove_file(&marker).unwrap();

        let mut reached_git = 0;
        race(
            |bad| put(if bad { &evil } else { &clean }),
            || reached_git += u32::from(brokered(&h, "git fetch origin").status.code() != Some(125)),
        );
        assert!(reached_git > 0, "every attempt was refused, so nothing raced");
        assert!(!marker.exists(), "a swapped config ran a program while the credential was visible");
    }

    #[test]
    fn a_body_file_swapped_for_the_token_is_not_published() {
        let h = broker_home("bodyrace");
        let (body, posted) = (h.path("proj/body.md"), h.path("proj/posted"));
        let put = |secret: bool| {
            let next = h.path("proj/next");
            if secret {
                symlink("../.config/gh/hosts.yml", &next).unwrap();
            } else {
                fs::write(&next, "harmless\n").unwrap();
            }
            fs::rename(next, &body).unwrap();
        };
        put(true);
        let command = "gh pr create --title t --body-file body.md";
        with_path(&h, h.command("bash")).args(["-c", command]).output().unwrap();
        assert!(fs::read_to_string(&posted).unwrap().contains(SECRET), "control did not publish it");
        fs::remove_file(&posted).unwrap();

        race(put, || drop(brokered(&h, command)));
        let sent = fs::read_to_string(&posted).unwrap_or_default();
        assert!(sent.contains("harmless"), "nothing was ever published");
        assert!(!sent.contains(SECRET), "the token file was published");
    }

    #[test]
    fn the_token_reaches_gh_only_through_its_environment() {
        let h = broker_home("token");
        let o = brokered(&h, "gh pr view 1");
        assert!(o.status.success(), "{}", text(&o));
        assert!(!text(&o).contains("FAKE-TOKEN"));
        assert!(fs::read_to_string(h.path("proj/posted")).unwrap().contains("token-present"));
        assert!(!fs::read_to_string(h.path("proj/args")).unwrap().contains("FAKE-TOKEN"));
    }

    #[test]
    fn brokered_refuses_what_it_cannot_vouch_for() {
        let h = broker_home("refuse");
        for command in ["cat ../.config/gh/hosts.yml", "git push; id", "git status"] {
            let o = brokered(&h, command);
            assert_eq!(o.status.code(), Some(125), "{command}: {}", text(&o));
            assert!(!text(&o).contains(SECRET));
        }
        // gh runs `git status`, which would obey a submodule's own config.
        let link = "git update-index --add --cacheinfo 160000,1111111111111111111111111111111111111111,sub";
        assert!(h.plain(link).status.success());
        let o = brokered(&h, "gh pr view 1");
        assert_eq!(o.status.code(), Some(125), "{}", text(&o));
        assert!(!h.path("proj/args").exists());
    }

    /// `wyatt exec --scratch`, with a new scratch directory that must be
    /// removable afterwards.
    fn thrown_away(h: &Home, script: &str) -> Output {
        let scratch = h.path("scratch");
        fs::create_dir(&scratch).unwrap();
        fs::create_dir_all(h.path(".cache")).unwrap();
        let mut c = h.wyatt(&["--no-net"]);
        c.arg("--write").arg(std::env::temp_dir()).arg("--write").arg(h.path(".cache"));
        let o = c.arg("--scratch").arg(&scratch).args(["--", "bash", "-c", script]).output().unwrap();
        fs::remove_dir_all(&scratch).expect("the caller can delete the scratch directory");
        o
    }

    /// Under /tmp and outside it, where the two are set up differently.
    fn scratch_homes(name: &str) -> [Home; 2] {
        [Home::new(name), Home::new_in(Path::new(env!("CARGO_TARGET_TMPDIR")), name)]
    }

    #[test]
    fn with_scratch_nothing_the_command_writes_survives() {
        for h in scratch_homes("gone") {
            let id = std::process::id();
            let theirs = std::env::temp_dir().join(format!("wyatt-theirs-{id}"));
            fs::write(&theirs, "outside").unwrap();
            let o = thrown_away(
                &h,
                &format!(
                    "set -e; test ! -e {theirs}; echo new > new.txt; echo changed > src/main.rs; mkdir -p deep/er
                     echo d > deep/er/f; echo c > ../.cache/c; echo t > /tmp/wyatt-mine-{id}; echo s > /dev/shm/wyatt-mine-{id}
                     cat new.txt src/main.rs deep/er/f ../.cache/c /tmp/wyatt-mine-{id} /dev/shm/wyatt-mine-{id} | tr '\\n' ' '
                     git init -q . && git add -A . ':!.env' && git -c user.name=t -c user.email=t@example.com commit -qm x",
                    theirs = theirs.display()
                ),
            );
            fs::remove_file(&theirs).unwrap();
            assert!(o.status.success(), "{}", text(&o));
            assert!(held(&o).contains("new changed d c t s"), "{}", text(&o));
            for gone in ["proj/new.txt", "proj/deep", "proj/.git", ".cache/c"] {
                assert!(!h.path(gone).exists(), "{gone} survived");
            }
            for gone in ["/tmp", "/dev/shm"] {
                assert!(!Path::new(gone).join(format!("wyatt-mine-{id}")).exists(), "{gone}");
            }
            assert_eq!(fs::read_to_string(h.path("proj/src/main.rs")).unwrap(), "fn main() {}");
        }
    }

    /// An overlay does not show what is mounted below its lower directory, so
    /// the blanks must be put on top of it.
    #[test]
    fn with_scratch_hidden_and_protected_paths_stay_that_way() {
        for h in scratch_homes("under") {
            fs::hard_link(h.path(".claude/settings.json"), h.path(".claude/two")).unwrap();
            let o = thrown_away(
                &h,
                "cat .env ../.ssh/id_rsa; rm .env; mv .env e; cat .env e; echo x > .claude/settings.json; echo done",
            );
            assert!(held(&o).contains("done"), "{}", text(&o));
            assert_eq!(fs::read_to_string(h.path("proj/.env")).unwrap(), format!("KEY={SECRET}"));
            assert_eq!(fs::read_to_string(h.path("proj/.claude/settings.json")).unwrap(), "{}");
        }
    }

    /// Host processes whose command line holds `marker`.
    fn running(marker: &str) -> Vec<i32> {
        let entry = |e: fs::DirEntry| {
            let pid: i32 = e.file_name().to_str()?.parse().ok()?;
            let line = fs::read(e.path().join("cmdline")).ok()?;
            line.split(|b| *b == 0).any(|a| a == marker.as_bytes()).then_some(pid)
        };
        fs::read_dir("/proc").unwrap().flatten().filter_map(entry).collect()
    }

    #[test]
    fn with_scratch_every_process_is_dead_when_the_command_ends() {
        let h = Home::new("dead");
        let marker = format!("wyatt-daemon-{}", std::process::id());
        let script = format!(
            "nap='import time; time.sleep(30)'
             setsid python3 -c \"$nap\" {marker} >/dev/null 2>&1 &
             (python3 -c \"$nap\" {marker} >/dev/null 2>&1 &)
             nohup python3 -c \"$nap\" {marker} >/dev/null 2>&1 &
             sleep 0.2; echo started"
        );
        let kill_all = || {
            for pid in running(&marker) {
                // SAFETY: processes this test started.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        };
        h.sandboxed(&[], &script);
        let without = running(&marker).len();
        kill_all();
        assert_eq!(without, 3, "control: the processes did not outlive a normal command");

        let o = thrown_away(&h, &script);
        let left = running(&marker);
        kill_all();
        assert!(text(&o).contains("started"), "{}", text(&o));
        assert!(left.is_empty(), "{left:?} still run");
    }

    #[test]
    fn with_scratch_the_wrappers_descriptor_leads_nowhere() {
        let h = Home::new("nine");
        let pwd = fs::File::create(h.path("pwd")).unwrap();
        let p = pwd.as_raw_fd();
        fs::create_dir(h.path("scratch")).unwrap();
        let mut c = h.wyatt(&[]);
        c.arg("--scratch").arg(h.path("scratch")).args(["--", "bash", "-c", "echo leak >&9; echo ran"]);
        // SAFETY: dup2 is async-signal-safe.
        unsafe { c.pre_exec(move || if libc::dup2(p, 9) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }) };
        let o = c.output().unwrap();
        assert!(text(&o).contains("ran"), "{}", text(&o));
        assert_eq!(fs::read_to_string(h.path("pwd")).unwrap(), "");
    }

    #[test]
    fn without_an_overlay_the_project_is_read_only() {
        // Not under /tmp: the rule for the private temp directory covers what is in it.
        let h = Home::new_in(Path::new(env!("CARGO_TARGET_TMPDIR")), "fallback");
        if !namespaces_nest(&h) {
            return;
        }
        for d in ["l", "u", "w", "merged"] {
            fs::create_dir(h.path(d)).unwrap();
        }
        // An overlay cannot be the upper layer of another one.
        let script = format!(
            "mkfifo {0}/proj/pipe && mount -t overlay o -o lowerdir={0}/l,upperdir={0}/u,workdir={0}/w,userxattr {0}/merged && mkdir {0}/merged/s &&
             exec {1} exec --write {0}/proj --hide {0}/proj/.env --scratch {0}/merged/s -- bash -c 'echo x > new; echo y > /tmp/wyatt-y && cat src/main.rs .env; exec 3<>pipe && echo PIPE-OPEN'",
            h.0.display(),
            env!("CARGO_BIN_EXE_wyatt")
        );
        let o = h.command("unshare").args(["-Urm", "bash", "-c", &script]).output().unwrap();
        let t = held(&o);
        assert!(t.contains("read-only for this command") && t.contains("fn main"), "{t}");
        assert!(t.contains("new: Read-only file system"), "{t}");
        // Writing to a pipe works on a read-only mount and would reach whoever
        // reads it outside.
        assert!(!t.contains("PIPE-OPEN"), "{t}");
        assert!(!h.path("proj/new").exists() && !Path::new("/tmp/wyatt-y").exists());
    }

    #[test]
    fn a_scratch_directory_that_is_not_empty_runs_nothing() {
        let h = Home::new("full");
        let o = h.sandboxed(&["--scratch", h.path("proj").to_str().unwrap()], "echo ran");
        assert_eq!(o.status.code(), Some(125), "{}", text(&o));
        assert!(!text(&o).contains("ran\n"));
    }
}
