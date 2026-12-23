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
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Duration;

const SECRET: &str = "SENTINEL-do-not-leak";

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let d = std::env::temp_dir().join(format!("wyatt-exec-{name}-{}", std::process::id()));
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
