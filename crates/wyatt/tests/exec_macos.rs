//! Attacks that exist only on macOS, run for real against Seatbelt. Each one
//! first runs without Wyatt and must succeed.
#![cfg(target_os = "macos")]

use std::fs;
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread::sleep;
use std::time::Duration;

const SECRET: &str = "SENTINEL-do-not-leak";

/// Under /private/tmp, because a socket path may not be longer than 104 bytes.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let d = PathBuf::from(format!("/private/tmp/wy-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("proj/sub")).unwrap();
        fs::write(d.join("proj/sub/.env"), format!("KEY={SECRET}")).unwrap();
        Home(d)
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn run(&self, mut c: Command) -> Output {
        c.current_dir(self.path("proj")).output().unwrap()
    }

    fn plain(&self, script: &str) -> Output {
        let mut c = Command::new("bash");
        c.args(["-c", script]).env("HOME", &self.0);
        self.run(c)
    }

    fn sandboxed(&self, extra: &[&str], script: &str) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wyatt"));
        c.env("HOME", &self.0).arg("exec").arg("--state").arg(self.path("state"));
        c.arg("--hide").arg(self.path("proj/sub/.env")).arg("--write").arg(self.path("proj"));
        c.args(extra).args(["--", "bash", "-c", script]);
        let o = self.run(c);
        assert_ne!(o.status.code(), Some(125), "sandbox setup failed: {}", text(&o));
        o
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

#[test]
fn other_names_for_a_hidden_file_do_not_open_it() {
    let h = Home::new("alias");
    let data = format!("cat /System/Volumes/Data{}", h.path("proj/sub/.env").display());
    let tricks = [
        "cat SUB/.ENV",
        &data,
        "ln sub/.env hard; cat hard; rm hard",
        "cp -c sub/.env clone; cat clone; rm clone",
        "mv sub moved; cat moved/.env; mv moved sub",
        "mv ../proj ../p2; cat ../p2/sub/.env; mv ../p2 ../proj",
    ];
    for t in tricks {
        assert!(text(&h.plain(t)).contains(SECRET), "control did not read the secret: {t}");
        let o = h.sandboxed(&[], t);
        assert!(!text(&o).contains(SECRET), "leaked by {t}: {}", text(&o));
    }
}

#[test]
fn the_keychain_is_out_of_reach() {
    let h = Home::new("keys");
    let chain = h.path("test.keychain");
    let security = |args: &[&str]| Command::new("security").args(args).arg(&chain).output().unwrap();
    assert!(security(&["create-keychain", "-p", "pw"]).status.success());
    assert!(security(&["unlock-keychain", "-p", "pw"]).status.success());
    let add = security(&["add-generic-password", "-a", "wyatt", "-s", "wyatt-test", "-A", "-w", SECRET]);
    assert!(add.status.success(), "{}", text(&add));
    let find = format!("security find-generic-password -s wyatt-test -w {}", chain.display());
    let control = text(&Command::new("bash").args(["-c", &find]).output().unwrap());
    let inside = text(&h.sandboxed(&[], &find));
    security(&["delete-keychain"]);
    assert!(control.contains(SECRET), "{control}");
    assert!(!inside.contains(SECRET), "leaked: {inside}");
}

#[test]
fn outside_sockets_are_out_of_reach_and_own_ones_work() {
    let h = Home::new("sock");
    let tmux = format!("/private/tmp/tmux-wy{}", std::process::id());
    fs::create_dir_all(&tmux).unwrap();
    let (agent, shared) = (h.path("agent.sock"), PathBuf::from(&tmux).join("s"));
    let _a = UnixListener::bind(&agent).unwrap();
    let _s = UnixListener::bind(&shared).unwrap();
    for path in [&agent, &shared] {
        let dial = format!(
            "python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"{}\"); print(\"dialled\")'",
            path.display()
        );
        assert!(text(&h.plain(&dial)).contains("dialled"));
        for extra in [&["--write", "/private/tmp"][..], &["--write", "/private/tmp", "--no-net"]] {
            if path == &agent && !extra.is_empty() {
                continue;
            }
            assert!(!text(&h.sandboxed(extra, &dial)).contains("dialled"), "{}", path.display());
        }
        for extra in [&[][..], &["--no-net"]] {
            assert!(!text(&h.sandboxed(extra, &dial)).contains("dialled"), "{extra:?} {}", path.display());
        }
    }
    fs::remove_dir_all(&tmux).unwrap();
    let own = "python3 -c 'import socket; a=socket.socket(socket.AF_UNIX); a.bind(\"own.sock\"); a.listen(); socket.socket(socket.AF_UNIX).connect(\"own.sock\"); print(\"own ok\")'; rm own.sock";
    for extra in [&[][..], &["--no-net"]] {
        let o = h.sandboxed(extra, own);
        assert!(text(&o).contains("own ok"), "{}", text(&o));
    }
}

#[test]
fn other_processes_are_out_of_reach() {
    let h = Home::new("proc");
    let mut outside =
        Command::new("python3").args(["-c", "import time; time.sleep(60)"]).env("LEAK", SECRET).spawn().unwrap();
    sleep(Duration::from_secs(1));
    let pid = outside.id();
    // KERN_PROCARGS2 returns the arguments and environment of a process.
    let read = format!(
        "python3 -c 'import ctypes,sys; c=ctypes.CDLL(None); m=(ctypes.c_int*3)(1,49,{pid}); b=ctypes.create_string_buffer(65536); n=ctypes.c_size_t(65536); c.sysctl(m,3,b,ctypes.byref(n),None,0) == 0 and sys.stdout.buffer.write(b.raw[:n.value])'"
    );
    let control = text(&h.plain(&read));
    let inside = text(&h.sandboxed(&[], &read));
    h.sandboxed(&[], &format!("kill -9 {pid}"));
    let alive = outside.try_wait().unwrap().is_none();
    outside.kill().unwrap();
    outside.wait().unwrap();
    assert!(control.contains(SECRET), "{control}");
    assert!(!inside.contains(SECRET), "leaked: {inside}");
    assert!(alive, "the sandbox killed an outside process");
}

#[test]
fn nothing_can_be_started_or_saved_outside_the_sandbox() {
    let h = Home::new("escape");
    let id = std::process::id();
    let submit = |label: &str| {
        let marker = h.path(label);
        format!("launchctl submit -l {label}-{id} -- /usr/bin/touch {}", marker.display())
    };
    h.plain(&submit("control"));
    h.sandboxed(&[], &submit("inside"));
    sleep(Duration::from_secs(5));
    for label in ["control", "inside"] {
        h.plain(&format!("launchctl remove {label}-{id}"));
    }
    assert!(h.path("control").exists(), "control: launchd did not run the job");
    assert!(!h.path("inside").exists(), "launchd ran a job for the sandbox");

    // Preferences are written by a daemon on the caller's behalf.
    let real = |args: &[&str]| Command::new("defaults").args(args).output().unwrap().status.success();
    let (control, inside) = (format!("wyatt-control-{id}"), format!("wyatt-inside-{id}"));
    assert!(real(&["write", &control, "k", "v"]) && real(&["read", &control]));
    let mut c = Command::new(env!("CARGO_BIN_EXE_wyatt"));
    c.arg("exec").arg("--state").arg(h.path("state")).args(["--", "defaults", "write", &inside, "k", "v"]);
    h.run(c);
    let saved = real(&["read", &inside]);
    real(&["delete", &control]);
    assert!(!saved, "the sandbox saved a preference");
}

#[test]
fn a_missing_program_is_reported_as_such() {
    let h = Home::new("codes");
    assert_eq!(h.sandboxed(&[], "exit 7").status.code(), Some(7));
    assert_eq!(h.sandboxed(&[], "no-such-program").status.code(), Some(127));
}

// The three tests below are what a private command asks of the sandbox.

#[test]
fn without_net_nothing_gets_out() {
    let h = Home::new("nonet");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let send = format!("exec 3<>/dev/tcp/127.0.0.1/{} && echo CONNECTED", tcp.local_addr().unwrap().port());
    // Shared memory outlives the command, so a networked one could pick it up.
    let shm = |create: &str| {
        format!(
            "python3 -c 'from multiprocessing import shared_memory as m, resource_tracker as t; \
             s=m.SharedMemory(\"wy{}\", {create}, 16); t.unregister(s._name, \"shared_memory\"); print(\"OK\" + \"-MADE\")'",
            std::process::id()
        )
    };
    let unlink = format!(
        "python3 -c 'from multiprocessing import shared_memory as m; m.SharedMemory(\"wy{}\").unlink()'",
        std::process::id()
    );
    for (script, word) in [(send, "CONNECTED"), (shm("True"), "OK-MADE")] {
        assert!(text(&h.plain(&script)).contains(word), "control: {script}");
        h.plain(&unlink);
        let o = h.sandboxed(&["--no-net"], &script);
        assert!(!text(&o).contains(word), "{script}: {}", text(&o));
    }
}

#[test]
fn only_the_write_list_can_be_written() {
    let h = Home::new("narrow");
    fs::create_dir_all(h.path("other")).unwrap();
    let script = "echo a > new; echo b > sub/new; echo c > ../other/new; echo d > ../new";
    let outside = ["other/new", "new"];
    assert!(h.plain(script).status.success());
    for f in ["proj/new", "proj/sub/new", outside[0], outside[1]] {
        fs::remove_file(h.path(f)).unwrap();
    }
    h.sandboxed(&["--no-net"], script);
    assert!(h.path("proj/new").exists() && h.path("proj/sub/new").exists());
    for f in outside {
        assert!(!h.path(f).exists(), "wrote {f}");
    }
}

#[test]
fn single_files_are_hidden_one_by_one() {
    let h = Home::new("files");
    for name in ["a.csv", "b.csv", "open.csv"] {
        fs::write(h.path("proj").join(name), format!("{name}:{SECRET}")).unwrap();
    }
    let (a, b) = (h.path("proj/a.csv"), h.path("proj/b.csv"));
    let hide = ["--no-net", "--hide", a.to_str().unwrap(), "--hide", b.to_str().unwrap()];
    let o = h.sandboxed(&hide, "cat open.csv; cat a.csv b.csv; echo x > a.csv; rm -f b.csv; mv a.csv c.csv; ls");
    let t = text(&o);
    assert!(t.contains(&format!("open.csv:{SECRET}")), "{t}");
    assert!(!t.contains(&format!("a.csv:{SECRET}")) && !t.contains(&format!("b.csv:{SECRET}")), "leaked: {t}");
    assert_eq!(fs::read_to_string(&a).unwrap(), format!("a.csv:{SECRET}"));
    assert!(b.exists() && !h.path("proj/c.csv").exists(), "{t}");
}

#[test]
fn a_scratch_run_writes_its_private_tmpdir_and_nothing_else() {
    let h = Home::new("scratch");
    // Where wyatt-secrets puts it: inside the state directory, which is hidden.
    let dir = h.path("state/scratch/one");
    fs::create_dir_all(&dir).unwrap();
    fs::write(h.path("state/labels"), SECRET).unwrap();
    let script =
        "echo ok > \"$TMPDIR/t\" && cat \"$TMPDIR/t\"; python3 -c 'import tempfile; print(tempfile.mkstemp()[1])'
                  echo x > new; echo y > ../new; cat ../state/labels; echo leak >&9; echo done";
    let o = h.sandboxed(&["--no-net", "--scratch", dir.to_str().unwrap()], script);
    let t = text(&o);
    assert!(t.contains("ok\n") && t.contains("state/scratch/one/") && t.contains("done"), "{t}");
    assert!(!t.contains(SECRET), "leaked: {t}");
    assert!(!h.path("proj/new").exists() && !h.path("new").exists(), "a write survived: {t}");

    let mut c = Command::new(env!("CARGO_BIN_EXE_wyatt"));
    c.arg("exec").arg("--state").arg(h.path("state")).arg("--scratch").arg(h.path("proj")).args(["--", "true"]);
    assert_eq!(h.run(c).status.code(), Some(125), "a scratch directory with files in it was accepted");
}
