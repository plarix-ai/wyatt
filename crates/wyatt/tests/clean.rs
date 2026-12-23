//! Output of sandboxed commands is cleaned on the way out, and the command
//! behaves as it would without that.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const NAME: &str = "Marta Vexley";
const WYATT: &str = env!("CARGO_BIN_EXE_wyatt");

struct World(PathBuf);

impl World {
    fn new(name: &str) -> World {
        let d = std::env::temp_dir().join(format!("wyatt-clean-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["home/proj", "tmp", "state", "config"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        World(fs::canonicalize(d).unwrap())
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn write(&self, p: &str, text: &str) {
        fs::write(self.path("home/proj").join(p), text).unwrap();
    }

    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(self.path("home/proj"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.path("home"))
            .env("WYATT_STATE", self.path("state"))
            .env("WYATT_CONFIG", self.path("config"))
            .env("TMPDIR", self.path("tmp"));
        c
    }

    fn hook(&self, event: &str, command: &str) -> Output {
        let input = json!({ "hook_event_name": event, "session_id": "s", "cwd": self.path("home/proj"),
            "tool_name": "Bash", "tool_input": { "command": command }, "tool_use_id": "t" });
        let mut c = self.command(WYATT);
        c.args(["hook", "claude-code"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.to_string().as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    /// The line Claude Code would run in place of `command`.
    fn line(&self, command: &str) -> String {
        let out: Value = serde_json::from_slice(&self.hook("PreToolUse", command).stdout).unwrap();
        out["hookSpecificOutput"]["updatedInput"]["command"].as_str().unwrap().to_string()
    }

    fn shell(&self, script: &str) -> Command {
        let mut c = self.command("bash");
        c.args(["-c", script]).stdin(Stdio::null());
        c
    }

    fn run(&self, command: &str) -> Output {
        self.shell(&self.line(command)).output().unwrap()
    }

    fn spawn(&self, command: &str) -> Child {
        let line = format!("exec {}", self.line(command).split_once("; ").unwrap().1);
        let line = line.split_once(" 9>").unwrap().0;
        self.shell(line).stdout(Stdio::piped()).spawn().unwrap()
    }

    fn session(&self) -> Value {
        let o = self.command(WYATT).args(["labels", "--json"]).output().unwrap();
        serde_json::from_slice::<Value>(&o.stdout).unwrap()["sessions"]["s"].clone()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn eventually(mut done: impl FnMut() -> bool) -> bool {
    (0..200).any(|_| done() || (std::thread::sleep(Duration::from_millis(25)), false).1)
}

#[test]
fn a_failed_command_prints_no_secret() {
    let w = World::new("failed");
    w.write("notes", KEY);
    let command = "cat notes; cat notes >&2; exit 3";
    assert!(stdout(&w.shell(command).output().unwrap()).contains(KEY), "control");
    let o = w.run(command);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    let cut = "[REDACTED:aws_access_key]";
    assert_eq!((stdout(&o).as_str(), stderr(&o).as_str()), (cut, cut));
    // As when the output of any call holds one: the way out closes.
    assert!(w.session()["secret"].is_object(), "{}", w.session());
    assert!(!fs::read_to_string(w.path("state/audit.jsonl")).unwrap().contains(KEY));
}

#[test]
fn private_values_come_out_as_labels() {
    let w = World::new("private");
    w.write("clients.csv", &format!("name,city\n{NAME},Izmir\n"));
    w.write("log.txt", &format!("sent to {NAME}\n"));
    w.write(".agentprivate", "clients.csv\n");
    let command = "cat log.txt; cat log.txt >&2; false";
    let o = w.run(command);
    assert_eq!(stdout(&o), "sent to [[NAME_1]]\n", "{}", stderr(&o));
    assert!(stderr(&o).starts_with("sent to [[NAME_1]]\nwyatt: private files are hidden"), "{}", stderr(&o));
    // The same value keeps its label in the next command.
    assert_eq!(stdout(&w.run("cat log.txt")), "sent to [[NAME_1]]\n");
}

#[test]
fn a_private_file_that_cannot_be_read_runs_nothing() {
    let w = World::new("unreadable");
    fs::write(w.path("home/proj/clients.csv"), b"name\n\xff\xfe\n").unwrap();
    w.write(".agentprivate", "clients.csv\n");
    let o = w.run("echo ran");
    assert!(!o.status.success() && !stdout(&o).contains("ran"), "{}", stdout(&o));
    assert!(stderr(&o).contains("clients.csv"), "{}", stderr(&o));
}

#[test]
fn exit_codes_and_the_directory_come_back() {
    let w = World::new("exit");
    for code in [0, 1, 42, 255] {
        assert_eq!(w.run(&format!("exit {code}")).status.code(), Some(code));
    }
    assert_eq!(w.run("kill -TERM $$").status.code(), Some(128 + 15));
    fs::create_dir(w.path("home/proj/sub")).unwrap();
    let line = w.line("cd sub");
    assert!(stdout(&w.shell(&format!("{line}; pwd")).output().unwrap()).ends_with("/sub\n"));
}

#[test]
fn input_binary_output_and_a_missing_newline_pass_through() {
    let w = World::new("bytes");
    let mut c = w.shell(&w.line("cat"));
    let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let sent: Vec<u8> = (0..=255).cycle().take(300_000).collect();
    let mut input = child.stdin.take().unwrap();
    let copy = sent.clone();
    let writer = std::thread::spawn(move || input.write_all(&copy).unwrap());
    let o = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(o.stdout == sent, "{} bytes came back", o.stdout.len());
    assert_eq!(stdout(&w.run("printf no-newline")), "no-newline");
}

#[test]
fn large_output_arrives_whole() {
    let w = World::new("large");
    let started = Instant::now();
    let o = w.run("seq 300000");
    let text = stdout(&o);
    assert!(text.ends_with("\n300000\n") && text.lines().count() == 300_000, "{}", text.len());
    assert!(started.elapsed() < Duration::from_secs(60));
}

#[test]
fn a_private_command_that_exits_at_once_loses_no_line() {
    let w = World::new("fast");
    w.write("clients.csv", "name\n");
    w.write(".agentprivate", "clients.csv\n");
    let line = w.line("seq 500001 520000 # clients.csv");
    let started = Instant::now();
    let o = w.shell(&line).output().unwrap();
    println!("20,000 new values took {:?}", started.elapsed());
    assert_eq!(stdout(&o).lines().count(), 20_000, "{}", stderr(&o));
    assert!(stdout(&o).lines().all(|l| l.starts_with("[[RESULT_") || l == "500001" || l == "520000"));
}

#[test]
fn a_value_in_a_very_long_line_does_not_slip_through_a_cut() {
    let w = World::new("long");
    // A key every 1000 bytes of one 400 KB line, so some lie on every cut.
    let script = format!("for i in $(seq 400); do printf '%0979d {KEY} ' 0; done");
    let out = stdout(&w.run(&script));
    assert!(!out.contains("AKIA") && !out.contains("EXAMPLE"), "a key or a part of it came out");
    assert_eq!(out.matches("[REDACTED:aws_access_key]").count(), 400);
    assert_eq!(out.matches('0').count(), 400 * 979);
}

#[test]
fn a_stream_is_passed_on_as_it_comes() {
    let w = World::new("stream");
    let mut child = w.spawn("echo first; sleep 30; echo last");
    let mut line = String::new();
    let started = Instant::now();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line, "first\n");
    assert!(started.elapsed() < Duration::from_secs(10));
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Ends a command that ticks into a file, and checks that the ticking stops.
fn ends(name: &str, signal: &str) {
    let w = World::new(name);
    let mut child = w.spawn("echo up; while :; do echo >> ticks; sleep 0.05; done");
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut String::new()).unwrap();
    let ticks = || fs::metadata(w.path("home/proj/ticks")).map_or(0, |m| m.len());
    assert!(eventually(|| ticks() > 1), "control");
    assert!(Command::new("kill").args([signal, &child.id().to_string()]).status().unwrap().success());
    child.wait().unwrap();
    let stopped = eventually(|| {
        let before = ticks();
        std::thread::sleep(Duration::from_millis(300));
        before == ticks()
    });
    assert!(stopped, "{signal} left the command running");
}

#[test]
fn a_termination_signal_reaches_the_command() {
    ends("term", "-TERM");
}

#[cfg(target_os = "linux")]
#[test]
fn killing_the_outer_process_outright_ends_the_command() {
    ends("kill", "-KILL");
}

#[test]
fn a_trap_in_the_command_still_prints() {
    let w = World::new("trap");
    let mut child = w.spawn("trap 'echo caught; exit 7' TERM; echo up; while :; do sleep 0.05; done");
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut String::new()).unwrap();
    assert!(Command::new("kill").arg(child.id().to_string()).status().unwrap().success());
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    assert_eq!((rest.as_str(), child.wait().unwrap().code()), ("caught\n", Some(7)));
}

#[test]
fn background_processes_go_on_after_the_command_and_stay_clean() {
    let w = World::new("background");
    w.write("notes", KEY);
    let line = w.line("(sleep 1; cat notes; echo; echo late) & echo now");
    let started = Instant::now();
    assert!(w.shell(&format!("{{ {line}; }} > out 2>&1")).status().unwrap().success());
    assert!(started.elapsed() < Duration::from_millis(900), "waited for the background");
    let out = || fs::read_to_string(w.path("home/proj/out")).unwrap();
    assert_eq!(out(), "now\n");
    assert!(eventually(|| out().ends_with("late\n")), "{}", out());
    assert_eq!(out(), "now\n[REDACTED:aws_access_key]\nlate\n");
}

#[test]
fn a_secrets_command_is_still_redacted_and_private_values_masked() {
    let w = World::new("secrets");
    w.write(".env", "API_TOKEN=s3cr3t-value-4711\n");
    w.write("clients.csv", &format!("name\n{NAME}\n"));
    w.write("log.txt", NAME);
    w.write(".agentprivate", "clients.csv\n");
    let o = w.run("wyatt-secrets cat .env log.txt");
    let out = stdout(&o);
    assert!(out.starts_with("API_TOKEN=[REDACTED:") && out.ends_with("]\n[[NAME_1]]"), "{out}{}", stderr(&o));
}
