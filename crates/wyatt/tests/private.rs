//! Private files through the real hook, the real binary and the real kernel.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const WYATT: &str = env!("CARGO_BIN_EXE_wyatt");

const CLIENTS: &str = "name,email,balance\n\
    Marta Vexley,marta.vexley@example.com,1840.50\n\
    Oren Talbrook,oren@example.com,92.10\n\
    $(touch pwned),x@example.com,27310.00\n\
    Liam O'Brien,liam@example.com,15.25\n\
    \"Kim \"\"Ace\"\" Lee\",kim@example.com,7.75\n";

const VALUES: [&str; 6] = ["Vexley", "marta", "1840.50", "Talbrook", "27310", "Brien"];

struct World(PathBuf);

impl World {
    fn new(name: &str) -> World {
        let d = std::env::temp_dir().join(format!("wyatt-private-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["home/.claude", "home/proj", "state", "config"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        let w = World(fs::canonicalize(d).unwrap());
        w.write("home/proj/clients.csv", CLIENTS);
        w.write("config/config.yaml", "private: [clients.csv]\n");
        w
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn read(&self, p: &str) -> String {
        fs::read_to_string(self.path("home/proj").join(p)).unwrap()
    }

    fn write(&self, p: &str, text: &str) {
        fs::write(self.path(p), text).unwrap();
    }

    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(self.path("home/proj"))
            .env("HOME", self.path("home"))
            .env("WYATT_STATE", self.path("state"))
            .env("WYATT_CONFIG", self.path("config"))
            .env("CLAUDE_PROJECT_DIR", self.path("home/proj"))
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CARGO_HOME");
        c
    }

    fn event(&self, event: &str, extra: Value) -> Value {
        let mut e = json!({
            "session_id": "s1", "hook_event_name": event, "permission_mode": "auto",
            "cwd": self.path("home/proj"),
        });
        e.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let mut c = self.command(WYATT);
        c.args(["hook", "claude-code"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        child.stdin.take().unwrap().write_all(e.to_string().as_bytes()).unwrap();
        let o = child.wait_with_output().unwrap();
        if !o.status.success() {
            return json!({ "blocked": text(&o) });
        }
        if o.stdout.is_empty() { Value::Null } else { serde_json::from_slice(&o.stdout).unwrap() }
    }

    fn pre(&self, tool: &str, input: Value) -> Value {
        let extra = json!({ "tool_name": tool, "tool_input": input, "tool_use_id": "toolu_1" });
        let answer = self.event("PreToolUse", extra);
        assert!(answer["blocked"].is_null(), "{answer}");
        answer["hookSpecificOutput"].clone()
    }

    /// The command Claude Code would run in place of `command`.
    fn rewrite(&self, command: &str) -> String {
        let out = self.pre("Bash", json!({ "command": command }));
        assert_eq!(out["permissionDecision"], "allow", "{out}");
        out["updatedInput"]["command"].as_str().unwrap().to_string()
    }

    fn shell(&self, line: &str) -> Command {
        let mut c = self.command("bash");
        c.args(["-c", line]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c
    }

    fn bash(&self, command: &str) -> Output {
        let o = self.shell(&self.rewrite(command)).output().unwrap();
        assert_ne!(o.status.code(), Some(125), "sandbox setup failed: {}", text(&o));
        o
    }

    fn out(&self, command: &str) -> String {
        text(&self.bash(command))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// The label that stands in the line of `output` that `at` picks, in a column.
fn cell(output: &str, line: usize, column: usize) -> String {
    output.lines().nth(line).unwrap().split(',').nth(column).unwrap().to_string()
}

fn hidden(output: &str) {
    for value in VALUES {
        assert!(!output.contains(value), "{value} in {output}");
    }
}

#[test]
fn reading_summing_and_rewriting() {
    let w = World::new("work");
    let shown = w.out("cat clients.csv");
    hidden(&shown);
    assert!(shown.starts_with("name,email,balance\n[[NAME_1]],[[EMAIL_1]],[[BALANCE_1]]\n"), "{shown}");

    let sum = w.out("awk -F, 'NR>1 {s+=$NF} END {printf \"%.2f\\n\", s}' clients.csv");
    assert_eq!(sum, "[[RESULT_1]]\n");

    let name = cell(&shown, 1, 0);
    let o = w.out(&format!("echo 'Dear {name}, total [[RESULT_1]]' > letter.txt; cat letter.txt # clients.csv"));
    hidden(&o);
    assert_eq!(w.read("letter.txt"), "Dear Marta Vexley, total 29265.60\n");
    // Values in a command, rewritten file: the file holds the real ones.
    w.out(&format!("sed -i 's/{name}/Ada Vexley-Lund/' clients.csv"));
    assert!(w.read("clients.csv").contains("\nAda Vexley-Lund,marta.vexley@example.com,"));
}

#[test]
fn a_hostile_name_never_runs() {
    let w = World::new("hostile");
    let shown = w.out("cat clients.csv");
    let bad = cell(&shown, 3, 0);
    w.out(&format!("echo \"Dear {bad}\" > bad.txt; echo {bad}; echo \"echo {bad}\" > run.sh"));
    assert!(!w.path("home/proj/pwned").exists());
    assert_eq!(w.read("bad.txt"), "Dear $(touch pwned)\n");
    // A script keeps the label, so running it later runs nothing either.
    assert_eq!(w.read("run.sh"), format!("echo {bad}\n"));
    // Control: the same text in a shell without Wyatt does run.
    w.command("bash").args(["-c", "echo \"Dear $(touch pwned)\""]).output().unwrap();
    assert!(w.path("home/proj/pwned").exists());
}

#[test]
fn no_network_in_a_private_command() {
    let w = World::new("net");
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    server.set_nonblocking(true).unwrap();
    let send = format!("cat clients.csv > /dev/tcp/127.0.0.1/{port}");
    assert!(w.command("bash").args(["-c", &send]).status().unwrap().success());
    let (mut got, _) = server.accept().unwrap();
    let mut body = String::new();
    got.set_nonblocking(false).unwrap();
    got.read_to_string(&mut body).unwrap();
    assert!(body.contains("Vexley"), "the control must arrive");

    assert!(!w.bash(&send).status.success());
    assert!(server.accept().is_err(), "a private command reached the network");
}

#[test]
fn only_a_named_file_can_be_read() {
    let w = World::new("named");
    let o = w.bash("cat cli*.csv");
    assert!(!o.status.success());
    hidden(&text(&o));
    assert!(text(&o).contains("private files are hidden"), "{}", text(&o));
    // Control.
    let plain = w.command("bash").args(["-c", "cat cli*.csv"]).output().unwrap();
    assert!(text(&plain).contains("Vexley"));
}

#[test]
fn a_script_that_only_names_the_file_is_not_private() {
    let w = World::new("script");
    w.write("home/proj/count.sh", "wc -l clients.csv\n");
    let o = w.bash("bash count.sh");
    assert!(!o.status.success(), "{}", text(&o));
    // The model wrote it in a command of its own, so it stays readable.
    w.out("printf 'wc -l clients.csv\\n' > again.sh # clients.csv");
    let again = w.out("cat again.sh");
    assert!(again.contains("wc -l"), "{again}");
}

#[test]
fn a_file_written_from_private_data_is_hidden_from_the_network() {
    let w = World::new("written");
    w.out("head -2 clients.csv > copy.txt; mkdir d; cp clients.csv d/x; chmod 000 d");
    // Not named, so not a private command.
    let o = w.bash("cat cop*");
    assert!(!o.status.success());
    hidden(&text(&o));
    let o = w.bash("cat d/*");
    hidden(&text(&o));
    // Named, it is used like any private file.
    let shown = w.out("cat copy.txt");
    hidden(&shown);
    assert!(shown.contains("[[NAME_1]]"), "{shown}");
}

#[test]
fn nothing_outlives_a_private_command_and_temp_is_its_own() {
    let w = World::new("sealed");
    w.out("(sleep 1; cp clients.csv late.txt) >/dev/null 2>&1 & echo done # clients.csv");
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert!(!w.path("home/proj/late.txt").exists());
    let shared = std::env::temp_dir().join(format!("wyatt-private-leak-{}", std::process::id()));
    w.out(&format!("cp clients.csv {}", shared.display()));
    assert!(!shared.exists(), "a private command wrote to the shared temp directory");
    let tmp = w.out("t=$(mktemp) && cp clients.csv \"$t\" && wc -l < \"$t\"");
    assert!(!tmp.contains("No such"), "{tmp}");
}

#[test]
fn a_failed_command_is_masked_too() {
    let w = World::new("failed");
    let o = w.bash("cat clients.csv >&2; exit 3");
    assert_eq!(o.status.code(), Some(3));
    hidden(&text(&o));
}

#[test]
fn quotes_survive_a_json_file() {
    let w = World::new("json");
    let shown = w.out("cat clients.csv");
    let ace = w.out(r#"sed -n '6{s/^"//; s/",.*//; s/""/"/g; p}' clients.csv"#);
    let (obrien, ace) = (cell(&shown, 4, 0), ace.trim_end());
    w.out(&format!("printf '{{\"a\": \"%s\", \"b\": \"%s\"}}' '{obrien}' '{ace}' > names.json"));
    let names: Value = serde_json::from_str(&w.read("names.json")).unwrap();
    assert_eq!((names["a"].as_str(), names["b"].as_str()), (Some("Liam O'Brien"), Some("Kim \"Ace\" Lee")));
}

#[test]
fn two_commands_at_once_never_share_a_label() {
    let w = World::new("twice");
    let run = |word: &str| {
        let script = format!("for i in $(seq 1 200); do echo {word}$((i*7919)); sleep 0.002; done # clients.csv");
        // The words are built at run time, so the model has not seen them.
        w.shell(&w.rewrite(&script)).spawn().unwrap()
    };
    let (a, b) = (run("qa"), run("qb"));
    let (a, b) = (a.wait_with_output().unwrap(), b.wait_with_output().unwrap());
    let vault = fs::read_dir(w.path("state/vault")).unwrap().next().unwrap().unwrap().path();
    let vault: Value = serde_json::from_slice(&fs::read(vault).unwrap()).unwrap();
    for (o, word) in [(a, "qa"), (b, "qb")] {
        let out = String::from_utf8(o.stdout).unwrap();
        let got: Vec<&str> = out
            .lines()
            .map(|l| vault["labels"][l.trim_matches(['[', ']'])].as_str().unwrap_or_else(|| panic!("{l}")))
            .collect();
        let want: Vec<String> = (1..=200).map(|i| format!("{word}{}", i * 7919)).collect();
        assert_eq!(got, want);
    }
}

#[test]
fn file_tools_and_other_commands() {
    let w = World::new("tools");
    let file = w.path("home/proj/clients.csv");
    for (tool, input) in [
        ("Read", json!({ "file_path": file })),
        ("Write", json!({ "file_path": file, "content": "x" })),
        ("Edit", json!({ "file_path": file, "old_string": "a", "new_string": "b" })),
        ("Grep", json!({ "pattern": "a" })),
    ] {
        let out = w.pre(tool, input);
        assert_eq!(out["permissionDecision"], "deny", "{tool}");
        assert!(out["permissionDecisionReason"].as_str().unwrap().contains("names the file"), "{out}");
    }
    w.out("cat clients.csv");
    let out = w.pre("Write", json!({ "file_path": w.path("home/proj/a.txt"), "content": "Hi [[NAME_1]]" }));
    assert_eq!(out["permissionDecision"], "deny");
    let out = w.pre("Bash", json!({ "command": "wyatt-secrets cat clients.csv" }));
    assert_eq!(out["permissionDecision"], "deny");

    let extra = json!({ "tool_name": "Bash", "tool_input": { "command": "x" },
        "tool_response": { "stdout": "cc Marta Vexley", "stderr": "" } });
    let out = w.event("PostToolUse", extra)["hookSpecificOutput"].clone();
    assert_eq!(out["updatedToolOutput"]["stdout"], "cc [[NAME_1]]", "{out}");

    let start = w.event("SessionStart", json!({ "source": "startup" }));
    assert!(start["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("[[NAME_1]]"));
}

#[test]
fn what_cannot_be_masked_blocks() {
    let w = World::new("closed");
    let call = json!({ "tool_name": "Bash", "tool_input": { "command": "cat clients.csv" }, "tool_use_id": "t" });
    w.write("home/proj/clients.csv", &"a,b\n".repeat(3 << 20));
    let big = w.event("PreToolUse", call.clone());
    assert!(big["blocked"].as_str().unwrap().contains("12.0 MB"), "{big}");
    fs::write(w.path("home/proj/clients.csv"), [0xff, 0xfe, 0x00]).unwrap();
    let bad = w.event("PreToolUse", call);
    assert!(bad["blocked"].as_str().unwrap().contains("clients.csv"), "{bad}");
}
