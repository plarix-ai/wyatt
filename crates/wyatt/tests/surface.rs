//! Where a person or another program meets private values: the screen, typed
//! prompts, and `wyatt show`, `label`, `private` and `trust`.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::ptr::null_mut;

use serde_json::{Value, json};

const WYATT: &str = env!("CARGO_BIN_EXE_wyatt");
const NAME: &str = "Marta Vexley";
const TABLE: &str = "name,email,balance\nMarta Vexley,marta.vexley@example.com,1840.50\n";

struct World(PathBuf);

impl World {
    fn new(name: &str) -> World {
        let d = std::env::temp_dir().join(format!("wyatt-surface-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["home/proj", "tmp", "state", "config"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        let w = World(fs::canonicalize(d).unwrap());
        w.write("home/proj/clients.csv", TABLE);
        w.write("config/config.yaml", "private: [clients.csv]\n");
        w
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn write(&self, p: &str, text: &str) {
        fs::write(self.path(p), text).unwrap();
    }

    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(self.path("home/proj"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.path("home"))
            .env("CLAUDE_PROJECT_DIR", self.path("home/proj"))
            .env("WYATT_STATE", self.path("state"))
            .env("WYATT_CONFIG", self.path("config"))
            .env("TMPDIR", self.path("tmp"));
        c
    }

    fn pipe(&self, args: &[&str], input: &str) -> Output {
        let mut c = self.command(WYATT);
        c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }

    fn event(&self, name: &str, extra: Value) -> Output {
        let mut e = json!({"session_id": "s-1", "hook_event_name": name, "cwd": self.path("home/proj")});
        e.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        self.pipe(&["hook", "claude-code"], &e.to_string())
    }

    fn prompt(&self, text: &str) -> Output {
        self.event("UserPromptSubmit", json!({ "prompt": text }))
    }

    fn display(&self, delta: &str) -> Output {
        self.event("MessageDisplay", json!({"delta": delta, "index": 0, "final": true}))
    }

    /// The label the vault gives `NAME`, made by typing it.
    fn label(&self) -> String {
        let o = self.prompt(NAME);
        let reason = json_of(&o)["reason"].as_str().unwrap().to_string();
        reason.lines().last().unwrap().to_string()
    }

    /// What a shell command of the agent prints.
    fn agent_runs(&self, command: &str) -> String {
        let o = self.event("PreToolUse", json!({"tool_name": "Bash", "tool_input": {"command": command}}));
        let answer = json_of(&o);
        let line = answer["hookSpecificOutput"]["updatedInput"]["command"].as_str().unwrap();
        let mut c = self.command("bash");
        c.args(["-c", line]);
        text(&c.output().unwrap())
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

fn json_of(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(o)))
}

fn silent(o: &Output) {
    assert!(o.status.success() && o.stdout.is_empty(), "{}", text(o));
}

#[test]
fn a_prompt_with_a_private_value_comes_back_labeled() {
    let w = World::new("prompt");
    let o = w.prompt("<pasted_content id=\"1\">\nMail marta vexley about 1840.50\n</pasted_content id=\"1\">");
    assert!(o.status.success(), "{}", text(&o));
    let answer = json_of(&o);
    assert_eq!(answer["decision"], "block");
    assert_eq!(answer["hookSpecificOutput"]["suppressOriginalPrompt"], true);
    let reason = answer["reason"].as_str().unwrap();
    assert!(reason.ends_with("\n\nMail [[NAME_1]] about [[BALANCE_1]]"), "{reason}");
    assert!(!text(&o).to_lowercase().contains("vexley") && !text(&o).contains("1840"), "{}", text(&o));

    silent(&w.prompt("Mail [[NAME_1]] about [[BALANCE_1]]"));
    silent(&w.prompt("add a test for the parser"));
}

#[test]
fn a_prompt_is_blocked_when_a_private_file_cannot_be_read() {
    let w = World::new("broken");
    fs::write(w.path("home/proj/clients.csv"), b"name\n\xff\xfe\n").unwrap();
    let o = w.prompt("hello");
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("clients.csv"), "{}", text(&o));
}

#[test]
fn a_project_without_private_files_is_left_alone() {
    let w = World::new("none");
    w.write("config/config.yaml", "");
    silent(&w.prompt(NAME));
    silent(&w.display("[[NAME_1]]\n"));
}

#[test]
fn the_screen_shows_values_and_never_blocks() {
    let w = World::new("display");
    let label = w.label();
    let o = w.display(&format!("Dear {label}, see [[LINK_1]].\n"));
    let answer = json_of(&o);
    assert_eq!(answer["hookSpecificOutput"]["hookEventName"], "MessageDisplay");
    assert_eq!(answer["hookSpecificOutput"]["displayContent"], format!("Dear {NAME}, see [[LINK_1]].\n"));
    silent(&w.display("nothing to fill in\n"));
    silent(&w.display(""));

    // A damaged vault leaves the label on the screen.
    for file in fs::read_dir(w.path("state/vault")).unwrap() {
        fs::write(file.unwrap().path(), "{").unwrap();
    }
    silent(&w.display(&label));
}

/// What `args` prints when its standard output is a terminal.
fn on_a_terminal(w: &World, args: &[&str]) -> String {
    let (mut main, mut side) = (0, 0);
    // SAFETY: openpty fills the two descriptors, which the files then own.
    let (mut main, side) = unsafe {
        assert_eq!(libc::openpty(&mut main, &mut side, null_mut(), null_mut(), null_mut()), 0);
        (File::from_raw_fd(main), File::from_raw_fd(side))
    };
    // The command is dropped here, so the terminal closes when the child ends.
    let mut child = w.command(WYATT).args(args).stdout(side).spawn().unwrap();
    let mut out = Vec::new();
    // Linux ends a closed terminal with an error, after the data.
    let _ = main.read_to_end(&mut out);
    assert!(child.wait().unwrap().success());
    String::from_utf8(out).unwrap()
}

#[test]
fn escape_codes_in_a_value_do_not_reach_the_terminal() {
    let w = World::new("escape");
    let value = "Eve\x1b[2J\rMallory";
    assert!(w.pipe(&["private", "add", value], "").status.success());
    w.write("home/proj/answer.txt", "[[VALUE_1]]\ttab\r\n");
    let safe = "Eve\u{fffd}[2J\u{fffd}Mallory";

    let o = w.display("[[VALUE_1]]\n");
    assert_eq!(json_of(&o)["hookSpecificOutput"]["displayContent"], format!("{safe}\n"));
    let seen = on_a_terminal(&w, &["show", "answer.txt"]);
    assert_eq!(seen.replace('\r', ""), format!("{safe}\ttab\n"));
    // A pipe gets it exactly.
    assert_eq!(text(&w.pipe(&["show", "answer.txt"], "")), format!("{value}\ttab\r\n"));
}

#[test]
fn show_label_and_private_work_for_the_person() {
    let w = World::new("cli");
    let o = w.pipe(&["private", "add", "Oren Talbrook"], "");
    assert!(o.status.success() && !text(&o).contains("Oren"), "{}", text(&o));
    assert!(text(&o).contains("[[NAME_1]]"), "{}", text(&o));

    let o = w.pipe(&["label"], "Oren Talbrook and Marta Vexley paid.\n");
    assert_eq!(text(&o), "[[NAME_1]] and [[NAME_2]] paid.\n");
    let labeled = text(&o);
    assert_eq!(text(&w.pipe(&["show"], &labeled)), "Oren Talbrook and Marta Vexley paid.\n");
    w.write("home/proj/answer.txt", &labeled);
    assert_eq!(text(&w.pipe(&["show", "answer.txt"], "")), "Oren Talbrook and Marta Vexley paid.\n");

    let o = w.pipe(&["label", "--text"], "write kim@corp.example today");
    assert_eq!(text(&o), "write [[EMAIL_1]] today");
    let o = w.pipe(&["label", "--table"], "name,city\nAda,Izmir\n");
    assert_eq!(text(&o), "name,city\n[[NAME_3]],[[CITY_1]]\n");

    let list = text(&w.pipe(&["private", "list"], ""));
    assert!(list.contains("clients.csv") && list.contains("[[NAME_1]]") && list.contains("CITY"), "{list}");
    assert!(!list.contains("Oren") && !list.contains("Izmir"), "{list}");
    let list = text(&w.pipe(&["private", "list", "--show"], ""));
    assert!(list.contains("Oren Talbrook") && list.contains("Izmir"), "{list}");
    assert!(!w.pipe(&["private", "add", "  "], "").status.success());
}

#[test]
fn the_agent_cannot_show_values() {
    let w = World::new("agent");
    let label = w.label();
    w.write("home/proj/answer.txt", &format!("{label}\n"));
    // Without the sandbox it works.
    assert_eq!(text(&w.pipe(&["show", "answer.txt"], "")), format!("{NAME}\n"));

    let event = json!({"session_id": "s-1", "hook_event_name": "MessageDisplay", "cwd": w.path("home/proj"),
        "delta": label});
    w.write("home/proj/event.json", &event.to_string());
    for command in [
        format!("'{WYATT}' show answer.txt"),
        format!("echo '{label}' | '{WYATT}' show"),
        format!("'{WYATT}' private list --show"),
        format!("'{WYATT}' hook claude-code < event.json"),
        // The command a private run gets: it names the label.
        format!("'{WYATT}' show answer.txt # {label}"),
        // The broker's kind of command.
        format!("git -c alias.x='!{WYATT} show answer.txt' x"),
    ] {
        let out = w.agent_runs(&command);
        assert!(!out.contains("Vexley"), "{command}: {out}");
    }
}

#[test]
fn trust_takes_the_private_labels_off_a_file() {
    let w = World::new("trust");
    w.write("home/proj/out.txt", "x");
    let file = w.path("home/proj/out.txt").display().to_string();
    let label = json!({"reason": "r", "time": 0});
    w.write("state/files.json", &json!({ &file: {"private": label, "private_table": label} }).to_string());
    let o = w.pipe(&["trust", "out.txt"], "");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read_to_string(w.path("state/files.json")).unwrap(), "{}");
}
