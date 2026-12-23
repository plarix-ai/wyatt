//! `wyatt --shell-line`, the shell prefix: a command another hook put in place
//! of Wyatt's must still run in the sandbox. Lines have Claude Code's shape.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const WYATT: &str = env!("CARGO_BIN_EXE_wyatt");
const SECRET: &str = "SENTINEL-do-not-leak-4711";

struct World(PathBuf);

impl World {
    fn new(name: &str) -> World {
        let d = std::env::temp_dir().join(format!("wyatt-shell-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["home/proj", "tmp", "state", "config"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        let w = World(fs::canonicalize(d).unwrap());
        w.write("home/proj/.env", &format!("API_KEY={SECRET}\n"));
        w.write("home/proj/notes.txt", "plain notes\n");
        w.write("home/snapshot.sh", "");
        w
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn write(&self, p: &str, text: &str) {
        fs::write(self.path(p), text).unwrap();
    }

    /// The environment of a Bash tool call: no `CLAUDE_PROJECT_DIR`.
    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(self.path("home/proj"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.path("home"))
            .env("WYATT_STATE", self.path("state"))
            .env("WYATT_CONFIG", self.path("config"))
            .env("TMPDIR", self.path("tmp"))
            .env("CLAUDE_CODE_SESSION_ID", "s-1")
            .env("CLAUDE_CODE_EXECPATH", "/opt/claude/versions/9.9.9");
        c
    }

    /// What Wyatt's PreToolUse hook puts in place of `command`.
    fn wrapped(&self, command: &str) -> String {
        let event = json!({"session_id": "s-1", "hook_event_name": "PreToolUse", "cwd": self.path("home/proj"),
            "tool_name": "Bash", "tool_input": {"command": command}});
        let mut c = self.command(WYATT);
        c.args(["hook", "claude-code"]).env("CLAUDE_PROJECT_DIR", self.path("home/proj"));
        let o = pipe(c, &event.to_string());
        let answer: Value = serde_json::from_slice(&o.stdout).unwrap();
        answer["hookSpecificOutput"]["updatedInput"]["command"].as_str().unwrap().into()
    }

    /// The line Claude Code builds to run `command`.
    fn line(&self, command: &str) -> String {
        let quoted = command.replace('\'', r#"'"'"'"#);
        format!(
            "source {} 2>/dev/null || true && \\builtin shopt -u extglob 2>/dev/null || true && \
             {{ 'eval' 'case x in *[:\\;[:cntrl:]]*) :;; esac' 2>/dev/null || :; }} && \
             eval '{quoted}' < /dev/null && pwd -P >| {}",
            self.path("home/snapshot.sh").display(),
            self.path("tmp/cwd").display(),
        )
    }

    fn prefixed(&self, line: &str) -> Output {
        let mut c = self.command(WYATT);
        c.args(["--shell-line", line]);
        pipe(c, "")
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pipe(mut c: Command, input: &str) -> Output {
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn another_hooks_command_runs_in_the_sandbox() {
    let w = World::new("rewrite");
    // Both hooks answer the same call, and the other one wins.
    w.wrapped("ls");
    let line = w.line("cat .env");
    let mut control = w.command("bash");
    control.args(["-c", &line]);
    assert!(text(&control.output().unwrap()).contains(SECRET), "without the prefix it leaks");
    let o = w.prefixed(&line);
    assert!(!o.status.success() && !text(&o).contains(SECRET), "{}", text(&o));

    // Its change still works: quotes, a pipe, the exit code and the directory.
    for command in [
        "cat notes.txt; echo \"it's $((6*7))\"; exit 3",
        "cat notes.txt < /dev/null | tr a-z a-z; echo \"it's $((6*7))\"; exit 3",
    ] {
        let o = w.prefixed(&w.line(command));
        assert_eq!(text(&o), "plain notes\nit's 42\n", "{command}");
        assert_eq!(o.status.code(), Some(3));
    }
    assert!(w.prefixed(&w.line("cd /tmp")).status.success());
    assert_eq!(fs::read_to_string(w.path("tmp/cwd")).unwrap(), "/tmp\n");
}

#[test]
fn wyatts_own_line_runs_once_as_it_is() {
    let w = World::new("own");
    let line = w.line(&w.wrapped("cat notes.txt"));
    let o = w.prefixed(&line);
    assert_eq!(text(&o), "plain notes\n");
    // Used up: a second run is checked like any command and cannot start.
    assert!(!w.prefixed(&line).status.success());

    // Text added to a wrapper does not pass with it.
    let more = w.line(&format!("{}; cat .env", w.wrapped("ls")));
    let o = w.prefixed(&more);
    assert!(!text(&o).contains(SECRET), "{}", text(&o));
}

#[test]
fn a_replaced_command_wyatt_refuses_does_not_run() {
    let w = World::new("deny");
    let o = w.prefixed(&w.line("echo ran; echo wyatt-secrets x"));
    assert_eq!(o.status.code(), Some(1));
    let t = text(&o);
    assert!(t.contains("wyatt blocked") && !t.contains("ran\n"), "{t}");
}

#[test]
fn an_unknown_form_of_tool_line_is_refused() {
    let w = World::new("form");
    let snapshot = w.path("home/snapshot.sh").display().to_string();
    for line in [
        format!("source {snapshot}/shell-snapshots/snapshot-x.sh; cat .env"),
        "eval 'cat .env'".into(),
        "eval \"$X\" && pwd -P >| /tmp/x".into(),
        "eval 'cat .env' && pwd -P >| /tmp/x; cat .env".into(),
        "eval 'cat .env && pwd -P >| /tmp/x".into(),
    ] {
        let o = w.prefixed(&line);
        let t = text(&o);
        assert!(!o.status.success() && t.contains("Claude Code 9.9.9") && !t.contains(SECRET), "{line}: {t}");
    }
}

#[test]
fn hooks_and_servers_get_their_line_as_it_is() {
    let w = World::new("plain");
    let mut c = w.command(WYATT);
    c.args(["--shell-line", "read x; echo \"$x\"; cat .env; yes | head -n1; exit 7"])
        .env("CLAUDE_PROJECT_DIR", w.path("home/proj"));
    let o = pipe(c, "from stdin\n");
    assert_eq!(text(&o), format!("from stdin\nAPI_KEY={SECRET}\ny\n"));
    assert_eq!(o.status.code(), Some(7));
}
