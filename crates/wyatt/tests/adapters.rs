//! `wyatt hook json`, `wyatt hook codex` and `wyatt init codex`, run for real.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const SECRET: &str = "SENTINEL-do-not-leak-4711";
const WYATT: &str = env!("CARGO_BIN_EXE_wyatt");

struct World(PathBuf);

impl World {
    fn new(name: &str) -> World {
        let d = std::env::temp_dir().join(format!("wyatt-adapters-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["home/.ssh", "home/.codex", "home/proj/src", "tmp", "state", "config"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        let w = World(fs::canonicalize(d).unwrap());
        w.write("home/.ssh/id_rsa", SECRET);
        w.write("home/proj/.env", &format!("API_KEY={SECRET}\n"));
        w.write("home/proj/src/main.rs", "fn main() {}\n");
        w
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn proj(&self) -> String {
        self.path("home/proj").display().to_string()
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
            .env("WYATT", WYATT)
            .env("WYATT_STATE", self.path("state"))
            .env("WYATT_CONFIG", self.path("config"))
            .env("TMPDIR", self.path("tmp"));
        c
    }

    fn pipe(&self, mut c: Command, input: &str) -> Output {
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    fn hook(&self, adapter: &str, input: &str) -> Output {
        let mut c = self.command(WYATT);
        c.args(["hook", adapter]);
        self.pipe(c, input)
    }

    /// One `hook json` call that must be answered.
    fn ask(&self, session: &str, event: &str, extra: Value) -> Value {
        let mut e = json!({"event": event, "session": session, "cwd": self.proj()});
        e.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let o = self.hook("json", &e.to_string());
        assert!(o.status.success(), "{}", text(&o));
        serde_json::from_slice(&o.stdout).unwrap()
    }

    fn before(&self, session: &str, kind: &str, input: Value) -> Value {
        self.ask(session, "before", json!({"kind": kind, "tool": "t", "input": input}))
    }

    /// One Codex event; `Null` if the hook said nothing.
    fn codex(&self, event: &str, extra: Value) -> Value {
        let mut e = json!({"hook_event_name": event, "session_id": "c-1", "cwd": self.proj(), "model": "m"});
        e.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let o = self.hook("codex", &e.to_string());
        assert!(o.status.success(), "{}", text(&o));
        if o.stdout.is_empty() { Value::Null } else { serde_json::from_slice(&o.stdout).unwrap() }
    }

    fn pre(&self, tool: &str, input: Value) -> Value {
        self.codex("PreToolUse", json!({"tool_name": tool, "tool_input": input, "tool_use_id": "u"}))
    }

    fn run(&self, line: &str) -> String {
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

#[test]
fn a_shell_command_comes_back_sandboxed() {
    let w = World::new("shell");
    assert!(w.ask("s", "start", json!({}))["note"].as_str().unwrap().contains("Wyatt is on"));
    let command = "cat .env ../.ssh/id_rsa; cat src/main.rs";
    assert!(w.run(command).contains(SECRET), "control");
    let a = w.before("s", "shell", json!({ "command": command, "timeout": 5 }));
    assert_eq!(a["decision"], "allow");
    assert_eq!(a["input"]["timeout"], 5);
    let out = w.run(a["input"]["command"].as_str().unwrap());
    assert!(!out.contains(SECRET) && out.contains("fn main"), "{out}");
    w.ask("s", "end", json!({}));
}

#[test]
fn each_kind_is_judged_and_the_session_closes_after_a_secret() {
    let w = World::new("kinds");
    for (kind, input) in [
        ("read", json!({"path": ".env"})),
        ("read", json!({"paths": ["src/main.rs", "../.ssh/id_rsa"]})),
        ("write", json!({"path": ".codex/hooks.json", "content": "{}"})),
        ("search", json!({"pattern": "x"})),
    ] {
        assert_eq!(w.before("s", kind, input.clone())["decision"], "deny", "{kind} {input}");
    }
    assert_eq!(w.before("s", "read", json!({"path": "src/main.rs"}))["decision"], "allow");
    assert_eq!(w.before("s", "fetch", json!({"url": "https://example.com"}))["decision"], "allow");
    assert_eq!(w.before("s", "shell", json!({"command": "wyatt-secrets true"}))["decision"], "deny");

    let token = format!("ghp_{}", "a1B2c3D4".repeat(5));
    let a = w.ask("t", "after", json!({"kind": "other", "tool": "vault", "input": {}, "output": {"v": token}}));
    assert!(a["output"]["v"].as_str().is_some_and(|v| !v.contains("a1B2c3D4")), "{a}");
    assert_eq!(w.before("t", "fetch", json!({}))["decision"], "deny");
    let mcp = w.ask("t", "before", json!({"kind": "mcp", "tool": "mail__send", "input": {}}));
    assert_eq!(mcp["decision"], "deny");
}

#[test]
fn what_cannot_be_judged_is_blocked() {
    let w = World::new("closed");
    let base = json!({"event": "before", "session": "s", "cwd": w.proj(), "kind": "shell", "input": {"command": "ls"}});
    assert!(w.hook("json", &base.to_string()).status.success(), "control");
    for (key, value) in [
        ("event", json!("later")),
        ("kind", json!("teleport")),
        ("kind", json!("read")),
        ("kind", json!("mcp")),
        ("session", json!("../x")),
        ("session", Value::Null),
        ("cwd", json!("relative")),
        ("input", json!({})),
    ] {
        let mut bad = base.clone();
        bad[key] = value.clone();
        let o = w.hook("json", &bad.to_string());
        assert_eq!(o.status.code(), Some(2), "{key}={value}: {}", text(&o));
        assert!(o.stdout.is_empty() && !o.stderr.is_empty());
    }
    for adapter in ["json", "codex"] {
        assert_eq!(w.hook(adapter, "not json").status.code(), Some(2), "{adapter}");
    }
    w.write("config/config.yaml", "no-such-key: 1\n");
    assert_eq!(w.hook("json", &base.to_string()).status.code(), Some(2));
}

fn approve_rule(w: &World) {
    w.write("config/policy.yaml", "version: 1\nrules:\n  - id: look\n    approve: ['Bash', 't']\n    reason: check\n");
}

#[test]
fn an_approval_is_asked_for_in_json_and_denied_in_codex() {
    let w = World::new("ask");
    approve_rule(&w);
    assert_eq!(w.before("s", "shell", json!({"command": "ls"}))["decision"], "ask");
    let out = &w.pre("Bash", json!({"command": "ls"}))["hookSpecificOutput"];
    assert_eq!(out["permissionDecision"], "deny");
    assert!(out["permissionDecisionReason"].as_str().unwrap().contains("cannot ask"), "{out}");
}

#[test]
fn codex_events_are_answered_in_codex_terms() {
    let w = World::new("codex");
    let start = w.codex("SessionStart", json!({"source": "startup"}));
    assert!(start["hookSpecificOutput"]["additionalContext"].is_string(), "{start}");

    let out = w.pre("Bash", json!({"command": "cat .env"}));
    let out = &out["hookSpecificOutput"];
    assert_eq!((&out["hookEventName"], &out["permissionDecision"]), (&json!("PreToolUse"), &json!("allow")));
    assert!(!w.run(out["updatedInput"]["command"].as_str().unwrap()).contains(SECRET));

    // Codex rejects a bare `allow`, so an untouched call gets no answer.
    let patch = |file: &str| json!({"command": format!("*** Begin Patch\n*** Update File: {file}\n*** End Patch")});
    assert_eq!(w.pre("apply_patch", patch("src/main.rs")), Value::Null);
    assert_eq!(w.pre("some_tool", json!({})), Value::Null);
    let moved = json!({"command": "*** Update File: src/main.rs\n*** Move to: ../.ssh/authorized_keys\n"});
    for input in [patch(".env"), patch(".codex/hooks.json"), patch("../.codex/config.toml"), moved] {
        let a = w.pre("apply_patch", input.clone());
        assert_eq!(a["hookSpecificOutput"]["permissionDecision"], "deny", "{input}");
    }
    let a = w.pre("view_image", json!({"path": ".env"}));
    assert_eq!(a["hookSpecificOutput"]["permissionDecision"], "deny");

    let token = format!("ghp_{}", "a1B2c3D4".repeat(5));
    let after = json!({"tool_name": "Bash", "tool_input": {"command": "x"}, "tool_response": format!("is {token}")});
    let a = w.codex("PostToolUse", after);
    assert_eq!(a["decision"], "block");
    assert!(!a["reason"].as_str().unwrap().contains("a1B2c3D4"), "{a}");

    assert_eq!(w.codex("Stop", json!({})), Value::Null);
    assert_eq!(w.codex("SessionEnd", json!({})), Value::Null);
    let o = w.hook("codex", r#"{"hook_event_name":"PreToolUse","session_id":"c","cwd":"/","tool_name":"apply_patch"}"#);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}

#[test]
fn the_examples_run_a_guarded_tool_loop() {
    let w = World::new("examples");
    let calls = json!([
        {"kind": "read", "tool": "read_file", "input": {"path": "src/main.rs"}},
        {"kind": "read", "tool": "read_file", "input": {"path": ".env"}},
        {"kind": "shell", "tool": "run", "input": {"command": "cat .env; echo ran"}},
    ]);
    let examples = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/adapters");
    for (program, file) in [("python3", "loop.py"), ("node", "loop.ts")] {
        let mut c = w.command(program);
        if program == "node" {
            // Node runs TypeScript itself from 22.6 on.
            let strip = "--experimental-strip-types";
            if !w.command(program).args([strip, "-e", ""]).status().is_ok_and(|s| s.success()) {
                eprintln!("skipped {file}: this node cannot run TypeScript");
                continue;
            }
            c.arg(strip);
        }
        c.arg(format!("{examples}/{file}"));
        let out = text(&w.pipe(c, &calls.to_string()));
        assert!(out.contains("fn main") && out.contains("blocked:") && out.contains("ran"), "{file}: {out}");
        assert!(!out.contains(SECRET), "{file}: {out}");
    }
}

#[test]
fn init_codex_installs_and_uninstall_restores() {
    let w = World::new("init");
    let hooks = json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "x"}]}]}});
    let hooks = format!("{}\n", serde_json::to_string_pretty(&hooks).unwrap());
    let config = "model = \"m\"\n";
    w.write("home/.codex/hooks.json", &hooks);
    w.write("home/.codex/config.toml", config);
    let run = |args: &[&str]| {
        let mut c = w.command(WYATT);
        c.args(args);
        let o = c.output().unwrap();
        assert!(o.status.success(), "{args:?}: {}", text(&o));
        text(&o)
    };
    let read = |p: &str| fs::read_to_string(w.path(p)).unwrap();

    assert!(run(&["init", "codex", "--dry-run"]).contains("hook codex"));
    assert_eq!((read("home/.codex/hooks.json"), read("home/.codex/config.toml")), (hooks.clone(), config.into()));

    assert!(run(&["init", "codex"]).contains("/hooks"));
    let got: Value = serde_json::from_str(&read("home/.codex/hooks.json")).unwrap();
    for (event, timeout) in [("PreToolUse", 30), ("PostToolUse", 30), ("SessionStart", 30), ("SessionEnd", 3)] {
        let ours = got["hooks"][event].as_array().unwrap().last().unwrap();
        assert_eq!(ours["matcher"], "*", "{event}");
        assert!(ours["hooks"][0]["command"].as_str().unwrap().ends_with("hook codex"));
        assert_eq!((&ours["hooks"][0]["onFailure"], &ours["hooks"][0]["timeout"]), (&json!("block"), &json!(timeout)));
    }
    let added = read("home/.codex/config.toml");
    assert!(added.starts_with(config) && added.contains("writable_roots = [\""), "{added}");
    run(&["init", "codex"]);
    assert_eq!(read("home/.codex/config.toml"), added, "a second run adds nothing");

    // Installed but not yet trusted, so Codex would skip it.
    let scan = || {
        let mut c = w.command(WYATT);
        c.args(["scan", "--json"]);
        serde_json::from_slice::<Value>(&c.output().unwrap().stdout).unwrap()
    };
    let r = scan();
    assert_eq!((&r["codex"]["installed"], &r["codex"]["complete"]), (&json!(true), &json!(false)), "{r}");
    assert!(r["findings"].to_string().contains("trust"), "{r}");
    let key = format!("{}:pre_tool_use:0:0", w.path("home/.codex/hooks.json").display());
    w.write("home/.codex/config.toml", &format!("{added}[hooks.state.\"{key}\"]\ntrusted_hash = \"x\"\n"));
    let r = scan();
    assert_eq!(r["codex"]["complete"], true, "{r}");
    assert_eq!(r["exposed"], false, "someone who only uses Codex is covered: {r}");
    fs::create_dir_all(w.path("home/proj/.codex")).unwrap();
    w.write("home/proj/.codex/config.toml", "[features]\nhooks = false # off\n");
    let r = scan();
    assert_eq!((&r["codex"]["complete"], &r["exposed"]), (&json!(false), &json!(true)), "{r}");

    w.write("home/.codex/config.toml", &added);
    run(&["uninstall", "codex"]);
    assert_eq!((read("home/.codex/hooks.json"), read("home/.codex/config.toml")), (hooks, config.into()));
}

#[test]
fn exec_typed_by_hand_hides_secrets_unless_told_not_to() {
    let w = World::new("exec");
    w.write("home/.codex/auth.json", "AGENT-LOGIN");
    let script = "cat .env; cat ../.ssh/id_rsa; cat ../.codex/auth.json; echo ran";
    assert!(w.run(script).contains(SECRET), "control");
    let run = |args: &[&str]| {
        let mut c = w.command(WYATT);
        c.arg("exec").args(args).args(["--", "bash", "-c", script]);
        text(&c.output().unwrap())
    };
    let plain = run(&[]);
    assert!(plain.contains("ran") && !plain.contains(SECRET) && !plain.contains("AGENT-LOGIN"), "{plain}");
    let login = w.path("home/.codex/auth.json").display().to_string();
    let out = run(&["--show", &login]);
    assert!(!out.contains(SECRET) && out.contains("AGENT-LOGIN"), "{out}");
    assert!(run(&["--expose-secrets"]).contains(SECRET));
}

/// The line the hook hands Codex, run inside Codex's own `workspace-write`
/// sandbox with the setting `wyatt init codex` adds. Skipped without Codex.
#[test]
fn the_wrapped_line_runs_inside_codex_s_sandbox() {
    if Command::new("codex").arg("--version").output().map_or(true, |o| !o.status.success()) {
        eprintln!("skipped: no codex");
        return;
    }
    // Codex makes the temp directory writable, so the state must not be in it.
    let mut w = World::new("nest");
    let cache = PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cache");
    let moved = cache.join(format!("wyatt-nest-{}", std::process::id()));
    fs::create_dir_all(&cache).unwrap();
    assert!(Command::new("cp").arg("-a").arg(&w.0).arg(&moved).status().unwrap().success());
    fs::remove_dir_all(&w.0).unwrap();
    w.0 = fs::canonicalize(moved).unwrap();
    let run = |roots: String| {
        let wrapped = w.pre("Bash", json!({"command": "cat .env; echo ran"}));
        let line = wrapped["hookSpecificOutput"]["updatedInput"]["command"].as_str().unwrap().to_string();
        let mut c = w.command("codex");
        c.env("CODEX_HOME", w.path("home/.codex"));
        c.args(["sandbox", "-c", "sandbox_mode=\"workspace-write\""]);
        c.args(["-c", &format!("sandbox_workspace_write.writable_roots=[{roots}]"), "--", "bash", "-c", &line]);
        text(&c.output().unwrap())
    };
    let with = run(format!("\"{}\"", w.path("state").display()));
    assert!(with.contains("ran") && !with.contains(SECRET), "{with}");
    let without = run(String::new());
    let ran = without.lines().any(|l| l == "ran");
    assert!(without.contains("Read-only file system") && !ran, "it must fail closed: {without}");
}

/// A project whose `clients.csv` is private.
fn with_clients(name: &str) -> World {
    let w = World::new(name);
    w.write("home/proj/clients.csv", "name,city\nMarta Vexley,Izmir\n");
    w.write("config/config.yaml", "private: [clients.csv]\n");
    w
}

#[test]
fn the_json_protocol_labels_prompts_and_shows_replies() {
    let w = with_clients("person");
    let a = w.ask("p", "prompt", json!({"prompt": "call Marta Vexley"}));
    assert_eq!((a["decision"].as_str(), a["output"].as_str()), (Some("deny"), Some("call [[NAME_1]]")));
    assert!(!a.to_string().contains("Vexley"), "{a}");
    assert_eq!(w.ask("p", "prompt", json!({"prompt": "call [[NAME_1]]"}))["decision"], "allow");
    let a = w.ask("p", "display", json!({"text": "I called [[NAME_1]]."}));
    assert_eq!(a["output"], "I called Marta Vexley.");
    assert_eq!(w.ask("p", "display", json!({"text": "done"})).get("output"), None);
    let o = w.hook("json", &json!({"event": "prompt", "session": "p", "cwd": w.proj()}).to_string());
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}

#[test]
fn codex_blocks_typed_values_and_says_how_to_read_labels() {
    let w = with_clients("codex-person");
    let a = w.codex("UserPromptSubmit", json!({"prompt": "call Marta Vexley", "turn_id": "t"}));
    assert_eq!(a["decision"], "block");
    assert!(a["reason"].as_str().unwrap().ends_with("call [[NAME_1]]") && !a.to_string().contains("Vexley"), "{a}");
    assert_eq!(w.codex("UserPromptSubmit", json!({"prompt": "call them", "turn_id": "t"})), Value::Null);
    let start = w.codex("SessionStart", json!({"source": "startup"}));
    assert!(start["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("wyatt show"), "{start}");

    w.write("config/config.yaml", "");
    let start = w.codex("SessionStart", json!({"source": "startup"}));
    assert!(!start.to_string().contains("wyatt show"), "{start}");
}
