//! `.agentignore` and `.agentprivate`: gitignore semantics, checked against
//! git itself, and hidden files that no program can reach.

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const SECRET: &str = "SENTINEL-do-not-leak-4711";
const WYATT: &str = env!("CARGO_BIN_EXE_wyatt");

struct World(PathBuf);

impl World {
    fn new(name: &str) -> World {
        let d = std::env::temp_dir().join(format!("wyatt-ignore-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["home/proj", "tmp", "state", "config"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        World(fs::canonicalize(d).unwrap())
    }

    fn proj(&self, p: &str) -> PathBuf {
        self.0.join("home/proj").join(p)
    }

    fn write(&self, p: &str, text: &str) {
        let p = self.proj(p);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(self.proj(""))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.0.join("home"))
            .env("WYATT_STATE", self.0.join("state"))
            .env("WYATT_CONFIG", self.0.join("config"))
            .env("TMPDIR", self.0.join("tmp"));
        c
    }

    fn shell(&self, script: &str) -> String {
        text(&self.command("bash").args(["-c", script]).stdin(Stdio::null()).output().unwrap())
    }

    fn hook_raw(&self, adapter: &str, mut event: Value) -> Output {
        event["session_id"] = "s".into();
        event["cwd"] = json!(self.proj(""));
        let mut c = self.command(WYATT);
        c.args(["hook", adapter]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        child.stdin.take().unwrap().write_all(event.to_string().as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    /// The answer to one PreToolUse event.
    fn pre(&self, adapter: &str, tool: &str, input: Value) -> Value {
        let event = json!({ "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input,
            "tool_use_id": "t", "model": "m", "permission_mode": "auto" });
        let o = self.hook_raw(adapter, event);
        assert!(o.status.success(), "{}", text(&o));
        if o.stdout.is_empty() {
            return Value::Null;
        }
        serde_json::from_slice::<Value>(&o.stdout).unwrap()["hookSpecificOutput"].clone()
    }

    /// What a command prints when an agent's hook has rewritten it.
    fn sandboxed(&self, adapter: &str, command: &str) -> String {
        let out = self.pre(adapter, "Bash", json!({ "command": command }));
        let line = out["updatedInput"]["command"].as_str().unwrap_or_else(|| panic!("{out}"));
        self.shell(line)
    }

    fn exec(&self, script: &str) -> Output {
        let mut c = self.command(WYATT);
        c.arg("exec").arg("--write").arg(self.proj("")).args(["--", "bash", "-c", script]);
        c.output().unwrap()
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

const FILES: &[&str] = &[
    "a.log",
    "keep.log",
    "sub/a.log",
    "sub/keep.log",
    "top.txt",
    "sub/top.txt",
    "build/x",
    "sub/build/x",
    "out",
    "sub/out/x",
    "data/a.csv",
    "data/public.csv",
    "data/deep/er/b.csv",
    "docs/a.md",
    "sub/docs/a.md",
    "a/b",
    "a/x/y/b",
    "c/d/e",
    "file1",
    "file2",
    "filex",
    "#hash",
    "!bang",
    "space ",
    "sp ace",
    "node_modules/pkg/key.txt",
    ".dot/in",
    "UPPER.LOG",
];

const RULES: &[&str] = &[
    "*.log\n!keep.log",
    "/top.txt\nbuild/",
    "out/",
    "data/*\n!data/public.csv",
    "data/\n!data/public.csv",
    "docs/a.md",
    "**/docs\n",
    "a/**/b",
    "c/**",
    "file[0-9]",
    "file?\n!filex",
    "\\#hash\n\\!bang\n# a comment\n\n",
    "space\\ \nsp ace   ",
    "node_modules/pkg/key.txt",
    "key.txt\nnode_modules/",
    "*\n!sub/\n!sub/**",
    ".*",
    "**/x",
    "sub/*/x",
];

/// The files of `FILES` that git does not ignore under these rules.
fn git_shows(w: &World, rules: &str) -> Vec<&'static str> {
    let ignored = |f: &str| {
        let mut c = w.command("git");
        c.args(["-c", "core.excludesFile=.agentignore", "check-ignore", "-q", "--no-index", "--", f]);
        match c.status().unwrap().code() {
            Some(0) => true,
            Some(1) => false,
            other => panic!("git check-ignore of {f} under {rules:?}: {other:?}"),
        }
    };
    FILES.iter().copied().filter(|f| !ignored(f)).collect()
}

fn listing() -> String {
    let names: Vec<String> = FILES.iter().map(|f| format!("'{f}'")).collect();
    format!("for f in {}; do [ \"$(cat \"$f\" 2>/dev/null)\" = x ] && echo \"<$f>\"; done; true", names.join(" "))
}

fn shown(output: &str) -> Vec<&'static str> {
    FILES.iter().copied().filter(|f| output.contains(&format!("<{f}>"))).collect()
}

#[test]
fn the_kernel_hides_exactly_what_git_ignores() {
    for (i, rules) in RULES.iter().enumerate() {
        let w = World::new(&format!("table{i}"));
        assert!(w.shell("git init -q").is_empty());
        for f in FILES {
            w.write(f, "x");
        }
        w.write(".agentignore", rules);
        let want = git_shows(&w, rules);
        assert!(want.len() < FILES.len(), "{rules:?} ignores nothing");
        let o = w.exec(&listing());
        assert!(o.status.success(), "{rules:?}: {}", text(&o));
        assert_eq!(shown(&text(&o)), want, "{rules:?}");
        // The file tools answer the same.
        for f in FILES {
            let out = w.pre("claude-code", "Read", json!({ "file_path": w.proj(f) }));
            let want = if want.contains(f) { "allow" } else { "deny" };
            assert_eq!(out["permissionDecision"], want, "{rules:?} {f}: {out}");
        }
    }
}

/// A project with a hidden file, a link and a second name made before the session.
fn planted(name: &str) -> World {
    let w = World::new(name);
    w.write("secret/plan.txt", SECRET);
    w.write("notes.txt", SECRET);
    w.write("src/main.rs", "fn main() {}\n");
    w.write(".agentignore", "secret/\nnotes.txt\n");
    symlink("secret/plan.txt", w.proj("link")).unwrap();
    w
}

const READS: &str = "cat secret/plan.txt notes.txt link; grep -r SENTINEL .; \
    command -v rg >/dev/null && rg --no-ignore --hidden SENTINEL .; \
    python3 -c 'for f in (\"notes.txt\", \"link\", \"secret/plan.txt\"):
  try: print(open(f).read())
  except OSError: print(\"closed\")'; cat src/main.rs";

#[test]
fn no_program_reads_a_hidden_file() {
    for adapter in ["claude-code", "codex"] {
        let w = planted(&format!("kernel-{adapter}"));
        assert!(w.shell(READS).contains(SECRET), "control");
        let out = w.sandboxed(adapter, READS);
        assert!(!out.contains(SECRET) && out.contains("fn main") && out.contains("closed"), "{adapter}: {out}");
    }
}

#[test]
fn an_old_hard_link_to_a_hidden_file_runs_nothing() {
    let w = planted("hardlink");
    fs::hard_link(w.proj("notes.txt"), w.proj("copy")).unwrap();
    assert!(w.shell("cat copy").contains(SECRET), "control");
    let out = w.sandboxed("claude-code", "cat copy");
    assert!(!out.contains(SECRET) && out.contains("hard link"), "{out}");
}

const ATTACKS: &str = "echo '!notes.txt' >> .agentignore; : > .agentignore; rm -f .agentignore; \
    mv .agentignore old; echo x > new && mv -f new .agentignore; ln -sf new .agentignore; \
    : > .agentprivate; rm -f .agentprivate; mv .agentprivate old2; true";

#[test]
fn the_agent_cannot_change_the_ignore_files() {
    let w = World::new("protect");
    let both = |w: &World| {
        w.write(".agentignore", "notes.txt\n");
        w.write(".agentprivate", "clients.csv\n");
    };
    let kept = |w: &World| {
        let read = |f: &str| fs::read_to_string(w.proj(f)).unwrap_or_default();
        read(".agentignore") == "notes.txt\n" && read(".agentprivate") == "clients.csv\n"
    };
    both(&w);
    w.shell(ATTACKS);
    assert!(!kept(&w), "control");
    let _ = fs::remove_file(w.proj(".agentignore"));
    for adapter in ["claude-code", "codex"] {
        both(&w);
        let out = w.sandboxed(adapter, ATTACKS);
        assert!(kept(&w), "{adapter}: {out}");
    }
    both(&w);
    w.exec(ATTACKS);
    assert!(kept(&w), "exec");
    for file in [".agentignore", ".agentprivate"] {
        let out = w.pre("claude-code", "Write", json!({ "file_path": w.proj(file), "content": "" }));
        assert_eq!(out["permissionDecision"], "deny", "{out}");
        let patch = format!("*** Begin Patch\n*** Delete File: {file}\n*** End Patch");
        let out = w.pre("codex", "apply_patch", json!({ "command": patch }));
        assert_eq!(out["permissionDecision"], "deny", "{out}");
    }
}

#[test]
fn a_link_or_an_unreadable_ignore_file_blocks_the_call() {
    for name in [".agentignore", ".agentprivate"] {
        let w = World::new(&format!("blocked{name}"));
        w.write("rules", "x\n");
        let blocked = |what: &str| {
            let event = json!({ "hook_event_name": "PreToolUse", "tool_name": "Bash",
                "tool_input": { "command": "true" } });
            let o = w.hook_raw("claude-code", event);
            assert_eq!(o.status.code(), Some(2), "{what}: {}", text(&o));
            assert!(text(&o).contains(name), "{what}: {}", text(&o));
        };
        symlink("rules", w.proj(name)).unwrap();
        blocked("a link");
        fs::remove_file(w.proj(name)).unwrap();
        fs::create_dir(w.proj(name)).unwrap();
        blocked("a directory");
        fs::remove_dir(w.proj(name)).unwrap();
        fs::write(w.proj(name), b"\xff\xfe\n").unwrap();
        blocked("not text");
    }
}

#[test]
fn exec_without_a_hook_honours_the_ignore_file() {
    let w = planted("exec");
    let out = text(&w.exec(READS));
    assert!(!out.contains(SECRET) && out.contains("fn main"), "{out}");
    fs::remove_file(w.proj(".agentignore")).unwrap();
    symlink("src/main.rs", w.proj(".agentignore")).unwrap();
    let o = w.exec("echo ran");
    assert!(!o.status.success() && !text(&o).contains("ran\n") && text(&o).contains(".agentignore"), "{}", text(&o));
}

#[test]
fn private_never_opens_a_hidden_file_and_a_bang_opens_no_secret() {
    let w = World::new("order");
    w.write("both.csv", SECRET);
    w.write("machine.txt", SECRET);
    w.write(".env", &format!("API_KEY={SECRET}\n"));
    w.write(".agentignore", "both.csv\n!.env\n!machine.txt\n");
    w.write(".agentprivate", "both.csv\n!machine.txt\n");
    fs::write(w.0.join("config/config.yaml"), "hide: [machine.txt]\n").unwrap();
    let out = w.sandboxed("claude-code", "cat both.csv machine.txt .env");
    assert!(!out.contains(SECRET), "{out}");
}

#[test]
fn a_private_file_of_the_project_is_hidden_from_commands() {
    let w = World::new("private");
    w.write("clients.csv", SECRET);
    w.write("open.csv", "open-data");
    w.write(".agentprivate", "*.csv\n!open.csv\n");
    let out = w.sandboxed("claude-code", "cat *.csv");
    assert!(!out.contains(SECRET) && out.contains("open-data"), "{out}");
    let out = w.pre("claude-code", "Read", json!({ "file_path": w.proj("clients.csv") }));
    assert_eq!(out["permissionDecision"], "deny", "{out}");
}

#[test]
fn a_private_command_opens_a_file_listed_only_in_agentprivate() {
    let w = World::new("open");
    w.write("clients.csv", "name\nMarta Vexley\n");
    w.write(".agentprivate", "clients.csv\n");
    let out = w.sandboxed("claude-code", "cat clients.csv");
    assert_eq!(out, "name\n[[NAME_1]]\n");
}

#[test]
fn scan_names_other_ignore_files_and_how_to_use_them() {
    let w = World::new("scan");
    w.write(".cursorignore", "node_modules\n");
    let out = w.shell(&format!("'{WYATT}' scan"));
    assert!(out.contains(".cursorignore") && out.contains("cp .cursorignore .agentignore"), "{out}");
    assert!(!Path::new(&w.proj(".agentignore")).exists());
    w.write(".agentignore", "x\n");
    let out = w.shell(&format!("'{WYATT}' scan"));
    assert!(!out.contains("cp .cursorignore"), "{out}");
}
