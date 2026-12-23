//! `wyatt init claude` and `uninstall` on real files.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const WYATT: &str = env!("CARGO_BIN_EXE_wyatt");

const SETTINGS: &str = r#"{
  "zeta": 1.5,
  "permissions": {
    "allow": [
      "Read"
    ]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "rtk rewrite"
          }
        ]
      }
    ],
    "Stop": []
  },
  "alpha": null
}
"#;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        Dir::under(&std::env::temp_dir(), name)
    }

    fn under(base: &Path, name: &str) -> Dir {
        let d = base.join(format!("wyatt-init-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["home/.claude", "tmp", "bin"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        fs::write(d.join("home/.claude/settings.json"), SETTINGS).unwrap();
        Dir(fs::canonicalize(d).unwrap())
    }

    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }

    fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut c = Command::new(program);
        c.current_dir(&self.0)
            .env("HOME", self.path("home"))
            .env("WYATT_STATE", self.path("state"))
            .env("TMPDIR", self.path("tmp"))
            .env_remove("CLAUDE_CONFIG_DIR");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(WYATT).args(args).output().unwrap()
    }

    fn settings(&self) -> String {
        fs::read_to_string(self.path("home/.claude/settings.json")).unwrap()
    }

    fn backups(&self) -> usize {
        fs::read_dir(self.path("home/.claude"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains("backup"))
            .count()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn install_keeps_everything_and_uninstall_gives_it_back() {
    let d = Dir::new("merge");
    let o = d.run(&["init", "claude"]);
    let t = text(&o);
    assert!(o.status.success(), "{t}");
    assert!(t.contains("warning") && t.contains("rtk rewrite") && t.contains("--managed"), "{t}");
    let new = d.settings();
    let at = |k: &str| new.find(k).unwrap();
    assert!(at("zeta") < at("permissions") && at("permissions") < at("hooks") && at("hooks") < at("alpha"), "{new}");
    let json: Value = serde_json::from_str(&new).unwrap();
    for event in [
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "SessionStart",
        "InstructionsLoaded",
        "ConfigChange",
        "SessionEnd",
        "UserPromptSubmit",
    ] {
        let group = json["hooks"][event].as_array().unwrap().last().unwrap();
        assert_eq!((group["matcher"].as_str(), group["hooks"][0]["onFailure"].as_str()), (Some("*"), Some("block")));
        assert_eq!(group["hooks"][0]["command"], format!("'{WYATT}' hook claude-code"));
    }
    assert_eq!(json["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "rtk rewrite");

    assert!(d.run(&["init", "claude"]).status.success());
    assert_eq!((d.settings(), d.backups()), (new, 1));
    assert_eq!(fs::read_to_string(d.path("home/.claude/settings.json.wyatt-backup")).unwrap(), SETTINGS);

    let o = d.run(&["uninstall", "claude"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(d.settings(), SETTINGS);
}

#[test]
fn dry_run_writes_nothing() {
    let d = Dir::new("dry");
    let o = d.run(&["init", "claude", "--dry-run"]);
    assert!(text(&o).contains("+    \"ConfigChange\""), "{}", text(&o));
    assert_eq!((d.settings(), d.backups(), d.path("state").exists()), (SETTINGS.to_string(), 0, false));
}

#[test]
fn invalid_json_is_left_alone() {
    let d = Dir::new("invalid");
    for bad in ["{ \"a\": 1, }", "[1]", "// c\n{}"] {
        fs::write(d.path("home/.claude/settings.json"), bad).unwrap();
        assert!(!d.run(&["init", "claude"]).status.success(), "{bad}");
        assert!(!d.run(&["uninstall", "claude"]).status.success(), "{bad}");
        assert_eq!((d.settings(), d.backups()), (bad.to_string(), 0));
    }
}

#[test]
fn a_symlink_stays_a_symlink() {
    let d = Dir::new("link");
    let link = d.path("home/.claude/settings.json");
    fs::rename(&link, d.path("real.json")).unwrap();
    symlink(d.path("real.json"), &link).unwrap();
    assert!(d.run(&["init", "claude"]).status.success());
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(fs::read_to_string(d.path("real.json")).unwrap().contains("hook claude-code"));
}

#[test]
fn nothing_is_installed_where_the_sandbox_cannot_run() {
    let d = Dir::new("nosandbox");
    let settings = d.path("tmp/settings.json");
    // Inside one sandbox the kernel refuses another, which is a real failure.
    let mut c = d.command(WYATT);
    c.arg("exec").arg("--state").arg(d.path("state")).arg("--write").arg(d.path("tmp"));
    let o = c.args(["--", WYATT, "init", "claude", "--settings"]).arg(&settings).output().unwrap();
    let t = text(&o);
    assert!(!o.status.success() && t.contains("Fix:"), "{t}");
    assert!(!settings.exists());
}

/// A copy of the binary at `to`, the way a person would install it.
fn copy_binary(to: &Path) {
    // By another process: a test running beside this one could otherwise hold
    // the file open for writing when it is started.
    assert!(Command::new("install").args(["-m", "755", WYATT]).arg(to).status().unwrap().success());
}

#[test]
fn managed_settings_need_a_binary_the_agent_cannot_replace() {
    // Copies of the binary go to a disk, not to a small /tmp.
    let d = Dir::under(Path::new("/var/tmp"), "managed");
    let settings = d.path("managed-settings.json");
    fs::write(&settings, "{\n  \"env\": {}\n}\n").unwrap();
    // Ubuntu grants user namespaces by path, and these copies have none. Its
    // profile can be entered by name instead.
    let restricted = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let restricted = restricted.is_ok_and(|v| v.trim() == "1");
    let managed = |program: &Path, extra: &[&str]| {
        let mut c = if restricted {
            let mut c = d.command(Path::new("aa-exec"));
            c.args(["-p", "wyatt", "--"]).arg(program);
            c
        } else {
            d.command(program)
        };
        c.args(["init", "claude", "--managed"]).args(extra).output().unwrap()
    };
    let target = settings.to_str().unwrap().to_string();

    let in_home = d.path("home/wyatt");
    copy_binary(&in_home);
    let o = managed(&in_home, &["--settings", &target]);
    assert!(!o.status.success() && text(&o).contains("/usr/local/bin"), "{}", text(&o));

    let outside = d.path("bin/wyatt");
    copy_binary(&outside);
    let o = managed(&outside, &["--settings", &target]);
    assert!(o.status.success(), "{}", text(&o));
    let new = fs::read_to_string(&settings).unwrap();
    assert!(new.contains("hook claude-code") && new.contains("\"env\""), "{new}");
    assert!(!new.contains("allowManagedHooksOnly") && !new.contains(d.path("home").to_str().unwrap()), "{new}");
    let o = d.command(&outside).args(["uninstall", "claude", "--managed", "--settings", &target]).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read_to_string(&settings).unwrap(), "{\n  \"env\": {}\n}\n");

    // Without root, the real file is not touched.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        let o = managed(&outside, &[]);
        let sudo = format!("sudo {} init claude --managed", outside.display());
        assert!(!o.status.success() && text(&o).contains(&sudo), "{}", text(&o));
    }
}

/// Formatting `wyatt` would not write itself, and an empty `hooks`.
const ODD: &str = "{\t\"hooks\": {},\n\n \"env\":{\"A\":\"1\"}}";

#[test]
fn uninstall_gives_back_the_very_same_bytes() {
    let d = Dir::new("bytes");
    let file = d.path("home/.claude/settings.json");
    for before in [ODD, "", " \n", "{}", SETTINGS] {
        fs::write(&file, before).unwrap();
        for _ in 0..2 {
            assert!(d.run(&["init", "claude"]).status.success());
            assert!(d.run(&["init", "claude"]).status.success());
            let o = d.run(&["uninstall", "claude"]);
            assert!(o.status.success(), "{}", text(&o));
            assert_eq!(d.settings(), before);
        }
    }
    // A file that was not there is not there afterwards.
    fs::remove_file(&file).unwrap();
    assert!(d.run(&["init", "claude"]).status.success());
    let o = d.run(&["uninstall", "claude", "--dry-run"]);
    assert!(o.status.success() && file.exists(), "{}", text(&o));
    assert!(d.run(&["uninstall", "claude"]).status.success());
    assert!(!file.exists());
}

#[test]
fn uninstall_takes_only_its_hooks_from_an_edited_file() {
    let d = Dir::new("edited");
    let file = d.path("home/.claude/settings.json");
    fs::write(&file, ODD).unwrap();
    assert!(d.run(&["init", "claude"]).status.success());
    fs::write(&file, d.settings().replace("\"A\": \"1\"", "\"A\": \"2\"")).unwrap();
    assert!(d.run(&["uninstall", "claude"]).status.success());
    let now: Value = serde_json::from_str(&d.settings()).unwrap();
    assert_eq!(now, serde_json::json!({ "hooks": {}, "env": { "A": "2" } }));
}

#[test]
fn an_install_of_1_0_is_upgraded_once_and_comes_out_whole() {
    let d = Dir::new("upgrade");
    assert!(d.run(&["init", "claude"]).status.success());
    let new = d.settings();
    let json: Value = serde_json::from_str(&new).unwrap();
    let screen = &json["hooks"]["MessageDisplay"][0]["hooks"][0];
    assert_eq!((screen["timeout"].as_u64(), &screen["onFailure"]), (Some(10), &Value::Null));

    // What 1.0.0 wrote: the same file without the two new events.
    let cut = new.find(",\n    \"UserPromptSubmit\"").unwrap();
    let end = new.find("\n  },\n  \"alpha\"").unwrap();
    let old = format!("{}{}", &new[..cut], &new[end..]);
    fs::write(d.path("home/.claude/settings.json"), &old).unwrap();
    assert!(d.run(&["init", "claude"]).status.success());
    assert_eq!(d.settings(), new);
    assert_eq!(d.settings().matches("hook claude-code").count(), 9);
    assert!(d.run(&["uninstall", "claude"]).status.success());
    assert_eq!(d.settings(), SETTINGS);
}

#[test]
fn install_sets_the_shell_prefix_and_leaves_another_one_alone() {
    let d = Dir::new("prefix");
    assert!(d.run(&["init", "claude"]).status.success());
    let json: Value = serde_json::from_str(&d.settings()).unwrap();
    assert_eq!(json["env"]["CLAUDE_CODE_SHELL_PREFIX"], format!("{WYATT} --shell-line"));

    // A 1.0.0 install has the hooks and no prefix.
    let new = d.settings();
    let cut = new.find(",\n  \"env\"").unwrap();
    fs::write(d.path("home/.claude/settings.json"), format!("{}\n}}\n", &new[..cut])).unwrap();
    assert!(d.run(&["init", "claude"]).status.success());
    assert_eq!(d.settings(), new);
    assert!(d.run(&["uninstall", "claude"]).status.success());
    assert_eq!(d.settings(), SETTINGS);

    // Settings that have an `env` of their own get it back as it was.
    let own = "{\n  \"env\": {\n    \"A\": \"1\"\n  }\n}\n";
    fs::write(d.path("home/.claude/settings.json"), own).unwrap();
    assert!(d.run(&["init", "claude"]).status.success());
    assert!(d.run(&["uninstall", "claude"]).status.success());
    assert_eq!(d.settings(), own);

    let theirs = "{\"env\": {\"CLAUDE_CODE_SHELL_PREFIX\": \"/usr/bin/nice\"}}";
    fs::write(d.path("home/.claude/settings.json"), theirs).unwrap();
    let o = d.run(&["init", "claude"]);
    assert!(!o.status.success() && text(&o).contains("already set"), "{}", text(&o));
    assert_eq!(d.settings(), theirs);
}
