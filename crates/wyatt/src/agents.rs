//! Where each coding agent keeps what controls it and what it remembers.
//!
//! Every agent's files are guarded in every session, because what a tainted
//! session of one agent writes, the next agent reads.

use std::env;
use std::ffi::OsStr;
use std::path::PathBuf;

use crate::cmd::init::HOOK_ARGS;
use crate::paths;

#[derive(Debug)]
pub struct Agent {
    pub name: &'static str,
    /// Its directory, both in the home directory and in a project.
    pub dir: &'static str,
    /// A variable that moves the home directory.
    pub home_var: Option<&'static str>,
    /// Another place below the home directory it reads the same files from.
    pub also: Option<&'static str>,
    /// Entries of its directory that hold settings or run code.
    pub control: &'static [&'static str],
    /// Entries of its directory whose text is loaded as instructions.
    pub memory: &'static [&'static str],
    /// Instruction files it loads from a project and the directories above.
    pub memory_names: &'static [&'static str],
    /// Settings files of a project that live outside its directory.
    pub project_control: &'static [&'static str],
    /// Files below the home directory that control it.
    pub home_control: &'static [&'static str],
    /// The files that can hold Wyatt's hooks, the text that marks a hook as
    /// Wyatt's and the key that switches all hooks off, if there is one.
    pub settings: &'static [&'static str],
    pub hook_marker: &'static str,
    pub off_key: Option<&'static str>,
}

pub const CLAUDE: Agent = Agent {
    name: "claude-code",
    dir: ".claude",
    home_var: Some("CLAUDE_CONFIG_DIR"),
    also: None,
    control: &["settings.json", "settings.local.json", "hooks", "plugins", "managed-settings.json", ".claude.json"],
    memory: &["commands", "skills", "agents", "rules"],
    memory_names: &["CLAUDE.md", "CLAUDE.local.md"],
    project_control: &[".mcp.json"],
    home_control: &[".claude.json"],
    settings: &["settings.json", "settings.local.json"],
    hook_marker: HOOK_ARGS,
    off_key: Some("disableAllHooks"),
};

pub const CODEX: Agent = Agent {
    name: "codex",
    dir: ".codex",
    home_var: Some("CODEX_HOME"),
    also: None,
    control: &["config.toml", "hooks.json", "hooks", "rules"],
    memory: &["prompts", "skills", "memories"],
    memory_names: &["AGENTS.md", "AGENTS.override.md"],
    project_control: &[],
    home_control: &[],
    settings: &["config.toml", "hooks.json"],
    hook_marker: "hook codex",
    off_key: None,
};

const GEMINI: Agent = Agent {
    name: "gemini",
    dir: ".gemini",
    home_var: None,
    also: None,
    control: &["settings.json", "hooks", "extensions"],
    memory: &["commands", "skills", "agents"],
    memory_names: &["GEMINI.md"],
    project_control: &[],
    home_control: &[],
    settings: &["settings.json"],
    hook_marker: "hook gemini",
    off_key: None,
};

const CURSOR: Agent = Agent {
    name: "cursor",
    dir: ".cursor",
    home_var: None,
    also: None,
    control: &["hooks.json", "hooks", "mcp.json", "cli.json", "cli-config.json"],
    memory: &["rules", "commands", "skills", "agents"],
    memory_names: &[".cursorrules"],
    project_control: &[],
    home_control: &[],
    settings: &["hooks.json"],
    hook_marker: "hook cursor",
    off_key: None,
};

const OPENCODE: Agent = Agent {
    name: "opencode",
    dir: ".opencode",
    home_var: Some("OPENCODE_CONFIG_DIR"),
    also: Some(".config/opencode"),
    control: &["opencode.json", "opencode.jsonc", "plugin", "plugins"],
    memory: &["command", "commands", "agent", "agents", "skill", "skills"],
    memory_names: &["AGENTS.md"],
    project_control: &["opencode.json", "opencode.jsonc"],
    home_control: &[],
    settings: &[],
    hook_marker: "hook opencode",
    off_key: None,
};

pub const ALL: &[Agent] = &[CLAUDE, CODEX, GEMINI, CURSOR, OPENCODE];

/// Instructions that several agents share.
const SHARED_DIR: &str = ".agents";

impl Agent {
    /// The directories outside projects that this agent reads.
    pub fn home_dirs(&self) -> Vec<PathBuf> {
        let home = paths::home();
        let mut dirs = vec![home.join(self.dir)];
        dirs.extend(self.also.map(|d| home.join(d)));
        let moved = self.home_var.and_then(env::var_os).filter(|v| !v.is_empty()).map(PathBuf::from);
        dirs.extend(moved.filter(|d| !dirs.contains(d)));
        dirs
    }
}

/// Whether a directory name is an agent's own.
pub fn is_agent_dir(name: &OsStr) -> bool {
    name == SHARED_DIR || ALL.iter().any(|a| name == a.dir)
}

pub fn is_memory_name(name: &OsStr) -> bool {
    ALL.iter().any(|a| a.memory_names.iter().any(|m| name == *m))
}
