mod agents;
mod audit;
#[cfg(target_os = "linux")]
mod aws;
mod broker;
#[cfg(target_os = "linux")]
mod ca;
mod clock;
mod cmd;
mod config;
// Env files are shown with stand-ins on Linux only; elsewhere they stay hidden.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod disguise;
mod files;
mod gitattrs;
mod guard;
#[cfg(target_os = "linux")]
mod logins;
mod paths;
#[cfg(target_os = "linux")]
mod proxy;
mod sandbox;
mod secrets;
mod session;
mod spec;
mod state;
mod term;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// Lets a coding agent run on auto-approve without leaking your secrets.
///
/// Wyatt hooks into Claude Code. Secret files cannot be read, private files can
/// be used without the model seeing their values, shell commands run in a
/// kernel sandbox, and a session that has touched a secret cannot send
/// anything out. Every decision goes into a signed log.
#[derive(Parser)]
#[command(name = "wyatt", version, max_term_width = 100)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate and lint a policy file.
    Check {
        /// Policy file [default: $WYATT_POLICY or policy.yaml in the config directory]
        policy: Option<PathBuf>,
        /// Fail on warnings too.
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run policy test cases from YAML files.
    Test {
        /// Test files.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Policy to test, overriding the `policy:` key in each file.
        #[arg(short, long)]
        policy: Option<PathBuf>,
        /// Only run cases whose name contains this text.
        #[arg(long)]
        only: Option<String>,
    },
    /// Match one call against the policy and show why. Exits 2 if denied.
    Eval {
        tool: String,
        /// The tool input as JSON, or @file.
        #[arg(default_value = "{}")]
        args: String,
        #[arg(short, long)]
        policy: Option<PathBuf>,
        /// Labels the session already has.
        #[arg(long = "label", value_name = "LABEL")]
        labels: Vec<String>,
        /// Decide as if at this time (RFC 3339, UTC).
        #[arg(long)]
        now: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Measure how long the policy takes on one call.
    Bench {
        tool: String,
        #[arg(default_value = "{}")]
        args: String,
        #[arg(short, long)]
        policy: Option<PathBuf>,
        #[arg(short, default_value_t = 200_000)]
        n: usize,
    },
    /// Run a command that cannot read your secrets.
    ///
    /// The kernel enforces every limit, for the command and all its children.
    /// Exits 125 without running it if any limit cannot be set up.
    Exec {
        /// File or directory the command must not read. Skipped if missing.
        #[arg(long, value_name = "PATH")]
        hide: Vec<PathBuf>,
        /// Do not hide the secrets `wyatt scan` finds here and in the home directory.
        #[arg(long)]
        expose_secrets: bool,
        /// Secret to leave readable, such as the agent's own login.
        #[arg(long, value_name = "PATH", conflicts_with = "expose_secrets")]
        show: Vec<PathBuf>,
        /// Path that stays read-only even inside a --write directory.
        #[arg(long, value_name = "PATH")]
        protect: Vec<PathBuf>,
        /// Directory the command may write to. Everything else is read-only.
        #[arg(long, value_name = "PATH")]
        write: Vec<PathBuf>,
        /// Cut the network. Only loopback inside the sandbox is left.
        #[arg(long)]
        no_net: bool,
        /// Pass this variable on even though its name looks like a secret.
        #[arg(long, value_name = "NAME")]
        keep_env: Vec<String>,
        /// State directory [env: WYATT_STATE]
        #[arg(long)]
        state: Option<PathBuf>,
        /// Take the lists from a spec the hook wrote, instead of the flags.
        #[arg(long, conflicts_with_all = ["hide", "expose_secrets", "show", "protect", "write", "no_net", "keep_env"])]
        spec: Option<String>,
        /// The command is one string, a simple `git` or `gh` command that may
        /// use its credential. Checked again inside the sandbox.
        #[arg(long)]
        brokered: bool,
        /// Throw away everything the command writes. DIR is an empty private
        /// directory to keep the changes in; delete it afterwards.
        #[arg(long, value_name = "DIR")]
        scratch: Option<PathBuf>,
        /// The command and its arguments.
        #[arg(last = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Hook into an agent runtime that has a hook system.
    Hook {
        #[command(subcommand)]
        cmd: HookCmd,
    },
    /// Read and verify the audit log.
    Audit {
        /// State directory holding audit.jsonl [env: WYATT_STATE]
        #[arg(long, global = true)]
        state: Option<PathBuf>,
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// Install Wyatt into an agent. Safe to run again.
    Init {
        #[command(subcommand)]
        agent: AgentCmd,
    },
    /// Take Wyatt out of an agent and restore its settings.
    Uninstall {
        #[command(subcommand)]
        agent: AgentCmd,
    },
    /// Report what your agent could leak today. Reads only, sends nothing.
    Scan {
        /// Project to look at.
        #[arg(default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// List sessions and files that carry a label, and why.
    Labels {
        #[arg(long)]
        json: bool,
    },
    /// Remove the labels from a file or a session after you checked it.
    Trust {
        /// A path, or a session id from `wyatt labels`.
        target: String,
    },
    /// Print a file or standard input with the private values filled in.
    Show { file: Option<PathBuf> },
    /// Replace private values in standard input with labels.
    Label {
        /// Treat the input as a private text: also label emails, numbers and the like.
        #[arg(long, conflicts_with = "table")]
        text: bool,
        /// Treat the input as a private table: label every cell.
        #[arg(long)]
        table: bool,
    },
    /// List the keys of this project and where each one may go.
    Keys {
        /// Ask each known site one harmless question with the real key and with the stand-in.
        #[arg(long)]
        test: bool,
        #[command(subcommand)]
        cmd: Option<KeysCmd>,
    },
    /// Type a key into the env file yourself, so it never enters a chat.
    Add {
        name: String,
        /// The env file [default: the one that has the name, else .env]
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Name private values, or list their labels.
    Private {
        #[command(subcommand)]
        cmd: PrivateCmd,
    },
}

#[derive(Subcommand)]
enum KeysCmd {
    /// Let a key go to these sites. Without one: to those Wyatt knows for it.
    Allow { name: String, site: Vec<String> },
    /// Let the agent see the real value.
    Show { name: String },
    /// Hide a value and send it nowhere.
    Hide { name: String },
    /// Drop your rule for a key.
    Forget { name: String },
}

#[derive(Subcommand)]
enum PrivateCmd {
    /// Make a value private in this project, whatever file it is in.
    Add { value: String },
    /// List the private files and the labels of each column.
    List {
        /// Print the values too.
        #[arg(long)]
        show: bool,
    },
}

#[derive(Subcommand)]
enum HookCmd {
    /// Answer one Claude Code hook event from standard input.
    ClaudeCode,
    /// Answer one Codex hook event from standard input.
    Codex,
    /// Answer one event of any agent, in Wyatt's own JSON (docs/ADAPTERS.md).
    Json,
    /// Hold the real keys for one sandboxed command, outside its sandbox.
    #[cfg(target_os = "linux")]
    Proxy,
    /// Run a sandboxed command and clean what it prints.
    Clean {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        session: String,
        /// A wyatt-secrets command: everything it writes is thrown away.
        #[arg(long)]
        throw_away: bool,
        /// Env file whose values are cut from the output.
        #[arg(long)]
        env_file: Vec<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Run a command on private files: fill in the labels it holds, label the
    /// values in its output and hide the files it wrote.
    Private {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        job: PathBuf,
        #[arg(last = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Claude Code.
    Claude {
        /// Settings file to change [default: $CLAUDE_CONFIG_DIR/settings.json or ~/.claude/settings.json]
        #[arg(long)]
        settings: Option<PathBuf>,
        /// Use the managed settings file, which no project can override. Needs root.
        #[arg(long)]
        managed: bool,
        /// Print the change and write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Codex CLI.
    Codex {
        /// Hooks file to change [default: $CODEX_HOME/hooks.json or ~/.codex/hooks.json]
        #[arg(long)]
        settings: Option<PathBuf>,
        /// Use /etc/codex/hooks.json, which needs no trust step. Needs root.
        #[arg(long)]
        managed: bool,
        /// Print the change and write nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Check every hash link and signature. Exits 1 if anything was changed.
    Verify {
        /// Public key as hex or @file, if not the one next to the log.
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Print the last records, optionally following new ones.
    Tail {
        #[arg(short, default_value_t = 20)]
        n: usize,
        #[arg(short, long)]
        follow: bool,
        /// Raw JSON lines.
        #[arg(long)]
        json: bool,
    },
    /// Print one record in full.
    Show { seq: u64 },
}

fn json_arg(s: &str) -> anyhow::Result<serde_json::Value> {
    use anyhow::Context;
    let text = match s.strip_prefix('@') {
        Some(file) => std::fs::read_to_string(file).with_context(|| format!("reading {file}"))?,
        None => s.to_string(),
    };
    serde_json::from_str(&text).with_context(|| format!("arguments are not valid JSON: {s}"))
}

fn done(ok: bool, fail: u8) -> anyhow::Result<ExitCode> {
    Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(fail) })
}

fn main() -> ExitCode {
    // Claude Code runs this before every shell line, so it skips the parser.
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|a| a == cmd::init::SHELL_FLAG) {
        return ExitCode::from(cmd::hook::shell(args.next()));
    }
    let cli = Cli::parse();
    let ok = |r: anyhow::Result<()>| r.map(|()| ExitCode::SUCCESS);
    let res = match cli.cmd {
        Cmd::Check { policy, strict, json } => {
            cmd::policy::lint(&policy.unwrap_or_else(paths::policy), json, strict).and_then(|ok| done(ok, 1))
        }
        Cmd::Test { files, policy, only } => {
            cmd::policy::test(policy.as_deref(), &files, only.as_deref()).and_then(|ok| done(ok, 1))
        }
        Cmd::Eval { tool, args, policy, labels, now, json } => json_arg(&args)
            .and_then(|args| {
                cmd::policy::eval(cmd::policy::EvalArgs {
                    policy: &policy.unwrap_or_else(paths::policy),
                    tool: &tool,
                    args,
                    labels,
                    now,
                    json,
                })
            })
            .and_then(|ok| done(ok, 2)),
        Cmd::Bench { tool, args, policy, n } => ok(json_arg(&args)
            .and_then(|args| cmd::policy::bench(&policy.unwrap_or_else(paths::policy), &tool, args, n.max(1)))),
        Cmd::Exec {
            mut hide,
            expose_secrets,
            show,
            protect,
            write,
            no_net,
            keep_env,
            state,
            spec,
            brokered,
            scratch,
            command,
        } => {
            let state = state.unwrap_or_else(paths::state_dir);
            let loaded = match spec {
                Some(id) => spec::take(&state, &id).map_err(anyhow::Error::from),
                None => (if !expose_secrets { cmd::exec::hide_secrets(&mut hide, &show) } else { Ok(Vec::new()) })
                    .map_err(anyhow::Error::from)
                    .and_then(|env_files| {
                        let net = !no_net;
                        let mut spec =
                            sandbox::Spec { hide, protect, write, net, env_files, ..sandbox::Spec::default() };
                        cmd::exec::honour_ignore_files(&mut spec)?;
                        Ok((spec, keep_env))
                    }),
            };
            Ok(ExitCode::from(match loaded {
                Ok((mut spec, keep_env)) => {
                    spec.scratch = scratch;
                    cmd::exec::run(spec, &state, &keep_env, &command, brokered)
                }
                Err(e) => {
                    eprintln!("wyatt: the sandbox spec could not be read, so the command did not run: {e:#}");
                    125
                }
            }))
        }
        Cmd::Hook { cmd: HookCmd::ClaudeCode } => Ok(ExitCode::from(cmd::hook::claude_code())),
        Cmd::Hook { cmd: HookCmd::Codex } => Ok(ExitCode::from(cmd::adapter::codex_hook())),
        Cmd::Hook { cmd: HookCmd::Json } => Ok(ExitCode::from(cmd::adapter::json_hook())),
        #[cfg(target_os = "linux")]
        Cmd::Hook { cmd: HookCmd::Proxy } => ok(proxy::run()),
        Cmd::Hook { cmd: HookCmd::Clean { state, project, session, throw_away, env_file, command } } => {
            session::clean_run(&state, &project, &session, throw_away, &env_file, &command).map(ExitCode::from)
        }
        Cmd::Hook { cmd: HookCmd::Private { state, job, command } } => {
            session::private_run(&state, &job, &command).map(ExitCode::from)
        }
        Cmd::Init { agent: AgentCmd::Claude { settings, managed, dry_run } } => {
            ok(cmd::init::install(settings, managed, dry_run))
        }
        Cmd::Uninstall { agent: AgentCmd::Claude { settings, managed, dry_run } } => {
            ok(cmd::init::remove(settings, managed, dry_run))
        }
        Cmd::Init { agent: AgentCmd::Codex { settings, managed, dry_run } } => {
            ok(cmd::codex::install(settings, managed, dry_run))
        }
        Cmd::Uninstall { agent: AgentCmd::Codex { settings, managed, dry_run } } => {
            ok(cmd::codex::remove(settings, managed, dry_run))
        }
        Cmd::Scan { project, json } => cmd::scan::run(&project, json).and_then(|clean| done(clean, 1)),
        Cmd::Labels { json } => ok(cmd::labels::list(json)),
        Cmd::Trust { target } => ok(cmd::labels::trust(&target)),
        Cmd::Show { file } => ok(cmd::private::show(file.as_deref())),
        Cmd::Label { text, table } => ok(cmd::private::label(text, table)),
        Cmd::Keys { test, cmd } => ok(match cmd {
            None => cmd::keys::list(test),
            Some(KeysCmd::Allow { name, site }) => cmd::keys::allow(&name, &site),
            Some(KeysCmd::Show { name }) => cmd::keys::show(&name),
            Some(KeysCmd::Hide { name }) => cmd::keys::hide(&name),
            Some(KeysCmd::Forget { name }) => cmd::keys::forget(&name),
        }),
        Cmd::Add { name, file } => ok(cmd::keys::add(&name, file)),
        Cmd::Private { cmd: PrivateCmd::Add { value } } => ok(cmd::private::add(&value)),
        Cmd::Private { cmd: PrivateCmd::List { show } } => ok(cmd::private::list(show)),
        Cmd::Audit { state, cmd } => {
            let state = state.unwrap_or_else(paths::state_dir);
            match cmd {
                AuditCmd::Verify { key, json } => {
                    cmd::audit::verify(&state, key.as_deref(), json).and_then(|ok| done(ok, 1))
                }
                AuditCmd::Tail { n, follow, json } => ok(cmd::audit::tail(&state, n, follow, json)),
                AuditCmd::Show { seq } => ok(cmd::audit::show(&state, seq)),
            }
        }
    };
    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("wyatt: {e:#}");
            ExitCode::from(1)
        }
    }
}
