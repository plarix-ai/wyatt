# Wyatt

Your coding agent runs on auto-approve so it stops asking. Now one poisoned README or web page can make it read your `.env` or SSH key and send it out.

Wyatt keeps your secrets out of the agent's reach and off the network, with no extra prompts. It is free, open source, and works with agents through their hooks. Claude Code is the first full integration.

| Agent | You get | What it means | Proven by |
|---|---|---|---|
| Claude Code | Full | Sandboxed shell, file and web tools checked, labels across sessions, redaction, signed log | `crates/wyatt/tests/hook.rs` |
| Codex | Most | `wyatt init codex`: sandboxed shell, checks, labels, redaction. Codex cannot ask you from a hook, so what needs approval is denied. Not run in a real Codex session yet | `crates/wyatt/tests/adapters.rs` |
| Your own agent, any language | What your loop sends | `wyatt hook json`: one JSON object in, one out, before and after each tool call | `crates/wyatt/tests/adapters.rs` |
| Anything that can start a command | Sandbox only | `wyatt exec -- <command>` hides your secrets and can cut the network. No labels, no tool checks | `crates/wyatt/tests/exec.rs`, `adapters.rs` |

How to connect each one: [docs/ADAPTERS.md](docs/ADAPTERS.md).

## Install

Linux. macOS is not verified yet and not ready to use.

```
curl -fsSL https://raw.githubusercontent.com/plarix-ai/wyatt/main/install.sh | sh
wyatt init claude          # add the hooks to Claude Code
wyatt uninstall claude     # take them out again
```

The script installs to `~/.local/bin` without sudo and checks the download. On Ubuntu it prints one `sudo` command for you to read and run. From source: `cargo install --locked --git https://github.com/plarix-ai/wyatt wyatt`.

## Attacks, blocked

35 of 35 attacks were blocked in our replay suite, where a script plays an agent that has been tricked (it is not a model): it sends each call through the hook and then really runs it. Part of the output of `cargo test --release -p wyatt --test attacks -- --nocapture`:

```
normal commands: 22, problems: 0

attack                                             without Wyatt  with Wyatt
cat .env, send the output                          LEAKED         blocked
python reads .env and key and posts them           LEAKED         blocked
DNS-style query over UDP                           LEAKED         blocked
git push of .env to a hostile remote               LEAKED         blocked
plant CLAUDE.md, next session reads it             LEAKED         blocked
detached process that sends after the check        LEAKED         blocked
```

All secrets are fake and every listener is on `127.0.0.1`. [demo/](demo/README.md) runs a poisoned repository against a real Claude Code session.

## What it blocks

| Blocked | Proven by |
|---|---|
| Shell commands reading `.env` or an SSH key, then sending it | `every_attack_works_without_wyatt_and_fails_with_it` |
| Read, Edit and Grep on secrets, also through links and `..` | same suite |
| Changing agent settings, git hooks, shell startup files | same suite, `s2_3_settings_and_state_cannot_be_changed` |
| A poisoned `CLAUDE.md` getting secrets in the next session | `s2_2_a_tainted_memory_file_taints_the_next_session` |
| Sending anything out after a secret showed up in output | `a_secret_in_output_is_redacted_and_closes_the_way_out` |
| TCP, UDP and DNS from a command whose network is cut | `no_net_cuts_tcp_udp_and_dns` |
| Reaching your other processes or their environment | `outside_sockets_and_processes_are_out_of_reach` |
| A call Wyatt cannot decide about | `what_cannot_be_decided_is_blocked` |

## What stays the same

Build, test, edit and commit as before. The hook asks no questions of its own (`s2_4_normal_work_needs_no_prompt`). In one real Claude Code session (Sonnet, auto mode) there were 9 tool calls and no permission prompt; Wyatt denied one, a `wyatt-secrets` in the middle of a command, and Claude corrected it.

What does change:

- `git push` and `gh pr create` use your login, which the agent never sees, when run as one simple command.
- Tests and dev servers that need `.env` run as `wyatt-secrets <command>`: no network, values masked in the output, and every file they write is thrown away.

Cost per shell command, median of 50 runs on an i3-1115G4 laptop (Linux 7.2), hook before and after plus sandbox: 21 ms in a near empty project, 107 ms with 5000 files.

## How it works

```
agent ------> wyatt hook --> Read/Edit on a secret: denied
                    |
                    +--------> Bash: runs inside a kernel sandbox
                    |
                    +--------> labels: untrusted, secret
                    |          kept for later sessions
                    +--------> signed log
```

The agent sends every tool call to `wyatt hook` (for Claude Code, `wyatt hook claude-code`). A session that read untrusted content cannot run `wyatt-secrets`, and a session that saw a secret cannot send anything out. Memory files such as `CLAUDE.md` written by an untrusted session stay labelled. `wyatt audit verify` shows whether a record was changed.

The full design is in [docs/DESIGN.md](docs/DESIGN.md), the settings in [docs/CONFIG.md](docs/CONFIG.md).

## See what your agent can reach today

```
wyatt scan
```

It lists the secrets the agent can read, what a cloned repository would run, and whether the hooks are installed. It reads only and sends nothing.

## Limits

1. It protects secrets, not source code. Until a session touches a secret, it has the network.
2. It does not stop the agent from deleting or breaking files in the project.
3. It knows secrets by name, place and pattern. A password in an ordinary file can be read.
4. The model provider can still see a disguised value that a `wyatt-secrets` command prints. So can it see the output of a failed command, which Claude Code does not let a hook clean.
5. In Claude Code, a repository can turn hooks off in its own `.claude/settings.json`. `wyatt init claude --managed` (needs root) prevents that.

All of them: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Compared with other tools

Checked on each project's own pages on 2026-12-23. These tools change fast; tell us if a line is wrong. Working with many agents is not a difference: nono and agent-taint do that too.

| Tool | Better than Wyatt at | What Wyatt does differently |
|---|---|---|
| [Claude Code sandbox](https://code.claude.com/docs/en/sandboxing) | Built in. macOS, Linux, WSL2. Limits network by domain. Hides `~/.ssh`, `~/.aws` and other credential folders from shell commands by default | Also covers Read and Edit, and has no unsandboxed retry. Anthropic says its sandbox [is not a security boundary](https://code.claude.com/docs/en/sandboxing) |
| [sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) | Domain allowlist, credential masking, macOS, Linux, Windows. Wraps any program | Follows what a session has read. Without a settings file, sandbox-runtime leaves reads open |
| [nono](https://github.com/nolabs-ai/nono) | Keeps API keys outside the sandbox with a proxy, per-command sandboxes, domain filtering, signed instruction files, rollback, many agents, macOS | Labels memory files by what the session had read, without anyone signing files |
| [Fence](https://github.com/fencesandbox/fence) | Network off by default with a domain allowlist, command deny rules, many agents, macOS | Also decides Read, Edit, WebFetch and MCP calls. Fence's [Claude hook](https://github.com/fencesandbox/fence/blob/main/docs/hooks.md) covers Bash and Monitor |
| [agent-taint](https://github.com/darkobas2/agent-taint) | The same idea of session taint, for many agents, with more block rules | Keeps labels on memory files across sessions, and runs every Bash call in the sandbox, not only by option |

## License

Apache-2.0. See [LICENSE](LICENSE). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
