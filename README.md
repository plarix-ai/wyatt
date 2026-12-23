# Wyatt

You run Claude Code on auto-approve so it stops asking. Now one poisoned README or web page can make it read your `.env` or SSH key and send it out.

Wyatt is a hook for Claude Code that keeps your secrets out of the agent's reach and off the network, with no extra prompts.

## Install

<!-- GAP (phase 5): the one-line install command -->

```
wyatt init claude          # add the hook to Claude Code
wyatt uninstall claude     # take it out and restore your settings
```

## An attack, blocked

<!-- GAP (phase 4): real terminal output from demo/run.sh. Nothing goes here that did not happen. -->

## What it blocks

| Blocked | Proven by |
|---|---|
| A sandboxed command reading a hidden file | `hidden_files_cannot_be_read` |
| The command removing the cover over that file | `the_blanks_cannot_be_taken_off` |
| Writing outside the allowed directories | `writes_stay_in_the_writable_directories` |
| Reading Wyatt's log and keys | `state_directory_is_hidden` |
| TCP, UDP and DNS when the network is cut | `no_net_cuts_tcp_udp_and_dns` |
| Reaching sockets and processes outside the sandbox | `outside_sockets_and_processes_are_out_of_reach` |
| Passing on variables named like secrets | `secret_variables_are_dropped` |

<!-- GAP (phases 2 and 4): rows for the hook, labels and memory files, each with its test -->

## What stays the same

You keep working as before: build, test, edit, commit. Wyatt adds no prompts. `git push` and `gh pr create` still work with your login, which the agent never sees. Tests and dev servers that need `.env` run as `wyatt-secrets <command>`, with the network cut and the values removed from the output.

<!-- GAP (phase 4): measured cost per command, with the machine and the command that measured it -->

## How it works

```
Claude Code --> wyatt hook --> Read/Edit on a secret: denied
                    |
                    +--------> Bash: runs inside a kernel sandbox
                    |
                    +--------> labels: untrusted, secret
                    |          kept for later sessions
                    +--------> signed log
```

- **Hook.** Every tool call passes through `wyatt hook claude-code`. If it cannot decide, the call is blocked.
- **Kernel sandbox.** Shell commands cannot read secrets, whatever program or quoting they use.
- **Labels.** A session that read untrusted content cannot run `wyatt-secrets`. A session that saw a secret cannot send anything out. Memory files such as `CLAUDE.md` written by an untrusted session stay labelled.
- **Signed log.** `wyatt audit verify` shows whether a record was changed.

The full design is in [docs/DESIGN.md](docs/DESIGN.md), the settings in [docs/CONFIG.md](docs/CONFIG.md).

## See what your agent can reach today

```
wyatt scan
```

It reads only and sends nothing.

## Limits

1. It protects secrets, not source code. Until a session touches a secret, it has the network.
2. It does not stop the agent from deleting or breaking files in the project.
3. It knows secrets by name, place and pattern. A password in an ordinary file can be read.
4. It covers Claude Code's tool calls. MCP server processes, other hooks and your `!` commands run with your access.
5. A repository you open can turn hooks off in its own `.claude/settings.json`. Read that folder first.

All of them: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Compared with other tools

Checked on each project's own pages on 2026-12-23. These tools change fast; tell us if a line is wrong.

| Tool | Better than Wyatt at | What Wyatt does differently |
|---|---|---|
| [Claude Code sandbox](https://code.claude.com/docs/en/sandboxing) | Built in. macOS, Linux, WSL2. Limits network by domain. Hides `~/.ssh`, `~/.aws` and other credential folders from shell commands by default | Also covers Read and Edit, and has no unsandboxed retry. Anthropic says its sandbox [is not a security boundary](https://code.claude.com/docs/en/sandboxing) |
| [sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) | Domain allowlist, credential masking, macOS, Linux, Windows. Wraps any program | Follows what a session has read. Without a settings file, sandbox-runtime leaves reads open |
| [nono](https://github.com/nolabs-ai/nono) | Keeps API keys outside the sandbox with a proxy, per-command sandboxes, domain filtering, signed instruction files, rollback, many agents, macOS | Labels memory files by what the session had read, without anyone signing files |
| [Fence](https://github.com/fencesandbox/fence) | Network off by default with a domain allowlist, command deny rules, many agents, macOS | Also decides Read, Edit, WebFetch and MCP calls. Fence's [Claude hook](https://github.com/fencesandbox/fence/blob/main/docs/hooks.md) covers Bash and Monitor |
| [agent-taint](https://github.com/darkobas2/agent-taint) | The same idea of session taint, for seven agents, with more block rules | Keeps labels on memory files across sessions, and runs every Bash call in the sandbox, not only by option |

## License

Apache-2.0. See [LICENSE](LICENSE). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
