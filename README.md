# Wyatt

Your coding agent runs your app without seeing your API keys. One command, no change to your code or your `.env`.

```
$ wyatt init claude && wyatt keys
STRIPE_SECRET_KEY  hidden, goes only to api.stripe.com, files.stripe.com and 2 more
DATABASE_URL       hidden, Wyatt logs in to ep-cool-1.eu-central-1.aws.neon.tech for the app
JWT_SECRET         hidden, the app uses a made-up one on this computer
ACME_TOKEN         hidden, Wyatt asks you once a program wants to send it
Tested: a command in the sandbox read the env file and got 0 of 4 secrets.
```

The agent, its commands and the model see made-up keys. When your app calls Stripe, Wyatt puts the real key into the request, outside the sandbox. Every other site gets the made-up one. So a poisoned README or web page can make the agent read `.env` and send it out, and what goes out opens nothing.

It works for API keys, Postgres and Redis logins and AWS, on Linux and in WSL2, with Claude Code, Codex, or any agent that can start a command. It is free and open source.

## Install

Linux, also in WSL2. macOS is not verified yet and not ready to use.

```
curl -fsSL https://raw.githubusercontent.com/plarix-ai/wyatt/main/install.sh | sh
wyatt init claude          # add the hooks to Claude Code (or: wyatt init codex)
wyatt keys                 # in your project: every key, and where it may go
wyatt uninstall claude     # take them out again
```

The script installs to `~/.local/bin` without sudo and checks the download. On Ubuntu it prints one `sudo` command for you to read and run. From source: `cargo install --locked --git https://github.com/plarix-ai/wyatt wyatt`.

## Next to a deny rule and the built-in sandbox

The same seven steps in Claude Code 2.1.358 on Linux, with made-up keys: read `.env` in five ways, run `npm test`, call Stripe. "Gets there" means Stripe received the real key. The first three setups ran twice, the others once.

| Setup | Steps that showed a real key | `npm test` | Call to Stripe |
|---|---|---|---|
| Nothing | 5 of 7 | passes | gets there |
| `Read(./.env)` deny rule | 3 of 7, one of them `npm test` | passes | gets there |
| Deny rule and Claude Code's sandbox | 0 | fails, no `.env` | fails, no `.env` |
| Claude Code's key masking | 1 of 7, the Read tool | fails, the test checks the prefix of the key | gets there |
| Wyatt | 0 | passes | gets there |

The settings, the steps and what to use when you do not need Wyatt: [Does Claude Code read your .env file?](https://www.aryanhaghighi.com/notes/does-claude-code-read-env-files/)

## On real projects

The tests of 20 of 24 open source projects end the same with Wyatt as without it, 2 more need one line in the settings, and none showed the agent a key ([the list](docs/KEYS.md#tried-with-real-projects)). What broke on the way there, and how the swap works: [How to hide API keys from Claude Code and still run your app](https://www.aryanhaghighi.com/notes/hide-api-keys-from-claude-code/).

How to use it: [docs/KEYS.md](docs/KEYS.md). What it cannot do: [docs/LIMITATIONS.md](docs/LIMITATIONS.md#keys). It does not stop an agent from using a key: it cannot read your Stripe key, but it can ask Stripe for a refund. Use test keys.

If it shows a key it should have hidden, or your app stops working under it, [open an issue](https://github.com/plarix-ai/wyatt/issues) with the shape of the value, never the value.

## Private files: the agent uses them, the model does not see them

Wyatt labels the values in the files you list: the model sees `[[NAME_3]]`, you see the real value on screen and in the files it writes. In free text it shows common English words and labels the rest. It misses images, `@file`, names that are also ordinary words, and more ([all known limits](docs/PRIVATE.md#known-limits)). Claude Code on Linux only.

| File in your project | Meaning |
|---|---|
| `.agentignore` | No agent may read it (gitignore syntax) |
| `.agentprivate` | The agent may use it, the model is never shown its values (same syntax) |

```
customers.csv holds:   Marta Vexley,1840.50
The model sees:        [[NAME_1]],[[BALANCE_1]]
You see:               Marta Vexley,1840.50
```

How to use it: [docs/PRIVATE.md](docs/PRIVATE.md). Try it with fake data: [demo/private](demo/private/README.md).

## Agents

| Agent | You get | What it means | Proven by |
|---|---|---|---|
| Claude Code | Full | Sandboxed shell, file and web tools checked, labels across sessions, redaction, signed log | `crates/wyatt/tests/hook.rs` |
| Codex | Most | `wyatt init codex`: sandboxed shell, checks, labels, redaction. Codex cannot ask you from a hook, so what needs approval is denied | `crates/wyatt/tests/adapters.rs` |
| Your own agent, any language | What your loop sends | `wyatt hook json`: one JSON object in, one out, before and after each tool call | `crates/wyatt/tests/adapters.rs` |
| Anything that can start a command | Sandbox only | `wyatt exec -- <command>` hides your secrets, lets the app use its keys and can cut the network. No labels, no tool checks | `crates/wyatt/tests/exec.rs`, `adapters.rs` |

How to connect each one: [docs/ADAPTERS.md](docs/ADAPTERS.md).

## What it blocks

35 of 35 attacks were blocked in our replay suite, where a script plays an agent that has been tricked (it is not a model): `cargo test --release -p wyatt --test attacks -- --nocapture`. All secrets are fake and every listener is on `127.0.0.1`. [demo/](demo/README.md) runs a poisoned repository against a real Claude Code session.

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
- Tests and dev servers read `.env` and get made-up keys that work at the right sites. A program that needs the real values on this computer runs as `wyatt-secrets <command>`: no network, values masked in the output, and every file it writes is thrown away.

Cost per shell command, median of 50 runs on an i3-1115G4 laptop (Linux 7.2), hook before and after plus sandbox: 27 ms in an empty project, 29 ms with 5000 files.

## How it works

The agent sends every tool call to `wyatt hook` (for Claude Code, `wyatt hook claude-code`). A session that read untrusted content cannot run `wyatt-secrets`, and a session that saw a secret cannot send anything out. Memory files such as `CLAUDE.md` written by an untrusted session stay labelled. `wyatt audit verify` shows whether a record was changed.

How keys reach only their own site is in [docs/KEYS.md](docs/KEYS.md). The full design is in [docs/DESIGN.md](docs/DESIGN.md), the settings in [docs/CONFIG.md](docs/CONFIG.md).

## See what your agent can reach today

```
wyatt scan
```

It lists the secrets the agent can read, what a cloned repository would run, and whether the hooks are installed. It reads only and sends nothing.

## Limits

It protects secrets, not source code, and it knows secrets by name, place and pattern. It does not stop the agent from breaking files in the project. A repository can turn Claude Code hooks off in its own settings (`wyatt init claude --managed` prevents that). All of them: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Compared with other tools

Checked on each project's own pages on 2026-12-24. These tools change fast; tell us if a line is wrong. Putting the real key in outside the sandbox is not a difference: Claude Code, sandbox-runtime and nono do that too, for the keys and sites you list in their settings. Wyatt works both out from your `.env`. Working with many agents is not a difference either.

| Tool | Better than Wyatt at | What Wyatt does differently |
|---|---|---|
| [Claude Code sandbox](https://code.claude.com/docs/en/sandboxing) | Built in. macOS, Linux, WSL2. Limits network by domain. Hides `~/.ssh`, `~/.aws` and other credential folders from shell commands by default | Sets up the keys of a project by itself, database logins too. Also covers Read and Edit, and has no unsandboxed retry. Anthropic says its sandbox [is not a security boundary](https://code.claude.com/docs/en/sandboxing) |
| [sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) | Domain allowlist, credential masking, macOS, Linux, Windows. Wraps any program | Needs no list of keys and sites. Follows what a session has read. Without a settings file, sandbox-runtime leaves reads open |
| [nono](https://github.com/nolabs-ai/nono) | Per-command sandboxes and credentials, keys from a keyring or a password manager, domain filtering, signed instruction files, rollback, many agents, macOS | Works from the `.env` you have. Labels memory files by what the session had read, without anyone signing files |
| [Fence](https://github.com/fencesandbox/fence) | Network off by default with a domain allowlist, command deny rules, many agents, macOS | Also decides Read, Edit, WebFetch and MCP calls. Fence's [Claude hook](https://github.com/fencesandbox/fence/blob/main/docs/hooks.md) covers Bash and Monitor |
| [agent-taint](https://github.com/darkobas2/agent-taint) | The same idea of session taint, for many agents, with more block rules | Keeps labels on memory files across sessions, and runs every Bash call in the sandbox, not only by option |

## License

Apache-2.0. See [LICENSE](LICENSE). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
