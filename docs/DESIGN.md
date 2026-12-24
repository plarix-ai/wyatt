# Wyatt design

Wyatt is free, open source software for any agent that runs on auto-approve. It makes sure the agent cannot leak secrets, in this session or the next one. An agent connects through its hooks. Claude Code is the first full integration, and the rest of this document describes it.

Nothing runs in the background. Claude Code starts `wyatt hook claude-code` for each event. The hook reads its state, decides, writes a signed record and exits.

## Threat model

The agent is honest until it reads something hostile: a README, a web page, an issue, an MCP result, a memory file. From then on, every tool call may be the attacker's.

Defended: secret files, private files (from the model and the network), tokens in the environment, the agent's own settings and hooks, Wyatt's files, and memory files that carry an attack into a later session.

Not defended: root, a compromised kernel, secrets typed into the chat, source code that is not secret, and harm that needs no secret (such as deleting the project).

## Labels

A session collects labels. They never go away unless a person runs `wyatt trust`.

| Label | A session gets it when | What it changes |
|---|---|---|
| `untrusted` | it used WebFetch or WebSearch, got output from an MCP server that is not listed as trusted, ran a command that downloads content (`curl`, `wget`, `git clone/fetch/pull`, `gh`), or read a file labelled `untrusted` | `wyatt-secrets` commands are refused. Memory files are read-only for Bash, and one written with Write or Edit is labelled `untrusted` in the ledger |
| `secret` | it ran a `wyatt-secrets` command, or a high-confidence secret showed up in tool output | nothing leaves: Bash has no network, and WebFetch, WebSearch, brokered commands and MCP tools are denied |

When a session becomes `secret`, its commands that still have the network are stopped with everything they started (Linux), and the model is told which. A command may not create a missing settings file of the project, or in an untrusted session an instruction file at its top: one that appears is moved to the state directory.

Memory files carry labels too, in a ledger. Ordinary source files are never labelled, only memory files: `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.claude/` (commands, skills, agents, rules) and Claude's own memory directory. Labelling every file a tainted session edits would soon label the whole project.

## What happens to each tool

| Tool | Decision |
|---|---|
| Bash | Rewritten with `updatedInput` to run under `wyatt exec`. Secrets are hidden, writes go to the project, temp and package caches only, agent settings and `.git/hooks`, `.git/config` are read-only, and outside processes cannot be seen. The working directory carries over to the next call |
| Bash, `wyatt-secrets <command>` | For tests and dev servers that need `.env`. The project's env files are visible, everything else stays hidden, the network is cut, and their values are redacted from the output, except plainly ordinary ones ([LIMITATIONS.md](LIMITATIONS.md) says what still gets through). Everything the command writes goes to a private layer that is thrown away, and its processes are killed when it ends. The session becomes `secret` |
| Bash, one simple `git push`, `gh pr create` and so on | Brokered: run with the git or GitHub credential visible, hardening flags added, project hooks off. Everything not on the fixed list runs in the normal sandbox |
| Read, Edit, Write, NotebookEdit | Denied on a secret path. Edit and Write are also denied on agent settings, hooks, shell startup files and Wyatt's files |
| Bash whose text names an existing private file or holds a label of the vault | A private command: only the named private files are readable, no network, writes go to the project and the agent's scratch directories, `.git` is read-only, temp directories are private and empty, nothing it starts outlives it, and its writes go to an overlay first. Its output is masked. The session does not become `secret` ([Private files](#private-files)) |
| Read, Edit, Write, Search on a private file, or Write and Edit with a label of the vault in the input | Denied, with a message to use a shell command that names the file |
| Grep | Denied when the searched tree holds a secret file, with a hint to use `rg` in Bash, where secrets are hidden |
| WebFetch, WebSearch, MCP tools | Allowed, and the session becomes `untrusted`. Denied once it is `secret`. Labels in their input stay labels |
| Anything else | Allowed, unless its input names a secret path |

Every output goes through the redactor before the model sees it. The output of every command and tool other than a private command is also masked (`Masker::mask`).

If the hook cannot decide, for any reason, the call is blocked.

## Keys

Before each command, `wyatt exec` reads the env files of the project, sorts every value (`wyatt_core::keys`) and writes a copy with a made-up value (a stand-in) for each secret. The copy is mounted over the file, read-only. A stand-in is worked out from the value and a random seed of this computer, so it is the same each time.

If the command has a network and a key belongs to a site, `wyatt hook proxy` is started first, as a process outside the sandbox. It gets the keys on its standard input, listens on `127.0.0.1` with a login of its own, and ends with the sandbox. It opens TLS, with an authority made for this computer, only for sites a key belongs to, and for unknown sites while there is a key nobody has placed. Every other connection passes unread.

- A stand-in in the path, a header or a small form or JSON body becomes the real key if the site is one of its own. In the answer, the real key becomes the stand-in.
- The site is the one of the connection and its certificate, never the `Host` a program claims.
- A server with a login (Postgres, Redis) gets an address of its own on this computer in an `/etc/hosts` only the sandbox sees. The proxy waits there, checks the stand-in and logs in with the real password.
- A request signed in the manner of AWS is checked with the stand-in and signed again.
- A key without a site stops the request with status 403 and leaves a note, which `wyatt keys` shows to the person.

## Private files

`.agentignore` in the project root (gitignore syntax) lists files no agent may read; the kernel sandbox enforces it. `.agentprivate` (same syntax) lists files that may be used but are never shown. `hide` and `private` in `config.yaml` do the same machine-wide. Private never opens a hidden or secret file. The agent may not change or delete either file. Private files are hidden from every command and tool except a private command. Ignore files of other tools are not enforced, because they often list build output: `wyatt scan` names them and prints the `cp` command that turns one into `.agentignore`.

The model sees a label such as `[[NAME_3]]`. The vault, in Wyatt's state directory, says which value each label stands for.

The flow of one private command:

1. A shell command is private if its text names an existing private file (relative to the project or the working directory, absolute, or `~/`) or holds a label of the vault. A glob or a directory name does not count; a comment does (`# clients.csv`).
2. Labels in the command become values only through `labels::in_shell`, which puts in plain values only. All other labels stay and are filled in afterwards. The outer process `wyatt hook private` does this, so the command line the agent keeps holds no values. A private command cannot also be brokered or `wyatt-secrets`.
3. It runs with only the named private files readable and no network. The project and the scratch directories are overlays, as for `wyatt-secrets`, so nothing shows there while it runs. A directory that gets no overlay stops the command. The private files read for one call, tables and named files, may be 10 MB together.
4. Stdout and stderr go through `Masker::mask_output` line by line: as a table if any named file is a table or was written by a table command, else as a text. What the model already knows stays readable: the command as it wrote it, the project path and file names, the text of named project files that are not private, and for texts the masked named private texts.
5. After it ends, the outer process reads the upper layers and, in this order: writes the ledger labels of the files the command wrote (`private`, plus `private_table` after a table command; a file whose text was part of the command and held no label stays public), stops the session's commands with network if there is a new private file, fills labels in while still in the upper layer, and moves everything into the project. Each file goes to a temporary name beside its target and is renamed; directories, modes, links and deletions follow. Nothing is reached through a symlink, nothing protected or hidden is touched, and where another process wrote the same file the command wins. Killed at any moment, no file is half written, and the next private command removes the left over layers.

Filling depends on the name: escaped for `.json` and `.jsonl`, as is for prose and data (`.txt .md .log .eml .csv .tsv .rst .tex .srt .vtt`), and for every other name, scripts included, only plain values, so a hostile value cannot run later.

A sandboxed command that fails in a project with private files gets one stderr line that says they are hidden.

Around the commands:

- `MessageDisplay` returns `displayContent` with the values, so the screen shows them while the model and the transcript keep labels. `wyatt show` does this for a file or stdin.
- `UserPromptSubmit` blocks a typed prompt that holds a known value and gives the person the labeled version to send instead.
- `wyatt label` masks stdin. `wyatt private add "Name"` makes a value private everywhere.
- At session start, only in a project with private files, one short paragraph tells the model the rules.
- If the vault, a private file or the ignore file cannot be read or parsed, the call is blocked and the message names the file.

The known limits are in [PRIVATE.md](PRIVATE.md#known-limits).

## Files

- `$XDG_CONFIG_HOME/wyatt/config.yaml`, all keys optional: `hide`, `private`, `show`, `write` (lists of paths or globs), `trusted_mcp` (server names), `keep_env` (variable names).
- `$XDG_CONFIG_HOME/wyatt/policy.yaml`, optional: extra rules in the policy language ([POLICY.md](POLICY.md)). A matching `deny` or `approve` is added to the built-in decision. An `allow` there never loosens it.
- `$XDG_STATE_HOME/wyatt/`: `audit.jsonl`, `audit.key`, `audit.pub`, `blank`, `sessions/`, `files.json`, `vault/` (one file per project), `spec/` (what the next command may see), `quarantine/`.

The agent can neither read nor write any of these.

## Code map

| File | Holds |
|---|---|
| `wyatt-core` | the policy language, the redactor and the labels of private values; no I/O and no clock |
| `sandbox/`, `cmd/exec.rs` | the kernel sandbox |
| `config.rs` | `config.yaml` |
| `secrets.rs` | which files are secrets |
| `broker.rs` | which `git` and `gh` commands may use a credential |
| `state.rs` | session labels and the file ledger, under a file lock |
| `guard.rs` | the table above |
| `session.rs`, `session/` | one event of any agent: labels, sandbox line, redaction, audit |
| `agents.rs` | each agent's settings and memory files |
| `cmd/hook.rs`, `cmd/hook/` | one thin adapter per agent: its JSON in and out |
| `cmd/init.rs` | install and uninstall |
| `cmd/scan.rs` | the exposure report |
| `cmd/labels.rs` | `wyatt labels`, `wyatt trust` |
| `audit.rs`, `cmd/audit.rs` | the signed log |
