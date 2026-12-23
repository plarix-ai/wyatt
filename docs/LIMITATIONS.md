# Limitations

What Wyatt does not do, or does only in part. Each item says what to do about it where something can be done.

## What it protects

**Secrets, not source code.** Ordinary files stay readable, and a session that has not touched a secret keeps the network. A manipulated agent can send your code out. If the code itself is secret, do not give the agent a network.

**Not against harm that needs no secret.** The agent can delete or rewrite files in the project. Commit and push often.

**Only secrets it can recognise.** Secret files are found by name, by place and by looking for keys in the project. A password in an ordinary file, a copy of a secret, a hard link to it or an old commit in git history can be read. Add your own paths under `hide` in [CONFIG.md](CONFIG.md).

**Secrets typed into the chat are not protected.** Neither is anything the agent already holds before Wyatt sees it.

**Detection in output is by pattern.** The redactor knows common token formats, key blocks, credentials in URLs and `key=value` assignments. It misses unknown formats and secrets that are encoded, split or reworded.

**Secret variables are found by name.** Variables such as `GITHUB_TOKEN` or `DB_PASSWORD` are dropped from shell commands. A credential in a variable with an ordinary name is passed on.

**Not a prompt injection detector.** Wyatt assumes the agent will be manipulated and limits what it can then do.

## Agents

**Protection depends on what the agent's hooks allow.** Wyatt sees only the tool calls the agent sends to it. Claude Code is the full integration. A program without hooks can only be given `wyatt exec`, which hides the paths you name and can cut the network, with no labels and no tool checks.

**Only tool calls go through the hook.** Commands you type yourself, other hooks, MCP server processes and plugins run with your access. Wyatt decides whether the model may call an MCP tool; it does not sandbox the server behind it.

## Claude Code

**The hook can be turned off by settings.** Wyatt stops the agent from editing your agent settings. A repository you open can still carry a `.claude/settings.json` with `"disableAllHooks": true`, which overrides user settings. Install with `wyatt init claude --managed` (needs root), which a project cannot override.

**Needs Claude Code 2.1.295 or later.** A hook that crashes or times out blocks the tool only when `onFailure: "block"` is honoured. Older versions ignore it and run the tool.

## Labels

**`untrusted` comes from a fixed list.** WebFetch, WebSearch, untrusted MCP servers, a few downloading commands and files labelled `untrusted`. A download done another way, or a hostile file already in the repository, does not set it.

**Only memory files are labelled `untrusted`.** A poisoned source file, script or `Makefile` written by a tainted session carries no label into the next one.

**Labels do not expire.** Only `wyatt trust`, run by you, removes one.

## The sandbox

**It needs unprivileged user namespaces.** Ubuntu 23.10 and later block them with AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`), and some containers block them too. The command then does not run and Wyatt exits 125.

**It hides the paths it is given, not every copy.**

**A protected path holds the file, not its parent directories.** Inside a writable directory, a command can rename a parent and put a new file in its place.

**Older kernels protect less.** Unix sockets made outside the sandbox are blocked by the kernel from Landlock ABI 9. Before that, only well-known sockets are hidden (D-Bus, Docker, Podman, containerd, snapd, X11, tmux and `/run/user/<uid>`). Signals to outside processes are blocked from ABI 6 (Linux 6.12).

**Other processes can be listed.** A command can read the names and arguments of your other processes in `/proc`, but not their environment or files. Do not pass secrets as command line arguments.

**No seccomp filter and no resource limits.** The sandbox limits files, sockets and network, not system calls, memory or process count.

**Root and kernel exploits are out of scope.**

## The log

**Cutting records off the end is not detectable from the log alone.** Each record is chained to the one before and signed, so an edit, a deletion in the middle or a reorder is caught.

**The signing key lives on your machine.** Root, or a program you run outside the agent, can sign forged records.
