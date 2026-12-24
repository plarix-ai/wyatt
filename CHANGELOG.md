# Changelog

## 2.0.0

Keys: the app uses them, the agent does not see them. Linux. How to use it and what it misses: [docs/KEYS.md](docs/KEYS.md).

- The agent's commands see made-up keys in the env files of the project. The real key goes only into requests to the site it belongs to.
- Logins to remote Postgres and Redis servers, and requests signed for AWS and stores like S3, work the same way.
- New commands: `wyatt keys` (`allow`, `show`, `hide`, `forget`, `--test`) and `wyatt add NAME`.
- Each key of a list (`GEMINI_API_KEYS=a,b`, `id:a,id:b`, JSON) is replaced by itself, so an app can take the list apart.
- An app that checks its private key at the start gets a valid made-up one.
- Chrome starts in the sandbox, with a settings folder of its own in the temp folder.
- Before this, env files could not be read at all, and an app that needs a key ran only as `wyatt-secrets`, without a network.

Private files: the agent can use them, the model sees labels. Claude Code on Linux. How to use it and what it misses: [docs/PRIVATE.md](docs/PRIVATE.md).

- `.agentignore` lists files no agent may read. `.agentprivate` lists files that are used but never shown. `config.yaml` has `hide` and `private` for the same, machine-wide.
- A shell command that names a private file can read it, has no network, and its output is labeled.
- Files such a command writes get the real values and become private.
- The screen shows the values; the model and the transcript keep the labels.
- A typed prompt that holds a known value is blocked, with a labeled version to send.
- A private text shows common English words only. Names and numbers that no table lists are labeled too, and neighbouring name words are one label. A file a private command changed stays public if the model could read all of it in the output anyway. The word list is about 350 KB, from SCOWL (see `crates/wyatt-core/words`).
- New commands: `wyatt show`, `wyatt label`, `wyatt private add`.
- `wyatt scan` names the ignore files of other tools and how to turn one into `.agentignore`.
- A demo with fake customers: [demo/private](demo/private/README.md).

## 1.0.1

Fixes a hole in 1.0.0 that let a shell command run without Wyatt's sandbox.

- **What happened.** Claude Code runs all hooks for a call at once, and when two of them rewrite the same Bash command, one rewrite wins. If another hook's rewrite won, that command ran as written, with no sandbox, so secret files were readable by it.
- **Who is affected.** Anyone on 1.0.0 who also has another hook that changes Bash commands, such as a plugin that rewrites or wraps commands. With no such hook, nothing changes.
- **What to do.** Update to 1.0.1 and run `wyatt init claude` again. It sets `CLAUDE_CODE_SHELL_PREFIX` in your settings, so Claude Code hands every shell line to Wyatt after all hooks. A command another hook put there is now checked like any other and runs in the sandbox. `wyatt scan` reports a missing prefix. Until you update, remove other hooks that rewrite Bash commands.
- **Codex.** It has the same hole, and no such prefix. On Codex, do not use Wyatt next to another hook that rewrites shell commands.
- **New.** A command you type into Claude Code with `!` is sandboxed too. Do logins in a separate terminal.
- Not covered: a repository's own settings can still change the prefix unless you install with `--managed`, and a second hook's `updatedToolOutput` can replace cleaned Read or MCP output. See docs/LIMITATIONS.md.

## 1.0.0 - 2026-12-23

First release: [release notes](https://github.com/plarix-ai/wyatt/releases/tag/v1.0.0).
