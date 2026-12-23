# Changelog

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
