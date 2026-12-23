# Changelog

## Unreleased

Private files: the agent can use them, the model sees labels. Claude Code on Linux. How to use it and what it misses: [docs/PRIVATE.md](docs/PRIVATE.md).

- `.agentignore` lists files no agent may read. `.agentprivate` lists files that are used but never shown. `config.yaml` has `hide` and `private` for the same, machine-wide.
- A shell command that names a private file can read it, has no network, and its output is labeled.
- Files such a command writes get the real values and become private.
- The screen shows the values; the model and the transcript keep the labels.
- A typed prompt that holds a known value is blocked, with a labeled version to send.
- New commands: `wyatt show`, `wyatt label`, `wyatt private add`.
- `wyatt scan` names the ignore files of other tools and how to turn one into `.agentignore`.
- A demo with fake customers: [demo/private](demo/private/README.md).

## 1.0.0 - 2026-12-23

First release: [release notes](https://github.com/plarix-ai/wyatt/releases/tag/v1.0.0).
