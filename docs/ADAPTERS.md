# Using Wyatt with other agents

Wyatt needs to see each tool call. There are three ways, from most to least protection.

| Your agent | Use | You get |
|---|---|---|
| Codex | `wyatt init codex` | checks, sandboxed shell, labels, redaction |
| Your own loop or framework | `wyatt hook json` | the same, if the loop asks before every call |
| No hooks | `wyatt exec -- <agent>` | hidden secrets and limited writes only |

## The JSON protocol: `wyatt hook json`

Run it once per event. It reads one JSON object on stdin and writes one on stdout.

Request:

| Key | Needed | Holds |
|---|---|---|
| `event` | yes | `before` or `after` a tool call, `start` or `end` of a session, a typed `prompt`, or a `display` of a reply |
| `session` | yes | your id for the session: letters, digits, `-`, `_`. Labels stick to it |
| `cwd` | yes | absolute path of the working directory. The first one seen is the project |
| `kind` | for `before`, `after` | `shell`, `read`, `write`, `search`, `fetch`, `mcp` or `other` |
| `tool` | for `mcp` | your name for the tool, used by policy rules and the log. For `mcp` it is `server__tool` |
| `input` | by kind | `shell`: `command`. `read` and `write`: `path` or `paths`. `search`: `path`, or none for `cwd` |
| `output` | for `after` | what the call returned, any JSON |
| `prompt` | for `prompt` | the text your user typed |
| `text` | for `display` | the text you are about to show your user |

Reply:

| Key | Holds |
|---|---|
| `decision` | `allow`, `ask` or `deny`. On `ask`, run the call only if your user says yes |
| `reason` | why, for the model and the user |
| `input` | if present, run the call with this instead. For `shell`, `command` is the sandboxed command line |
| `output` | if present, show the model this instead: secrets are cut out. For `prompt` and `display`, see below |
| `note` | on `start`, text to add to the system prompt |

Exit code 0 means there is an answer. Exit code 2 means blocked: an unknown event or kind, a missing field, a broken config. Treat any other exit code, a crash or a timeout as blocked too.

### Private values: `prompt` and `display`

Send `prompt` before what your user typed reaches the model. If it holds a private value, the answer is `deny` and `output` is the same text with labels. Do not send the original; give your user the labeled one.

```json
{"event":"prompt","session":"s1","cwd":"/work/app","prompt":"call Marta Vexley"}
{"decision":"deny","reason":"wyatt: this prompt holds private values, so it was not sent. Send this instead:","output":"call [[NAME_1]]"}
```

Send `display` for text on its way to the screen. `output`, if present, holds the values. Show it to your user only: never add it to the conversation. If the call fails, show the original.

```json
{"event":"display","session":"s1","cwd":"/work/app","text":"I called [[NAME_1]]."}
{"decision":"allow","reason":"","output":"I called Marta Vexley."}
```

Working loops, without a framework: [Python](../examples/adapters/loop.py) and [TypeScript](../examples/adapters/loop.ts) (Node 22.6 or newer). Set `WYATT` if `wyatt` is not on your `PATH`.

```
echo '[{"kind":"shell","tool":"run","input":{"command":"cat .env"}}]' | python3 examples/adapters/loop.py
```

What you must do, because Wyatt cannot check it:

- Ask before every call, including the ones you think are harmless. A call you do not send is not checked, and its labels are not set.
- Run the returned `input`, not your own.
- Run a shell command line with `bash` or `zsh`.
- Use a tool's real kind. `other` is only judged by your policy rules and by the paths in its input. Use `fetch` or `mcp` for anything that brings in outside text or sends data out.

## Codex

```
wyatt init codex --dry-run   # shows the changes
wyatt init codex
codex                        # then type /hooks and trust Wyatt's hooks
wyatt scan                   # says whether the hook is on
```

A typed prompt that holds a private value is blocked and you get the labeled one. Codex has no hook for what it shows, so replies keep their labels: `wyatt show` prints them with the values. After an upgrade, run `init` again and trust the new hook with `/hooks`, or prompts are not checked.

`wyatt uninstall codex` takes it out again. `init` changes two files in `~/.codex` (or `CODEX_HOME`): it adds hooks to `hooks.json`, and it lets Codex's `workspace-write` sandbox write Wyatt's state directory in `config.toml`. If `config.toml` already has a `[sandbox_workspace_write]` table, `init` prints the line to add instead of editing it.

Gaps, checked against Codex 0.174.0:

- **Trust.** Codex skips a hook you have not trusted, without stopping the call. Check `wyatt scan` after installing and after every `init`.
- **Another hook can undo Wyatt.** If a second `PreToolUse` hook rewrites the same command and ends last, Codex runs its version, without the sandbox. Do not use Wyatt next to such a hook.
- **No ask.** Codex hooks cannot ask you. A call Wyatt would ask about is denied, with the reason. Run it yourself if you want it.
- **Crash or timeout.** Codex lets a call through when a hook fails, unless the hook is set to `onFailure: "block"`. Wyatt sets it (timeout 30 seconds). This setting is in the Codex source but not in its documentation, so a new Codex version could change it. Session end cannot be blocked and gets 3 seconds.
- **Hooks can be switched off.** `hooks = false` under `[features]` in your config, or in a project's `.codex/config.toml`, turns every hook off. `wyatt scan` reports it. An administrator can prevent it: `wyatt init codex --managed` with `[features]` `hooks = true` in `/etc/codex/requirements.toml`.
- **Web search.** Codex's built-in web search runs on the server and never reaches the hook, so it sets no `untrusted` label. Set `web_search = "disabled"` in `config.toml`.
- **Read-only mode.** In Codex's `read-only` sandbox, shell commands fail because Wyatt cannot write its state. They fail closed: nothing runs.
- **Network.** `workspace-write` has no network by default, so `git push` through the broker fails there.
- **Typing into a running shell** (`write_stdin`) does not reach the hook. The shell stays inside the sandbox it was started in, but what is typed is not checked and sets no label.
- **Redaction** replaces the whole tool result with a short notice and the cleaned text.
- **State directory.** Codex's own sandbox may now write it. Wyatt's sandbox and file checks keep the agent out of it, but only while the hooks run.

## Agents without hooks: `wyatt exec -- <agent>`

```
cd your-project
wyatt exec --show ~/.codex/auth.json \
    --write . --write ~/.codex --write /tmp \
    -- codex --sandbox danger-full-access
```

The kernel holds the agent and everything it starts to these limits:

- Every secret `wyatt scan` finds is hidden: keys, tokens and env files. `--hide` adds more.
- `--show` leaves one of them readable, for example the agent's own login, or a `.env` your dev server needs.
- `--expose-secrets` turns the hiding off. Then only `--hide` paths are hidden.
- Only `--write` directories can be written. Name the agent's own data directories, or it will not start. `opencode` needs `~/.local/share/opencode`, `~/.local/state`, `~/.cache` and `~/.config/opencode`.
- Environment variables that look like secrets are removed. `--keep-env NAME` passes one on, for example your API key.

What you do not get:

- No per-call checks, no approvals, no audit log, no redaction of output.
- No labels, so the network is **not** cut after the agent reads a secret or untrusted text. `--no-net` cuts it for the whole run, which also cuts the model API.
- Anything you `--show` or `--keep-env` can be read and sent anywhere.
- An agent can change its own settings inside a `--write` directory. Add `--protect <file>` for the ones that matter.
- An agent's own sandbox may not start inside Wyatt's. Codex's does not, which is why the line above turns it off.

`codex --version`, `gemini --version` and `opencode --version` were checked to start this way. No full session with a model was tried.
