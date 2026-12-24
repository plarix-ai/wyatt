# Configuration

Wyatt needs no configuration. One optional file changes what it treats as secret, writable or trusted.

```
$XDG_CONFIG_HOME/wyatt/config.yaml    # usually ~/.config/wyatt/config.yaml
```

Every key is optional. `~/` is your home directory and a relative path is relative to the project. An unknown key or a bad value blocks every tool call until the file is fixed.

```yaml
hide:                      # more paths that are secrets
  - ~/work/customer-data
  - ~/.netrc.work
show:                      # paths Wyatt would hide that the agent may read
  - testdata/fake.pem
write:                     # more places shell commands may write
  - ~/code/shared-lib
trusted_mcp:               # MCP servers whose output does not mark the session untrusted
  - my-local-docs
keep_env:                  # variables to pass on although the name looks secret
  - PUBLIC_API_KEY
private:                   # files a command may use but the agent may not read
  - ~/work/clients.csv
```

| Key | Value | Effect |
|---|---|---|
| `hide` | paths or globs | Treated as secret files: not readable by the agent |
| `show` | paths or globs | Not treated as secret. Use it for false alarms only |
| `write` | paths or globs | Writable from Bash, in addition to the project, temp and package caches |
| `trusted_mcp` | server names | Output of these servers does not set the `untrusted` label |
| `keep_env` | variable names | These variables reach shell commands |
| `private` | paths or globs | Hidden from commands and file tools. Never opens a hidden or secret file |

`show` works on a secret as `wyatt scan --json` lists it: it cannot open one file inside a hidden folder such as `~/.ssh`.

`show`, `write`, `trusted_mcp` and `keep_env` each remove some protection. The agent can neither read nor write this file.

## Ignore files

Two optional files in the project root use gitignore syntax, including `!`, `**` and directory patterns:

| File | Effect |
|---|---|
| `.agentignore` | Never readable by the agent. The kernel sandbox enforces it, also for `wyatt exec` run in that directory |
| `.agentprivate` | Same list format, for private files: the same as `private:` above |

A `!` line only undoes lines of the same file: it never opens a built-in secret or anything `config.yaml` names. The agent cannot change or delete either file. A link or an unreadable file under one of these names blocks every call. `node_modules`, `target`, `.venv` and `.git` are searched only if a line names them. Ignore files of other tools such as `.cursorignore` are not enforced; `wyatt scan` names them.

## Keys

`$XDG_CONFIG_HOME/wyatt/keys.yaml` holds your rules for the keys of each project. `wyatt keys allow`, `show`, `hide` and `forget` write it ([KEYS.md](KEYS.md)):

```yaml
/home/me/code/shop:
  ACME_TOKEN: [api.acme.com]   # the real key goes only there
  SMTP_PASSWORD: show          # the agent may see it
  INTERNAL_ID: hide            # hidden, goes nowhere
```

A rule also counts in folders below. The nearest one wins.

## Extra rules

`$XDG_CONFIG_HOME/wyatt/policy.yaml` is optional. It uses the [policy language](POLICY.md). A matching `deny` or `approve` is added to the built-in decision. An `allow` never loosens it.

## Where Wyatt keeps its files

| Variable | Default | Holds |
|---|---|---|
| `WYATT_CONFIG` | `$XDG_CONFIG_HOME/wyatt`, else `~/.config/wyatt` | `config.yaml`, `policy.yaml`, `keys.yaml` |
| `WYATT_STATE` | `$XDG_STATE_HOME/wyatt`, else `~/.local/state/wyatt` | the signed log and its keys, session labels, file labels |
