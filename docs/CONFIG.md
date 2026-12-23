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
```

| Key | Value | Effect |
|---|---|---|
| `hide` | paths or globs | Treated as secret files: not readable by the agent |
| `show` | paths or globs | Not treated as secret. Use it for false alarms only |
| `write` | paths or globs | Writable from Bash, in addition to the project, temp and package caches |
| `trusted_mcp` | server names | Output of these servers does not set the `untrusted` label |
| `keep_env` | variable names | These variables reach shell commands |

`show` works on a secret as `wyatt scan --json` lists it: it cannot open one file inside a hidden folder such as `~/.ssh`.

`show`, `write`, `trusted_mcp` and `keep_env` each remove some protection. The agent can neither read nor write this file.

## Extra rules

`$XDG_CONFIG_HOME/wyatt/policy.yaml` is optional. It uses the [policy language](POLICY.md). A matching `deny` or `approve` is added to the built-in decision. An `allow` never loosens it.

## Where Wyatt keeps its files

| Variable | Default | Holds |
|---|---|---|
| `WYATT_CONFIG` | `$XDG_CONFIG_HOME/wyatt`, else `~/.config/wyatt` | `config.yaml`, `policy.yaml` |
| `WYATT_STATE` | `$XDG_STATE_HOME/wyatt`, else `~/.local/state/wyatt` | the signed log and its keys, session labels, file labels |
