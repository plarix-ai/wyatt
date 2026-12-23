# Policy reference

Wyatt works without a policy. `$XDG_CONFIG_HOME/wyatt/policy.yaml` is optional and adds your own rules on top of the built-in guard ([DESIGN.md](DESIGN.md)). A rule can only deny a call or ask you to approve it. It can never loosen what the guard decides.

```yaml
version: 1
rules:
  - id: force-push
    approve: Bash
    when:
      args.command: { regex: '\bgit\b.*\bpush\b.*\s--force' }
    reason: a force push can overwrite other people's commits
```

A full example with tests is in [examples/claude-code](../examples/claude-code).

A file that does not load is an error, and unknown keys and duplicate keys are errors everywhere, so a typo cannot silently turn a rule off.

## Top-level keys

| Key | Needed | Holds |
|---|---|---|
| `version` | yes | `1` |
| `rules` | no | the list of rules |
| `tools` | no | which arguments are paths or URLs, for tools Claude Code does not ship |
| `redact` | no | extra secret patterns |

## Rules

| Key | Needed | Holds |
|---|---|---|
| `id` | yes | a unique name: letters, digits and `_-.:/` |
| `deny` or `approve` | one of them | a tool name or a list. Globs work: `mcp__github__*`, `*` |
| `when` | no | a condition. Without it the rule always matches |
| `reason` | no | shown to the model and to you |

A matching `deny` wins over a matching `approve`. Among equals, the rule written first gives the reason. `allow` is accepted and does nothing; `wyatt check` warns about it.

A rule may name any tool. Nothing has to be declared first.

## Conditions

A condition is a map from a field to a test. All keys in one map must hold. `any`, `all` and `not` combine conditions.

```yaml
when:
  session.labels: { contains: untrusted }
  any:
    - args.file_path: { glob: "/srv/prod/**" }
    - args.command: { regex: '\bkubectl\b' }
```

A plain value means `eq`, a list means `in`.

### Fields

| Field | Value |
|---|---|
| `args.<name>` | the tool input as Claude Code sends it. Dots go deeper: `args.a.b`, `args.list.0` |
| `args.<url>.host`, `.scheme`, `.port`, `.path` | parts of a URL argument |
| `tool` | the tool name |
| `session.labels` | `untrusted`, `secret` |
| `time.hour` | 0 to 23, UTC |
| `time.weekday` | 0 (Monday) to 6, or `mon` to `sun` |

### Paths and URLs

`file_path`, `notebook_path` and `path` are read as paths: `/a/../b` becomes `/b` before a rule sees it. A relative path is left as written, because a rule does not know the working directory. Symlinks are not followed.

`url` is read as a URL: the host is lowercased and dot segments, also `%2e`, are folded. If a rule reads a part of a URL that cannot be parsed (user info in it, an encoded slash), the rule matches.

For other tools, say which arguments are which:

```yaml
tools:
  mcp__deploy__push: { args: { endpoint: url, manifest: path } }
```

### Tests

| Test | Holds when the value |
|---|---|
| `eq`, `ne` | is, or is not, exactly this |
| `in`, `not_in` | is, or is not, one of these |
| `glob` | matches a glob. `*` stops at `/`, `**` does not. `dir/**` also matches `dir` |
| `regex` | matches anywhere. Anchor with `^` and `$` if you mean the whole value |
| `prefix`, `suffix` | starts or ends with one of these |
| `contains`, `contains_any`, `contains_all` | (list or text) holds the item, any item, all items |
| `lt`, `le`, `gt`, `ge` | compares as a number |
| `max_len` | is no longer than this |
| `exists` | is present (`true`) or absent (`false`) |
| `each` | (list) every element passes these tests |

A missing field passes `ne`, `not_in` and `exists: false`, because it is equal to nothing. It fails every other test.

On a list, `glob`, `regex`, `prefix`, `suffix`, `in`, `not_in` and the comparisons take the strict reading: one element is enough to match, and under `not` every element must pass. So `not: { args.paths: { glob: "/safe/**" } }` asks as soon as one path is outside `/safe`. `eq`, `ne`, `contains*` and `max_len` look at the list as a whole.

## Redaction

Built-in detectors redact secrets in every tool output. You can add patterns. A capture group, if there is one, is the part replaced.

```yaml
redact:
  patterns:
    - { name: acme_key, regex: 'ACME-[0-9a-f]{32}' }
```

`detectors: [name, ...]` keeps only the named built-in ones. The names are `private_key`, `aws_access_key`, `github_token`, `gitlab_token`, `slack_token`, `anthropic_key`, `openai_key`, `stripe_key`, `google_api_key`, `jwt`, `connection_string`, `bearer_token`, `secret_assignment` and `card_number`.

## Commands

```
wyatt check [policy.yaml]                  load and lint; --strict fails on warnings
wyatt test tests.yaml                      run test cases
wyatt eval Bash '{"command":"rm -rf x"}'   show which rules match and why; exits 2 if denied
wyatt bench Bash '{"command":"ls"}'        time the rules on one call
```

A test file:

```yaml
policy: policy.yaml          # relative to this file
tests:
  - name: force push asks
    tool: Bash
    args: { command: git push --force }
    labels: [untrusted]      # optional: labels the session already has
    now: 2026-11-23T03:00:00Z  # optional: for time.* conditions
    expect: approve          # deny, approve, or allow (no rule matches)
    rule: force-push         # optional
```
