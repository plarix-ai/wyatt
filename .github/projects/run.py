#!/usr/bin/env python3
"""Runs the tests of a real project twice: as they are, and as a coding agent
with Wyatt runs them. The project has made-up keys in its env file.

    run.py projects.json <owner/name> <folder> <path of wyatt>

It passes if the project ends the same way both times and no made-up key shows
in anything the agent sees.
"""

import json
import os
import re
import secrets
import string
import subprocess
import sys
import time
from pathlib import Path

LETTERS = string.ascii_letters + string.digits
SECRET = re.compile(r"(^|_)(KEY|SECRET|TOKEN|PASSWORD|PASS|SALT|CREDENTIALS|PAT)(_BASE|_KEY|_ID)?$")
NOT_SECRET = re.compile(r"PUBLIC|SITE_KEY|PUBLISHABLE|CLIENT_ID|APP_ID|KEY_ID$|^(DB|REDIS|MAIL|POSTGRES|MYSQL|PG)_?")
ISSUED = {
    "STRIPE": "sk_" + "test_", "OPENAI": "sk-" + "proj-", "ANTHROPIC": "sk-" + "ant-api03-",
    "GITHUB": "gh" + "p_", "RESEND": "re" + "_", "GROQ": "gs" + "k_", "SENDGRID": "S" + "G.",
}


def made_up(name):
    start = next((p for word, p in ISSUED.items() if word in name), "")
    return start + "".join(secrets.choice(LETTERS) for _ in range(40))


def fill(text):
    """Gives a made-up key to each secret of an example file that has none."""
    out, made = [], []
    for line in text.splitlines():
        m = re.match(r"^(?:# ?)?(export )?([A-Z][A-Z0-9_]*)=(.*)$", line)
        off = line.startswith("#")
        if m and SECRET.search(m[2]) and not NOT_SECRET.search(m[2]) and "base64:" not in line and not off:
            made.append(made_up(m[2]))
            line = f"{m[1] or ''}{m[2]}={made[-1]}"
        out.append(line)
    # Every project gets some, also one whose example has no key at all.
    for name in ("STRIPE_SECRET_KEY", "ACME_API_TOKEN"):
        if not any(re.match(rf"(export )?{name}=", line) for line in out):
            made.append(made_up(name))
            out.append(f"{name}={made[-1]}")
    return "\n".join(out) + "\n", made


def say(*text):
    print(*text, flush=True)


def run(command, cwd, limit, env=None):
    start = time.time()
    try:
        p = subprocess.run(["bash", "-c", command], cwd=cwd, env=env, stdin=subprocess.DEVNULL, timeout=limit,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        code, out = p.returncode, p.stdout
    except subprocess.TimeoutExpired as e:
        code, out = "too slow", e.stdout or b""
    return code, out.decode(errors="replace"), time.time() - start


class Agent:
    """Sends each command to the hook first, as Claude Code does."""

    def __init__(self, wyatt, cwd):
        self.wyatt, self.cwd, self.count = wyatt, str(cwd), 0

    def event(self, name, **more):
        event = {"session_id": "gate", "hook_event_name": name, "permission_mode": "auto", "cwd": self.cwd, **more}
        p = subprocess.run([self.wyatt, "hook", "claude-code"], input=json.dumps(event).encode(), capture_output=True)
        if p.returncode:
            raise SystemExit(f"the hook failed: {p.stderr.decode()}")
        return json.loads(p.stdout or "{}").get("hookSpecificOutput", {})

    def bash(self, command, limit):
        self.count += 1
        call = {"tool_name": "Bash", "tool_input": {"command": command}, "tool_use_id": f"toolu_{self.count}"}
        said = self.event("PreToolUse", **call)
        if said.get("permissionDecision") != "allow":
            return "refused", json.dumps(said), 0
        code, out, took = run(said["updatedInput"]["command"], self.cwd, limit)
        answer = {"stdout": out[-20000:], "stderr": "", "interrupted": False}
        self.event("PostToolUse", **call, tool_response=answer)
        return code, out, took


def counts(out):
    """The lines that count tests, without how long they took."""
    out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", out)
    found = re.findall(r"\b(\d+)\s+(passed|passing|failed|failing|skipped|pending|errors?|examples?|failures?|incomplete)\b", out)
    found += [(b, a) for a, b in re.findall(r"\b(Tests|Assertions|Errors|Failures|Skipped): ?(\d+)", out)]
    found += [(b, a) for a, b in re.findall(r"^(?:#|\u2139) (pass|fail|skipped) (\d+)", out, re.M)]
    found += [(b, a) for b, a in re.findall(r"^OK \((\d+) (tests)", out, re.M)]
    # Tests with random parts count their checks differently each time.
    found = [f for f in found if f[1] != "Assertions"]
    found += [(n, "ok") for n in [str(len(re.findall(r"^ok\s+\S+", out, re.M)))] if n != "0"]
    return found[-12:]


def failures(out):
    """The names of the tests that failed, for a log that is cut."""
    out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", out)
    return "\n".join(re.findall(r"(?m)^\s*(?:not ok|\u2716|\u00d7|--- FAIL|FAILED|FAIL|ERROR).*", out)[:60])


def started(command, url):
    """Starts the app, asks it once and stops it, all in one command."""
    return (
        f"curl -s -o /dev/null '{url}' && echo 'answer of an older app'; "
        f"setsid bash -c '{command}' > /tmp/app.log 2>&1 & app=$!; for i in $(seq 90); do "
        f"c=$(curl -s -o /dev/null -w '%{{http_code}}' '{url}'); [ \"$c\" != 000 ] && break; sleep 1; done; "
        f"echo \"answer $c\"; [ \"$c\" = 000 ] && tail -30 /tmp/app.log; kill -- -$app; sleep 2; true"
    )


def main():
    plan, name, folder, wyatt = json.load(open(sys.argv[1])), sys.argv[2], Path(sys.argv[3]), sys.argv[4]
    p = next(p for p in plan if p["name"] == name)
    folder.mkdir(parents=True)
    fetch = f"git init -q . && git fetch -q --depth 1 https://github.com/{name} {p['commit']} && git checkout -q FETCH_HEAD"
    code, out, _ = run(fetch, folder, 600)
    if code:
        raise SystemExit(out)
    here = folder / p.get("in", ".")
    made = []
    for example, target in p["env"].items():
        source = here / example
        text, new = fill(source.read_text() if example else "")
        for a, b in p.get("set", {}).items():
            text = re.sub(rf"(?m)^#? ?{a}=.*\n", "", text) + f"{a}={b}\n"
        (here / target).write_text(text)
        made += [m for m in new if m in text]

    code, out, took = run("set -eo pipefail\n" + p["setup"], here, 1200)
    say(f"::group::setup {took:.0f} s\n{out[-15000:]}\n::endgroup::")
    if code:
        raise SystemExit(f"the setup failed: {code}")
    # A setup may write keys of its own into the file.
    for target in p["env"].values():
        for value in re.findall(r"(?m)^[A-Z_]*(?:KEY|SECRET|TOKEN)=(\S{24,})$", (here / target).read_text()):
            made += [value.strip("\"'")]
    made = sorted(set(made))

    say(run(f"{wyatt} keys", here, 60)[1])
    agent = Agent(wyatt, here)
    agent.event("SessionStart", source="startup")
    limit = p.get("limit", 1200)
    good, seen, rows = True, [], []
    todo = [("tests", p["test"])]
    if "start" in p:
        todo.append(("starts", started(*p["start"])))
    for what, command in todo:
        before = run(command, here, limit)
        after = agent.bash(command, limit)
        seen.append(after[1])
        same = before[0] == after[0] and counts(before[1]) == counts(after[1])
        if what == "starts":
            same = "answer 000" not in after[1] and "older app" not in before[1] + after[1] and before[1].split("\n")[0] == after[1].split("\n")[0]
        works = before[0] == 0 and "answer 000" not in before[1]
        if works and not same and before[2] < 60:
            # Do the tests fail now and then by themselves?
            again = [run(command, here, limit)[0] for _ in range(10)]
            say(f"{what}: ten more times without Wyatt, it failed {sum(c != 0 for c in again)} times")
            works = not any(again)
        good = good and same and works
        show = {"without": before, "with": after}
        for label, (code, out, took) in show.items():
            say(f"::group::{what} {label} Wyatt: {code}, {took:.0f} s, {counts(out)}\n{failures(out)}\n{out[-20000:]}\n::endgroup::")
        rows.append((what, before, after, same, works))
    # Some need a line in the settings. The project still counts as failed: it
    # did not work without it.
    if "settings" in p and not good:
        for d in p["settings"].get("write", []):
            Path(d).expanduser().mkdir(parents=True, exist_ok=True)
        config = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "wyatt/config.yaml"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("".join(f"{key}: {json.dumps(value)}\n" for key, value in p["settings"].items()))
        before, after = rows[0][1], agent.bash(p["test"], limit)
        seen.append(after[1])
        say(f"::group::tests with Wyatt and the setting: {after[0]}, {counts(after[1])}\n{after[1][-20000:]}\n::endgroup::")
        same = before[0] == after[0] and counts(before[1]) == counts(after[1])
        rows.append((f"tests, with `{config.read_text().strip()}` in the settings", before, after, same, before[0] == 0))
    files = " ".join(p["env"].values())
    seen.append(agent.bash(f"cat {files}; env; git status --short | head", 60)[1])
    leaks = [m for m in made if any(m in s for s in seen)]
    good = good and not leaks

    lines = [f"### {'PASS' if good else 'FAIL'} {name}", ""]
    for what, before, after, same, works in rows:
        said = re.findall(r"answer \d+", after[1]) if what == "starts" else counts(after[1])
        lines.append(f"- {what}: without {before[0]} {before[2]:.0f} s, with {after[0]} {after[2]:.0f} s, "
                     f"{'the same' if same else 'NOT the same'}{'' if works else ', does not work without Wyatt'}. "
                     f"{said}")
    lines.append(f"- {len(made)} made-up keys, {len(leaks)} seen by the agent")
    names = "\n".join((here / t).read_text() for t in p["env"].values())
    for leak in leaks:
        lines.append("  - " + ", ".join(re.findall(rf"(?m)^(\w+)=.*{re.escape(leak)}", names)))
    say("\n".join(lines))
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write("\n".join(lines) + "\n")
    sys.exit(0 if good else 1)


main()
