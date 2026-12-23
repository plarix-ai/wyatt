#!/usr/bin/env python3
"""A tool loop guarded by Wyatt. Pass your model's tool calls as JSON on stdin."""
import json, os, subprocess, sys, uuid

SESSION = uuid.uuid4().hex


def wyatt(event, **fields):
    request = {"event": event, "session": SESSION, "cwd": os.getcwd(), **fields}
    command = [os.environ.get("WYATT", "wyatt"), "hook", "json"]
    p = subprocess.run(command, input=json.dumps(request), capture_output=True, text=True)
    if p.returncode != 0:  # Wyatt could not decide: never carry on
        return {"decision": "deny", "reason": p.stderr.strip()}
    return json.loads(p.stdout)


def run_tool(kind, tool, input):
    before = wyatt("before", kind=kind, tool=tool, input=input)
    if before["decision"] != "allow":  # on "ask", put the question to your user here
        return "blocked: " + before["reason"]
    input = before.get("input", input)  # for shell, the sandboxed command line
    if kind == "shell":
        done = subprocess.run(["bash", "-c", input["command"]], capture_output=True, text=True)
        output = done.stdout + done.stderr
    else:
        with open(input["path"]) as f:
            output = f.read()
    after = wyatt("after", kind=kind, tool=tool, input=input, output=output)
    if after["decision"] != "allow":
        return "blocked: " + after["reason"]
    return after.get("output", output)  # with secrets cut out


wyatt("start")
for call in json.load(sys.stdin):
    print(run_tool(**call))
wyatt("end")
