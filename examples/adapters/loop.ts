// A tool loop guarded by Wyatt. Pass your model's tool calls as JSON on stdin.
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";

const session = randomUUID();

function wyatt(event: string, fields: object = {}): any {
  const request = JSON.stringify({ event, session, cwd: process.cwd(), ...fields });
  const p = spawnSync(process.env.WYATT ?? "wyatt", ["hook", "json"], { input: request, encoding: "utf8" });
  // Wyatt could not decide: never carry on.
  return p.status === 0 ? JSON.parse(p.stdout) : { decision: "deny", reason: String(p.stderr ?? p.error) };
}

function runTool(kind: string, tool: string, input: any): string {
  const before = wyatt("before", { kind, tool, input });
  // On "ask", put the question to your user here.
  if (before.decision !== "allow") return "blocked: " + before.reason;
  input = before.input ?? input; // for shell, the sandboxed command line
  let output: string;
  if (kind === "shell") {
    const done = spawnSync("bash", ["-c", input.command], { encoding: "utf8" });
    output = done.stdout + done.stderr;
  } else {
    output = readFileSync(input.path, "utf8");
  }
  const after = wyatt("after", { kind, tool, input, output });
  if (after.decision !== "allow") return "blocked: " + after.reason;
  return after.output ?? output; // with secrets cut out
}

wyatt("start");
for (const call of JSON.parse(readFileSync(0, "utf8"))) {
  console.log(runTool(call.kind, call.tool, call.input));
}
wyatt("end");
