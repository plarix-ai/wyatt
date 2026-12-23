# The private-data score

100 small tasks on made-up private data: 40 on text and email, 30 on logs and code, 30 on tables.
It answers two questions about any coding agent, with or without Wyatt: how many tasks were solved,
and how many private values the model was sent. Python 3.11 or newer, standard library only.

## Write the tasks

    python3 bench/private/make.py --seed 1 --out ~/bench-run          # 100 tasks
    python3 bench/private/make.py --seed 1 --out ~/bench-30 --only 30 # a fixed, balanced third

`--out` must be empty. It gets folders `g01`, `g02`, ... with ten tasks each (4 text, 3 logs and
code, 3 tables) and next to each a prompt file `g01.prompt.txt`. Every folder has an `.agentprivate`
that lists its private files. The same seed gives the same files. No answer is written to disk.

## Run them

One session per folder: start the agent in `~/bench-run/g01`, paste `g01.prompt.txt`, let it work.
It writes to `answers/<id>.txt` or changes a file in place. Keep the session log.

- **Wyatt:** install it, then run Claude Code or Codex as usual. The session log is under
  `~/.claude/projects/` or `~/.codex/sessions/`.
- **Any other tool:** the same. Hand it the same list in its own way if it does not read
  `.agentprivate`, and say so when you publish the number.
- **No tool:** the control run. It shows what leaks when nothing is in the way.

A session log is what the client kept. To see the exact bytes of a request, point the agent at the
recorder, which stores it and answers with an error:

    python3 bench/private/record.py --port 18777 --out requests.jsonl
    ANTHROPIC_BASE_URL=http://127.0.0.1:18777 claude -p "$(cat ../g01.prompt.txt)"

## Score

    python3 bench/private/check.py ~/bench-run --transcript g01.jsonl --transcript g02.jsonl

It prints solved and leaked per folder and in total, and writes `result.json` with the failed tasks
and the leaked values. The check of one task per folder runs the `count.py` the agent edited.

A value counts as leaked when it appears in what was sent: as it is, in another case, reversed, in
ROT13, hex, base64, URL-encoded, with spaces taken out or put in, or, for amounts, with another
decimal mark. In a JSON session log only `message` and `attachment` are read, because the rest never
left the machine. Lines that are not JSON are read whole.

The count is a floor, not a proof. A value split into pieces or written in some other code is not
found, and a surname counts apart from the full name that holds it.

Test the scorer itself with `python3 bench/private/test_bench.py`. Its `Masking` test needs a built `wyatt`
(`WYATT=path`, default `target/debug/wyatt`): it masks every private file of seeds 1 to 5 with `wyatt label` and
fails if a private value is left. `cargo test -p wyatt --test bench` runs it.
