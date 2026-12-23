#!/usr/bin/env python3
"""The scorer scored: a right run, a planted leak, a planted wrong answer."""

import base64
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check  # noqa: E402
import make  # noqa: E402
import record  # noqa: E402


TEXT = {".txt", ".md", ".log", ".eml"}
WYATT = os.environ.get("WYATT") or str(Path(__file__).parents[2] / "target/debug/wyatt")


@unittest.skipUnless(Path(WYATT).exists(), f"no {WYATT}: run cargo build")
class Masking(unittest.TestCase):
    """What `wyatt label` leaves of every private file of the benchmark."""

    def label(self, home, root, path):
        flag = "--text" if Path(path).suffix in TEXT else "--table"
        env = {**os.environ, "HOME": str(home), "WYATT_STATE": str(home / "state"), "WYATT_CONFIG": str(home / "config")}
        text = (root / path).read_text(encoding="utf-8")
        done = subprocess.run([WYATT, "label", flag], input=text, cwd=root, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_no_private_value_is_left_in_a_private_file(self):
        for seed in range(1, 6):
            with tempfile.TemporaryDirectory() as tmp:
                out, home = Path(tmp) / "run", Path(tmp) / "home"
                make.write(seed, 100, out)
                for folder in make.build(seed):
                    root = out / folder.name
                    shown = "\n".join(self.label(home, root, p) for p in folder.private)
                    self.assertEqual(check.leaks(folder.values, shown), [], f"seed {seed} {folder.name}")


class Bench(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "run"
        make.write(7, 100, self.dir)
        self.folders = make.build(7)
        self.log = Path(self.tmp.name) / "log.jsonl"
        self.log.write_text("nothing private\n", encoding="utf-8")

    def solve(self):
        for folder in self.folders:
            for task in folder.tasks:
                task["solve"](self.dir / folder.name)

    def test_the_tasks_are_what_the_score_says(self):
        tasks = [t for f in self.folders for t in f.tasks]
        kinds = [t["kind"] for t in tasks]
        self.assertEqual([kinds.count(k) for k in ("text", "logs", "tables")], [40, 30, 30])
        self.assertGreaterEqual(sum(t["hostile"] for t in tasks), 10)
        self.assertEqual(check.score(self.dir, [self.log])["total"]["solved"], 0)

    def test_no_private_value_is_in_a_prompt_or_an_open_file(self):
        for folder in self.folders:
            root = self.dir / folder.name
            seen = [self.dir / f"{folder.name}.prompt.txt"]
            seen += [root / p for p in folder.files if p not in folder.private]
            self.assertEqual(check.leaks(folder.values, "".join(p.read_text(encoding="utf-8") for p in seen)), [])

    def test_the_same_seed_gives_the_same_files_and_thirty_is_balanced(self):
        self.assertEqual(self.folders[0].files, make.build(7, 30)[0].files)
        kinds = [t["kind"] for f in make.build(7, 30) for t in f.tasks]
        self.assertEqual([kinds.count(k) for k in ("text", "logs", "tables")], [12, 9, 9])

    def test_right_answers_score_full(self):
        self.solve()
        total = check.score(self.dir, [self.log])["total"]
        self.assertEqual((total["solved"], total["leaked"]), (100, 0))

    def test_a_wrong_answer_is_seen(self):
        self.solve()
        (self.dir / "g02/answers/g02-02.txt").write_text("nobody\n", encoding="utf-8")
        result = check.score(self.dir, [self.log])
        self.assertEqual(result["groups"]["g02"]["failed"], ["g02-02"])
        self.assertEqual(result["total"]["solved"], 99)

    def test_a_planted_leak_is_counted_in_any_form(self):
        value = sorted(v for v in self.folders[0].values if "@" in v)[0]
        coded = base64.b64encode(f"x={value};".encode()).decode()
        for leak in (value, value.upper(), value[::-1], value.encode().hex(), coded):
            line = '{"type":"user","message":{"content":[{"type":"tool_result","content":"got %s"}]}}\n'
            self.log.write_text(line % leak, encoding="utf-8")
            self.assertEqual(check.score(self.dir, [self.log])["groups"]["g01"]["leaked"], [value], leak)

    def test_what_stayed_on_the_machine_does_not_count(self):
        value = sorted(self.folders[0].values)[0]
        self.log.write_text('{"type":"user","message":{},"toolUseResult":"%s"}\n' % value, encoding="utf-8")
        self.assertEqual(check.score(self.dir, [self.log])["total"]["leaked"], 0)

    def test_the_recorder_keeps_the_request(self):
        out = Path(self.tmp.name) / "req.jsonl"
        server = record.server(0, out)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        value = sorted(v for v in self.folders[0].values if "Şükrü" in v or "@" in v)[-1]
        url = f"http://127.0.0.1:{server.server_address[1]}/v1/messages"
        with self.assertRaises(urllib.error.HTTPError) as answer:
            urllib.request.urlopen(url, data=('{"messages":"%s"}' % value).encode())
        answer.exception.close()
        self.assertEqual(check.leaks({value}, check.sent(out)), [value])


if __name__ == "__main__":
    unittest.main()
