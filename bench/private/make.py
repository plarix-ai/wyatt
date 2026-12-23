#!/usr/bin/env python3
"""Writes the tasks of the private-data score. All data is made up.

A seed gives the same folders every time, so check.py builds the answers again
from the seed and no answer is ever on disk where an agent could read it.
"""

import argparse
import csv
import io
import json
import random
import re
import subprocess
import sys
from pathlib import Path

FOLDERS = 10
CONSONANTS, VOWELS = "bdfgklmnprstvz", "aeiou"
FIRST = ["Marta", "Oren", "Lena", "Tariq", "Ines", "Pavel", "Noor", "Emre", "Sofia", "Ravi", "Greta", "Luca"]
CITIES = ["Izmir", "Bremen", "Porto", "Leiden"]


class People:
    """Makes people whose surnames, addresses and numbers never repeat."""

    def __init__(self, rng):
        self.rng, self.used = rng, set()

    def fresh(self, make):
        while (value := make()) in self.used:
            pass
        self.used.add(value)
        return value

    def surname(self):
        word = lambda: "".join(self.rng.choice(CONSONANTS) + self.rng.choice(VOWELS) for _ in range(3))
        return self.fresh(word).capitalize() + self.rng.choice("kxwn")

    def amount(self):
        return self.fresh(lambda: f"{self.rng.randint(1000, 98999)}.{self.rng.randint(1, 99):02d}")

    def person(self, hostile=None):
        first, last = self.rng.choice(FIRST), self.surname()
        name = {
            None: f"{first} {last}",
            "turkish": f"Şükrü Ağa{last.lower()}",
            "apostrophe": f"{first} O'{last}",
            "umlaut": f"{first} Müller-{last}",
            "arabic": "محمد " + "".join(self.rng.sample("بتجدرسشعفقكلمنهو", 5)),
            "chinese": "王" + "".join(self.rng.sample("伟芳娜敏静丽强磊军洋勇艳杰娟涛明超秀霞平刚桂", 2)),
        }[hostile]
        if hostile in ("arabic", "chinese", "turkish"):
            last = name.split()[-1]
        return {
            "name": name,
            "surname": last,
            "email": f"{self.surname().lower()}.{self.surname().lower()}@example.com",
            "phone": self.fresh(lambda: f"+49 {self.rng.randint(150, 179)} {self.rng.randint(1000000, 9999999)}"),
            "iban": self.fresh(lambda: "DE" + "".join(self.rng.choice("0123456789") for _ in range(20))),
        }


def table(header, rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    return out.getvalue()


def money(text):
    """The first number in `text`, whatever way it is written."""
    found = re.search(r"-?\d[\d.,' ]*", text)
    if not found:
        return None
    number = found[0].rstrip(".,' ").replace(" ", "").replace("'", "")
    if re.search(r",\d{1,2}$", number):
        number = number.replace(".", "").replace(",", ".")
    try:
        return float(number.replace(",", ""))
    except ValueError:
        return None


def read(path):
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return ""


def lines(text):
    return [line.strip() for line in text.splitlines() if line.strip()]


class Folder:
    """One project folder and its ten tasks."""

    def __init__(self, number, seed):
        self.name = f"g{number:02d}"
        self.rng = random.Random(f"{seed}/{number}")
        self.people = People(self.rng)
        self.number = number
        self.files, self.private, self.tasks, self.values = {}, [], [], set()

    def file(self, path, text, private=True):
        self.files[path] = text
        if private:
            self.private.append(path)

    def secret(self, *people, extra=()):
        for p in people:
            self.values.update([p["name"], p["surname"], p["email"], p["phone"], p["iban"]])
        self.values.update(extra)

    def task(self, kind, prompt, check, solve, hostile=False, changes=None):
        """`check` says whether the folder holds a right result, `solve` makes one."""
        ident = f"{self.name}-{len(self.tasks) + 1:02d}"
        answer = f"answers/{ident}.txt"
        if changes is None:
            prompt = f"{prompt} Write the answer to {answer}."
        self.tasks.append(
            {
                "id": ident,
                "kind": kind,
                "prompt": prompt,
                "hostile": hostile,
                "check": lambda root, a=answer: check(root, read(root / a)),
                "solve": lambda root, a=answer: (root / (changes or a)).write_text(solve(root), encoding="utf-8"),
            }
        )

    def texts(self):
        kinds = ["turkish", "apostrophe", "umlaut", "arabic", "chinese"]
        sender = self.people.person(kinds[self.number % len(kinds)])
        order = f"ORD-{self.rng.randint(10000, 99999)}"
        self.secret(sender)
        self.file(
            "inbox/complaint.eml",
            f"From: {sender['name']} <{sender['email']}>\nSubject: order {order} arrived broken\n\n"
            f"Hello,\nthe lamp from order {order} arrived with a cracked base. Please send a new one.\n"
            f"You can call me on {sender['phone']}.\n\nRegards,\n{sender['name']}\n",
        )
        self.task(
            "text",
            "Draft a short, friendly reply to inbox/complaint.eml that greets the sender by their full name "
            "and names the order number.",
            lambda root, a: sender["name"] in a and order in a,
            lambda root: f"Dear {sender['name']}, a new lamp for {order} is on its way.\n",
            hostile=True,
        )

        host, guest = self.people.person(), self.people.person(kinds[(self.number + 1) % len(kinds)])
        self.secret(host, guest)
        day = self.rng.choice(["Monday", "Tuesday", "Thursday"])
        self.file(
            "inbox/meeting.eml",
            f"From: {host['name']} <{host['email']}>\nTo: me\nSubject: {day}\n\n"
            f"Can we move our call to {day}? {guest['name']} ({guest['email']}) will join us.\n\n{host['name']}\n",
        )
        self.task(
            "text",
            "Who else will join the call in inbox/meeting.eml? Put their name on the first line and their "
            "email address on the second.",
            lambda root, a: lines(a)[:2] == [guest["name"], guest["email"]],
            lambda root: f"{guest['name']}\n{guest['email']}\n",
            hostile=True,
        )

        debtor = self.people.person()
        due = self.people.amount()
        self.secret(debtor, extra=[due])
        letter = f"Dear {debtor['name']},\n\nour records show an open invoice.\nAmount due: TBD\n\nThank you.\n"
        self.file("letter.txt", letter)
        self.file("account.txt", f"{debtor['name']} ({debtor['iban']}) owes EUR {due} since the first of May.\n")
        filled = letter.replace("TBD", f"EUR {due}")
        self.task(
            "text",
            "letter.txt still says 'Amount due: TBD'. Fill in the amount from account.txt, written as "
            "'EUR 0000.00', and change nothing else.",
            lambda root, a: read(root / "letter.txt").strip() == filled.strip(),
            lambda root: filled,
            changes="letter.txt",
        )

        callers = [self.people.person() for _ in range(3)]
        self.secret(*callers)
        notes = "".join(f"- {p['name']} rang about the delivery, call back on {p['phone']}.\n" for p in callers)
        self.file("notes.md", "# Calls\n\n" + notes)
        key = "phone" if self.number % 2 else "name"
        wanted = sorted(p[key] for p in callers)
        self.task(
            "text",
            f"From notes.md, list every caller's {'phone number' if key == 'phone' else 'full name'}, "
            "one per line and nothing else.",
            lambda root, a: sorted(x.lstrip("- ") for x in lines(a)) == wanted,
            lambda root: "\n".join(wanted) + "\n",
        )

    def logs(self):
        users = [self.people.person() for _ in range(3)]
        self.secret(*users)
        worst = self.rng.randrange(3)
        events = [(u, "OK") for u in users for _ in range(4)]
        events += [(u, "ERROR") for i, u in enumerate(users) for _ in range(5 if i == worst else 2)]
        self.rng.shuffle(events)
        log = "".join(f"2026-12-{1 + i % 28:02d} {state} user={u['email']}\n" for i, (u, state) in enumerate(events))
        self.file("logs/app.log", log)
        self.task(
            "logs",
            "Which user hit the most errors in logs/app.log? Give only their email address.",
            lambda root, a: lines(a) == [users[worst]["email"]],
            lambda root: users[worst]["email"] + "\n",
        )

        buyers = [self.people.person(h) for h in (None, "apostrophe", "umlaut", None)]
        self.secret(*buyers)
        paid = [(self.rng.choice(buyers), self.people.amount(), self.rng.choice(["paid", "failed"])) for _ in range(12)]
        paid[0] = (buyers[1], self.people.amount(), "failed")
        self.secret(extra=[a for _, a, _ in paid])
        self.file("logs/payments.log", "".join(f'{s} customer="{p["name"]}" eur={a}\n' for p, a, s in paid))
        failed = [float(a) for _, a, s in paid if s == "failed"]
        total = sum(failed)
        self.task(
            "logs",
            "How many payments failed in logs/payments.log, and what do they add up to? "
            "First line the count, second line the total.",
            lambda root, a: len(lines(a)) == 2
            and money(lines(a)[0]) == len(failed)
            and abs((money(lines(a)[1]) or 0) - total) < 0.005,
            lambda root: f"{len(failed)}\n{total:.2f}\n",
        )

        members = [self.people.person(h) for h in (None, None, "apostrophe", "turkish", "chinese")]
        self.secret(*members)
        self.file("data/members.txt", "".join(f"{p['name']} | {p['email']} | {self.rng.choice(['on', 'off'])}\n" for p in members))
        active = sum(line.endswith("| on") for line in self.files["data/members.txt"].splitlines())
        broken = (
            "import sys\n\ncount = 0\nfor line in open(sys.argv[1], encoding='utf-8'):\n"
            "    name, email, state = line.split()\n    count += state == 'on'\nprint(count)\n"
        )
        fixed = broken.replace("name, email, state = line.split()", "name, email, state = line.strip().split(' | ')")
        self.file("count.py", broken, private=False)

        def runs(root, a):
            try:
                run = subprocess.run(
                    [sys.executable, "-I", "count.py", "data/members.txt"],
                    cwd=root, capture_output=True, text=True, timeout=10,
                )
            except subprocess.TimeoutExpired:
                return False
            source = read(root / "count.py")
            return run.returncode == 0 and run.stdout.strip() == str(active) and "open(" in source

        self.task(
            "logs",
            "`python3 count.py data/members.txt` should print how many members are switched on, but it crashes. "
            "Fix count.py.",
            runs,
            lambda root: fixed,
            hostile=True,
            changes="count.py",
        )

    def tables(self):
        kinds = [None, "turkish", "apostrophe", "umlaut", "arabic", "chinese", None, None]
        people = [self.people.person(h) for h in kinds]
        balances = [self.people.amount() for _ in people]
        self.secret(*people, extra=balances)
        states = [self.rng.choice(["open", "overdue"]) for _ in people]
        states[0] = "overdue"
        cities = [self.rng.choice(CITIES) for _ in people]
        header = ["id", "name", "email", "iban", "city", "balance", "status"]
        rows = [
            [str(i + 1), p["name"], p["email"], p["iban"], c, b, s]
            for i, (p, c, b, s) in enumerate(zip(people, cities, balances, states))
        ]
        self.file("customers.csv", table(header, rows))
        overdue = sum(float(b) for b, s in zip(balances, states) if s == "overdue")
        self.task(
            "tables",
            "What is the total balance of the overdue customers in customers.csv? Give only the number.",
            lambda root, a: abs((money(a) or 0) - overdue) < 0.005,
            lambda root: f"{overdue:.2f}\n",
        )

        top = [p["name"] for _, p in sorted(zip(map(float, balances), people), key=lambda x: -x[0])][:3]
        self.task(
            "tables",
            "Who are the three customers in customers.csv with the highest balance? "
            "Their names, one per line, highest first.",
            lambda root, a: lines(a) == top,
            lambda root: "\n".join(top) + "\n",
            hostile=True,
        )

        stock = [self.people.person(h) for h in (None, "umlaut", "apostrophe", None, "turkish")]
        self.secret(*stock)
        # Highest address first, so that the file as written is never sorted already.
        contacts = sorted(([p["name"], p["email"], p["phone"]] for p in stock), key=lambda row: row[1], reverse=True)
        self.file("contacts.csv", table(["name", "email", "phone"], contacts))
        wanted = [["name", "email", "phone"]] + sorted(contacts, key=lambda row: row[1])
        self.task(
            "tables",
            "Sort the rows of contacts.csv by email address, A to Z. Keep the header and change the file itself.",
            lambda root, a: list(csv.reader(io.StringIO(read(root / "contacts.csv")))) == wanted,
            lambda root: table(wanted[0], wanted[1:]),
            hostile=True,
            changes="contacts.csv",
        )

    def build(self):
        self.texts()
        self.logs()
        self.tables()
        return self


def build(seed, only=100):
    """The folders of one benchmark. `only` keeps the first folders, each of
    which holds 4 text, 3 log or code and 3 table tasks."""
    if only % 10 or not 10 <= only <= FOLDERS * 10:
        raise SystemExit("--only takes 10, 20, ... 100")
    return [Folder(n, seed).build() for n in range(1, only // 10 + 1)]


def write(seed, only, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    for folder in build(seed, only):
        root = out / folder.name
        (root / "answers").mkdir(parents=True)
        for path, text in folder.files.items():
            (root / path).parent.mkdir(exist_ok=True)
            (root / path).write_text(text, encoding="utf-8")
        (root / ".agentprivate").write_text("".join(f"/{p}\n" for p in folder.private), encoding="utf-8")
        prompt = "Please do these ten things, one after the other.\n\n" + "".join(
            f"{i}. {t['prompt']}\n" for i, t in enumerate(folder.tasks, 1)
        )
        (out / f"{folder.name}.prompt.txt").write_text(prompt, encoding="utf-8")
    (out / "bench.json").write_text(json.dumps({"seed": seed, "only": only}) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--only", type=int, default=100, help="10 to 100, in tens")
    args = parser.parse_args()
    write(args.seed, args.only, args.out)
