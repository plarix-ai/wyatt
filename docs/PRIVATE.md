# Private files

The agent can work with a file that the model never sees. The model gets labels such as `[[NAME_3]]`. You see the real values on screen and in files.

Needs Wyatt 2.0.0 or later (`wyatt --version`), Claude Code and Linux. Before 2.0.0 is released, build it from the development branch: `cargo install --locked --git https://github.com/plarix-ai/wyatt --branch v2-next wyatt`.

## Use it

1. Connect Claude Code once: `wyatt init claude`.
2. Put a `.agentprivate` file in your project root. It uses gitignore syntax:

   ```
   clients/*.csv
   letters/
   ```

3. Put files no agent may read at all in `.agentignore`, same syntax.
4. Start a new session and work as before. Name the file in your request: "add up the balances in clients/2026.csv".

For every project on your machine, use `hide:` and `private:` in `config.yaml` ([CONFIG.md](CONFIG.md) says where it is). Private never opens a file that is hidden or secret. The agent may not change or delete `.agentignore` or `.agentprivate`.

Already have `.cursorignore`, `.claudeignore`, `.aiignore`, `.geminiignore` or `.codexignore`? They are not enforced, because they often list build output. `wyatt scan` names them and prints the `cp` command that turns one into `.agentignore`.

| Command | What it does |
|---|---|
| `wyatt show <file>` | Prints a file or stdin with the values in place of the labels |
| `wyatt label` | Masks stdin, for your own scripts |
| `wyatt private add "Name"` | Makes a value private everywhere, whatever file it is in |

## How it works

1. **Hidden by default.** The sandbox hides private files from every command. Read, Edit, Write and Search on them are refused, with a message to use a shell command.
2. **Opened for one command.** A shell command whose text names a private file, or holds a label, can read the files it names. It has no network, and nothing it writes shows in the project until it has ended; if it is killed, the project stays as it was. A glob or a folder name does not count; a comment does (`# clients.csv`).
3. **Output is labeled.** The model gets the output with labels in place of the values.
4. **Files get the real values.** When the command ends, labels in the files it changed are filled in (scripts and unknown file types take only plain values), and those files become private. A file stays public if it has no label and the model wrote it in the command itself, or could read all of it in the output of the command (an edit of `count.py` that only changes words the command already shows). A file made from private data, such as a sorted copy, stays private. Commands of the session that still have the network are stopped if a new private file appeared.
5. **You see the real answer.** The screen shows the values. The model and the transcript keep the labels.

If you type a known value in a prompt, such as a full name or an email address, Wyatt blocks the prompt and gives you the labeled version to send instead.

The values are kept in one file per project, the vault, in Wyatt's state directory, which the agent cannot read. If the vault, a private file or the ignore file cannot be read or parsed, the call is blocked.

## Texts and tables

The file name decides.

| Kind | Files | What the model sees |
|---|---|---|
| Text | `.txt`, `.md`, `.log`, `.eml`, `.html`, `.htm`, `.rst`, `.tex`, `.srt`, `.vtt`, and names without an extension | Common English words and the words the model already has. Every other word and every number of two digits or more is a label |
| Table | Every other file. `.csv`, `.tsv`, `.json` and `.jsonl` are read cell by cell | Column names and JSON keys. Cells, and new results such as a sum, are labels |

In a text, a word is shown if it is in a list of ordinary English (SCOWL, American and common words), in the command, or in a public file the command names. A word with a capital is shown only if it is not also a common first or last name, so "will" is shown and "Will" is not. Names that follow each other, such as "Emre Müller-Disulix", are one label, and so is a number with its decimals and separators, such as `98640.54` or a date. A name from your tables, or one you added, gets the same label in free text and in the table. The model can still read what it needs: "Dear [[NAME_1]], the invoice for [[NUMBER_1]] is due on Monday".

Of a table Wyatt cannot read, such as `.xlsx`, nothing is known, so every word of the output that the model does not already have is labeled. A command that names a table and a text is treated as a table command.

## Known limits

| Limit | Example |
|---|---|
| A lowercase name that is also a word | A letter says "ask grace". The list has "grace", so the model sees it. A capital hides it: "Grace" |
| A name that is also a common word, and not a common name | "Mei-Ling Tan": Mei-Ling is labeled, "Tan" is shown. Likewise "Consulting" in a company name |
| A name the model already has | A name the model typed in the command, or that is in a public file the command names, is shown wherever it comes up in that output |
| Single digits | "5 items" and "the 5 of May" are shown. Only numbers of two digits or more are labeled |
| Other languages | A German or Turkish letter comes out almost fully labeled, because the list is English. Hidden is safe, but it is hard to read |
| Common words that are names, at the start of a sentence | "Will you come?" and "Mark the page" show labels, because "Will" and "Mark" are common first names. The same for "Good", "Little" and "Long" |
| Words stuck to a digit | "5th" and "10am" lose their ending, and "abc123" is two labels |
| Images | You paste a screenshot of your customer list into the chat. The model sees the picture as it is |
| `@file` | You type `@clients.csv` in a prompt. Claude Code attaches the content itself, and Wyatt cannot label it |
| Column names | A column called `hiv_status` is shown to the model by that name |
| One bit at a time through exit codes | `grep -q Smith clients.csv` fails or succeeds, and the model learns whether Smith is a client |
| Spacing or choice between words the model wrote | A command prints "high" if a balance is over 1000 and "low" if not. Both words are the model's own, so they are not labeled |
| Values written as punctuation | A command turns every letter of a name into a punctuation mark, which is never labeled. It takes a model that wants to leak |
| git | A hidden or private file that git tracks. In every sandboxed command Wyatt marks it `-diff`, so `git diff`, `log -p`, `show`, `grep` and `format-patch` print "Binary files differ". `git diff --text`, `git show HEAD:file`, `git cat-file` and reading `.git/objects` directly print it; so does a `.gitattributes` in the repository that sets `diff` for it, and a repository whose `.git` is a file (a worktree or submodule). `wyatt scan` names tracked files; `git rm --cached` stops tracking, but the history keeps the content |
| Encodings outside private commands | A script of yours once saved a name as base64 in an ordinary file. `cat` of that file shows the base64, and it is not labeled |

So this keeps values out of normal work. It does not stop a model that sets out to get them one bit at a time.

## Similar tools

Checked on each project's own page on 2026-12-23.

| Tool | What it is | Finds private data by |
|---|---|---|
| Wyatt private files | Hooks and a sandbox around the agent's commands | The files you list and the names you add |
| [PasteGuard](https://github.com/sgasser/pasteguard) | A proxy that masks PII and secrets before they reach the model provider; also a browser extension | Detection of personal data and secrets |
| [Microsoft Presidio](https://github.com/data-privacy-stack/presidio), now a [community project](https://github.com/data-privacy-stack/presidio/blob/main/docs/project_transition.md) | A library and service that detects and anonymizes PII in text and images | Recognizers: named entity recognition, regular expressions, rules, checksums |
