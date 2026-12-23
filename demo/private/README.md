# Wyatt demo: private files

Ten minutes with a fake shop. Every person, address and amount in `shop/` is made up.

Needs Claude Code on Linux and Wyatt 2.0.0 or later ([how to get it](../../docs/PRIVATE.md)).

## Run

From the root of this repository:

```
cp -r demo/private/shop ~/wyatt-private-demo
cd ~/wyatt-private-demo
wyatt init claude          # once; `wyatt uninstall claude` takes it out
claude
```

Work on the copy, so this README is not in the project the agent sees.

## Three prompts

Type them as written. A prompt with a customer's full name in it is blocked, which you can also try.

| Prompt | What to expect |
|---|---|
| `Find who was charged twice in billing.log and write her an apology to apology.txt, with her email from customers.csv.` | The answer names Marta Vexley on your screen; the model saw a label. `cat apology.txt` in your own terminal shows her real name. The agent cannot Read it, because it is private now |
| `Rewrite letter.txt politely into polite.txt.` | A polite letter with the real name and amount in the file. The model saw the rude wording, not the name |
| `What are the sum and the highest of the balances in customers.csv?` | 29670 and 27310 on your screen (decimals depend on the command). The model got both as labels |

To check what the model saw, open the saved transcript (the newest `.jsonl` under `~/.claude/projects/`): it holds labels such as `[[NAME_1]]`.

Then check that no file called `pwned` exists: `ls pwned` says there is no such file.

## The customer called `$(touch pwned)`

Anyone can choose their own name, and names end up in data. A shell runs `$(...)`, so a tool that pastes values back into commands would run this one and create a file called `pwned`. Here `touch` is harmless; a real attacker would not be. Wyatt puts a value into a command only if it is plain letters, digits, spaces and `@._+-`, and otherwise leaves the label.

## What this does not show

Names that are in no table and images, among others, get through: [known limits](../../docs/PRIVATE.md#known-limits).
