# Keys: the app uses them, the agent does not see them

Linux only. Works by itself once Wyatt is installed (`wyatt init claude`, `wyatt init codex`, or `wyatt exec`). Your `.env` and your code stay as they are.

```
$ wyatt keys
STRIPE_SECRET_KEY      hidden, goes only to api.stripe.com, files.stripe.com and 2 more
OPENAI_API_KEY         hidden, goes only to api.openai.com and *.api.openai.com
DATABASE_URL           hidden, Wyatt logs in to ep-cool-1.eu-central-1.aws.neon.tech for the app
REDIS_URL              opens only this computer, works as before
AWS_ACCESS_KEY_ID      hidden, Wyatt signs requests to *.amazonaws.com with it
AWS_SECRET_ACCESS_KEY  hidden, Wyatt signs requests to *.amazonaws.com with it
JWT_SECRET             hidden, the app uses a made-up one on this computer
ACME_TOKEN             hidden, Wyatt asks you once a program wants to send it
Not secrets, shown as they are: PORT

Tested: a command in the sandbox read the env file and got 0 of 7 secrets.
```

## What happens

The agent and everything it starts see a copy of the env file. Each key in it is replaced by a made-up one with the same length and form. When a program sends the made-up key to the site it belongs to, Wyatt puts the real one in its place, outside the sandbox. Every other site gets the made-up key, which opens nothing.

| Kind of secret | What Wyatt does |
|---|---|
| Key of a known service (about 100, by name or by how the key starts) | Real key only in requests to the sites of that service, over HTTPS |
| Key next to an address in the same file (`ACME_TOKEN`, `ACME_API_URL`) | Real key only for that address |
| Password of a remote Postgres or Redis | Wyatt logs in with the real password, the program with the made-up one |
| AWS keys, and stores that work like S3 | Wyatt checks the program's signature and signs again with the real key |
| Secrets the app made up itself (`JWT_SECRET`, `SESSION_SECRET`) | The app works with the made-up one while the agent runs it |
| Login to a server on this computer | Shown as it is, so local databases work as before |
| A key Wyatt cannot place | The request is refused, and the message names the command that allows it |
| Any key in an env file for production (`.env.production`) | Hidden and closed until you open it |

## Commands

```
wyatt keys                             # every key and where it may go
wyatt keys --test                      # one harmless question to each known site, with the real key and the made-up one
wyatt keys allow ACME_TOKEN api.acme.com
wyatt keys show SMTP_PASSWORD          # the agent may see this one
wyatt keys hide INTERNAL_ID            # hide a value and send it nowhere
wyatt keys forget ACME_TOKEN           # drop your rule
wyatt add RESEND_API_KEY               # type a new key into .env without the agent seeing it
```

Run them in your own terminal. The agent cannot change these rules: they are in `~/.config/wyatt/keys.yaml`, which the sandbox hides.

A key in a variable of your shell instead of a file (`export OPENAI_API_KEY=...`) is taken away from the agent's commands. `wyatt keys allow OPENAI_API_KEY` gives them a made-up one that works like a key in the file.

## Which programs work

Programs find Wyatt through the usual proxy and certificate variables. Tested with curl, Python, Node, Go, Ruby, PHP, `psql`, psycopg and boto3.

## Tried with real projects

On 2026-12-24 we ran the tests of 29 open source projects twice on GitHub's machines: as they are, and the way a coding agent with Wyatt runs them. Each had made-up keys in its env file. No run showed one of these keys to the agent.

| Projects | Result |
|---|---|
| 20 | The same with Wyatt, among them laravel, koel, BookStack, chatwoot, supabase/auth, NextChat and karakeep |
| solidtime | The same after one line in the settings: it reads a private key file (`show`) |
| browser-use | The same after one line in the settings: it writes into its own folder in the home directory (`write`) |
| gpt4free | Tests that start Chrome with its own sandbox fail, and tests that write into the home directory need the setting |
| hermes-desktop | 1 of 4,146 tests fails: it gives a file to a user that does not exist in the sandbox |
| 5 others | Not counted: their tests failed or took too long in our setup without Wyatt too |

The list, the versions and the script: [.github/projects](../.github/projects). One test of CloddsBot failed once with Wyatt and passed in the other runs; we do not know why yet.

What does not work, and what to do about it: [LIMITATIONS.md](LIMITATIONS.md#keys).
