# Limitations

What Wyatt does not do, or does only in part. Each item says what to do about it where something can be done.

## What it protects

**Linux only for now.** macOS builds are not verified and not ready to use. In WSL2 (Ubuntu 24.04) the tests of the sandbox, the hooks and the keys pass; no live agent session was tried there.

**On macOS, a command outlives a killed Wyatt.** Linux ends the command when Wyatt itself is killed. macOS has no such signal, and a watcher would die with Wyatt. The orphan keeps running inside the same sandbox, with the same limits.

**Secrets, not source code.** Ordinary files stay readable, and a session that has not touched a secret keeps the network. A manipulated agent can send your code out. If the code itself is secret, do not give the agent a network.

**Programs can write only in the project, temp and package caches.** An app that keeps its data in `~/.my-app` gets a read-only error there, and the output says what to do: create the folder and add it under `write` in [CONFIG.md](CONFIG.md).

**The agent cannot use Docker.** A container runs outside the sandbox and can mount any folder, so the sockets of Docker, Podman and containerd are closed to shell commands. Start your containers in your own terminal. The app can still reach them on `localhost`.

**Chrome needs `--no-sandbox`.** Chrome's own sandbox does not start inside another one. Playwright passes the flag by itself, Puppeteer does not.

**Not against harm that needs no secret.** The agent can delete or rewrite files in the project. Commit and push often.

**Only secrets it can recognise.** Secret files are found by name, by place and by looking for keys in the project. A password in an ordinary file, a copy of a secret or an old commit in git history can be read. Add your own paths under `hide` in [CONFIG.md](CONFIG.md).

**Secrets typed into the chat are not protected.** Neither is anything the agent already holds before Wyatt sees it.

**Detection in output is by pattern.** The redactor knows common token formats, key blocks, credentials in URLs and `key=value` assignments. It misses unknown formats and secrets that are encoded, split or reworded.

**Command output is cleaned line by line.** A line is passed on when it ends, so a prompt or a row of dots without a newline shows when the command ends or the line passes 64 KB. The output of a failed call of any other tool is not cleaned: Claude Code lets a hook replace the output of a successful call only.

**Secret variables are found by name.** Variables such as `GITHUB_TOKEN` or `DB_PASSWORD` are dropped from shell commands. A credential in a variable with an ordinary name is passed on.

**Not a prompt injection detector.** Wyatt assumes the agent will be manipulated and limits what it can then do.

## Keys

How it works: [KEYS.md](KEYS.md).

**A site that gets a key can be used with it.** The agent cannot read your Stripe key, but a manipulated agent can still ask Stripe for something with it: list customers, make a refund. Use test keys and keys with few rights for development.

**A site can give a key back.** If the site a key belongs to repeats it, Wyatt turns it back into the made-up one, also inside a `Basic` login. Repeated in another form (a hash, base64 of a larger text, compressed although not asked for), it shows.

**Some programs do not find the way.** Programs learn of Wyatt through `HTTPS_PROXY` and the certificate variables. Java, Node before 22.21, some gRPC programs, and programs with their own certificate file ignore them. They send the made-up key, the site refuses it, and nothing leaks. If the agent may have the key: `wyatt keys show NAME`.

**Some logins cannot be done for the app.** MySQL, MongoDB, SMTP and servers named by an IP address get the made-up password and refuse it. `wyatt keys` says so for each one.

**Private keys sign on this computer, inside the sandbox.** In its place the app gets a valid key of the same kind (RSA, P-256, Ed25519) that everybody can read in [the source](../crates/wyatt-core/made-up). So the app starts, but what it signs is refused by others: Google, GitHub or Apple logins with a private key do not work, and a check against a certificate fails. Other kinds of keys get a frame with no key inside. The same goes for links to S3 that the app signs for a browser, and for uploads signed chunk by chunk.

**What Wyatt takes for a local login is shown.** A password next to `localhost`, or a short database password with no server named, is shown to the agent.

**Values in other files are not swapped.** Keys work from env files (`.env`, `.env.local` and so on) of the project and from exported variables with a rule. A key in `config.json` or in git history is an ordinary text. Key files such as `oauth-private.key` or `service-account.json` are closed, so an app that reads one stops: if the key was made for development only, list the file under `show` in [CONFIG.md](CONFIG.md).

**HTTP/2 only services do not work.** Wyatt speaks HTTP/1.1 to programs and sites.

## Agents

**Protection depends on what the agent's hooks allow.** Wyatt sees only the tool calls the agent sends to it. Claude Code is the full integration. A program without hooks can only be given `wyatt exec`, which hides known secret places and the paths you name, and can cut the network, with no labels and no tool checks.

**Only tool calls go through the hook.** Other hooks, MCP server processes and plugins run with your access, and so does what you type in your own terminal. A command you type into Claude Code with `!` is sandboxed, because the model reads its output: do logins such as `gh auth login` in a separate terminal. Wyatt decides whether the model may call an MCP tool; it does not sandbox the server behind it.

## Claude Code

**The hook can be turned off by settings.** Wyatt stops the agent from editing your agent settings. A repository you open can still carry a `.claude/settings.json` with `"disableAllHooks": true`, which overrides user settings. Install with `wyatt init claude --managed` (needs root), which a project cannot override.

**A project can change the shell prefix.** Wyatt sets `CLAUDE_CODE_SHELL_PREFIX` in your settings so that every shell line is checked again after all hooks. A repository's own `.claude/settings.json` can set another prefix, which replaces it. `wyatt init claude --managed` closes this. `wyatt scan` reports a missing prefix.

**A second hook can replace what Wyatt cleaned.** If another hook returns `updatedToolOutput` for a Read or an MCP call, its text can replace the output Wyatt cleaned. Shell output is not affected: it is cleaned inside the sandbox.

**The shape of a shell line is not documented.** Wyatt reads the line Claude Code builds for a command. If a new version builds it differently, Wyatt refuses the command and names the version, until Wyatt is updated.

**Needs Claude Code 2.1.295 or later.** A hook that crashes or times out blocks the tool only when `onFailure: "block"` is honoured. Older versions ignore it and run the tool.

## Labels

**`untrusted` comes from a fixed list.** WebFetch, WebSearch, untrusted MCP servers, a few downloading commands and files labelled `untrusted`. A download done another way, or a hostile file already in the repository, does not set it.

**Only memory files are labelled `untrusted`.** A poisoned source file, script or `Makefile` written by a tainted session carries no label into the next one.

**Labels do not expire.** Only `wyatt trust`, run by you, removes one.

## `wyatt-secrets`

**The model provider can still see a disguised secret.** The output of the command goes to the model. Wyatt masks the values of the env files there, plain and in a few common encodings (reversed, base64, hex). A command that prints a value in another form (spaced out, split in two, as character codes, shifted, base32, encoded twice) gets it past the mask, and the model and its provider see it. Text matching cannot close this. What holds anyway: the command has no network, everything it writes is thrown away, and the session is labelled `secret`, so later commands have no network either.

**Some values are never masked.** Values shorter than 6 characters, and plainly ordinary ones: `true`, `false`, `development`, `production`, `test`, `localhost`, log levels, ports and URLs without credentials. A variable whose name says it is a secret is masked even then.

**Files it writes are lost.** Snapshots, coverage reports and build output of that command are thrown away.

## `git` and `gh`

**Only simple commands get your login.** A chained or unknown form runs in the normal sandbox, without credentials. `git clone` of a private repository does not work, `git pull` only fast-forwards and `git push -u` does not record the upstream. Your global git config is trusted.

## The sandbox

**It needs unprivileged user namespaces.** Ubuntu 23.10 and later block them with AppArmor; the installer prints the command that loads Wyatt's profile. Containers that forbid user namespaces run nothing: the command exits 125.

**Files are hidden by path.** A copy, or the same directory mounted somewhere else, is a different path.

**Files that appear later.** A secret file created after a command started is readable by that command. This includes a hidden file that another program replaces by renaming a new one over it, as many editors do.

**With the network on, older kernels protect less.** Abstract Unix sockets are reachable before Landlock ABI 6 (Linux 6.12), and path sockets outside the hidden list before ABI 9.

**No system call filter and no resource limits.** The sandbox limits files, processes, sockets and network, not system calls, memory or process count.

**Root and kernel exploits are out of scope.**

## The log

**Cutting records off the end is not detectable from the log alone.** Each record is chained to the one before and signed, so an edit, a deletion in the middle or a reorder is caught.

**The signing key lives on your machine.** Root, or a program you run outside the agent, can sign forged records.
