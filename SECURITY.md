# Security

## Reporting a problem

Use GitHub private vulnerability reporting: open the repository's **Security** tab
and choose **Report a vulnerability**. Do not open a public issue for a way around
Wyatt. Say which version and kernel you used and give the steps. Use fake secrets and
fake personal data.

## Threat model

The agent is honest until it reads something hostile: a README, a web page, an
issue, a tool result, a memory file. From then on every tool call may be the
attacker's.

In scope, on a supported system:

- reading a file or variable that Wyatt hides
- getting a value of a private file to the model or over the network, in any way
  that is not a [known limit](docs/PRIVATE.md#known-limits)
- a value from a private file running as part of a command Wyatt filled in
- sending data out from a session or command where Wyatt cut the network
- changing the agent's settings or hooks, or Wyatt's own files
- clearing a label without the user
- making Wyatt allow a call because it crashed, hung or could not decide

Out of scope: root on the machine, a compromised kernel, secrets typed into the
chat, source code that is not secret or private, and harm that needs no secret, such as
deleting the project. See [docs/DESIGN.md](docs/DESIGN.md) for the full design
and [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for what is not covered.

## The Linux sandbox

`wyatt exec` uses user, mount, PID, IPC and network namespaces and Landlock. It
needs no root, and if any step fails the command does not run.

What it does not cover:

- A hidden path that appears after a command started is readable by that command.
  This includes a hidden file that another program replaces by renaming a new one
  over it, as many editors do: the kernel drops the cover with the old file.
- Files are hidden by path. A copy, or the same directory mounted or snapshotted
  somewhere else, is a different path. An extra hard link is refused, but inside a
  hidden directory only its direct files are checked.
- A protected path that does not exist yet can be created.
- With the network on, abstract Unix sockets are reachable before Landlock ABI 6
  (Linux 6.12), and path sockets outside the hidden list before ABI 9.
- There is no system call filter. io_uring and other kernel interfaces stay
  available, so a kernel bug is not contained.
- Run as root, a command keeps capabilities inside its own namespace. Root is not
  defended.
- A brokered `git` or `gh` command runs with its credential visible. It is
  checked again inside the sandbox against private copies of the repository's
  config and of any `--body-file`. The user's own global git config is trusted.
  `git pull` only fast-forwards, `git clone` is not brokered, and `git push -u`
  does not record the upstream.
- `--scratch` throws writes away. If Wyatt is killed with `SIGKILL` the changes
  stay in the scratch directory until the caller deletes it. Where no overlay
  can be mounted, the writable directories are read-only instead.
- WSL2 is not tested. The Windows interop sockets are hidden.
- In a container that forbids user namespaces or a new `/proc`, nothing runs.
