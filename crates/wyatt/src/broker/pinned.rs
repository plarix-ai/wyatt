//! The two halves of `wyatt exec --brokered`. Outside the sandbox the command
//! is checked and the token fetched. Inside, it is checked again against what
//! git and gh will really read: copies in `/dev/shm`, which is a tmpfs of this
//! sandbox alone. A file swapped in the repository after that changes nothing.
//!
//! Mounting a copy over the original would not do: when another process
//! renames a new file over it, the kernel drops the mount.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{UNSET, may_publish, parse_in, parse_with, program};

const SHM: &str = "/dev/shm";

type Repository = Vec<(&'static str, PathBuf)>;

fn refused(why: &str) -> io::Error {
    io::Error::other(format!("not a command that may use a credential: {why}"))
}

/// A brokered command that passed the check outside the sandbox.
pub struct Ready {
    command: String,
    home: PathBuf,
    /// The token of `gh`, which may sit in a keyring the sandbox cannot reach.
    pub token: Option<String>,
}

/// Outside the sandbox. Takes the credential paths out of `hide`.
pub fn prepare(command: &[OsString], home: &Path, hide: &mut Vec<PathBuf>, write: &[PathBuf]) -> io::Result<Ready> {
    let [command] = command else { return Err(refused("pass it as one string")) };
    let command = command.to_str().ok_or_else(|| refused("it is not UTF-8"))?;
    let cwd = std::env::current_dir()?;
    if !Path::new(SHM).is_dir() || write.iter().chain([&cwd]).any(|p| p.starts_with(SHM)) {
        return Err(refused("this needs a private /dev/shm"));
    }
    let brokered = parse_in(command, home, &cwd).ok_or_else(|| refused(command))?;
    let real = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let show: Vec<PathBuf> = brokered.show.iter().map(|p| real(p)).collect();
    hide.retain(|h| !show.iter().any(|s| real(h).starts_with(s)));
    Ok(Ready { command: command.to_string(), home: home.to_path_buf(), token: token(home, &cwd) })
}

fn token(home: &Path, cwd: &Path) -> Option<String> {
    let mut c = Command::new(program("gh", cwd, home)?);
    c.args(["auth", "token"]).current_dir("/").env("HOME", home).stdin(Stdio::null());
    for name in UNSET {
        c.env_remove(name);
    }
    let out = c.output().ok().filter(|o| o.status.success())?;
    let token = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!token.is_empty()).then_some(token)
}

impl Ready {
    /// Inside the sandbox: the command to run.
    pub fn command(&self) -> io::Result<Command> {
        let cwd = std::env::current_dir()?;
        let private = Path::new(SHM).join("wyatt-broker");
        DirBuilder::new().mode(0o700).create(&private)?;
        let git = program("git", &cwd, &self.home).ok_or_else(|| refused("git was not found"))?;
        let mut repo = pin_repository(&git, &cwd, &self.home, &private)?;
        let gh = self.command.trim_start().starts_with("gh");
        if gh {
            pin_index(&git, &cwd, &private, &mut repo)?;
        }
        let mut brokered = parse_with(&self.command, &self.home, &cwd, &repo)
            .ok_or_else(|| refused("the repository holds settings that could run a program"))?;
        for (n, from_end) in brokered.bodies.clone().into_iter().enumerate() {
            let at = brokered.argv.len() - from_end;
            let copy = private.join(format!("body-{n}"));
            brokered.argv[at] = pin_body(&brokered.argv[at], &cwd, &self.home, &copy)?;
        }
        let mut c = Command::new(&brokered.argv[0]);
        c.args(&brokered.argv[1..]);
        Ok(c)
    }
}

/// Git's own answer to where the repository is, or `None` outside one. Asking
/// runs nothing the repository names.
fn locate(git: &str, cwd: &Path, home: &Path) -> Option<[PathBuf; 3]> {
    let mut c = Command::new(git);
    c.args(["rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir", "--show-toplevel"]);
    for name in UNSET {
        c.env_remove(name);
    }
    let out = c.current_dir(cwd).env("HOME", home).output().ok().filter(|o| o.status.success())?;
    let text = String::from_utf8(out.stdout).ok()?;
    let mut lines = text.lines().map(PathBuf::from);
    Some([lines.next()?, lines.next()?, lines.next()?])
}

/// A common directory of our own: the config is a copy, the data is linked to
/// the real one. Git follows the links when it locks and replaces a file.
/// Outside a repository it is an empty one, so that one made while the command
/// runs is never read.
fn pin_repository(git: &str, cwd: &Path, home: &Path, private: &Path) -> io::Result<Repository> {
    let common = private.join("common");
    fs::create_dir(&common)?;
    let Some([git_dir, real, top]) = locate(git, cwd, home) else {
        fs::create_dir(common.join("objects"))?;
        fs::create_dir(common.join("refs"))?;
        fs::write(common.join("HEAD"), "ref: refs/heads/main\n")?;
        fs::write(common.join("config"), "")?;
        return Ok(vec![("GIT_DIR", common.clone()), ("GIT_COMMON_DIR", common)]);
    };
    let config = match fs::read(real.join("config")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        r => r?,
    };
    fs::write(common.join("config"), config)?;
    for name in ["objects", "refs", "packed-refs", "shallow"] {
        symlink(real.join(name), common.join(name))?;
    }
    for name in ["logs", "info", "lfs", "worktrees"] {
        if real.join(name).is_dir() {
            symlink(real.join(name), common.join(name))?;
        }
    }
    Ok(vec![("GIT_DIR", git_dir), ("GIT_COMMON_DIR", common), ("GIT_WORK_TREE", top)])
}

/// `gh` runs `git status`, which enters submodules and obeys their config. So
/// it gets a copy of the index, and only one without submodules.
fn pin_index(git: &str, cwd: &Path, private: &Path, repo: &mut Repository) -> io::Result<()> {
    let index = private.join("index");
    if let Some((_, git_dir)) = repo.iter().find(|(name, _)| *name == "GIT_DIR")
        && git_dir.join("index").is_file()
    {
        fs::copy(git_dir.join("index"), &index)?;
    }
    repo.push(("GIT_INDEX_FILE", index));
    let mut c = Command::new(git);
    c.args(["-c", "core.fsmonitor=false", "ls-files", "--stage", "-z"]).current_dir(cwd);
    let out = c.envs(repo.iter().map(|(name, path)| (name, path))).output()?;
    if out.stdout.split(|b| *b == 0).any(|entry| entry.starts_with(b"160000 ")) {
        return Err(refused("gh cannot run safely in a repository with submodules"));
    }
    Ok(())
}

/// Copies the file behind `argument` (`path` or `--flag=path`) and returns the
/// argument naming the copy. The check is made on the open file, so swapping
/// the path afterwards changes nothing.
fn pin_body(argument: &str, cwd: &Path, home: &Path, copy: &Path) -> io::Result<String> {
    let (flag, value) = match argument.split_once('=') {
        Some((flag, value)) if flag.starts_with("--") => (format!("{flag}="), value),
        _ => (String::new(), argument),
    };
    let mut file: File = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(cwd.join(value))?;
    let real = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    if !may_publish(&real, home, cwd) || file.metadata()?.nlink() != 1 {
        return Err(refused(&format!("{value} may not be published")));
    }
    let mut text = Vec::new();
    file.read_to_end(&mut text)?;
    fs::write(copy, text)?;
    Ok(format!("{flag}{}", copy.display()))
}
