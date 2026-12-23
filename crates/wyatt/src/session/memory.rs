//! Instruction files: which they are, and the labels they carry from one
//! session to the next.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use serde_json::json;

use super::{Call, Kind, Turn};
use crate::state::{self, Stamp, UNTRUSTED};
use crate::{agents, clock, config, paths};

impl Turn {
    /// The directories outside projects whose files are memory, resolved once:
    /// the walk asks about every file, and resolving them each time cost more
    /// than the walk.
    fn home_memory(&self) -> &[PathBuf] {
        self.home_memory.get_or_init(|| {
            let resolved = |a: &agents::Agent| a.home_dirs().into_iter().map(|d| paths::canonical(&d));
            agents::ALL.iter().flat_map(|a| resolved(a).flat_map(|d| a.memory.iter().map(move |m| d.join(m)))).collect()
        })
    }

    /// Claude Code's `projects` directories, which hold its memory per project.
    fn projects(&self) -> &[PathBuf] {
        self.projects
            .get_or_init(|| agents::CLAUDE.home_dirs().iter().map(|d| paths::canonical(d).join("projects")).collect())
    }

    pub(super) fn is_memory(&self, path: &Path) -> bool {
        path.file_name().is_some_and(agents::is_memory_name) || self.in_memory_place(path)
    }

    /// Whether everything here is memory, whatever its name.
    fn in_memory_place(&self, path: &Path) -> bool {
        let in_project = path.strip_prefix(&self.project).is_ok_and(|rest| rest.iter().any(agents::is_agent_dir));
        let auto = || {
            self.projects()
                .iter()
                .any(|d| path.strip_prefix(d).is_ok_and(|rest| rest.iter().nth(1).is_some_and(|c| c == "memory")))
        };
        in_project || self.home_memory().iter().any(|d| path.starts_with(d)) || auto()
    }

    /// The directory where Claude Code keeps what it remembers about a project.
    pub(super) fn auto_memory(&self, claude: &Path) -> PathBuf {
        let project = self.project.to_string_lossy();
        let slug: String = project.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        claude.join("projects").join(slug).join("memory")
    }

    /// The memory a shell command could write: the files, and the agent
    /// directories that hold some. Everything outside the project is read-only
    /// for commands anyway.
    pub(super) fn project_memory(&self) -> anyhow::Result<(Vec<PathBuf>, Vec<PathBuf>)> {
        let (mut files, mut dirs) = (Vec::new(), Vec::new());
        let names = || agents::ALL.iter().flat_map(|a| a.memory_names);
        for dir in self.project.ancestors().skip(1) {
            files.extend(names().map(|n| dir.join(n)).filter(|f| f.is_file()));
        }
        // A walk lists one directory at a time, so its place is asked for once.
        let mut place = (PathBuf::new(), false);
        config::walk(&self.project, &mut |path, is_dir| {
            if is_dir {
                if path.file_name().is_some_and(agents::is_agent_dir) {
                    dirs.push(path.to_path_buf());
                }
                return true;
            }
            let parent = path.parent().unwrap_or(path);
            if place.0 != parent {
                place = (parent.to_path_buf(), self.in_memory_place(parent));
            }
            let named = |n| agents::is_memory_name(n) || agents::is_agent_dir(n);
            if place.1 || path.file_name().is_some_and(named) {
                files.push(path.to_path_buf());
            }
            true
        })?;
        Ok((files.iter().map(|p| paths::canonical(p)).collect(), dirs))
    }

    pub(super) fn memory_stamps(&self) -> anyhow::Result<BTreeMap<String, Stamp>> {
        let mut out = BTreeMap::new();
        let nanos = |s: i64, n: i64| s.saturating_mul(1_000_000_000).saturating_add(n);
        for path in self.project_memory()?.0 {
            // A command may remove a file between the walk and here.
            let Ok(m) = fs::metadata(&path) else { continue };
            let stamp = Stamp(nanos(m.mtime(), m.mtime_nsec()), nanos(m.ctime(), m.ctime_nsec()), m.len());
            out.insert(path.to_string_lossy().into_owned(), stamp);
        }
        Ok(out)
    }

    /// Labels memory files that changed while the session was untrusted. This
    /// also catches commands that run in the background.
    pub(super) fn sweep(&self) -> anyhow::Result<()> {
        let Some(before) = &self.session.memory else { return Ok(()) };
        let now = self.memory_stamps()?;
        let changed: Vec<&String> = now.iter().filter(|(p, s)| before.get(*p) != Some(s)).map(|(p, _)| p).collect();
        if changed.is_empty() {
            return Ok(());
        }
        let reason = format!("changed while session {} was untrusted", self.ctx.session_id);
        self.label_files(&changed, UNTRUSTED, &reason)?;
        self.state.update_session(&self.ctx.session_id, |s| s.memory = Some(now.clone()))?;
        Ok(())
    }

    /// Remembers which settings files of the project are missing now.
    pub(super) fn watch_absent(&mut self) -> anyhow::Result<()> {
        if self.session.absent.is_some() {
            return Ok(());
        }
        let absent: Vec<PathBuf> = agents::ALL
            .iter()
            .flat_map(|a| a.project_control)
            .map(|f| self.project.join(f))
            .filter(|f| fs::symlink_metadata(f).is_err())
            .collect();
        self.session = self.state.update_session(&self.ctx.session_id, |s| {
            s.absent.get_or_insert(absent);
        })?;
        Ok(())
    }

    /// The sandbox cannot stop a command from making a missing file, so one it
    /// may not write is moved aside when it appears: a settings file of the
    /// project always, an instruction file at its top if the session is
    /// untrusted. `commands` says whether a command just ran.
    pub(super) fn quarantine(&self, commands: bool) -> anyhow::Result<bool> {
        let mut new: Vec<PathBuf> = self.session.absent.clone().unwrap_or_default();
        if let Some(before) = self.session.memory.as_ref().filter(|_| commands) {
            let ledger = self.state.ledger()?;
            // The ledger has the files a file tool wrote.
            let unknown = |f: &PathBuf| {
                let key = f.to_string_lossy();
                !before.contains_key(&*key) && !ledger.contains_key(&*key)
            };
            let names = agents::ALL.iter().flat_map(|a| a.memory_names);
            new.extend(names.map(|n| self.project.join(n)).filter(unknown));
        }
        new.retain(|f| fs::symlink_metadata(f).is_ok());
        new.sort();
        new.dedup();
        for file in &new {
            self.move_aside(file)?;
        }
        Ok(!new.is_empty())
    }

    fn move_aside(&self, file: &Path) -> anyhow::Result<()> {
        let dir = self.state_dir.join("quarantine");
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        let kept = dir.join(format!("{}-{name}", clock::now_ms()));
        // The state directory may be on another filesystem.
        if fs::rename(file, &kept).is_err() {
            fs::copy(file, &kept)?;
            fs::remove_file(file)?;
        }
        self.audit("quarantine", json!({ "file": file, "kept": kept }))
    }

    pub(super) fn label_files(&self, files: &[&String], label: &str, reason: &str) -> anyhow::Result<()> {
        self.state.update_ledger(|l| {
            for file in files {
                state::add(l.entry((*file).clone()).or_default(), label, reason);
            }
        })?;
        for file in files {
            self.audit("label", json!({ "file": file, "label": label, "reason": reason }))?;
        }
        Ok(())
    }

    /// A memory file written by an untrusted session stays untrusted on disk.
    pub(super) fn label_written_memory(&self, call: &Call) -> anyhow::Result<()> {
        if !self.session.has(UNTRUSTED) || call.kind != Kind::Write {
            return Ok(());
        }
        let memory: Vec<String> = self
            .named_paths(call)
            .into_iter()
            .filter(|(_, p)| self.is_memory(p))
            .map(|(_, p)| p.to_string_lossy().into_owned())
            .collect();
        let reason = format!("written by untrusted session {}", self.ctx.session_id);
        self.label_files(&memory.iter().collect::<Vec<_>>(), UNTRUSTED, &reason)
    }

    /// Whether a memory file is one that loads for this project.
    pub(super) fn loads(&self, path: &Path) -> bool {
        if !self.is_memory(path) {
            return false;
        }
        let global = agents::ALL.iter().flat_map(|a| a.home_dirs()).map(|d| paths::canonical(&d)).any(|d| {
            let rest = path.strip_prefix(&d);
            rest.is_ok_and(|r| !r.starts_with("projects")) || path.starts_with(self.auto_memory(&d))
        });
        let above = path.parent().is_some_and(|p| self.project.starts_with(p));
        global || above || path.starts_with(&self.project)
    }
}
