//! `config.yaml` and the project's `.agentignore` and `.agentprivate`: what a
//! person can change about the guard. A typo must never turn a protection off,
//! so unknown keys and bad values are errors.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use globset::{GlobBuilder, GlobMatcher};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::Deserialize;

/// Folders that are never worth searching for memory files or glob matches.
pub const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv"];
const WALK_LIMIT: usize = 500_000;
/// Gitignore files in the project root: never readable, and usable but never shown.
pub const IGNORE_FILES: [&str; 2] = [".agentignore", ".agentprivate"];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Raw {
    hide: Vec<String>,
    show: Vec<String>,
    write: Vec<String>,
    trusted_mcp: Vec<String>,
    keep_env: Vec<String>,
    private: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Config {
    pub hide: Vec<Pattern>,
    pub show: Vec<Pattern>,
    pub write: Vec<Pattern>,
    pub trusted_mcp: Vec<String>,
    pub keep_env: Vec<String>,
    pub private: Vec<Pattern>,
    /// `.agentignore`.
    pub ignored: IgnoreFile,
    pub agent_private: IgnoreFile,
}

impl Config {
    /// Whether the agent may use this file but not see its values. A file that
    /// is also secret stays hidden: `private` never opens anything.
    pub fn is_private(&self, path: &Path) -> bool {
        let named = self.private.iter().any(|p| p.covers(path)) || self.agent_private.covers(path);
        named && !self.is_hidden(path)
    }

    pub fn is_hidden(&self, path: &Path) -> bool {
        let by_config = self.hide.iter().any(|h| h.covers(path)) && !self.show.iter().any(|s| s.covers(path));
        by_config || self.ignored.covers(path)
    }

    /// The private files that exist now.
    pub fn private_files(&self) -> io::Result<Vec<PathBuf>> {
        let mut named = Vec::new();
        for p in &self.private {
            p.expand(&mut named)?;
        }
        self.agent_private.expand(&mut named)?;
        let mut out = Vec::new();
        for path in named {
            if path.is_dir() {
                walk(&path, &mut |p, is_dir| {
                    if !is_dir {
                        out.push(p.to_path_buf());
                    }
                    true
                })?;
            } else if path.exists() {
                out.push(path);
            }
        }
        out.retain(|p| !self.is_hidden(p));
        out.sort();
        out.dedup();
        Ok(out)
    }
}

/// One entry of a path list. `~/` is the home directory and a relative entry
/// is relative to the project.
#[derive(Debug)]
pub struct Pattern {
    /// The part before the first glob character: the whole path if there is none.
    base: PathBuf,
    glob: Option<GlobMatcher>,
}

const GLOB_CHARS: [char; 4] = ['*', '?', '[', '{'];

impl Pattern {
    fn new(entry: &str, home: &Path, project: &Path) -> anyhow::Result<Pattern> {
        if entry.is_empty() || entry.contains('\0') {
            bail!("an empty path");
        }
        let full = match entry.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None if entry == "~" => home.to_path_buf(),
            None => project.join(entry),
        };
        let full: PathBuf = full.components().collect();
        let text = full.to_str().context("a path that is not UTF-8")?;
        if !text.contains(GLOB_CHARS) {
            return Ok(Pattern { base: full, glob: None });
        }
        let base = full.components().take_while(|c| !c.as_os_str().to_string_lossy().contains(GLOB_CHARS)).collect();
        let glob = GlobBuilder::new(text).literal_separator(true).build()?.compile_matcher();
        Ok(Pattern { base, glob: Some(glob) })
    }

    /// Whether `path` is named by this entry or lies inside what it names.
    pub fn covers(&self, path: &Path) -> bool {
        match &self.glob {
            None => path.starts_with(&self.base),
            Some(g) => path.ancestors().any(|a| g.is_match(a)),
        }
    }

    /// The paths this entry names.
    pub fn expand(&self, out: &mut Vec<PathBuf>) -> io::Result<()> {
        let Some(glob) = &self.glob else {
            out.push(self.base.clone());
            return Ok(());
        };
        walk(&self.base, &mut |path, _| {
            let hit = glob.is_match(path);
            if hit {
                out.push(path.to_path_buf());
            }
            !hit
        })
    }
}

/// One gitignore file in the project root, with git's own rules: the last
/// matching line wins, and nothing comes back out of an ignored directory.
#[derive(Debug)]
pub struct IgnoreFile {
    root: PathBuf,
    text: String,
    rules: Gitignore,
}

impl Default for IgnoreFile {
    fn default() -> IgnoreFile {
        IgnoreFile { root: PathBuf::new(), text: String::new(), rules: Gitignore::empty() }
    }
}

impl IgnoreFile {
    /// A missing file ignores nothing. A link could be pointed elsewhere, so it
    /// is an error, like any file that cannot be read.
    pub fn load(project: &Path, name: &str) -> anyhow::Result<IgnoreFile> {
        let file = project.join(name);
        let failed = || format!("reading {}", file.display());
        match fs::symlink_metadata(&file) {
            Ok(m) if m.is_file() => {}
            Ok(_) => bail!("{} must be a regular file, not a link or a directory", file.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(IgnoreFile::default()),
            Err(e) => return Err(e).with_context(failed),
        }
        let text = fs::read_to_string(&file).with_context(failed)?;
        let mut builder = GitignoreBuilder::new(project);
        for line in text.lines() {
            builder.add_line(None, line).with_context(|| format!("{}: line {line:?}", file.display()))?;
        }
        let rules = builder.build().with_context(failed)?;
        Ok(IgnoreFile { root: project.to_path_buf(), text, rules })
    }

    /// Whether `path` or a directory above it, up to the project, is ignored.
    pub fn covers(&self, path: &Path) -> bool {
        let Ok(rel) = path.strip_prefix(&self.root) else { return false };
        let mut at = self.root.clone();
        let mut parts = rel.components().peekable();
        while !self.rules.is_empty()
            && let Some(part) = parts.next()
        {
            at.push(part);
            let is_dir = parts.peek().is_some() || fs::symlink_metadata(&at).is_ok_and(|m| m.is_dir());
            if self.rules.matched(&at, is_dir).is_ignore() {
                return true;
            }
        }
        false
    }

    /// The ignored files and directories that exist now.
    pub fn expand(&self, out: &mut Vec<PathBuf>) -> io::Result<()> {
        if self.rules.is_empty() {
            return Ok(());
        }
        // Dependencies and build output are searched only if a line names them.
        let skip: Vec<&str> = SKIP_DIRS.iter().copied().filter(|d| !self.text.contains(d)).collect();
        walk_skipping(&self.root, &skip, &mut |path, is_dir| {
            let hit = self.rules.matched(path, is_dir).is_ignore();
            if hit {
                out.push(path.to_path_buf());
            }
            !hit
        })
    }
}

/// Visits everything below `root` without following symlinks. `visit` returns
/// false to stay out of a directory. A tree too large to search is an error,
/// because an unsearched part could hold a file that must be protected.
pub fn walk(root: &Path, visit: &mut dyn FnMut(&Path, bool) -> bool) -> io::Result<()> {
    walk_skipping(root, SKIP_DIRS, visit)
}

fn walk_skipping(root: &Path, skipped: &[&str], visit: &mut dyn FnMut(&Path, bool) -> bool) -> io::Result<()> {
    let mut seen = 0;
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotADirectory => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            seen += 1;
            if seen > WALK_LIMIT {
                return Err(io::Error::other(format!("{} holds too many files to search", root.display())));
            }
            let is_dir = entry.file_type()?.is_dir();
            let path = entry.path();
            let skip = is_dir && skipped.iter().any(|s| entry.file_name() == *s);
            if visit(&path, is_dir) && is_dir && !skip {
                todo.push(path);
            }
        }
    }
    Ok(())
}

fn patterns(key: &str, list: &[String], home: &Path, project: &Path) -> anyhow::Result<Vec<Pattern>> {
    list.iter().map(|e| Pattern::new(e, home, project).with_context(|| format!("`{key}` entry {e:?}"))).collect()
}

fn names(key: &str, list: Vec<String>, extra: &str) -> anyhow::Result<Vec<String>> {
    let ok = |n: &String| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
    if let Some(bad) = list.iter().find(|n| !ok(n)) {
        bail!("`{key}` entry {bad:?} is not a name");
    }
    Ok(list)
}

fn parse(text: &str, home: &Path, project: &Path) -> anyhow::Result<Config> {
    let raw: Option<Raw> = serde_yaml_ng::from_str(text)?;
    let raw = raw.unwrap_or_default();
    Ok(Config {
        hide: patterns("hide", &raw.hide, home, project)?,
        show: patterns("show", &raw.show, home, project)?,
        write: patterns("write", &raw.write, home, project)?,
        trusted_mcp: names("trusted_mcp", raw.trusted_mcp, "_-.")?,
        keep_env: names("keep_env", raw.keep_env, "_")?,
        private: patterns("private", &raw.private, home, project)?,
        ..Config::default()
    })
}

/// A missing file means the defaults.
pub fn load(dir: &Path, home: &Path, project: &Path) -> anyhow::Result<Config> {
    let file = dir.join("config.yaml");
    let config = match fs::read_to_string(&file) {
        Ok(text) => parse(&text, home, project).with_context(|| format!("{} is not valid", file.display()))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(e).context(format!("reading {}", file.display())),
    };
    let [ignored, agent_private] = IGNORE_FILES.map(|name| IgnoreFile::load(project, name));
    Ok(Config { ignored: ignored?, agent_private: agent_private?, ..config })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> anyhow::Result<Config> {
        parse(text, Path::new("/h"), Path::new("/h/p"))
    }

    #[test]
    fn typos_and_bad_values_are_errors() {
        for bad in ["hde: [a]", "hide: a", "hide: ['']", "hide: ['a[']", "trusted_mcp: ['a b']", "keep_env: [A=1]"] {
            assert!(p(bad).is_err(), "{bad}");
        }
        for good in ["", "# nothing\n", "hide: []"] {
            assert!(p(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn entries_are_anchored_and_cover_what_is_inside() {
        let c = p("hide: [keys, '~/x', '**/*.tfvars']").unwrap();
        let hit = |s: &str| c.hide.iter().any(|h| h.covers(Path::new(s)));
        assert!(hit("/h/p/keys/a") && hit("/h/x") && hit("/h/p/infra/prod.tfvars"));
        assert!(!hit("/h/p/keys2") && !hit("/h/other/a.tfvars"));
    }
}
