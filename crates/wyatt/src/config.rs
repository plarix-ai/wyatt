//! `config.yaml`: what a person can change about the guard. A typo must never
//! turn a protection off, so unknown keys and bad values are errors.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use globset::{GlobBuilder, GlobMatcher};
use serde::Deserialize;

/// Folders that are never worth searching for memory files or glob matches.
pub const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv"];
const WALK_LIMIT: usize = 500_000;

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
}

impl Config {
    /// Whether the agent may use this file but not see its values. A file that
    /// is also secret stays hidden: `private` never opens anything.
    pub fn is_private(&self, path: &Path) -> bool {
        self.private.iter().any(|p| p.covers(path))
    }

    /// The private files that exist now.
    pub fn private_files(&self) -> io::Result<Vec<PathBuf>> {
        let mut named = Vec::new();
        for p in &self.private {
            p.expand(&mut named)?;
        }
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

/// Visits everything below `root` without following symlinks. `visit` returns
/// false to stay out of a directory. A tree too large to search is an error,
/// because an unsearched part could hold a file that must be protected.
pub fn walk(root: &Path, visit: &mut dyn FnMut(&Path, bool) -> bool) -> io::Result<()> {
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
            let skip = is_dir && SKIP_DIRS.iter().any(|s| entry.file_name() == *s);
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
    })
}

/// A missing file means the defaults.
pub fn load(dir: &Path, home: &Path, project: &Path) -> anyhow::Result<Config> {
    let file = dir.join("config.yaml");
    let text = match fs::read_to_string(&file) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(e).context(format!("reading {}", file.display())),
    };
    parse(&text, home, project).with_context(|| format!("{} is not valid", file.display()))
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
