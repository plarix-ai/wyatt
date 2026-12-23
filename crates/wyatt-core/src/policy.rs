//! Policy files: parsing, validation and the compiled form the engine uses.

use std::collections::{BTreeMap, BTreeSet};

use globset::GlobSet;
use serde::Deserialize;
use serde_json::Value;
use serde_yaml_ng::Value as Yaml;
use sha2::{Digest, Sha256};

use crate::cond::{self, Cond};
use crate::dlp::Dlp;

pub use crate::error::{PolicyError, PolicyErrors};

// ---------------------------------------------------------------------------
// File format
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    version: u32,
    #[serde(default)]
    tools: BTreeMap<String, RawTool>,
    #[serde(default)]
    rules: Vec<RawRule>,
    redact: Option<RawRedact>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTool {
    args: BTreeMap<String, ArgKind>,
}

#[derive(Deserialize, Clone)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    allow: Option<OneOrMany>,
    deny: Option<OneOrMany>,
    approve: Option<OneOrMany>,
    /// Read as YAML first: its maps refuse duplicate keys, where a JSON value
    /// would keep only the last one.
    when: Option<Yaml>,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRedact {
    detectors: Option<Vec<String>>,
    #[serde(default)]
    patterns: Vec<RawPattern>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPattern {
    name: String,
    regex: String,
}

// ---------------------------------------------------------------------------
// Compiled form
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Policy {
    /// SHA-256 of the policy source, for the audit log.
    pub digest: String,
    /// What the `tools:` section says arguments hold.
    pub tools: BTreeMap<String, BTreeMap<String, ArgKind>>,
    pub rules: Vec<Rule>,
    pub dlp: Dlp,
}

/// An argument a rule reads in a normal form, not as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArgKind {
    Path,
    Url,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    Allow,
    Approve,
    Deny,
}

impl Effect {
    pub fn name(self) -> &'static str {
        match self {
            Effect::Allow => "allow",
            Effect::Approve => "approve",
            Effect::Deny => "deny",
        }
    }
}

/// A set of name patterns (`read_*`, `*`).
#[derive(Debug, Clone)]
pub struct Names {
    pub patterns: Vec<String>,
    set: GlobSet,
}

impl Names {
    fn new(patterns: Vec<String>, at: &str) -> Result<Names, PolicyError> {
        if patterns.is_empty() {
            return Err(PolicyError { at: at.into(), msg: "empty list".into() });
        }
        let set = cond::glob_set(&patterns, false, at)?;
        Ok(Names { patterns, set })
    }

    pub fn matches(&self, name: &str) -> bool {
        self.set.is_match(name)
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub effect: Effect,
    pub tools: Names,
    pub when: Cond,
    pub reason: Option<String>,
}

// ---------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric() || "_-.:/".contains(c))
}

struct Ctx {
    errors: Vec<PolicyError>,
}

impl Ctx {
    fn err(&mut self, at: impl Into<String>, msg: impl Into<String>) {
        self.errors.push(PolicyError { at: at.into(), msg: msg.into() });
    }

    fn take<T>(&mut self, r: Result<T, PolicyError>) -> Option<T> {
        r.map_err(|e| self.errors.push(e)).ok()
    }
}

impl Policy {
    pub fn from_yaml(src: &str) -> Result<Policy, PolicyErrors> {
        let raw: RawPolicy = serde_yaml_ng::from_str(src)
            .map_err(|e| PolicyErrors(vec![PolicyError { at: String::new(), msg: e.to_string() }]))?;
        let digest = hex::encode(Sha256::digest(src.as_bytes()));
        let mut cx = Ctx { errors: Vec::new() };
        let p = compile(raw, digest, &mut cx);
        if cx.errors.is_empty() { Ok(p) } else { Err(PolicyErrors(cx.errors)) }
    }

    /// What argument `name` of `tool` holds. Claude Code's own path and URL
    /// arguments need no `tools:` entry.
    pub fn kind(&self, tool: &str, name: &str) -> Option<ArgKind> {
        self.tools.get(tool).and_then(|t| t.get(name)).copied().or(match name {
            "file_path" | "notebook_path" | "path" => Some(ArgKind::Path),
            "url" => Some(ArgKind::Url),
            _ => None,
        })
    }
}

fn compile(raw: RawPolicy, digest: String, cx: &mut Ctx) -> Policy {
    if raw.version != 1 {
        cx.err("version", format!("unsupported version {}; this build reads version 1", raw.version));
    }
    let tools = raw.tools.into_iter().map(|(name, t)| (name, t.args)).collect();

    let mut rules = Vec::new();
    let mut ids = BTreeSet::new();
    for (i, r) in raw.rules.into_iter().enumerate() {
        let at = format!("rules[{i}]");
        if !ids.insert(r.id.clone()) {
            cx.err(&at, format!("duplicate rule id `{}`", r.id));
        }
        if !valid_name(&r.id) {
            cx.err(format!("{at}.id"), "rule ids use letters, digits and _-.:/");
        }
        let effects: Vec<(Effect, OneOrMany)> =
            [(Effect::Allow, r.allow), (Effect::Deny, r.deny), (Effect::Approve, r.approve)]
                .into_iter()
                .filter_map(|(e, v)| v.map(|v| (e, v)))
                .collect();
        let [(effect, tools_raw)] = <[_; 1]>::try_from(effects).unwrap_or_else(|v: Vec<_>| {
            cx.err(&at, format!("rule `{}` needs exactly one of allow, deny or approve (found {})", r.id, v.len()));
            [(Effect::Deny, OneOrMany::One("*".into()))]
        });
        let names = cx.take(Names::new(tools_raw.into_vec(), &format!("{at}.{}", effect.name())));
        let when = match r.when {
            Some(v) => {
                let at = format!("{at}.when");
                serde_json::to_value(v)
                    .map_err(|e| cx.err(&at, e.to_string()))
                    .ok()
                    .and_then(|v: Value| cx.take(cond::compile(&v, &at)))
                    .unwrap_or(Cond::True)
            }
            None => Cond::True,
        };
        if let Some(tools) = names {
            rules.push(Rule { id: r.id, effect, tools, when, reason: r.reason });
        }
    }

    let dlp = match raw.redact {
        Some(r) => {
            let custom: Vec<(String, String)> = r.patterns.into_iter().map(|p| (p.name, p.regex)).collect();
            cx.take(Dlp::new(r.detectors.as_deref(), &custom)).unwrap_or_default()
        }
        None => Dlp::new(None, &[]).expect("built-in detectors compile"),
    };

    Policy { digest, tools, rules, dlp }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_may_name_any_tool_and_tools_are_optional() {
        let p = Policy::from_yaml("version: 1\nrules:\n  - { id: r, deny: [Bash, 'mcp__x__*'] }\n").unwrap();
        assert!(p.rules[0].tools.matches("mcp__x__y") && !p.rules[0].tools.matches("Read"));
        assert_eq!(p.kind("Read", "file_path"), Some(ArgKind::Path));
        assert_eq!(p.digest.len(), 64);
    }

    #[test]
    fn collects_every_error() {
        let bad = "
version: 2
rules:
  - { id: r, allow: a, deny: a }
  - { id: r, deny: [] }
";
        let e = Policy::from_yaml(bad).unwrap_err().to_string();
        for want in [
            "unsupported version 2",
            "needs exactly one of allow, deny or approve (found 2)",
            "duplicate rule id `r`",
            "empty list",
        ] {
            assert!(e.contains(want), "missing {want:?} in:\n{e}");
        }
    }

    /// The old language is refused outright, never read as fewer rules.
    #[test]
    fn what_is_gone_is_an_error() {
        for bad in [
            "rulez: []",
            "mode: monitor",
            "agents: { a: { uid: 1 } }",
            "limits: [{ max_calls: 1 }]",
            "tools: { t: { driver: delegate, args: {} } }",
            "tools: { t: { args: { a: { type: string, one_of: staging, max_len: '3' } } } }",
            "tools: { t: { args: { a: string } } }",
            "rules: [{ id: r, approve: t, approvers: [x] }]",
            "rules: [{ id: r, deny: t, when: { history.labels: { contains: secret } } }]",
        ] {
            assert!(Policy::from_yaml(&format!("version: 1\n{bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn duplicate_keys_in_a_condition_are_errors() {
        let e = Policy::from_yaml(
            "version: 1\nrules:\n  - { id: r, deny: t, when: { args.mode: read, args.mode: write } }\n",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("duplicate"), "{e}");
    }
}
