//! Static checks for `wyatt check`. These find policies that load fine but do
//! not mean what their author thinks.

use serde::Serialize;

use crate::cond::Op;
use crate::policy::{ArgKind, Effect, Names, Policy, Rule};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diag {
    pub level: Level,
    pub at: String,
    pub msg: String,
}

struct Out(Vec<Diag>);

impl Out {
    fn push(&mut self, level: Level, at: impl Into<String>, msg: impl Into<String>) {
        self.0.push(Diag { level, at: at.into(), msg: msg.into() });
    }
}

/// True when every name `inner` can match is also matched by `outer`.
/// Conservative: a glob in `inner` only counts as covered by the same glob or `*`.
fn covers(outer: &Names, inner: &Names) -> bool {
    inner.patterns.iter().all(|i| {
        outer.patterns.iter().any(|o| o == "*" || o == i) || (!i.contains(['*', '?', '[', '{']) && outer.matches(i))
    })
}

pub fn lint(p: &Policy) -> Vec<Diag> {
    let mut out = Out(Vec::new());
    for (i, r) in p.rules.iter().enumerate() {
        let at = format!("rules[{i}] `{}`", r.id);
        if r.effect == Effect::Allow {
            out.push(Level::Warning, &at, "has no effect: the policy only adds deny and approve");
        }
        if r.effect == Effect::Approve
            && let Some(d) =
                p.rules.iter().find(|d| d.effect == Effect::Deny && d.when.is_true() && covers(&d.tools, &r.tools))
        {
            out.push(Level::Warning, &at, format!("never asks: rule `{}` denies every call it covers", d.id));
        }
        for (field, ops) in r.when.fields() {
            check_field(&mut out, &at, p, r, field, ops);
        }
    }
    out.0.sort_by_key(|d| std::cmp::Reverse(d.level));
    out.0
}

fn check_field(out: &mut Out, at: &str, p: &Policy, r: &Rule, field: &str, ops: &[Op]) {
    let Some(rest) = field.strip_prefix("args.") else { return };
    let (name, part) = rest.split_once('.').map_or((rest, None), |(n, part)| (n, Some(part)));
    // Only exact tool names tell which `tools:` entry is meant.
    let url = r.tools.patterns.iter().any(|t| p.kind(t, name) == Some(ArgKind::Url));
    match part {
        Some(part) if url && !["host", "scheme", "port", "path"].contains(&part) => {
            out.push(Level::Error, at, format!("`{field}`: a URL has host, scheme, port and path"));
        }
        Some("host" | "scheme" | "port") if !url => {
            out.push(
                Level::Warning,
                at,
                format!("`{field}`: `{name}` is not known to be a URL; declare `{name}: url` under `tools:`"),
            );
        }
        None if url => {
            for op in ops {
                if let Op::Prefix(ps) = op
                    && let Some(p) = ps.iter().find(|p| p.split_once("://").is_some_and(|(_, h)| !h.contains('/')))
                {
                    let msg = format!("prefix `{p}` also matches `{p}.evil.example`; test `{field}.host` instead");
                    out.push(Level::Warning, at, msg);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lint_src(src: &str) -> Vec<String> {
        lint(&Policy::from_yaml(src).unwrap())
            .into_iter()
            .map(|d| format!("{:?} {}: {}", d.level, d.at, d.msg))
            .collect()
    }

    #[test]
    fn finds_mistakes() {
        let ds = lint_src(
            r#"
version: 1
rules:
  - { id: useless, allow: Read }
  - { id: lax-url, deny: WebFetch, when: { args.url: { prefix: "https://api.github.com" } } }
  - { id: bad-part, deny: WebFetch, when: { args.url.hostname: x } }
  - { id: undeclared, deny: mcp__a__b, when: { args.endpoint.host: x } }
  - { id: ask, approve: Bash }
  - { id: lockdown, deny: "*" }
"#,
        );
        for want in [
            "has no effect",
            "prefix `https://api.github.com` also matches",
            "Error rules[2] `bad-part`",
            "declare `endpoint: url`",
            "never asks: rule `lockdown`",
        ] {
            assert!(ds.iter().any(|d| d.contains(want)), "missing {want:?} in {ds:#?}");
        }
        assert!(ds[0].starts_with("Error"));
    }

    #[test]
    fn clean_policy_is_quiet() {
        let ds = lint_src(
            r#"
version: 1
tools: { mcp__a__b: { args: { endpoint: url } } }
rules:
  - { id: keys, deny: Read, when: { args.file_path: { glob: "**/*.key" } } }
  - { id: gh, approve: mcp__a__b, when: { args.endpoint.host: { suffix: ".github.com" } } }
"#,
        );
        assert!(ds.is_empty(), "{ds:#?}");
    }
}
