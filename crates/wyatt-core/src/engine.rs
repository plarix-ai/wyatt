//! Matching one tool call against the rules.
//!
//! The policy is only extra rules on top of the built-in guard, so the answer
//! is a deny, an approve or nothing. A matching deny wins over an approve.
//!
//! Rules read the raw `tool_input`, except that paths are folded (`a/../b`)
//! and URL parts are split out, so a rule sees what the tool will reach.

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cond::{Cond, Facts};
use crate::net::Url;
use crate::policy::{ArgKind, Effect, Policy, Rule};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// No rule matched: the built-in guard decides alone.
    Allow,
    Approve,
    Deny,
}

/// The strongest extra rule that matches a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Overlay {
    pub verdict: Verdict,
    pub rule: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Trace {
    pub rule: String,
    pub effect: &'static str,
    pub matched: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
}

struct Ctx<'a> {
    policy: &'a Policy,
    tool: &'a str,
    args: Value,
    labels: &'a BTreeSet<String>,
    now_ms: u64,
}

impl Ctx<'_> {
    /// `args.<name>.host` and friends for an argument that holds a URL.
    fn url_part(&self, path: &str) -> Option<(Result<Url, String>, &'static str)> {
        let (name, part) = path.strip_prefix("args.")?.split_once('.')?;
        let part = *["host", "scheme", "port", "path"].iter().find(|p| **p == part)?;
        if self.policy.kind(self.tool, name) != Some(ArgKind::Url) {
            return None;
        }
        Some((Url::parse(self.args.get(name)?.as_str()?), part))
    }

    /// True if the condition reads a part of a URL that cannot be parsed.
    fn unreadable(&self, when: &Cond) -> bool {
        when.fields().iter().any(|(path, _)| matches!(self.url_part(path), Some((Err(_), _))))
    }
}

impl Facts for Ctx<'_> {
    fn get(&self, p: &str) -> Option<Cow<'_, Value>> {
        let owned = |v: Value| Some(Cow::Owned(v));
        if let Some((url, part)) = self.url_part(p) {
            let u = url.ok()?;
            return owned(match part {
                "host" => u.host.into(),
                "scheme" => u.scheme.into(),
                "port" => u.port.into(),
                _ => u.target.split('?').next().into(),
            });
        }
        match p {
            "tool" => owned(self.tool.into()),
            "session.labels" => owned(self.labels.iter().cloned().collect()),
            "time.hour" => owned(((self.now_ms / 3_600_000) % 24).into()),
            // 1970-01-01 was a Thursday; 0 is Monday.
            "time.weekday" => owned(((self.now_ms / 86_400_000 + 3) % 7).into()),
            "args" => Some(Cow::Borrowed(&self.args)),
            _ => {
                let mut cur = &self.args;
                for part in p.strip_prefix("args.")?.split('.') {
                    cur = match cur {
                        Value::Object(m) => m.get(part)?,
                        Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
                        _ => return None,
                    };
                }
                Some(Cow::Borrowed(cur))
            }
        }
    }
}

/// Folds `.`, `..` and repeated slashes of an absolute path. A relative path is
/// left alone: there is no directory here to join it to.
fn fold_path(path: &str) -> String {
    if !path.starts_with('/') {
        return path.to_string();
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

fn normalise(policy: &Policy, tool: &str, args: &Value) -> Value {
    let mut args = args.clone();
    let Value::Object(map) = &mut args else { return args };
    for (name, v) in map {
        let kind = policy.kind(tool, name);
        let strings: Vec<&mut Value> = match v {
            Value::Array(items) => items.iter_mut().collect(),
            one => vec![one],
        };
        for v in strings {
            let Some(s) = v.as_str() else { continue };
            match kind {
                Some(ArgKind::Path) => *v = fold_path(s).into(),
                Some(ArgKind::Url) => {
                    if let Ok(u) = Url::parse(s) {
                        *v = u.to_string().into();
                    }
                }
                None => {}
            }
        }
    }
    args
}

/// The overlay for one call, and what each deny or approve rule for the tool
/// did (with why it did not match), for `wyatt eval`.
pub fn explain(
    policy: &Policy,
    tool: &str,
    args: &Value,
    labels: &BTreeSet<String>,
    now_ms: u64,
) -> (Option<Overlay>, Vec<Trace>) {
    let cx = Ctx { policy, tool, args: normalise(policy, tool, args), labels, now_ms };
    let mut trace = Vec::new();
    let mut best: Option<&Rule> = None;
    for rule in targeting(policy, tool) {
        let matched = holds(&cx, rule);
        let note = if matched { String::new() } else { rule.when.why_not(&cx, true).unwrap_or_default() };
        trace.push(Trace { rule: rule.id.clone(), effect: rule.effect.name(), matched, note });
        if matched && best.is_none_or(|b| rule.effect > b.effect) {
            best = Some(rule);
        }
    }
    (best.map(to_overlay), trace)
}

/// What the optional policy adds on top of the built-in guard: a deny or an
/// approve, never an allow. `args` is the raw `tool_input`.
pub fn overlay(policy: &Policy, tool: &str, args: &Value, labels: &BTreeSet<String>, now_ms: u64) -> Option<Overlay> {
    let cx = Ctx { policy, tool, args: normalise(policy, tool, args), labels, now_ms };
    // The first of the strongest, so the reason is that of the rule written first.
    let mut best: Option<&Rule> = None;
    for rule in targeting(policy, tool) {
        if best.is_none_or(|b| rule.effect > b.effect) && holds(&cx, rule) {
            best = Some(rule);
        }
    }
    best.map(to_overlay)
}

fn targeting<'a>(policy: &'a Policy, tool: &'a str) -> impl Iterator<Item = &'a Rule> {
    policy.rules.iter().filter(move |r| r.effect != Effect::Allow && r.tools.matches(tool))
}

/// A rule about a URL that cannot be read matches: it may not be skipped.
fn holds(cx: &Ctx, rule: &Rule) -> bool {
    cx.unreadable(&rule.when) || rule.when.eval(cx, true)
}

fn to_overlay(r: &Rule) -> Overlay {
    let verdict = if r.effect == Effect::Deny { Verdict::Deny } else { Verdict::Approve };
    let reason = r.reason.clone().unwrap_or_else(|| format!("matched rule `{}`", r.id));
    Overlay { verdict, rule: r.id.clone(), reason }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ask_with(rules: &str, tool: &str, args: Value, labels: &[&str]) -> Option<(Verdict, String)> {
        let p = Policy::from_yaml(&format!("version: 1\n{rules}")).unwrap();
        let labels = labels.iter().map(|l| l.to_string()).collect();
        overlay(&p, tool, &args, &labels, 0).map(|o| (o.verdict, o.rule))
    }

    fn ask(rule: &str, args: Value) -> Option<Verdict> {
        ask_with(&format!("rules:\n  - {rule}\n"), "t", args, &[]).map(|o| o.0)
    }

    #[test]
    fn deny_wins_and_allow_changes_nothing() {
        let rules = "rules:
  - { id: yes, allow: '*' }
  - { id: ask, approve: Bash, when: { args.command: { regex: push } } }
  - { id: no, deny: Bash, when: { args.command: { regex: force } }, reason: never }
  - { id: tainted, deny: 'mcp__*', when: { session.labels: { contains: untrusted } } }
";
        let bash = |c: &str| ask_with(rules, "Bash", json!({ "command": c }), &[]);
        assert_eq!(bash("ls"), None);
        assert_eq!(bash("git push"), Some((Verdict::Approve, "ask".into())));
        assert_eq!(bash("git push --force"), Some((Verdict::Deny, "no".into())));
        assert_eq!(ask_with(rules, "mcp__gh__x", json!({}), &[]), None);
        assert_eq!(ask_with(rules, "mcp__gh__x", json!({}), &["untrusted"]).unwrap().0, Verdict::Deny);
    }

    #[test]
    fn one_good_list_element_does_not_carry_the_bad_ones() {
        let not_glob = "{ id: r, approve: t, when: { not: { args.paths: { glob: '/safe/**' } } } }";
        assert_eq!(ask(not_glob, json!({"paths": ["/safe/a", "/etc/shadow"]})), Some(Verdict::Approve));
        assert_eq!(ask(not_glob, json!({"paths": ["/safe/a", "/safe/b"]})), None);
        let not_in = "{ id: r, deny: t, when: { args.argv: { not_in: [status] } } }";
        assert_eq!(ask(not_in, json!({"argv": ["status", "--force"]})), Some(Verdict::Deny));
    }

    #[test]
    fn a_missing_argument_is_not_equal_to_anything() {
        for test in ["{ ne: read }", "{ not_in: [read] }", "{ each: { ne: read } }"] {
            let rule = format!("{{ id: r, deny: t, when: {{ args.mode: {test} }} }}");
            assert_eq!(ask(&rule, json!({})), Some(Verdict::Deny), "{test}");
            assert_eq!(ask(&rule, json!({"mode": "read"})), None, "{test}");
        }
    }

    #[test]
    fn a_rule_sees_the_path_the_tool_will_open() {
        let rules = "tools: { t: { args: { dest: path } } }
rules:
  - { id: r, deny: '*', when: { any: [{ args.file_path: { glob: '/etc/**' } }, { args.dest: { glob: '/etc/**' } }] } }
";
        for args in [json!({"file_path": "/tmp/../etc/shadow"}), json!({"dest": "//etc/./x"})] {
            assert!(ask_with(rules, "t", args.clone(), &[]).is_some(), "{args}");
        }
        // `dest` is only declared to be a path for `t`.
        assert!(ask_with(rules, "u", json!({"dest": "//etc/./x"}), &[]).is_none());
    }

    #[test]
    fn url_parts() {
        let rule = "{ id: r, approve: t, when: { not: { args.url.host: docs.rs } } }";
        assert_eq!(ask(rule, json!({"url": "https://DOCS.rs/serde"})), None);
        assert_eq!(ask(rule, json!({"url": "https://docs.rs.evil.example/"})), Some(Verdict::Approve));
        // Unreadable is not "not docs.rs" or "docs.rs": the rule applies.
        let deny = "{ id: r, deny: t, when: { args.url.host: evil.example } }";
        assert_eq!(ask(deny, json!({"url": "https://docs.rs@evil.example/"})), Some(Verdict::Deny));
        assert_eq!(ask(deny, json!({"url": "https://docs.rs/"})), None);
    }

    #[test]
    fn explain_says_why_a_rule_was_skipped() {
        let p = Policy::from_yaml("version: 1\nrules:\n  - { id: r, deny: t, when: { args.env: prod } }\n").unwrap();
        let (o, trace) = explain(&p, "t", &json!({"env": "staging"}), &BTreeSet::new(), 0);
        assert!(o.is_none());
        assert_eq!(trace[0].note, "args.env = \"staging\" fails eq");
    }
}
