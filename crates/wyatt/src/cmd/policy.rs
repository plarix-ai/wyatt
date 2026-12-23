//! Offline policy tools: check, eval, test and bench.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use wyatt_core::check::{self, Level};
use wyatt_core::engine::{self, Overlay, Verdict};
use wyatt_core::{Policy, overlay};

use crate::clock;
use crate::term::{bold, cyan, dim, green, pad, red, verdict, yellow};

pub fn read_policy(path: &Path) -> anyhow::Result<(String, Result<Policy, wyatt_core::PolicyErrors>)> {
    let src = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let p = Policy::from_yaml(&src);
    Ok((src, p))
}

fn load(path: &Path) -> anyhow::Result<Policy> {
    match read_policy(path)?.1 {
        Ok(p) => Ok(p),
        Err(e) => bail!("{} does not load (run `wyatt check`):\n{e}", path.display()),
    }
}

pub fn lint(path: &Path, as_json: bool, strict: bool) -> anyhow::Result<bool> {
    let (_, res) = read_policy(path)?;
    let (diags, summary) = match &res {
        Ok(p) => {
            let d = check::lint(p);
            let s = format!("{} rules", p.rules.len());
            (d.into_iter().map(|d| (d.level, d.at, d.msg)).collect::<Vec<_>>(), Some(s))
        }
        Err(errs) => (errs.0.iter().map(|e| (Level::Error, e.at.clone(), e.msg.clone())).collect(), None),
    };
    let errors = diags.iter().filter(|d| d.0 == Level::Error).count();
    let warnings = diags.iter().filter(|d| d.0 == Level::Warning).count();
    let ok = errors == 0 && (!strict || warnings == 0);
    if as_json {
        let list: Vec<Value> = diags.iter().map(|(l, at, msg)| json!({ "level": l, "at": at, "msg": msg })).collect();
        println!("{}", serde_json::to_string_pretty(&json!({ "ok": ok, "diagnostics": list }))?);
        return Ok(ok);
    }
    match &summary {
        Some(s) => println!("{}  {}", bold(&path.display().to_string()), dim(s)),
        None => println!("{}  {}", bold(&path.display().to_string()), red("does not load")),
    }
    let width = diags.iter().map(|d| d.1.len()).max().unwrap_or(0).min(40);
    for (level, at, msg) in &diags {
        let tag = match level {
            Level::Error => red("error  "),
            Level::Warning => yellow("warning"),
        };
        println!("  {tag}  {}  {msg}", pad(at, width));
    }
    let line = format!("{errors} errors, {warnings} warnings");
    println!("{}", if ok { green(&line) } else { red(&line) });
    Ok(ok)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    tool: String,
    #[serde(default)]
    args: Value,
    /// Labels the session already has.
    #[serde(default)]
    labels: BTreeSet<String>,
    /// RFC 3339 UTC time for `time.*` conditions.
    #[serde(default)]
    now: Option<String>,
    /// `allow` means no rule matches.
    expect: Verdict,
    #[serde(default)]
    rule: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Suite {
    #[serde(default)]
    policy: Option<PathBuf>,
    tests: Vec<Case>,
}

fn verdict_str(found: Option<&Overlay>) -> &'static str {
    name(found.map_or(Verdict::Allow, |o| o.verdict))
}

fn name(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Approve => "approve",
        Verdict::Deny => "deny",
    }
}

fn time(now: Option<&str>) -> Result<u64, String> {
    match now {
        Some(t) => clock::parse_rfc3339(t).ok_or_else(|| format!("`{t}` is not an RFC 3339 UTC time")),
        None => Ok(clock::now_ms()),
    }
}

/// Runs one case; `Err` holds the reason it failed.
fn run_case(p: &Policy, c: &Case) -> Result<(), String> {
    let found = overlay(p, &c.tool, &c.args, &c.labels, time(c.now.as_deref())?);
    let got = found.as_ref().map_or(Verdict::Allow, |o| o.verdict);
    let rule = found.as_ref().map(|o| &o.rule);
    let mut wrong = Vec::new();
    if got != c.expect {
        wrong.push(format!("expected {}, got {}", name(c.expect), name(got)));
    }
    if c.rule.is_some() && c.rule.as_ref() != rule {
        wrong.push(format!(
            "expected rule {}, got {}",
            c.rule.as_deref().unwrap_or("none"),
            rule.map_or("none", |r| r)
        ));
    }
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join("; ")) }
}

pub fn test(policy: Option<&Path>, files: &[PathBuf], filter: Option<&str>) -> anyhow::Result<bool> {
    let (mut passed, mut failed) = (0, 0);
    for file in files {
        let src = fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        let suite: Suite = serde_yaml_ng::from_str(&src).with_context(|| format!("parsing {}", file.display()))?;
        let ppath = match (policy, &suite.policy) {
            (Some(p), _) => p.to_path_buf(),
            (None, Some(rel)) => file.parent().unwrap_or(Path::new(".")).join(rel),
            (None, None) => crate::paths::policy(),
        };
        let p = load(&ppath)?;
        println!(
            "{}  {}",
            bold(&file.display().to_string()),
            dim(&format!("against {} ({})", ppath.display(), &p.digest[..12]))
        );
        for c in suite.tests.iter().filter(|c| filter.is_none_or(|f| c.name.contains(f))) {
            match run_case(&p, c) {
                Ok(()) => {
                    passed += 1;
                    println!("  {}  {}", green("ok  "), c.name);
                }
                Err(why) => {
                    failed += 1;
                    println!("  {}  {}\n        {}", red("FAIL"), c.name, why);
                }
            }
        }
    }
    let line = format!("{passed} passed, {failed} failed");
    println!("{}", if failed == 0 { green(&line) } else { red(&line) });
    Ok(failed == 0)
}

pub struct EvalArgs<'a> {
    pub policy: &'a Path,
    pub tool: &'a str,
    pub args: Value,
    pub labels: Vec<String>,
    pub now: Option<String>,
    pub json: bool,
}

pub fn eval(e: EvalArgs) -> anyhow::Result<bool> {
    let p = load(e.policy)?;
    let now = time(e.now.as_deref()).map_err(anyhow::Error::msg)?;
    let labels = e.labels.into_iter().collect();
    let (found, trace) = engine::explain(&p, e.tool, &e.args, &labels, now);
    let ok = found.as_ref().is_none_or(|o| o.verdict != Verdict::Deny);
    if e.json {
        println!("{}", serde_json::to_string_pretty(&json!({ "overlay": found, "rules": trace }))?);
        return Ok(ok);
    }
    let reason = found.as_ref().map_or("no rule matches; the built-in guard decides alone", |o| &o.reason);
    println!("{}  {reason}", bold(&verdict(verdict_str(found.as_ref()))));
    let w = trace.iter().map(|t| t.rule.len()).max().unwrap_or(0);
    for t in &trace {
        let state = if t.matched { bold("match") } else { dim("skip ") };
        println!("  {}  {}  {state}  {}", cyan(&pad(&t.rule, w)), pad(t.effect, 7), dim(&t.note));
    }
    Ok(ok)
}

pub fn bench(policy: &Path, tool: &str, args: Value, n: usize) -> anyhow::Result<()> {
    let p = load(policy)?;
    let labels = BTreeSet::new();
    let now = clock::now_ms();
    let first = overlay(&p, tool, &args, &labels, now);
    let mut times = Vec::with_capacity(n);
    let started = Instant::now();
    for _ in 0..n {
        let t = Instant::now();
        let d = overlay(&p, tool, &args, &labels, now);
        times.push(t.elapsed().as_nanos() as u64);
        std::hint::black_box(d);
    }
    let total = started.elapsed();
    times.sort_unstable();
    let q = |f: f64| times[((n as f64 * f) as usize).min(n - 1)];
    let us = |ns: u64| format!("{:.1} µs", ns as f64 / 1000.0);
    println!(
        "{n} matches of `{tool}` ({}) in {:.0} ms",
        verdict(verdict_str(first.as_ref())),
        total.as_secs_f64() * 1000.0
    );
    println!(
        "  {:.0}k/s on one core   p50 {}   p99 {}   p99.9 {}   max {}",
        n as f64 / total.as_secs_f64() / 1000.0,
        us(q(0.5)),
        us(q(0.99)),
        us(q(0.999)),
        us(times[n - 1])
    );
    println!("{}", dim("rules only: no process start, audit write or built-in guard"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_case_can_give_labels_time_and_expect_nothing() {
        let p = Policy::from_yaml(
            "version: 1
rules:
  - { id: no-exfil, deny: WebFetch, when: { session.labels: { contains: secret } } }
  - { id: night, approve: Bash, when: { time.hour: { lt: 6 } } }
",
        )
        .unwrap();
        let case = |y: &str| run_case(&p, &serde_yaml_ng::from_str(y).unwrap());
        case("{ name: a, tool: WebFetch, labels: [secret], expect: deny, rule: no-exfil }").unwrap();
        case("{ name: b, tool: WebFetch, expect: allow }").unwrap();
        case("{ name: c, tool: Bash, now: '2026-11-23T03:00:00Z', expect: approve }").unwrap();
        let err =
            case("{ name: d, tool: Bash, now: '2026-11-23T12:00:00Z', expect: approve, rule: night }").unwrap_err();
        assert_eq!(err, "expected approve, got allow; expected rule night, got none");
    }

    #[test]
    fn the_shipped_example_passes_its_own_tests() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/claude-code");
        assert!(test(None, &[dir.join("tests.yaml")], None).unwrap());
        assert!(lint(&dir.join("policy.yaml"), false, true).unwrap());
    }
}
