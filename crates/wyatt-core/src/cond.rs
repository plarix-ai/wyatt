//! Rule conditions.
//!
//! A condition is a YAML map from a field to a test:
//!
//! ```yaml
//! when:
//!   args.path: { glob: "/srv/app/logs/**" }
//!   session.labels: { contains: secret }
//!   any:
//!     - args.mode: read
//!     - agent.labels: { contains: admin }
//! ```
//!
//! Keys in one map must all hold. `any`, `all` and `not` combine conditions.
//! A scalar is shorthand for `eq`, a list for `in`.
//!
//! On a list value, an operator that tests one value (glob, regex, prefix, in,
//! comparisons) takes the strict reading: in a deny or approve rule one
//! passing element is enough, and under `not` (or in an allow rule) every
//! element must pass. `each` always requires every element. `eq`, `ne`, `contains*`, `max_len` and `exists` look at the list as a
//! whole. A missing field passes `ne`, `not_in` and `exists: false`, since it
//! is equal to nothing, and fails every other test.

use std::borrow::Cow;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde_json::Value;

use crate::error::PolicyError;

pub trait Facts {
    fn get(&self, path: &str) -> Option<Cow<'_, Value>>;
}

#[derive(Debug, Clone)]
pub enum Cond {
    True,
    All(Vec<Cond>),
    Any(Vec<Cond>),
    Not(Box<Cond>),
    Field { path: String, ops: Vec<Op> },
}

#[derive(Debug, Clone)]
pub enum Op {
    Eq(Value),
    Ne(Value),
    In(Vec<Value>),
    NotIn(Vec<Value>),
    Glob(GlobSet, Vec<String>),
    Regex(Regex),
    Prefix(Vec<String>),
    Suffix(Vec<String>),
    Contains(Value),
    ContainsAny(Vec<Value>),
    ContainsAll(Vec<Value>),
    Lt(f64),
    Le(f64),
    Gt(f64),
    Ge(f64),
    Exists(bool),
    MaxLen(usize),
    Each(Vec<Op>),
}

impl Op {
    pub fn name(&self) -> &'static str {
        match self {
            Op::Eq(_) => "eq",
            Op::Ne(_) => "ne",
            Op::In(_) => "in",
            Op::NotIn(_) => "not_in",
            Op::Glob(..) => "glob",
            Op::Regex(_) => "regex",
            Op::Prefix(_) => "prefix",
            Op::Suffix(_) => "suffix",
            Op::Contains(_) => "contains",
            Op::ContainsAny(_) => "contains_any",
            Op::ContainsAll(_) => "contains_all",
            Op::Lt(_) => "lt",
            Op::Le(_) => "le",
            Op::Gt(_) => "gt",
            Op::Ge(_) => "ge",
            Op::Exists(_) => "exists",
            Op::MaxLen(_) => "max_len",
            Op::Each(_) => "each",
        }
    }

    /// Ops that test a single value and so apply per element on lists.
    pub fn is_scalar(&self) -> bool {
        matches!(
            self,
            Op::In(_)
                | Op::NotIn(_)
                | Op::Glob(..)
                | Op::Regex(_)
                | Op::Prefix(_)
                | Op::Suffix(_)
                | Op::Lt(_)
                | Op::Le(_)
                | Op::Gt(_)
                | Op::Ge(_)
        )
    }
}

const OPS: &[&str] = &[
    "eq",
    "ne",
    "in",
    "not_in",
    "glob",
    "regex",
    "prefix",
    "suffix",
    "contains",
    "contains_any",
    "contains_all",
    "lt",
    "le",
    "gt",
    "ge",
    "exists",
    "max_len",
    "each",
];

fn err(at: &str, msg: impl Into<String>) -> PolicyError {
    PolicyError { at: at.to_string(), msg: msg.into() }
}

const DAYS: [&str; 7] = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];

/// Time fields are numbers (hour 0..=23, weekday 0..=6 from Monday). Day
/// names become numbers here, and anything else that cannot match is an
/// error: a string compared with a number would silently never hold.
fn time_value(field: &str, v: &Value, at: &str) -> Result<Value, PolicyError> {
    let weekday = field == "time.weekday";
    let max = if weekday { 6 } else { 23 };
    match v {
        Value::Array(a) => a.iter().map(|x| time_value(field, x, at)).collect::<Result<_, _>>().map(Value::Array),
        Value::Object(m) => {
            let mut out = serde_json::Map::new();
            for (k, x) in m {
                let x = if k == "exists" { x.clone() } else { time_value(field, x, &format!("{at}.{k}"))? };
                out.insert(k.clone(), x);
            }
            Ok(Value::Object(out))
        }
        Value::String(s) if weekday => {
            let s = s.to_ascii_lowercase();
            DAYS.iter()
                .position(|d| s == *d || s == d[..3])
                .map(Value::from)
                .ok_or_else(|| err(at, format!("`{s}` is not a weekday; use mon..sun, or 0..6 with 0 for Monday")))
        }
        Value::Number(n) if n.as_u64().is_some_and(|n| n <= max) => Ok(v.clone()),
        _ => Err(err(
            at,
            format!("{field} takes whole numbers 0..={max}{}", if weekday { " or day names" } else { " (UTC)" }),
        )),
    }
}

pub fn compile(v: &Value, at: &str) -> Result<Cond, PolicyError> {
    let Value::Object(map) = v else {
        return Err(err(at, "a condition must be a map of field: test"));
    };
    let mut all = Vec::with_capacity(map.len());
    for (key, val) in map {
        let here = format!("{at}.{key}");
        let c = match key.as_str() {
            "all" | "any" => {
                let Value::Array(items) = val else {
                    return Err(err(&here, format!("`{key}` takes a list of conditions")));
                };
                if items.is_empty() {
                    return Err(err(&here, format!("`{key}` needs at least one condition")));
                }
                let items = items
                    .iter()
                    .enumerate()
                    .map(|(i, c)| compile(c, &format!("{here}[{i}]")))
                    .collect::<Result<Vec<_>, _>>()?;
                if key == "all" { Cond::All(items) } else { Cond::Any(items) }
            }
            "not" => Cond::Not(Box::new(compile(val, &here)?)),
            field => {
                check_field(field, &here)?;
                let val = match field {
                    "time.hour" | "time.weekday" => Cow::Owned(time_value(field, val, &here)?),
                    _ => Cow::Borrowed(val),
                };
                Cond::Field { path: field.to_string(), ops: compile_ops(&val, &here)? }
            }
        };
        all.push(c);
    }
    Ok(match all.len() {
        0 => Cond::True,
        1 => all.pop().unwrap(),
        _ => Cond::All(all),
    })
}

fn check_field(f: &str, at: &str) -> Result<(), PolicyError> {
    const ROOTS: &[&str] = &[
        "tool",
        "agent",
        "agent.labels",
        "session.labels",
        "session.calls",
        "session.tools",
        "history.labels",
        "time.hour",
        "time.weekday",
        "args",
    ];
    if ROOTS.contains(&f) || f.strip_prefix("args.").is_some_and(|r| !r.is_empty()) {
        return Ok(());
    }
    Err(err(
        at,
        format!(
            "unknown field `{f}`; use args.<name>, tool, agent, agent.labels, session.labels, session.calls, session.tools, time.hour or time.weekday"
        ),
    ))
}

fn compile_ops(v: &Value, at: &str) -> Result<Vec<Op>, PolicyError> {
    match v {
        Value::Object(m) => {
            if m.is_empty() {
                return Err(err(at, "empty test"));
            }
            m.iter().map(|(k, v)| compile_op(k, v, &format!("{at}.{k}"))).collect()
        }
        Value::Array(items) => Ok(vec![Op::In(items.clone())]),
        scalar => Ok(vec![Op::Eq(scalar.clone())]),
    }
}

fn strings(v: &Value, at: &str) -> Result<Vec<String>, PolicyError> {
    match v {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(items) => {
            items.iter().map(|i| i.as_str().map(str::to_string).ok_or_else(|| err(at, "expected strings"))).collect()
        }
        _ => Err(err(at, "expected a string or a list of strings")),
    }
}

fn list(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(items) => items.clone(),
        other => vec![other.clone()],
    }
}

fn number(v: &Value, at: &str) -> Result<f64, PolicyError> {
    v.as_f64().ok_or_else(|| err(at, "expected a number"))
}

pub fn glob_set(patterns: &[String], separator: bool, at: &str) -> Result<GlobSet, PolicyError> {
    let mut b = GlobSetBuilder::new();
    // `dir/**` covers `dir` itself too, or listing the directory slips past a rule on it.
    let dirs = patterns.iter().filter_map(|p| p.strip_suffix("/**")).filter(|p| separator && !p.is_empty());
    for p in patterns.iter().map(String::as_str).chain(dirs) {
        let g = GlobBuilder::new(p)
            .literal_separator(separator)
            .backslash_escape(true)
            .build()
            .map_err(|e| err(at, format!("bad glob `{p}`: {e}")))?;
        b.add(g);
    }
    b.build().map_err(|e| err(at, e.to_string()))
}

fn compile_op(name: &str, v: &Value, at: &str) -> Result<Op, PolicyError> {
    Ok(match name {
        "eq" => Op::Eq(v.clone()),
        "ne" => Op::Ne(v.clone()),
        "in" => Op::In(list(v)),
        "not_in" => Op::NotIn(list(v)),
        "glob" => {
            let pats = strings(v, at)?;
            Op::Glob(glob_set(&pats, true, at)?, pats)
        }
        "regex" => {
            let s = v.as_str().ok_or_else(|| err(at, "regex takes one string"))?;
            Op::Regex(Regex::new(s).map_err(|e| err(at, format!("bad regex: {e}")))?)
        }
        "prefix" => Op::Prefix(strings(v, at)?),
        "suffix" => Op::Suffix(strings(v, at)?),
        "contains" => Op::Contains(v.clone()),
        "contains_any" => Op::ContainsAny(list(v)),
        "contains_all" => Op::ContainsAll(list(v)),
        "lt" => Op::Lt(number(v, at)?),
        "le" => Op::Le(number(v, at)?),
        "gt" => Op::Gt(number(v, at)?),
        "ge" => Op::Ge(number(v, at)?),
        "exists" => Op::Exists(v.as_bool().ok_or_else(|| err(at, "exists takes true or false"))?),
        "max_len" => Op::MaxLen(v.as_u64().ok_or_else(|| err(at, "max_len takes a whole number"))? as usize),
        "each" => {
            let ops = compile_ops(v, at)?;
            if ops.iter().any(|o| matches!(o, Op::Each(_) | Op::Exists(_))) {
                return Err(err(at, "each cannot hold each or exists"));
            }
            Op::Each(ops)
        }
        other => {
            return Err(err(at, format!("unknown operator `{other}`; known: {}", OPS.join(", "))));
        }
    })
}

fn same(a: &Value, b: &Value) -> bool {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

fn scalar_match(op: &Op, v: &Value) -> bool {
    let s = v.as_str();
    match op {
        Op::In(set) => set.iter().any(|x| same(x, v)),
        Op::NotIn(set) => !set.iter().any(|x| same(x, v)),
        Op::Glob(g, _) => s.is_some_and(|s| g.is_match(s)),
        Op::Regex(r) => s.is_some_and(|s| r.is_match(s)),
        Op::Prefix(ps) => s.is_some_and(|s| ps.iter().any(|p| s.starts_with(p.as_str()))),
        Op::Suffix(ps) => s.is_some_and(|s| ps.iter().any(|p| s.ends_with(p.as_str()))),
        Op::Lt(n) => v.as_f64().is_some_and(|x| x < *n),
        Op::Le(n) => v.as_f64().is_some_and(|x| x <= *n),
        Op::Gt(n) => v.as_f64().is_some_and(|x| x > *n),
        Op::Ge(n) => v.as_f64().is_some_and(|x| x >= *n),
        _ => false,
    }
}

fn contains(hay: &Value, needle: &Value) -> bool {
    match hay {
        Value::Array(items) => items.iter().any(|i| same(i, needle)),
        Value::String(s) => needle.as_str().is_some_and(|n| s.contains(n)),
        _ => false,
    }
}

/// `any` says how many elements of a list a one-value test needs.
fn op_matches(op: &Op, v: &Value, any: bool) -> bool {
    match op {
        Op::Exists(want) => *want,
        Op::Eq(x) => same(v, x),
        Op::Ne(x) => !same(v, x),
        Op::Contains(n) => contains(v, n),
        Op::ContainsAny(ns) => ns.iter().any(|n| contains(v, n)),
        Op::ContainsAll(ns) => ns.iter().all(|n| contains(v, n)),
        Op::MaxLen(n) => match v {
            Value::Array(a) => a.len() <= *n,
            Value::String(s) => s.chars().count() <= *n,
            Value::Object(o) => o.len() <= *n,
            _ => false,
        },
        Op::Each(ops) => match v {
            Value::Array(items) => items.iter().all(|i| ops.iter().all(|o| op_matches(o, i, any))),
            other => ops.iter().all(|o| op_matches(o, other, any)),
        },
        scalar => match v {
            Value::Array(items) if any => items.iter().any(|i| scalar_match(scalar, i)),
            Value::Array(items) => !items.is_empty() && items.iter().all(|i| scalar_match(scalar, i)),
            other => scalar_match(scalar, other),
        },
    }
}

fn holds_when_missing(op: &Op) -> bool {
    match op {
        Op::Ne(_) | Op::NotIn(_) | Op::Exists(false) => true,
        Op::Each(ops) => ops.iter().all(holds_when_missing),
        _ => false,
    }
}

impl Cond {
    /// `any` is true for deny and approve rules, false for allow rules.
    pub fn eval(&self, f: &dyn Facts, any: bool) -> bool {
        match self {
            Cond::True => true,
            Cond::All(cs) => cs.iter().all(|c| c.eval(f, any)),
            Cond::Any(cs) => cs.iter().any(|c| c.eval(f, any)),
            Cond::Not(c) => !c.eval(f, !any),
            Cond::Field { path, ops } => match f.get(path) {
                Some(v) => ops.iter().all(|o| op_matches(o, &v, any)),
                None => ops.iter().all(holds_when_missing),
            },
        }
    }

    /// A short note on why the condition failed, for `wyatt eval`.
    pub fn why_not(&self, f: &dyn Facts, any: bool) -> Option<String> {
        match self {
            Cond::True => None,
            Cond::All(cs) => cs.iter().find_map(|c| c.why_not(f, any)),
            Cond::Any(cs) => {
                if cs.iter().any(|c| c.eval(f, any)) {
                    None
                } else {
                    Some(format!("none of {} alternatives held", cs.len()))
                }
            }
            Cond::Not(c) => c.eval(f, !any).then(|| "a `not` condition held".to_string()),
            Cond::Field { path, ops } => {
                let v = f.get(path);
                ops.iter().find_map(|o| {
                    let ok = match &v {
                        Some(v) => op_matches(o, v, any),
                        None => holds_when_missing(o),
                    };
                    (!ok).then(|| match &v {
                        Some(v) => format!("{path} = {} fails {}", short(v), o.name()),
                        None => format!("{path} is missing"),
                    })
                })
            }
        }
    }

    /// Every field path the condition reads, with the ops applied to it.
    pub fn fields(&self) -> Vec<(&str, &[Op])> {
        let mut out = Vec::new();
        self.walk(&mut out);
        out
    }

    fn walk<'a>(&'a self, out: &mut Vec<(&'a str, &'a [Op])>) {
        match self {
            Cond::True => {}
            Cond::All(cs) | Cond::Any(cs) => cs.iter().for_each(|c| c.walk(out)),
            Cond::Not(c) => c.walk(out),
            Cond::Field { path, ops } => out.push((path, ops)),
        }
    }

    pub fn is_true(&self) -> bool {
        matches!(self, Cond::True)
    }
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.chars().count() > 60 { format!("{}…", s.chars().take(60).collect::<String>()) } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    struct Map(BTreeMap<String, Value>);
    impl Facts for Map {
        fn get(&self, p: &str) -> Option<Cow<'_, Value>> {
            self.0.get(p).map(Cow::Borrowed)
        }
    }

    fn facts(v: Value) -> Map {
        Map(serde_json::from_value(v).unwrap())
    }

    fn c(v: Value) -> Cond {
        compile(&v, "when").unwrap()
    }

    #[test]
    fn shorthand_and_combinators() {
        let f = facts(json!({"args.mode": "read", "args.n": 3, "session.labels": ["secret"]}));
        assert!(c(json!({"args.mode": "read"})).eval(&f, true));
        assert!(c(json!({"args.mode": ["read", "list"]})).eval(&f, true));
        assert!(c(json!({"any": [{"args.mode": "write"}, {"args.n": {"lt": 5}}]})).eval(&f, true));
        assert!(!c(json!({"not": {"session.labels": {"contains": "secret"}}})).eval(&f, true));
        assert!(c(json!({"args.n": {"ge": 3, "le": 3.0}})).eval(&f, true));
    }

    #[test]
    fn globs_respect_separators() {
        let g = c(json!({"args.path": {"glob": "/srv/*.log"}}));
        assert!(g.eval(&facts(json!({"args.path": "/srv/a.log"})), true));
        assert!(!g.eval(&facts(json!({"args.path": "/srv/x/a.log"})), true));
        let g = c(json!({"args.path": {"glob": "/srv/**"}}));
        assert!(g.eval(&facts(json!({"args.path": "/srv/x/y/a.log"})), true));
    }

    #[test]
    fn list_semantics() {
        let f = facts(json!({"args.argv": ["status", "--force"]}));
        assert!(c(json!({"args.argv": {"regex": "^--force"}})).eval(&f, true));
        assert!(!c(json!({"args.argv": {"each": {"regex": "^[a-z]+$"}}})).eval(&f, true));
        assert!(c(json!({"args.argv": {"contains": "status", "max_len": 2}})).eval(&f, true));
    }

    #[test]
    fn missing_fields() {
        let f = facts(json!({}));
        assert!(c(json!({"args.x": {"ne": 1}})).eval(&f, true));
        assert!(c(json!({"args.x": {"exists": false}})).eval(&f, true));
        assert_eq!(c(json!({"args.x": 1})).why_not(&f, true).unwrap(), "args.x is missing");
    }

    #[test]
    fn rejects_bad_conditions() {
        for bad in [
            json!({"args.x": {"glob_": "*"}}),
            json!({"argz.x": 1}),
            json!({"args.x": {"regex": "("}}),
            json!({"any": []}),
            json!({"args.x": {"each": {"exists": true}}}),
            json!("nope"),
        ] {
            assert!(compile(&bad, "when").is_err(), "{bad}");
        }
    }

    #[test]
    fn time_fields_take_day_names_and_reject_what_cannot_match() {
        let c = |v: Value| compile(&v, "when");
        let workdays = c(json!({"time.weekday": ["mon", "Tue", "wednesday", 3, "fri"]})).unwrap();
        assert!(workdays.eval(&facts(json!({"time.weekday": 0})), true));
        assert!(!workdays.eval(&facts(json!({"time.weekday": 5})), true));
        let hours = c(json!({"time.hour": {"ge": 9, "lt": 17}})).unwrap();
        assert!(
            hours.eval(&facts(json!({"time.hour": 9})), true) && !hours.eval(&facts(json!({"time.hour": 17})), true)
        );
        let msg = |v: Value| c(v).unwrap_err().msg;
        assert!(msg(json!({"time.weekday": "funday"})).contains("not a weekday"));
        assert!(msg(json!({"time.hour": {"lt": 24}})).contains("0..=23"));
        assert!(msg(json!({"time.hour": "9"})).contains("whole numbers"));
    }

    #[test]
    fn a_subtree_glob_covers_its_own_directory() {
        let g = c(json!({"args.path": {"glob": "/srv/**"}}));
        assert!(g.eval(&facts(json!({"args.path": "/srv"})), true));
        assert!(!g.eval(&facts(json!({"args.path": "/srvx"})), true));
    }
}
