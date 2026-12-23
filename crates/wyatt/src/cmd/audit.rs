//! `wyatt audit`: verify the chain, follow the log, show one call.

use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::{Value, json};

use crate::audit;
use crate::term::{bold, dim, green, pad, red, verdict};

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

pub fn verify(state: &Path, key: Option<&str>, as_json: bool) -> anyhow::Result<bool> {
    let log = state.join("audit.jsonl");
    let key_text = match key {
        Some(k) => match k.strip_prefix('@') {
            Some(f) => std::fs::read_to_string(f).with_context(|| format!("reading {f}"))?,
            None => k.to_string(),
        },
        None => std::fs::read_to_string(state.join("audit.pub"))
            .with_context(|| format!("reading {}/audit.pub (or pass --key)", state.display()))?,
    };
    let vk = audit::read_public_key(&key_text).map_err(anyhow::Error::msg)?;
    let r = audit::verify(&log, &vk).with_context(|| format!("reading {}", log.display()))?;
    let ok = r.problems.is_empty();
    if as_json {
        let head = r.head.as_ref().map(|(seq, h)| json!({ "seq": seq, "hash": h }));
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({ "ok": ok, "records": r.records, "head": head, "problems": r.problems })
            )?
        );
        return Ok(ok);
    }
    if ok {
        println!("{}  {} records, chain and signatures intact", green("ok"), r.records);
    } else {
        println!("{}  {} problems in {} records", red("TAMPERED"), r.problems.len(), r.records);
        for p in r.problems.iter().take(50) {
            println!("  {p}");
        }
        if r.problems.len() > 50 {
            println!("  {}", dim(&format!("... and {} more", r.problems.len() - 50)));
        }
    }
    if let Some((seq, hash)) = &r.head {
        println!("{}  #{seq} {hash}", dim("head"));
        println!(
            "{}",
            dim("Store the head elsewhere: the chain alone cannot show that records were cut from the end.")
        );
    }
    Ok(ok)
}

/// One record as a single line for people.
fn line(r: &Value) -> String {
    let ts = s(&r["ts"]).replace('T', " ");
    let ts = ts.get(..19).unwrap_or(&ts).to_string();
    let mut what = format!("{} {}", bold(s(&r["tool"])), verdict(s(&r["verdict"])));
    for field in ["rule", "reason", "error"] {
        if let Some(text) = r[field].as_str() {
            what.push_str(&format!("  {}", dim(text)));
        }
    }
    if let Some(m) = r["redacted"].as_object().filter(|m| !m.is_empty()) {
        let names: Vec<&str> = m.keys().map(String::as_str).collect();
        what.push_str(&format!("  {} {}", red("redacted"), names.join(", ")));
    }
    format!("{} {} {} {}", dim(&pad(&format!("#{}", r["seq"]), 6)), dim(&ts), pad(s(&r["kind"]), 8), what)
}

/// A torn line need not be UTF-8; show it rather than fail.
fn lossy_lines(f: &File) -> std::io::Result<Vec<String>> {
    BufReader::new(f).split(b'\n').map(|l| Ok(String::from_utf8_lossy(&l?).into_owned())).collect()
}

pub fn tail(state: &Path, n: usize, follow: bool, as_json: bool) -> anyhow::Result<()> {
    let log = state.join("audit.jsonl");
    let mut f = File::open(&log).with_context(|| format!("opening {}", log.display()))?;
    let lines = lossy_lines(&f)?;
    let show = |l: &str| match serde_json::from_str::<Value>(l) {
        Ok(v) if !as_json => println!("{}", line(&v)),
        _ => println!("{l}"),
    };
    for l in &lines[lines.len().saturating_sub(n)..] {
        show(l);
    }
    if !follow {
        return Ok(());
    }
    let mut pos = f.seek(SeekFrom::End(0))?;
    let mut partial = Vec::new();
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let len = f.metadata()?.len();
        if len < pos {
            bail!("{} shrank while following it", log.display());
        }
        if len == pos {
            continue;
        }
        f.seek(SeekFrom::Start(pos))?;
        let mut r = BufReader::new(&f);
        while r.read_until(b'\n', &mut partial)? > 0 {
            if partial.ends_with(b"\n") {
                show(String::from_utf8_lossy(&partial).trim_end());
                partial.clear();
            }
        }
        pos = len;
    }
}

pub fn show(state: &Path, seq: u64) -> anyhow::Result<()> {
    let log = state.join("audit.jsonl");
    let f = File::open(&log).with_context(|| format!("opening {}", log.display()))?;
    let mut found = false;
    for l in lossy_lines(&f)? {
        let v: Value = match serde_json::from_str(&l) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if v["seq"].as_u64() == Some(seq) {
            found = true;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
    }
    if !found {
        bail!("no record #{seq}");
    }
    Ok(())
}
