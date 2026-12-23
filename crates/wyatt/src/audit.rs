//! Append-only, hash-chained, signed audit log.
//!
//! Each line is one JSON record. `hash` is SHA-256 over the previous record's
//! hash and this record's canonical JSON (sorted keys, without `hash` and
//! `sig`). `sig` is an Ed25519 signature over `hash`. Editing, dropping or
//! reordering a record breaks the chain at that point, and forging a new
//! chain needs the signing key, which the agent cannot read.
//!
//! The chain cannot show that records were cut from the end. Ship the head
//! (`wyatt audit verify` prints it) to another system if that matters.
//!
//! Every hook process writes the log. Each append opens the file itself and
//! holds an exclusive `flock` on it while it reads the head from the end and
//! writes its line, so neither processes nor threads can fork the chain.
//!
//! A line torn by a crash is left in place: the next append starts a new line
//! and links to the last whole record, and `verify` reports the torn one.

#![allow(dead_code)] // the hook takes this over

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::clock;

const MAX_STRING: usize = 2048;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct Audit {
    path: PathBuf,
    key: SigningKey,
}

struct Lock<'a>(&'a File);

impl<'a> Lock<'a> {
    fn exclusive(f: &'a File) -> io::Result<Lock<'a>> {
        // SAFETY: flock on a valid fd owned by `f`, which outlives the guard.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Lock(f))
    }
}

impl Drop for Lock<'_> {
    fn drop(&mut self) {
        // SAFETY: see `exclusive`.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Writes a file beside `path` and returns its name, so that it can be put in
/// place in one step: no reader ever sees half of it.
fn staged(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = path.with_extension(format!("tmp-{}", hex::encode(id)));
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(tmp)
}

fn load_or_create_key(dir: &Path) -> io::Result<SigningKey> {
    let path = dir.join("audit.key");
    if !path.exists() {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| io::Error::other(e.to_string()))?;
        let tmp = staged(&path, &seed)?;
        // Unlike rename, a link never replaces the key another process made.
        let linked = fs::hard_link(&tmp, &path);
        fs::remove_file(&tmp)?;
        match linked {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
    }
    let seed: [u8; 32] = fs::read(&path)?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("{} is not a 32-byte key", path.display())))?;
    let key = SigningKey::from_bytes(&seed);
    let public = format!("{}\n", hex::encode(key.verifying_key().to_bytes()));
    let at = dir.join("audit.pub");
    if fs::read_to_string(&at).ok().as_deref() != Some(public.as_str()) {
        fs::rename(staged(&at, public.as_bytes())?, &at)?;
    }
    Ok(key)
}

/// Sequence number and hash of the last whole record, scanning from the end.
/// Lines that are not records are passed over, never removed.
fn head(f: &File) -> io::Result<Option<(u64, String)>> {
    let len = f.metadata()?.len();
    let mut window = 64 * 1024;
    loop {
        let start = len.saturating_sub(window);
        let mut buf = vec![0u8; (len - start) as usize];
        f.read_exact_at(&mut buf, start)?;
        // A window that starts inside the file starts inside a line.
        let skip = if start == 0 { 0 } else { buf.iter().position(|b| *b == b'\n').map_or(buf.len(), |i| i + 1) };
        let found = buf[skip..].split(|b| *b == b'\n').rev().find_map(|line| {
            let rec: Value = serde_json::from_slice(line).ok()?;
            Some((rec["seq"].as_u64()?, rec["hash"].as_str()?.to_string()))
        });
        if found.is_some() || start == 0 {
            return Ok(found);
        }
        window *= 2;
    }
}

fn ends_mid_line(f: &File) -> io::Result<bool> {
    let len = f.metadata()?.len();
    let mut last = *b"\n";
    if len > 0 {
        f.read_exact_at(&mut last, len - 1)?;
    }
    Ok(last != *b"\n")
}

fn cut(s: &mut String) {
    if s.len() > MAX_STRING {
        let end = (0..=MAX_STRING).rfind(|i| s.is_char_boundary(*i)).unwrap_or(0);
        let more = s.len() - end;
        s.truncate(end);
        s.push_str(&format!("... [{more} bytes more]"));
    }
}

/// Caps every string, so one call cannot grow the log without bound.
fn cap(v: &mut Value) {
    match v {
        Value::String(s) => cut(s),
        Value::Array(items) => items.iter_mut().for_each(cap),
        Value::Object(map) => {
            for (mut k, mut v) in std::mem::take(map) {
                cut(&mut k);
                cap(&mut v);
                map.insert(k, v);
            }
        }
        _ => {}
    }
}

pub fn chain_hash(prev: &str, rec: &Map<String, Value>) -> String {
    let mut body = rec.clone();
    body.remove("hash");
    body.remove("sig");
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(b"\n");
    h.update(serde_json::to_string(&body).expect("JSON map serialises").as_bytes());
    hex::encode(h.finalize())
}

impl Audit {
    pub fn open(dir: &Path) -> io::Result<Audit> {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let key = load_or_create_key(dir)?;
        let path = dir.join("audit.jsonl");
        let audit = Audit { path, key };
        audit.file()?;
        Ok(audit)
    }

    fn file(&self) -> io::Result<File> {
        OpenOptions::new().create(true).append(true).read(true).mode(0o600).open(&self.path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn public_key(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    /// Appends one record of `kind` and returns its sequence number.
    pub fn append(&self, kind: &str, rec: Map<String, Value>) -> io::Result<u64> {
        let mut rec = Value::Object(rec);
        cap(&mut rec);
        let Value::Object(mut rec) = rec else { unreachable!() };
        let file = self.file()?;
        let _lock = Lock::exclusive(&file)?;
        let (seq, prev) = head(&file)?.map_or((0, GENESIS.to_string()), |(seq, hash)| (seq + 1, hash));
        rec.insert("seq".into(), seq.into());
        rec.insert("ts".into(), clock::rfc3339(clock::now_ms()).into());
        rec.insert("kind".into(), kind.into());
        rec.insert("prev".into(), prev.clone().into());
        let hash = chain_hash(&prev, &rec);
        let sig = self.key.sign(hash.as_bytes());
        rec.insert("hash".into(), hash.into());
        rec.insert("sig".into(), hex::encode(sig.to_bytes()).into());
        let start = if ends_mid_line(&file)? { "\n" } else { "" };
        let line = format!("{start}{}\n", serde_json::to_string(&rec)?);
        (&file).write_all(line.as_bytes())?;
        Ok(seq)
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub records: u64,
    pub head: Option<(u64, String)>,
    pub problems: Vec<String>,
}

pub fn read_public_key(s: &str) -> Result<VerifyingKey, String> {
    let bytes: [u8; 32] =
        hex::decode(s.trim()).ok().and_then(|b| b.try_into().ok()).ok_or("public key must be 64 hex characters")?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| e.to_string())
}

/// Checks sequence numbers, links, hashes and signatures of every record.
pub fn verify(path: &Path, key: &VerifyingKey) -> io::Result<Report> {
    let mut r = Report::default();
    let mut prev = GENESIS.to_string();
    // Bytes, not `lines`: a line torn inside a character must be reported, not end the check.
    for (i, line) in BufReader::new(File::open(path)?).split(b'\n').enumerate() {
        let line = line?;
        let n = i + 1;
        let Ok(Value::Object(rec)) = serde_json::from_slice::<Value>(&line) else {
            r.problems.push(format!("line {n}: not a JSON object"));
            continue;
        };
        let seq = rec.get("seq").and_then(Value::as_u64);
        let hash = rec.get("hash").and_then(Value::as_str).unwrap_or_default().to_string();
        if seq != Some(r.records) {
            r.problems.push(format!("line {n}: seq {seq:?}, expected {} (record missing or reordered)", r.records));
        }
        if rec.get("prev").and_then(Value::as_str) != Some(prev.as_str()) {
            r.problems.push(format!("line {n}: prev does not match the hash of the record before it"));
        }
        let want = chain_hash(rec.get("prev").and_then(Value::as_str).unwrap_or_default(), &rec);
        if want != hash {
            r.problems.push(format!("line {n}: content does not match its hash (record edited)"));
        }
        let sig = rec
            .get("sig")
            .and_then(Value::as_str)
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
            .map(|b| Signature::from_bytes(&b));
        match sig {
            Some(sig) if key.verify_strict(hash.as_bytes(), &sig).is_ok() => {}
            _ => r.problems.push(format!("line {n}: bad signature")),
        }
        r.records = seq.unwrap_or(r.records) + 1;
        r.head = Some((r.records - 1, hash.clone()));
        prev = hash;
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wyatt-audit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn rec(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let dir = tmp("chain");
        let a = Audit::open(&dir).unwrap();
        let b = Audit::open(&dir).unwrap(); // a second process on the same log
        for i in 0..5 {
            let w = if i % 2 == 0 { &a } else { &b };
            assert_eq!(w.append("call", rec(serde_json::json!({"tool": "read", "i": i}))).unwrap(), i);
        }
        let key = read_public_key(&fs::read_to_string(dir.join("audit.pub")).unwrap()).unwrap();
        let ok = verify(a.path(), &key).unwrap();
        assert!(ok.problems.is_empty(), "{:?}", ok.problems);
        assert_eq!(ok.records, 5);

        let text = fs::read_to_string(a.path()).unwrap();
        let edited = text.replacen("\"i\":2", "\"i\":9", 1);
        fs::write(a.path(), &edited).unwrap();
        let bad = verify(a.path(), &key).unwrap();
        assert!(bad.problems.iter().any(|p| p.starts_with("line 3: content")), "{:?}", bad.problems);

        let dropped: String =
            text.lines().enumerate().filter(|(i, _)| *i != 1).map(|(_, l)| format!("{l}\n")).collect();
        fs::write(a.path(), dropped).unwrap();
        let bad = verify(a.path(), &key).unwrap();
        assert!(bad.problems.iter().any(|p| p.contains("record missing")), "{:?}", bad.problems);

        fs::write(a.path(), &text).unwrap();
        let other = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        assert_eq!(verify(a.path(), &other).unwrap().problems.len(), 5);
        fs::remove_dir_all(dir).unwrap();
    }

    fn check(dir: &Path) -> Report {
        let key = read_public_key(&fs::read_to_string(dir.join("audit.pub")).unwrap()).unwrap();
        verify(&dir.join("audit.jsonl"), &key).unwrap()
    }

    #[test]
    fn many_processes_do_not_fork_the_chain() {
        const CHILD: &str = "WYATT_AUDIT_CHILD";
        const EACH: u64 = 25;
        if let Some(dir) = std::env::var_os(CHILD) {
            let a = Audit::open(Path::new(&dir)).unwrap();
            for i in 0..EACH {
                a.append("call", rec(serde_json::json!({ "i": i }))).unwrap();
            }
            return;
        }
        // A fresh directory: the children also race to create the key.
        let dir = tmp("processes");
        let children: Vec<_> = (0..24)
            .map(|_| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "audit::tests::many_processes_do_not_fork_the_chain"])
                    .env(CHILD, &dir)
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for mut c in children {
            assert!(c.wait().unwrap().success());
        }
        let r = check(&dir);
        assert!(r.problems.is_empty(), "{:?}", &r.problems[..r.problems.len().min(5)]);
        assert_eq!(r.records, 24 * EACH);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn threads_sharing_one_log_do_not_fork_the_chain() {
        let dir = tmp("threads");
        let a = Audit::open(&dir).unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    (0..50).for_each(|i| {
                        a.append("call", rec(serde_json::json!({ "i": i }))).unwrap();
                    })
                });
            }
        });
        let r = check(&dir);
        assert!(r.problems.is_empty(), "{:?}", &r.problems[..r.problems.len().min(5)]);
        assert_eq!(r.records, 400);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_torn_last_line_neither_blocks_nor_hides() {
        // Cut inside a record, and inside a multi-byte character.
        for torn in [&b"{\"seq\":2,\"to"[..], &b"{\"tool\":\"\xe2\x82"[..]] {
            let dir = tmp("torn");
            let a = Audit::open(&dir).unwrap();
            a.append("call", Map::new()).unwrap();
            a.append("call", Map::new()).unwrap();
            OpenOptions::new().append(true).open(a.path()).unwrap().write_all(torn).unwrap();
            assert_eq!(a.append("call", Map::new()).unwrap(), 2);
            assert_eq!(a.append("call", Map::new()).unwrap(), 3);
            let r = check(&dir);
            assert_eq!(r.problems, ["line 3: not a JSON object"]);
            assert_eq!(r.records, 4);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_record_without_its_newline_is_still_the_head() {
        let dir = tmp("newline");
        let a = Audit::open(&dir).unwrap();
        a.append("call", Map::new()).unwrap();
        let text = fs::read_to_string(a.path()).unwrap();
        fs::write(a.path(), text.trim_end()).unwrap();
        assert_eq!(a.append("call", Map::new()).unwrap(), 1);
        assert!(check(&dir).problems.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn long_strings_are_capped() {
        let dir = tmp("cap");
        let a = Audit::open(&dir).unwrap();
        let long = "é".repeat(100_000);
        a.append("call", rec(serde_json::json!({ "args": { "command": [long], "n": 1 } }))).unwrap();
        a.append("call", rec(serde_json::json!({ "args": { long: 1 } }))).unwrap();
        assert!(fs::metadata(a.path()).unwrap().len() < 3 * 2 * MAX_STRING as u64);
        assert!(fs::read_to_string(a.path()).unwrap().contains("[197952 bytes"), "the cut is not said");
        assert!(check(&dir).problems.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}
