//! The proxy next to one sandboxed command. It runs outside the sandbox and
//! holds the real keys; the command holds stand-ins. A request to a site that a
//! key belongs to gets the real key on the way out, and an answer that repeats
//! the key gets the stand-in back. Every other connection passes unread.
//!
//! It speaks HTTP/1.1, which every server and client falls back to.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use std::{fs, thread};

use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wyatt_core::sites;
use wyatt_core::swap::{self, Swap};

use crate::aws;
use crate::ca::{self, Signer};
use crate::disguise::{Login, Secret, Wanted};
use crate::files;
use crate::logins::{self, Around, Lenient};

const HEAD_LIMIT: usize = 256 << 10;
/// A form or a JSON body larger than this is sent as it is.
const BODY_LIMIT: u64 = 1 << 20;
/// A signed request without the hash of its body, such as one to DynamoDB,
/// which takes 16 MB at most.
const SIGNED_LIMIT: u64 = 17 << 20;
const CONNECT: Duration = Duration::from_secs(15);
const NOTES: usize = 200;
/// What the proxy says inside another sandbox that has no network.
const NO_NETWORK: &str = "no network";

#[derive(Debug, Serialize, Deserialize)]
pub struct Job {
    /// Where the authority is.
    pub ca: PathBuf,
    /// Where to note which key a program wanted to send to which site.
    pub notes: PathBuf,
    pub project: PathBuf,
    pub secrets: Vec<Secret>,
    pub logins: Vec<Login>,
    /// The proxy the user has set, if any.
    pub next: Option<String>,
}

/// The proxy runs until this is dropped.
pub struct Running {
    pub address: String,
    /// The addresses at which it waits in the place of other servers.
    pub servers: Vec<(String, Ipv4Addr)>,
    pub life: ChildStdin,
}

/// Starts the proxy as a process of its own, before this one is confined.
pub fn start(job: &Job) -> io::Result<Running> {
    let mut c = Command::new(std::env::current_exe()?);
    c.args(["hook", "proxy"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).process_group(0);
    let mut child = c.spawn()?;
    let mut life = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let mut line = serde_json::to_vec(job)?;
    line.push(b'\n');
    life.write_all(&line)?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?).read_line(&mut line)?;
    // Without the network there is nothing to swap for.
    if line.trim() == NO_NETWORK {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (address, servers) = serde_json::from_str(&line).map_err(|_| other("the key proxy did not start"))?;
    Ok(Running { address, servers, life })
}

/// What the system trusts, as a finished setup and as a check of its own.
#[derive(Clone)]
struct Trusted {
    config: Arc<ClientConfig>,
    check: Arc<WebPkiServerVerifier>,
}

type Site = (Arc<ServerConfig>, Vec<u8>);

struct Proxy {
    job: Job,
    /// What a client must send as its login.
    login: Vec<u8>,
    signer: Signer,
    sites: Mutex<HashMap<String, Site>>,
    trusted: OnceLock<Result<Trusted, String>>,
}

pub fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn random() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(other)?;
    Ok(hex::encode(bytes))
}

/// Ring needs only a C compiler, also for a static build. What it lacks is a
/// key exchange that holds against quantum computers.
#[allow(deprecated)]
fn cipher() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// `wyatt hook proxy`: reads the job from the first line of standard input and
/// ends when that is closed.
pub fn run() -> anyhow::Result<()> {
    let mut input = BufReader::new(io::stdin());
    let mut line = String::new();
    input.read_line(&mut line)?;
    let job: Job = serde_json::from_str(&line)?;
    let token = random()?;
    let signer = Signer::open(&job.ca)?;
    let listener = match TcpListener::bind(("127.0.0.1", 0)) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            println!("{NO_NETWORK}");
            return Ok(());
        }
        l => l?,
    };
    let servers = logins::listen(&job.logins)?;
    let names: Vec<(&str, Ipv4Addr)> = servers.iter().map(|s| (s.host.as_str(), s.ip)).collect();
    println!("{}", serde_json::to_string(&(format!("wyatt:{token}@{}", listener.local_addr()?), names))?);
    // SAFETY: standard output is ours; whoever started us waits for its end.
    unsafe { libc::close(1) };
    thread::spawn(move || {
        let _ = io::copy(&mut input, &mut io::sink());
        std::process::exit(0);
    });
    let login = format!("wyatt:{token}").into_bytes();
    let proxy = Arc::new(Proxy { job, login, signer, sites: Mutex::default(), trusted: OnceLock::new() });
    for (listener, on_port) in servers.into_iter().flat_map(|s| s.ports) {
        let proxy = proxy.clone();
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let (proxy, on_port) = (proxy.clone(), on_port.clone());
                let _ = client.set_nodelay(true);
                // Nobody reads our errors: the client sees a closed connection.
                let serve = move || drop(logins::serve(&*proxy, reader(client), &on_port));
                let _ = thread::Builder::new().stack_size(512 << 10).spawn(serve);
            }
        });
    }
    for client in listener.incoming().flatten() {
        let proxy = proxy.clone();
        let _ = thread::Builder::new().stack_size(512 << 10).spawn(move || proxy.client(client));
    }
    Ok(())
}

/// A request or an answer up to its body.
struct Head {
    first: Vec<u8>,
    fields: Vec<(String, Vec<u8>)>,
}

impl Head {
    /// `None` at the end of the connection.
    fn read(from: &mut impl BufRead) -> io::Result<Option<Head>> {
        let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_string());
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let mut size = 0;
        loop {
            let mut line = Vec::new();
            let limit = (HEAD_LIMIT - size) as u64;
            if from.by_ref().take(limit).read_until(b'\n', &mut line)? == 0 {
                return if lines.is_empty() && size < HEAD_LIMIT {
                    Ok(None)
                } else {
                    Err(bad("a cut or endless head"))
                };
            }
            size += line.len();
            if !line.ends_with(b"\n") {
                return Err(bad("a cut or endless head"));
            }
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.iter().any(|b| matches!(b, b'\r' | b'\0')) {
                return Err(bad("a control character in a head"));
            }
            match (line.is_empty(), lines.is_empty()) {
                (true, true) => {} // An empty line before a request is allowed.
                (true, false) => break,
                _ => lines.push(line),
            }
        }
        let mut lines = lines.into_iter();
        let first = lines.next().unwrap_or_default();
        let mut fields = Vec::new();
        for line in lines {
            let colon = line.iter().position(|b| *b == b':').ok_or_else(|| bad("a header without a colon"))?;
            let name = &line[..colon];
            if name.is_empty() || !name.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b)) {
                return Err(bad("a header with a bad name"));
            }
            fields.push((String::from_utf8_lossy(name).into_owned(), line[colon + 1..].trim_ascii().to_vec()));
        }
        Ok(Some(Head { first, fields }))
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        self.fields.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_slice())
    }

    fn says(&self, name: &str, word: &str) -> bool {
        self.all(name)
            .any(|v| String::from_utf8_lossy(v).to_ascii_lowercase().split([',', ';']).any(|w| w.trim() == word))
    }

    fn remove(&mut self, names: &[&str]) {
        self.fields.retain(|(n, _)| !names.iter().any(|x| n.eq_ignore_ascii_case(x)));
    }

    fn add(&mut self, name: &str, value: &str) {
        self.fields.push((name.into(), value.as_bytes().to_vec()));
    }

    fn write(&self, to: &mut impl Write) -> io::Result<()> {
        let mut out = self.first.clone();
        for (name, value) in &self.fields {
            out.extend([b"\r\n", name.as_bytes(), b": ", value].concat());
        }
        out.extend(b"\r\n\r\n");
        to.write_all(&out)?;
        to.flush()
    }

    /// Method, target and version of a request.
    fn request(&self) -> Option<(String, String, String)> {
        let text = std::str::from_utf8(&self.first).ok()?;
        let mut parts = text.split(' ');
        let out = (parts.next()?.into(), parts.next()?.into(), parts.next()?.into());
        parts.next().is_none().then_some(out)
    }

    fn status(&self) -> u16 {
        let word = self.first.split(|b| *b == b' ').nth(1).unwrap_or_default();
        std::str::from_utf8(word).ok().and_then(|w| w.parse().ok()).unwrap_or(0)
    }

    /// How long the body is. Two answers to that are how requests get smuggled.
    fn body(&self, answer: bool) -> io::Result<Body> {
        let lengths: Vec<&[u8]> = self.all("content-length").collect();
        if self.all("transfer-encoding").next().is_some() {
            if !self.says("transfer-encoding", "chunked") || !lengths.is_empty() {
                return Err(other("a body of unclear length"));
            }
            return Ok(Body::Chunked);
        }
        let Some(first) = lengths.first() else { return Ok(if answer { Body::ToTheEnd } else { Body::None }) };
        let length = std::str::from_utf8(first).ok().filter(|t| t.bytes().all(|b| b.is_ascii_digit()));
        match length.and_then(|t| t.parse().ok()) {
            Some(n) if lengths.iter().all(|l| l == first) => Ok(Body::Length(n)),
            _ => Err(other("a body of unclear length")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Body {
    None,
    Length(u64),
    Chunked,
    ToTheEnd,
}

fn chunk_size(from: &mut impl BufRead) -> io::Result<u64> {
    let mut line = Vec::new();
    from.by_ref().take(4096).read_until(b'\n', &mut line)?;
    let text = String::from_utf8_lossy(&line);
    let size = text.trim_end().split(';').next().unwrap_or("").trim();
    if !line.ends_with(b"\n") || size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(other("a bad chunk"));
    }
    u64::from_str_radix(size, 16).map_err(other)
}

/// Calls `each` with the pieces of a body as they arrive. Returns the lines
/// after the last chunk.
fn read_body(
    from: &mut impl BufRead,
    body: Body,
    mut each: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let mut piece = |from: &mut dyn BufRead, most: u64| -> io::Result<u64> {
        let data = from.fill_buf()?;
        let n = data.len().min(usize::try_from(most).unwrap_or(usize::MAX));
        each(&data[..n])?;
        from.consume(n);
        Ok(n as u64)
    };
    let mut exactly = |from: &mut dyn BufRead, mut left: u64| -> io::Result<()> {
        while left > 0 {
            let n = piece(from, left)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            left -= n;
        }
        Ok(())
    };
    match body {
        Body::None => {}
        Body::Length(n) => exactly(from, n)?,
        Body::ToTheEnd => while piece(from, u64::MAX)? > 0 {},
        Body::Chunked => {
            loop {
                let size = chunk_size(from)?;
                if size == 0 {
                    break;
                }
                exactly(from, size)?;
                let mut end = Vec::new();
                from.by_ref().take(2).read_until(b'\n', &mut end)?;
                if end != b"\r\n" && end != b"\n" {
                    return Err(other("a bad chunk"));
                }
            }
            let mut after = Vec::new();
            while !after.ends_with(b"\r\n\r\n") && after != b"\r\n" {
                let n = from.by_ref().take(HEAD_LIMIT as u64 - after.len() as u64).read_until(b'\n', &mut after)?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            return Ok(after);
        }
    }
    Ok(Vec::new())
}

fn read_whole(from: &mut impl BufRead, body: Body, limit: u64) -> io::Result<Vec<u8>> {
    let mut whole = Vec::new();
    read_body(from, body, |piece| {
        whole.extend_from_slice(piece);
        if whole.len() as u64 > limit { Err(other("a body too large to look into")) } else { Ok(()) }
    })?;
    Ok(whole)
}

/// Sends a body on, with each piece changed by `stream`.
fn pass_body(
    from: &mut impl BufRead,
    to: &mut impl Write,
    body: Body,
    mut stream: Option<swap::Stream>,
) -> io::Result<()> {
    let chunked = body == Body::Chunked;
    let put = |to: &mut dyn Write, data: &[u8]| -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if chunked {
            write!(to, "{:x}\r\n", data.len())?;
        }
        to.write_all(data)?;
        if chunked {
            to.write_all(b"\r\n")?;
        }
        to.flush()
    };
    let after = read_body(from, body, |piece| match &mut stream {
        Some(s) => put(to, &s.push(piece)),
        None => put(to, piece),
    })?;
    if let Some(s) = stream {
        put(to, &s.finish())?;
    }
    if chunked {
        to.write_all(b"0\r\n")?;
        to.write_all(&after)?;
    }
    to.flush()
}

pub trait Wire: Read + Write {
    fn fd(&self) -> RawFd;
    fn never_wait(&self) -> io::Result<()>;
    /// Says goodbye, so that the other side knows nothing was cut off.
    fn close(&mut self);
}

impl Wire for TcpStream {
    fn fd(&self) -> RawFd {
        self.as_raw_fd()
    }
    fn never_wait(&self) -> io::Result<()> {
        self.set_nonblocking(true)
    }
    fn close(&mut self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

macro_rules! wire_of_tls {
    ($connection:ty) => {
        impl Wire for StreamOwned<$connection, Early> {
            fn fd(&self) -> RawFd {
                self.sock.fd()
            }
            fn never_wait(&self) -> io::Result<()> {
                self.sock.never_wait()
            }
            fn close(&mut self) {
                self.conn.send_close_notify();
                let _ = self.flush();
                self.sock.close();
            }
        }
    };
}
wire_of_tls!(ClientConnection);
wire_of_tls!(ServerConnection);

/// A connection whose first bytes were already read.
pub struct Early {
    first: io::Cursor<Vec<u8>>,
    rest: Box<dyn Wire>,
}

impl From<Reader> for Early {
    fn from(from: Reader) -> Early {
        Early { first: io::Cursor::new(from.buffer().to_vec()), rest: from.into_inner() }
    }
}

impl Read for Early {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        match self.first.read(to)? {
            0 => self.rest.read(to),
            n => Ok(n),
        }
    }
}

impl Write for Early {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.rest.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.rest.flush()
    }
}

impl Wire for Early {
    fn fd(&self) -> RawFd {
        self.rest.fd()
    }
    fn never_wait(&self) -> io::Result<()> {
        self.rest.never_wait()
    }
    fn close(&mut self) {
        self.rest.close();
    }
}

pub type Reader = BufReader<Box<dyn Wire>>;

fn reader(wire: impl Wire + 'static) -> Reader {
    BufReader::with_capacity(32 << 10, Box::new(wire))
}

/// Passes everything between two connections until both have ended. `swap`
/// changes what the first one says.
///
/// Nothing here waits for one side alone: each may be stuck until the other is
/// read.
pub fn join(a: &mut Reader, b: &mut Reader, mut swap: Option<swap::Stream>) -> io::Result<()> {
    const FULL: usize = 256 << 10;
    let ends = [a, b];
    // What has to go to each end, and whether an end has said its last.
    let mut to: [Vec<u8>; 2] = Default::default();
    let (mut ended, mut closed, mut unsent) = ([false; 2], [false; 2], [false; 2]);
    let mut change = |from: usize, data: &[u8], to: &mut Vec<u8>| match swap.as_mut().filter(|_| from == 0) {
        Some(s) => to.extend(s.push(data)),
        None => to.extend_from_slice(data),
    };
    for from in 0..2 {
        ends[from].get_ref().never_wait()?;
        // What arrived with the last head comes first.
        let early = ends[from].buffer().to_vec();
        ends[from].consume(early.len());
        change(from, &early, &mut to[1 - from]);
    }
    let later = |e: &io::Error| matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted);
    let mut data = vec![0; 32 << 10];
    let mut more = [true; 2];
    loop {
        for i in 0..2 {
            let end = ends[i].get_mut();
            let mut done = 0;
            while done < to[i].len() {
                match end.write(&to[i][done..]) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => done += n,
                    Err(e) if later(&e) => break,
                    Err(e) => return Err(e),
                }
            }
            to[i].drain(..done);
            if done > 0 || unsent[i] {
                unsent[i] = match end.flush() {
                    Ok(()) => false,
                    Err(e) if later(&e) => true,
                    Err(e) => return Err(e),
                };
            }
            if ended[1 - i] && !closed[i] && to[i].is_empty() && !unsent[i] {
                end.close();
                closed[i] = true;
            }
        }
        if ended == [true; 2] {
            return Ok(());
        }
        let room = [0, 1].map(|i| !ended[i] && to[1 - i].len() < FULL);
        let mut fds = [0, 1].map(|i| {
            let input = if room[i] { libc::POLLIN } else { 0 };
            let output = if to[i].is_empty() && !unsent[i] { 0 } else { libc::POLLOUT };
            // A negative descriptor is left out: a closed one would report that for ever.
            let fd = if input | output == 0 { -1 } else { ends[i].get_ref().fd() };
            libc::pollfd { fd, events: input | output, revents: 0 }
        });
        let time = if (0..2).any(|i| more[i] && room[i]) { 0 } else { -1 };
        // SAFETY: two valid entries.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, time) } < 0 {
            continue;
        }
        for from in 0..2 {
            if !room[from] || (fds[from].revents & !libc::POLLOUT == 0 && !more[from]) {
                continue;
            }
            more[from] = false;
            match ends[from].get_mut().read(&mut data) {
                Ok(0) => ended[from] = true,
                Ok(n) => {
                    change(from, &data[..n], &mut to[1 - from]);
                    // TLS may hold the rest already, where poll cannot see it.
                    more[from] = true;
                }
                Err(e) if later(&e) => {}
                // Many servers hang up without a goodbye.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => ended[from] = true,
                Err(e) => return Err(e),
            }
        }
    }
}

fn answer(to: &mut impl Write, status: &str, more: &str, text: &str) -> io::Result<()> {
    let length = text.len();
    let kind = "Content-Type: text/plain; charset=utf-8";
    write!(to, "HTTP/1.1 {status}\r\n{more}{kind}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{text}")?;
    to.flush()
}

/// `host:port`, with brackets around an IPv6 address.
fn split_host(place: &str, port: u16) -> Option<(String, u16)> {
    let (host, given) = match place.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?,
        None => place.split_at(place.find(':').unwrap_or(place.len())),
    };
    let port = if given.is_empty() { port } else { given.strip_prefix(':')?.parse().ok()? };
    let ok = |c: char| c.is_ascii_alphanumeric() || ".-_:".contains(c);
    (!host.is_empty() && host.chars().all(ok)).then(|| (host.trim_end_matches('.').to_ascii_lowercase(), port))
}

/// Where a request goes and what is swapped on the way.
struct Route<'a> {
    host: &'a str,
    port: u16,
    tls: bool,
    out: Swap,
    in_body: Swap,
    back: Swap,
    /// Each stand-in and the real text that went out in its place.
    sent: Vec<(String, String)>,
}

impl Proxy {
    fn client(&self, client: TcpStream) {
        let _ = client.set_nodelay(true);
        let mut client = reader(client);
        let Ok(Some(head)) = Head::read(&mut client) else { return };
        let login = head.all("proxy-authorization").next().and_then(|v| v.split_at_checked(6));
        let login = login.and_then(|(_, code)| swap::decode(code.trim_ascii()));
        // Anyone on this computer can connect; only the command knows the token.
        if login.is_none_or(|l| Sha256::digest(l) != Sha256::digest(&self.login)) {
            let more = "Proxy-Authenticate: Basic realm=\"wyatt\"\r\n";
            let _ = answer(client.get_mut(), "407 Proxy Authentication Required", more, "wyatt: no login\n");
            return;
        }
        let done = match head.request() {
            Some((method, place, _)) if method == "CONNECT" => self.connect(client, &place),
            Some(_) => self.serve(&mut client, None, Some(head)),
            None => Ok(()),
        };
        // Nobody reads our errors: the client sees a closed connection.
        drop(done);
    }

    /// Whether this host's requests have to be read: a key belongs there, or
    /// one might be sent there that nobody has placed yet.
    fn reads(&self, host: &str) -> bool {
        self.belongs(host).next().is_some()
            || (self.job.secrets.iter().any(|s| s.hosts.is_empty()) && !self.left_alone(host))
    }

    fn belongs<'a>(&'a self, host: &'a str) -> impl Iterator<Item = &'a Secret> {
        self.job.secrets.iter().filter(move |s| s.hosts.iter().any(|h| sites::matches(h, host)))
    }

    /// Hosts where no key without a site is looked for: package registries and
    /// code hosts, and those whose client did not accept our certificate.
    fn left_alone(&self, host: &str) -> bool {
        const KNOWN: &[&str] = &[
            // Its API is opened: a token can belong there.
            "github.com",
            "codeload.github.com",
            "*.githubusercontent.com",
            "*.npmjs.org",
            "*.yarnpkg.com",
            "pypi.org",
            "*.pythonhosted.org",
            "*.crates.io",
            "*.golang.org",
            "*.rubygems.org",
            "rubygems.org",
            "*.packagist.org",
            "*.nodejs.org",
            "nodejs.org",
            "*.debian.org",
            "*.ubuntu.com",
            "*.docker.io",
            "*.docker.com",
        ];
        KNOWN.iter().any(|p| sites::matches(p, host)) || self.refused(host).exists()
    }

    fn refused(&self, host: &str) -> PathBuf {
        self.job.notes.join(format!("refused-{}", hex::encode(&Sha256::digest(host)[..16])))
    }

    fn connect(&self, mut client: Reader, place: &str) -> io::Result<()> {
        const OPEN: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
        let Some((host, port)) = split_host(place, 443) else {
            return answer(client.get_mut(), "400 Bad Request", "", "wyatt: not a host\n");
        };
        if !self.reads(&host) {
            return match self.dial(&host, port, true) {
                Ok(server) => {
                    client.get_mut().write_all(OPEN)?;
                    join(&mut client, &mut reader(server), None)
                }
                Err(e) => answer(client.get_mut(), "502 Bad Gateway", "", &format!("wyatt: {host}: {e}\n")),
            };
        }
        client.get_mut().write_all(OPEN)?;
        let (mut client, _) = match self.accept_tls(client, &host) {
            Ok(c) => c,
            Err(e) => {
                if self.belongs(&host).next().is_none() {
                    fs::create_dir_all(&self.job.notes)?;
                    fs::write(self.refused(&host), &host)?;
                }
                return Err(e);
            }
        };
        let done = self.serve(&mut client, Some((host, port)), None);
        client.get_mut().close();
        done
    }

    /// The setup for a client that wants this host, and the hash of the
    /// certificate it gets.
    fn site(&self, host: &str) -> io::Result<Site> {
        let mut sites = self.sites.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = sites.get(host) {
            return Ok(c.clone());
        }
        let (cert, key) = self.signer.certificate(host)?;
        let hash = Sha256::digest(&cert).to_vec();
        let mut c = ServerConfig::builder_with_provider(cipher())
            .with_safe_default_protocol_versions()
            .map_err(other)?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(other)?;
        c.alpn_protocols = vec![b"http/1.1".to_vec(), b"postgresql".to_vec()];
        let c = (Arc::new(c), hash);
        sites.insert(host.to_string(), c.clone());
        Ok(c)
    }

    /// Checks servers the way the system does.
    fn trusted(&self) -> io::Result<Trusted> {
        let make = || {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            let check = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), cipher());
            let check = check.build().map_err(|e| e.to_string())?;
            let c = ClientConfig::builder_with_provider(cipher()).with_safe_default_protocol_versions();
            let c = c.map_err(|e| e.to_string())?.with_webpki_verifier(check.clone()).with_no_client_auth();
            Ok(Trusted { config: Arc::new(c), check })
        };
        self.trusted.get_or_init(make).clone().map_err(other)
    }

    fn dial(&self, host: &str, port: u16, tls: bool) -> io::Result<TcpStream> {
        let direct = |host: &str, port: u16| {
            let mut last = other("no address");
            for address in (host, port).to_socket_addrs()? {
                match TcpStream::connect_timeout(&address, CONNECT) {
                    Ok(s) => {
                        s.set_nodelay(true)?;
                        return Ok(s);
                    }
                    Err(e) => last = e,
                }
            }
            Err(last)
        };
        let Some(next) = self.job.next.as_ref().filter(|_| tls) else { return direct(host, port) };
        let place = next.split_once("://").map_or(next.as_str(), |(_, rest)| rest).split('/').next().unwrap_or("");
        let (login, place) = place.rsplit_once('@').map_or((None, place), |(l, p)| (Some(l), p));
        let (at, at_port) = split_host(place, 80).ok_or_else(|| other("HTTPS_PROXY is not an address"))?;
        let mut s = direct(&at, at_port)?;
        let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        let login = login.map(|l| format!("Proxy-Authorization: Basic {}\r\n", swap::encode(l.as_bytes())));
        write!(s, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{}\r\n", login.unwrap_or_default())?;
        let mut byte = [0];
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") && head.len() < HEAD_LIMIT {
            s.read_exact(&mut byte)?;
            head.push(byte[0]);
        }
        let ok = head.split(|b| *b == b' ').nth(1) == Some(b"200");
        if ok { Ok(s) } else { Err(other("the next proxy refused")) }
    }

    fn open(&self, route: &Route) -> io::Result<Reader> {
        let tcp = self.dial(route.host, route.port, route.tls)?;
        if !route.tls {
            return Ok(reader(tcp));
        }
        Ok(self.start_tls(reader(tcp), route.host, true)?.0)
    }

    fn route<'a>(&self, host: &'a str, port: u16, tls: bool) -> Route<'a> {
        // Never over a line that others can read.
        let (signs, own): (Vec<&Secret>, Vec<&Secret>) =
            self.belongs(host).filter(|s| tls && s.open).partition(|s| s.signs);
        let out = |s: &&&Secret| (s.stand_in.clone(), s.real.clone());
        let pairs: Vec<(String, String)> = own.iter().map(|s| out(&s)).collect();
        let bodies: Vec<(String, String)> = own.iter().filter(|s| s.body).map(|s| out(&s)).collect();
        fn view(p: &[(String, String)]) -> impl Iterator<Item = (&str, &str)> {
            p.iter().map(|(a, b)| (a.as_str(), b.as_str()))
        }
        Route {
            host,
            port,
            tls,
            out: Swap::new(view(&pairs), false),
            in_body: Swap::new(view(&bodies), false),
            back: Swap::new([], true),
            // AWS names the key id in its errors.
            sent: pairs.into_iter().chain(signs.iter().map(|s| out(&s))).filter(|(_, real)| real.len() >= 8).collect(),
        }
    }

    /// Answers the requests of one connection. `place` is the host of a tunnel;
    /// without one every request names its own.
    fn serve(&self, client: &mut Reader, place: Option<(String, u16)>, first: Option<Head>) -> io::Result<()> {
        let mut first = first;
        loop {
            let Some(mut head) = first.take().map_or_else(|| Head::read(client), |h| Ok(Some(h)))? else {
                return Ok(());
            };
            let Some((method, target, version)) = head.request() else {
                return answer(client.get_mut(), "400 Bad Request", "", "wyatt: not a request\n");
            };
            let (host, port, tls, path) = match &place {
                Some((host, port)) if target.starts_with('/') || target == "*" => (host.clone(), *port, true, target),
                Some(_) => return answer(client.get_mut(), "400 Bad Request", "", "wyatt: not a path\n"),
                None => {
                    let (scheme, rest) = target.split_once("://").unwrap_or(("", ""));
                    let tls = scheme.eq_ignore_ascii_case("https");
                    let at = rest.find(['/', '?']).unwrap_or(rest.len());
                    let found = split_host(&rest[..at], if tls { 443 } else { 80 });
                    let Some((host, port)) = found.filter(|_| tls || scheme.eq_ignore_ascii_case("http")) else {
                        return answer(client.get_mut(), "400 Bad Request", "", "wyatt: not an address\n");
                    };
                    let slash = if rest[at..].starts_with('/') { "" } else { "/" };
                    (host, port, tls, format!("{slash}{}", &rest[at..]))
                }
            };
            let mut route = self.route(&host, port, tls);
            let holds = |s: &&Secret| {
                let one = Swap::new([(s.stand_in.as_str(), "")], false);
                one.is_in(path.as_bytes()) || head.fields.iter().any(|(_, v)| one.is_in_header(v))
            };
            if let Some(lost) = self.job.secrets.iter().filter(|s| !s.open).find(holds) {
                self.note(&lost.name, &host)?;
                let why = if lost.hosts.is_empty() {
                    "nobody has said yet where it belongs"
                } else {
                    "it is for production, and those keys stay closed"
                };
                let text = format!(
                    "wyatt: {name} was not sent to {host}: {why}. To allow it, the user runs this in their own \
                     terminal, not you: wyatt keys allow {name} {host}\n",
                    name = lost.name
                );
                return answer(client.get_mut(), "403 Forbidden", "X-Wyatt: key-without-site\r\n", &text);
            }

            let body = head.body(false)?;
            let upgrade = head.says("connection", "upgrade");
            let last = version != "HTTP/1.1" || head.says("connection", "close");
            if head.says("expect", "100-continue") {
                client.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                client.get_mut().flush()?;
            }
            let before = head.fields.clone();
            route.sent.extend(before.iter().filter_map(|(_, value)| route.out.login(value)));
            route.back = Swap::new(route.sent.iter().map(|(a, b)| (b.as_str(), a.as_str())), true);
            head.first = [method.as_bytes(), b" ", &route.out.all(path.as_bytes()), b" HTTP/1.1"].concat();
            for (_, value) in &mut head.fields {
                *value = route.out.header(value);
            }
            // The host is the one whose certificate is checked, whatever the
            // request says: many sites can share one address.
            head.remove(&[
                "host",
                "proxy-authorization",
                "proxy-connection",
                "keep-alive",
                "accept-encoding",
                "expect",
            ]);
            let name = if host.contains(':') { format!("[{host}]") } else { host.clone() };
            let usual = port == if tls { 443 } else { 80 };
            head.fields.insert(0, ("Host".into(), if usual { name } else { format!("{name}:{port}") }.into_bytes()));
            if !upgrade {
                head.remove(&["connection"]);
                head.add("Connection", "close");
            }

            let whole = match aws::needs_body(&before).filter(|_| tls) {
                None => self.whole_body(client, &mut head, body, &route)?,
                Some(needed) => {
                    let whole = if needed && body != Body::None {
                        let whole = read_whole(client, body, SIGNED_LIMIT)?;
                        head.remove(&["content-length", "transfer-encoding"]);
                        head.add("Content-Length", &whole.len().to_string());
                        Some(whole)
                    } else {
                        None
                    };
                    let keys: Vec<&Secret> = self.belongs(&host).filter(|s| s.signs && s.open).collect();
                    // If the stand-in did not sign it, the service will refuse it.
                    aws::resign(&method, &path, &before, &mut head.fields, whole.as_deref(), &keys);
                    whole
                }
            };
            let mut server = match self.open(&route) {
                Ok(s) => s,
                Err(e) => return answer(client.get_mut(), "502 Bad Gateway", "", &format!("wyatt: {host}: {e}\n")),
            };
            head.write(server.get_mut())?;
            match whole {
                Some(bytes) => server.get_mut().write_all(&bytes).and_then(|()| server.get_mut().flush())?,
                None => pass_body(client, server.get_mut(), body, None)?,
            }
            let keep = self.reply(client, &mut server, &route, &method)?;
            if last || !keep {
                return Ok(());
            }
        }
    }

    /// Reads a small form or JSON body, swaps in it and corrects its length.
    /// `None` leaves the body where it is.
    fn whole_body(
        &self,
        client: &mut Reader,
        head: &mut Head,
        body: Body,
        route: &Route,
    ) -> io::Result<Option<Vec<u8>>> {
        let kind = head.all("content-type").next().map(|v| String::from_utf8_lossy(v).to_ascii_lowercase());
        let text = kind.is_some_and(|k| k.contains("x-www-form-urlencoded") || k.contains("json"));
        let small = match body {
            Body::Length(n) => n <= BODY_LIMIT,
            Body::Chunked => true,
            _ => false,
        };
        if !text || !small || route.in_body.is_empty() || head.all("content-encoding").next().is_some() {
            return Ok(None);
        }
        let whole = route.in_body.all(&read_whole(client, body, BODY_LIMIT)?);
        head.remove(&["content-length", "transfer-encoding"]);
        head.add("Content-Length", &whole.len().to_string());
        Ok(Some(whole))
    }

    /// Passes the answer on. Returns whether the client may ask again.
    fn reply(&self, client: &mut Reader, server: &mut Reader, route: &Route, method: &str) -> io::Result<bool> {
        loop {
            let mut head = Head::read(server)?.ok_or(io::ErrorKind::UnexpectedEof)?;
            head.first = route.back.all(&head.first);
            for (_, value) in &mut head.fields {
                *value = route.back.header(value);
            }
            let status = head.status();
            if status == 101 {
                head.write(client.get_mut())?;
                join(client, server, None)?;
                return Ok(false);
            }
            if (100..200).contains(&status) {
                head.write(client.get_mut())?;
                continue;
            }
            let none = method == "HEAD" || matches!(status, 204 | 304);
            let body = if none { Body::None } else { head.body(true)? };
            head.remove(&["connection", "keep-alive", "proxy-connection"]);
            if body == Body::ToTheEnd {
                head.add("Connection", "close");
            }
            head.write(client.get_mut())?;
            let plain = head.all("content-encoding").all(|v| v.eq_ignore_ascii_case(b"identity"));
            pass_body(server, client.get_mut(), body, plain.then(|| route.back.stream()))?;
            return Ok(body != Body::ToTheEnd);
        }
    }

    fn note(&self, name: &str, host: &str) -> io::Result<()> {
        fs::create_dir_all(&self.job.notes)?;
        let wanted = Wanted { project: self.job.project.clone(), name: name.into(), host: host.into() };
        let text = serde_json::to_vec(&wanted)?;
        let file = self.job.notes.join(format!("wanted-{}", hex::encode(&Sha256::digest(&text)[..16])));
        if !file.exists() && fs::read_dir(&self.job.notes)?.count() >= NOTES {
            return Ok(());
        }
        files::write_new(&file, &text)
    }
}

impl Around for Proxy {
    fn accept_tls(&self, client: Reader, host: &str) -> io::Result<(Reader, Vec<u8>)> {
        let (config, hash) = self.site(host)?;
        let mut stream = StreamOwned::new(ServerConnection::new(config).map_err(other)?, Early::from(client));
        stream.conn.complete_io(&mut stream.sock)?;
        Ok((reader(stream), hash))
    }

    fn dial(&self, host: &str, port: u16) -> io::Result<Reader> {
        Ok(reader(self.dial(host, port, false)?))
    }

    fn start_tls(&self, server: Reader, host: &str, strict: bool) -> io::Result<(Reader, bool)> {
        let trusted = self.trusted()?;
        let mut config = trusted.config;
        let mut lenient = None;
        if !strict {
            let algorithms = cipher().signature_verification_algorithms;
            let check = Arc::new(Lenient { real: trusted.check, algorithms, good: Mutex::new(false) });
            let c = ClientConfig::builder_with_provider(cipher()).with_safe_default_protocol_versions();
            let c = c.map_err(other)?.dangerous().with_custom_certificate_verifier(check.clone());
            (config, lenient) = (Arc::new(c.with_no_client_auth()), Some(check));
        }
        let name = ServerName::try_from(host.to_string()).map_err(other)?;
        let mut stream = StreamOwned::new(ClientConnection::new(config, name).map_err(other)?, Early::from(server));
        stream.conn.complete_io(&mut stream.sock)?;
        Ok((reader(stream), lenient.is_none_or(|l| l.was_good())))
    }
}

/// The variables that send a program's requests through the proxy.
pub fn variables(address: &str, trust: &ca::Trust) -> Vec<(&'static str, OsString)> {
    let proxy = format!("http://{address}");
    let given = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")).unwrap_or_default();
    let here = "localhost,127.0.0.1,::1";
    let none = if given.is_empty() { here.to_string() } else { format!("{given},{here}") };
    let mut out: Vec<(&'static str, OsString)> = Vec::new();
    out.extend(["HTTPS_PROXY", "https_proxy"].map(|n| (n, proxy.clone().into())));
    // Ruby looks here for `https` too. Plain requests pass with nothing swapped.
    if std::env::var_os("http_proxy").is_none_or(|v| v.is_empty()) {
        out.push(("http_proxy", proxy.into()));
    }
    out.extend(["NO_PROXY", "no_proxy"].map(|n| (n, none.clone().into())));
    // Node reads the variables above only when it is told to.
    out.push(("NODE_USE_ENV_PROXY", "1".into()));
    let all =
        ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "DENO_CERT"];
    out.extend(all.map(|n| (n, trust.system.clone().into())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(text: &str) -> io::Result<Option<Head>> {
        Head::read(&mut text.as_bytes())
    }

    /// Whatever two programs could read in two ways is refused.
    #[test]
    fn unclear_requests_are_refused() {
        for text in [
            "GET / HTTP/1.1\r\nno colon\r\n\r\n",
            "GET / HTTP/1.1\r\nA : b\r\n\r\n",
            "GET / HTTP/1.1\r\nA: b\r\n folded: c\r\n\r\n",
            "GET / HTTP/1.1\r\nA: b\rX: c\r\n\r\n",
            "GET / HTTP/1.1\r\nA: b\0\r\n\r\n",
            "GET / HTTP/1.1\r\nA: b\r\n",
        ] {
            assert!(head(text).is_err(), "{text:?}");
        }
        assert!(head("").unwrap().is_none());
        for fields in [
            "Content-Length: 3\r\nContent-Length: 4",
            "Content-Length: 3\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: gzip",
            "Content-Length: +3",
            "Content-Length: 99999999999999999999999",
        ] {
            let h = head(&format!("POST / HTTP/1.1\r\n{fields}\r\n\r\n")).unwrap().unwrap();
            assert!(h.body(false).is_err(), "{fields}");
        }
        for body in ["zz\r\n", "3\r\nabcd\r\n0\r\n\r\n", "3\r\nab", "-1\r\n", "0\r\n"] {
            assert!(read_whole(&mut body.as_bytes(), Body::Chunked, 99).is_err(), "{body:?}");
        }
        assert!(read_whole(&mut &b"3\r\nabc\r\n0\r\n\r\n"[..], Body::Chunked, 2).is_err());
        assert_eq!(read_whole(&mut &b"3;x=y\r\nabc\r\n0\r\nT: 1\r\n\r\n"[..], Body::Chunked, 9).unwrap(), b"abc");
    }

    #[test]
    fn places() {
        assert_eq!(split_host("API.stripe.com.:443", 1), Some(("api.stripe.com".into(), 443)));
        assert_eq!(split_host("[::1]:8", 1), Some(("::1".into(), 8)));
        assert_eq!(split_host("a.b", 80), Some(("a.b".into(), 80)));
        for bad in ["", ":443", "a b", "a@b", "a:b", "a/b", "a:99999", "[::1"] {
            assert_eq!(split_host(bad, 1), None, "{bad}");
        }
    }
}
