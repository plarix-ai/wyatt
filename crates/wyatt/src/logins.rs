//! Logins to servers that do not speak HTTP. The sandbox's own hosts file
//! sends a program that asks for such a server to an address on this computer,
//! where the proxy waits. The program logs in here with the stand-in, and the
//! proxy logs in there with the real password. After that, bytes only pass.

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use ring::{digest, hmac, pbkdf2};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};
use wyatt_core::keys::Speaks;
use wyatt_core::swap::{Swap, decode, encode};

use crate::disguise::Login;
use crate::proxy::{Reader, join, other};

const MESSAGE_LIMIT: usize = 64 << 10;
const TLS_START: u8 = 0x16;

/// What a login needs of the proxy.
pub trait Around {
    /// Speaks TLS to a client. Returns the hash of the certificate it saw.
    fn accept_tls(&self, client: Reader, host: &str) -> io::Result<(Reader, Vec<u8>)>;
    fn dial(&self, host: &str, port: u16) -> io::Result<Reader>;
    /// Speaks TLS to a server. Without `strict` any certificate will do, and
    /// the second value says whether it was a good one.
    fn start_tls(&self, server: Reader, host: &str, strict: bool) -> io::Result<(Reader, bool)>;
}

/// A server's place on this computer, and the logins at each of its ports.
pub struct Stand {
    pub host: String,
    pub ip: Ipv4Addr,
    pub ports: Vec<(TcpListener, Vec<Login>)>,
}

/// Opens an address of its own for each server.
pub fn listen(logins: &[Login]) -> io::Result<Vec<Stand>> {
    let mut out: Vec<Stand> = Vec::new();
    for l in logins {
        match out.iter_mut().find(|s| s.host == l.server.host) {
            Some(Stand { ip, ports, .. }) => {
                let same = ports.iter_mut().find(|(s, _)| s.local_addr().is_ok_and(|a| a.port() == l.server.port));
                match same {
                    Some((_, on_port)) => on_port.push(l.clone()),
                    None => ports.push((TcpListener::bind((*ip, l.server.port))?, vec![l.clone()])),
                }
            }
            None => {
                // Any address in 127/8 is this computer. A random one, so that
                // two commands do not meet.
                let mut r = [0u8; 3];
                getrandom::fill(&mut r).map_err(other)?;
                let ip = Ipv4Addr::new(127, 64 + r[0] % 128, r[1], 1 + r[2] % 250);
                let listener = TcpListener::bind((ip, l.server.port))?;
                out.push(Stand { host: l.server.host.clone(), ip, ports: vec![(listener, vec![l.clone()])] });
            }
        }
    }
    Ok(out)
}

/// The system's hosts file with these names in front, and its order of asking
/// with that file first: systemd-resolved would read the one outside.
pub fn hosts_files(names: &[(String, Ipv4Addr)]) -> io::Result<Vec<(&'static Path, String)>> {
    let read = |p: &Path| match fs::read_to_string(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        t => t.map(Some),
    };
    let hosts = Path::new("/etc/hosts");
    let order = Path::new("/etc/nsswitch.conf");
    let Some(old) = read(hosts)? else { return Err(other("this system has no /etc/hosts")) };
    let lines: String = names.iter().map(|(name, ip)| format!("{ip} {name}\n")).collect();
    let mut out = vec![(hosts, format!("{lines}{old}"))];
    if let Some(text) = read(order)? {
        let new: Vec<String> = text.lines().map(files_first).collect();
        out.push((order, new.join("\n") + "\n"));
    }
    Ok(out)
}

fn files_first(line: &str) -> String {
    let Some(rest) = line.trim_start().strip_prefix("hosts:") else { return line.into() };
    let words: Vec<&str> = rest.split_whitespace().filter(|w| *w != "files").collect();
    format!("hosts: files {}", words.join(" "))
}

pub fn serve(around: &dyn Around, client: Reader, logins: &[Login]) -> io::Result<()> {
    match logins.first().map(|l| l.server.speaks) {
        Some(Speaks::Postgres) => postgres(around, client, logins),
        Some(Speaks::Redis) => redis(around, client, logins),
        _ => Ok(()),
    }
}

/// Redis sends the password as it is, with its length in front.
fn redis(around: &dyn Around, mut client: Reader, logins: &[Login]) -> io::Result<()> {
    let to = &logins[0].server;
    let tls = client.fill_buf()?.first() == Some(&TLS_START);
    let mut server = around.dial(&to.host, to.port)?;
    if tls {
        client = around.accept_tls(client, &to.host)?.0;
        server = around.start_tls(server, &to.host, true)?.0;
    }
    let word = |s: &str| format!("${}\r\n{s}\r\n", s.len());
    let pairs: Vec<(String, String)> = logins.iter().map(|l| (word(&l.stand_in), word(&l.real))).collect();
    let swap = Swap::new(pairs.iter().map(|(a, b)| (a.as_str(), b.as_str())), false);
    join(&mut client, &mut server, Some(swap.stream()))
}

// Postgres: https://www.postgresql.org/docs/current/protocol-message-formats.html

const SSL_REQUEST: u32 = 80_877_103;
const GSS_REQUEST: u32 = 80_877_104;
const CANCEL: u32 = 80_877_102;
const PLAIN: &str = "SCRAM-SHA-256";
const PLUS: &str = "SCRAM-SHA-256-PLUS";

/// A message without a type: its length, a number and more.
fn read_first(from: &mut Reader) -> io::Result<(u32, Vec<u8>)> {
    let mut head = [0; 8];
    from.read_exact(&mut head)?;
    let [l0, l1, l2, l3, c0, c1, c2, c3] = head;
    let length = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
    if !(8..=MESSAGE_LIMIT).contains(&length) {
        return Err(other("not a message of Postgres"));
    }
    let mut all = head.to_vec();
    all.resize(length, 0);
    from.read_exact(&mut all[8..])?;
    Ok((u32::from_be_bytes([c0, c1, c2, c3]), all))
}

fn read_message(from: &mut Reader) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0; 5];
    from.read_exact(&mut head)?;
    let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if !(4..=MESSAGE_LIMIT).contains(&length) {
        return Err(other("not a message of Postgres"));
    }
    let mut body = vec![0; length - 4];
    from.read_exact(&mut body)?;
    Ok((head[0], body))
}

fn send(to: &mut Reader, kind: u8, parts: &[&[u8]]) -> io::Result<()> {
    let body = parts.concat();
    let length = (body.len() as u32 + 4).to_be_bytes();
    to.get_mut().write_all(&[&[kind][..], &length, &body].concat())?;
    to.get_mut().flush()
}

fn refuse(client: &mut Reader, code: &str, text: &str) -> io::Result<()> {
    send(client, b'E', &[b"SFATAL\0VFATAL\0C", code.as_bytes(), b"\0Mwyatt: ", text.as_bytes(), b"\0\0"])
}

fn postgres(around: &dyn Around, mut client: Reader, logins: &[Login]) -> io::Result<()> {
    let to = &logins[0].server;
    let mut server = match around.dial(&to.host, to.port) {
        Ok(s) => s,
        Err(e) => {
            // The program hears why only after it has said something.
            let _ = read_first(&mut client);
            return refuse(&mut client, "08001", &format!("{}: {e}", to.host));
        }
    };
    let mut hash = None;
    let mut checked = false;
    let ask = [8u32.to_be_bytes(), SSL_REQUEST.to_be_bytes()].concat();
    let strict = logins.iter().any(|l| l.server.strict);
    if client.fill_buf()?.first() == Some(&TLS_START) {
        // `sslnegotiation=direct`: here at once, there in the usual way.
        server.get_mut().write_all(&ask)?;
        server.get_mut().flush()?;
        let mut answer = [0];
        server.read_exact(&mut answer)?;
        if answer != *b"S" {
            return Ok(());
        }
        let (c, h) = around.accept_tls(client, &to.host)?;
        (client, hash) = (c, Some(h));
        (server, checked) = around.start_tls(server, &to.host, strict)?;
    }
    let start = loop {
        let (code, message) = read_first(&mut client)?;
        match code {
            GSS_REQUEST => {
                client.get_mut().write_all(b"N")?;
                client.get_mut().flush()?;
            }
            SSL_REQUEST if hash.is_none() => {
                server.get_mut().write_all(&message)?;
                server.get_mut().flush()?;
                let mut answer = [0];
                server.read_exact(&mut answer)?;
                // What came in before TLS began would count as said inside it.
                if !client.buffer().is_empty() || !server.buffer().is_empty() {
                    return Err(other("bytes before TLS"));
                }
                client.get_mut().write_all(&answer)?;
                client.get_mut().flush()?;
                if answer == *b"S" {
                    let (c, h) = around.accept_tls(client, &to.host)?;
                    (client, hash) = (c, Some(h));
                    (server, checked) = match around.start_tls(server, &to.host, strict) {
                        Ok(s) => s,
                        Err(e) => return refuse(&mut client, "08001", &format!("{}: {e}", to.host)),
                    };
                }
            }
            CANCEL => {
                server.get_mut().write_all(&message)?;
                return server.get_mut().flush();
            }
            _ => break message,
        }
    };

    let Some((login, last)) = let_in(&mut client, logins, hash.as_deref())? else {
        return refuse(&mut client, "28P01", "this is not the password in the env file");
    };
    server.get_mut().write_all(&start)?;
    server.get_mut().flush()?;
    match log_in(&mut server, &login.real, checked) {
        Ok(None) => {}
        Ok(Some(error)) => return send(&mut client, b'E', &[&error]),
        Err(e) => {
            let text = format!("{}: {e}. If the agent may have it: wyatt keys show {}", to.host, login.name);
            return refuse(&mut client, "28000", &text);
        }
    }
    send(&mut client, b'R', &[&12u32.to_be_bytes(), last.as_bytes()])?;
    send(&mut client, b'R', &[&0u32.to_be_bytes()])?;
    join(&mut client, &mut server, None)
}

fn mac(key: &[u8], text: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text).as_ref().to_vec()
}

fn sha(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().to_vec()
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}

/// RFC 5802, 3: the key that everything else is made from.
fn salted(password: &str, salt: &[u8], rounds: u32) -> io::Result<[u8; 32]> {
    let rounds = std::num::NonZeroU32::new(rounds).ok_or_else(|| other("a bad login of the server"))?;
    let mut out = [0; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, rounds, salt, password.as_bytes(), &mut out);
    Ok(out)
}

fn nonce() -> io::Result<String> {
    let mut r = [0u8; 18];
    getrandom::fill(&mut r).map_err(other)?;
    Ok(encode(&r))
}

/// The value of one letter in `r=...,s=...,i=...`.
fn attribute<'a>(text: &'a str, name: &str) -> io::Result<&'a str> {
    let found = text.split(',').find_map(|p| p.strip_prefix(name)?.strip_prefix('='));
    found.ok_or_else(|| other("a bad login message"))
}

/// Lets a client in that knows one of the stand-ins. Returns which one, and
/// the last message of the exchange, for when the real login has worked too.
fn let_in<'a>(client: &mut Reader, all: &'a [Login], hash: Option<&[u8]>) -> io::Result<Option<(&'a Login, String)>> {
    let bad = || other("a bad login message");
    let offer = if hash.is_some() { format!("{PLUS}\0{PLAIN}\0\0") } else { format!("{PLAIN}\0\0") };
    send(client, b'R', &[&10u32.to_be_bytes(), offer.as_bytes()])?;
    let (kind, first) = read_message(client)?;
    let end = first.iter().position(|b| *b == 0).filter(|_| kind == b'p').ok_or_else(bad)?;
    let first = std::str::from_utf8(first.get(end + 5..).ok_or_else(bad)?).map_err(other)?;
    let mut parts = first.splitn(3, ',');
    let (binding, name) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let bare = parts.next().ok_or_else(bad)?;
    let mut expect = format!("{binding},{name},").into_bytes();
    if binding == "p=tls-server-end-point" {
        expect.extend_from_slice(hash.ok_or_else(bad)?);
    } else if binding != "n" && binding != "y" {
        return Err(bad());
    }

    let both = format!("{}{}", attribute(bare, "r")?, nonce()?);
    let salt = nonce()?;
    let second = format!("r={both},s={salt},i=4096");
    send(client, b'R', &[&11u32.to_be_bytes(), second.as_bytes()])?;
    let (kind, last) = read_message(client)?;
    let last = std::str::from_utf8(&last).ok().filter(|_| kind == b'p').ok_or_else(bad)?;
    let (without, proof) = last.rsplit_once(",p=").ok_or_else(bad)?;
    let proof = decode(proof.as_bytes()).filter(|p| p.len() == 32).ok_or_else(bad)?;
    if attribute(without, "r")? != both || attribute(without, "c")? != encode(&expect) {
        return Ok(None);
    }
    let said = format!("{bare},{second},{without}");
    let salt = decode(salt.as_bytes()).ok_or_else(bad)?;
    for login in all {
        let key = salted(&login.stand_in, &salt, 4096)?;
        let stored = sha(&mac(&key, b"Client Key"));
        if sha(&xor(&proof, &mac(&stored, said.as_bytes()))) == stored {
            return Ok(Some((login, format!("v={}", encode(&mac(&mac(&key, b"Server Key"), said.as_bytes()))))));
        }
    }
    Ok(None)
}

/// Logs in with the real password. Returns the server's error if it refuses.
fn log_in(server: &mut Reader, password: &str, checked: bool) -> io::Result<Option<Vec<u8>>> {
    let bad = || other("a bad login of the server");
    let mine = nonce()?;
    let bare = format!("n=,r={mine}");
    let mut proof_of_server = None;
    loop {
        let (kind, body) = read_message(server)?;
        match kind {
            b'E' => return Ok(Some(body)),
            // The server may tell which protocol version it speaks.
            b'v' => continue,
            b'R' if body.len() >= 4 => {}
            _ => return Err(bad()),
        }
        let text = || std::str::from_utf8(&body[4..]).map_err(other);
        match u32::from_be_bytes([body[0], body[1], body[2], body[3]]) {
            // A server that asked for a proof has to give one too.
            0 if matches!(proof_of_server, None | Some(None)) => return Ok(None),
            // The password itself goes only to a server that is who it says.
            3 if checked => send(server, b'p', &[password.as_bytes(), b"\0"])?,
            3 => return Err(other("it wants the password itself and shows no certificate this system trusts")),
            10 if text()?.split('\0').any(|m| m == PLAIN) => {
                let first = format!("n,,{bare}");
                let length = (first.len() as u32).to_be_bytes();
                send(server, b'p', &[PLAIN.as_bytes(), b"\0", &length, first.as_bytes()])?;
            }
            11 => {
                let second = text()?;
                let (both, rounds) = (attribute(second, "r")?, attribute(second, "i")?);
                let salt = decode(attribute(second, "s")?.as_bytes()).ok_or_else(bad)?;
                let rounds = rounds.parse().ok().filter(|r| (4096..=1_000_000).contains(r)).ok_or_else(bad)?;
                if !both.starts_with(&mine) {
                    return Err(bad());
                }
                let without = format!("c=biws,r={both}");
                let said = format!("{bare},{second},{without}");
                let key = salted(password, &salt, rounds)?;
                let client_key = mac(&key, b"Client Key");
                let proof = xor(&client_key, &mac(&sha(&client_key), said.as_bytes()));
                proof_of_server = Some(Some(encode(&mac(&mac(&key, b"Server Key"), said.as_bytes()))));
                send(server, b'p', &[without.as_bytes(), b",p=", encode(&proof).as_bytes()])?;
            }
            12 => {
                if proof_of_server.flatten().as_deref() != Some(attribute(text()?, "v")?) {
                    return Err(other("this server does not know the password"));
                }
                proof_of_server = Some(None);
            }
            _ => return Err(other("it wants a login Wyatt does not speak")),
        }
    }
}

/// Accepts any certificate and remembers whether it was a good one: what most
/// Postgres programs do unless told otherwise.
#[derive(Debug)]
pub struct Lenient {
    pub real: Arc<dyn ServerCertVerifier>,
    pub algorithms: WebPkiSupportedAlgorithms,
    pub good: Mutex<bool>,
}

impl Lenient {
    pub fn was_good(&self) -> bool {
        *self.good.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ServerCertVerifier for Lenient {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        between: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let good = self.real.verify_server_cert(end, between, name, ocsp, now).is_ok();
        *self.good.lock().unwrap_or_else(PoisonError::into_inner) = good;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;
    use std::net::TcpStream;
    use std::thread;

    use wyatt_core::keys::Server;

    use super::*;

    const REAL: &str = "Real!Pass-x9";
    const FAKE: &str = "abcdefghijkl";

    /// Everything on this computer, without TLS.
    struct Plain(u16);

    impl Around for Plain {
        fn accept_tls(&self, client: Reader, _: &str) -> io::Result<(Reader, Vec<u8>)> {
            Ok((client, vec![7; 32]))
        }
        fn dial(&self, _: &str, _: u16) -> io::Result<Reader> {
            connect(self.0)
        }
        fn start_tls(&self, server: Reader, _: &str, strict: bool) -> io::Result<(Reader, bool)> {
            Ok((server, strict))
        }
    }

    fn connect(port: u16) -> io::Result<Reader> {
        Ok(BufReader::new(Box::new(TcpStream::connect(("127.0.0.1", port))?)))
    }

    fn login(speaks: Speaks, secret: &str) -> Vec<Login> {
        let server = Server { host: "db.example.com".into(), port: 1, speaks, strict: false };
        vec![Login { name: "DATABASE_URL".into(), server, stand_in: secret.into(), real: REAL.into() }]
    }

    /// Runs `server` for one connection and Wyatt in front of it. Returns the
    /// port a program would connect to.
    fn front(speaks: Speaks, server: impl FnOnce(Reader) -> io::Result<()> + Send + 'static) -> u16 {
        let port = |l: &TcpListener| l.local_addr().unwrap().port();
        let there = TcpListener::bind("127.0.0.1:0").unwrap();
        let here = TcpListener::bind("127.0.0.1:0").unwrap();
        let (to, at) = (port(&there), port(&here));
        thread::spawn(move || server(BufReader::new(Box::new(there.accept().unwrap().0))));
        thread::spawn(move || {
            let client: Reader = BufReader::new(Box::new(here.accept().unwrap().0));
            serve(&Plain(to), client, &login(speaks, FAKE))
        });
        at
    }

    fn program(speaks: Speaks, server: impl FnOnce(Reader) -> io::Result<()> + Send + 'static) -> Reader {
        connect(front(speaks, server)).unwrap()
    }

    fn start(client: &mut Reader) {
        let hello = [&16u32.to_be_bytes()[..], &196_608u32.to_be_bytes(), b"user\0me\0"].concat();
        client.get_mut().write_all(&hello).unwrap();
    }

    /// A server that knows the real password and then repeats what it hears.
    fn database(mut client: Reader) -> io::Result<()> {
        assert!(read_first(&mut client)?.1.ends_with(b"user\0me\0"));
        let real = login(Speaks::Postgres, REAL);
        let Some((_, last)) = let_in(&mut client, &real, None)? else {
            return refuse(&mut client, "28P01", "wrong");
        };
        send(&mut client, b'R', &[&12u32.to_be_bytes(), last.as_bytes()])?;
        send(&mut client, b'R', &[&0u32.to_be_bytes()])?;
        let (kind, body) = read_message(&mut client)?;
        send(&mut client, kind, &[&body, b" heard"])
    }

    #[test]
    fn postgres_lets_the_stand_in_through_with_the_real_password() {
        let mut client = program(Speaks::Postgres, database);
        start(&mut client);
        assert_eq!(log_in(&mut client, FAKE, false).unwrap(), None);
        send(&mut client, b'Q', &[b"select 1"]).unwrap();
        assert_eq!(read_message(&mut client).unwrap(), (b'Q', b"select 1 heard".to_vec()));
    }

    #[test]
    fn postgres_refuses_everything_but_the_stand_in() {
        for wrong in [REAL, "", "abcdefghijkm"] {
            let mut client = program(Speaks::Postgres, database);
            start(&mut client);
            let error = log_in(&mut client, wrong, false).unwrap().unwrap();
            assert!(String::from_utf8_lossy(&error).contains("not the password in the env file"), "{wrong}");
        }
    }

    #[test]
    fn the_password_itself_is_not_given_to_an_unknown_server() {
        let (tell, heard) = std::sync::mpsc::channel();
        let mut client = program(Speaks::Postgres, move |mut c| {
            read_first(&mut c)?;
            send(&mut c, b'R', &[&3u32.to_be_bytes()])?;
            let mut all = Vec::new();
            let _ = c.read_to_end(&mut all);
            tell.send(all).map_err(other)
        });
        start(&mut client);
        let error = log_in(&mut client, FAKE, false).unwrap().unwrap();
        assert!(String::from_utf8_lossy(&error).contains("wyatt keys show DATABASE_URL"));
        drop(client);
        assert_eq!(heard.recv().unwrap(), b"");
    }

    #[test]
    fn a_server_that_does_not_know_the_password_is_noticed() {
        let mut client = program(Speaks::Postgres, |mut c| {
            read_first(&mut c)?;
            send(&mut c, b'R', &[&10u32.to_be_bytes(), PLAIN.as_bytes(), b"\0\0"])?;
            let (_, first) = read_message(&mut c)?;
            let theirs = String::from_utf8_lossy(&first).rsplit("r=").next().unwrap_or("").to_string();
            let second = format!("r={theirs}more,s=c2FsdHNhbHQ=,i=4096");
            send(&mut c, b'R', &[&11u32.to_be_bytes(), second.as_bytes()])?;
            read_message(&mut c)?;
            send(&mut c, b'R', &[&12u32.to_be_bytes(), b"v=AAAA"])?;
            send(&mut c, b'R', &[&0u32.to_be_bytes()])
        });
        start(&mut client);
        let error = log_in(&mut client, FAKE, false).unwrap().unwrap();
        assert!(String::from_utf8_lossy(&error).contains("does not know the password"));
    }

    #[test]
    fn redis_gets_the_real_password_also_in_pieces() {
        let mut client = program(Speaks::Redis, |mut c| {
            let mut said = vec![0; format!("*2\r\n$4\r\nAUTH\r\n$12\r\n{REAL}\r\nPING").len()];
            c.read_exact(&mut said)?;
            let ok = said == format!("*2\r\n$4\r\nAUTH\r\n$12\r\n{REAL}\r\nPING").as_bytes();
            c.get_mut().write_all(if ok { b"+OK\r\n" } else { b"-NO\r\n" })
        });
        for piece in ["*2\r\n$4\r\nAUTH\r\n$1", "2\r\nabcdef", "ghijkl\r\nPING"] {
            client.get_mut().write_all(piece.as_bytes()).unwrap();
            thread::sleep(std::time::Duration::from_millis(20));
        }
        let mut answer = String::new();
        client.read_line(&mut answer).unwrap();
        assert_eq!(answer, "+OK\r\n");
    }

    /// The server sends more than every buffer holds before it reads anything,
    /// while the program does both at once, as a pipeline does.
    #[test]
    fn a_lot_in_both_directions_does_not_get_stuck() {
        const MUCH: usize = 20 << 20;
        let port = front(Speaks::Redis, |mut c| {
            c.get_mut().write_all(&vec![b'b'; MUCH])?;
            let mut all = vec![0; MUCH];
            c.read_exact(&mut all)?;
            c.get_mut().write_all(if all.iter().all(|b| *b == b'a') { b"good" } else { b"bad!" })
        });
        let mut reads = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut writes = reads.try_clone().unwrap();
        let sent = thread::spawn(move || writes.write_all(&vec![b'a'; MUCH]).unwrap());
        let mut all = Vec::new();
        reads.read_to_end(&mut all).unwrap();
        sent.join().unwrap();
        assert_eq!((all.len(), &all[MUCH..]), (MUCH + 4, &b"good"[..]));
    }

    #[test]
    fn the_hosts_file_is_asked_first() {
        assert_eq!(
            files_first("hosts: mymachines resolve [!UNAVAIL=return] files dns"),
            "hosts: files mymachines resolve [!UNAVAIL=return] dns"
        );
        assert_eq!(files_first("passwd: files systemd"), "passwd: files systemd");
    }
}
