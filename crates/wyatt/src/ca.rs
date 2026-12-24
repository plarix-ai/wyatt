//! The certificate authority that only sandboxed commands trust. With it the
//! proxy can read the requests that carry a stand-in. Its key never enters a
//! sandbox, and nothing outside one is told to trust it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::files::{create, write_new};

/// A new authority after this time. Certificates of the old one are gone by then.
const RENEW: Duration = Duration::from_secs(300 * 24 * 3600);

/// Where systems keep the certificates their programs trust.
const BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-bundle.crt",
];

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("certificates: {e}"))
}

/// Postgres programs hash a certificate the way it was signed: this is SHA-256.
fn new_key() -> io::Result<KeyPair> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(other)
}

/// The same for every use of the same key: a certificate names its issuer.
fn authority() -> io::Result<CertificateParams> {
    let mut p = CertificateParams::new(Vec::new()).map_err(other)?;
    p.distinguished_name.push(DnType::CommonName, "Wyatt, for sandboxed commands on this computer");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.not_before = date_time_ymd(2025, 1, 1);
    p.not_after = date_time_ymd(2055, 1, 1);
    Ok(p)
}

/// Key and certificate, in one file so that they always belong together.
fn load(dir: &Path) -> io::Result<(KeyPair, String)> {
    let file = dir.join("authority.pem");
    let fresh = fs::metadata(&file).and_then(|m| m.modified()).ok();
    if fresh.is_some_and(|t| t.elapsed().is_ok_and(|age| age < RENEW))
        && let Ok(text) = fs::read_to_string(&file)
        && let Some(at) = text.find("-----BEGIN CERTIFICATE")
    {
        return Ok((KeyPair::from_pem(&text[..at]).map_err(other)?, text[at..].to_string()));
    }
    let key = new_key()?;
    let cert = authority()?.self_signed(&key).map_err(other)?.pem();
    // An old one goes first.
    match fs::remove_file(&file) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => create(&file, format!("{}{cert}", key.serialize_pem()).as_bytes())?,
    }
    // Another command may have made one at the same time: the first one counts.
    let text = fs::read_to_string(&file)?;
    let at = text.find("-----BEGIN CERTIFICATE").ok_or_else(|| other("the authority was not written"))?;
    Ok((KeyPair::from_pem(&text[..at]).map_err(other)?, text[at..].to_string()))
}

/// The files a sandbox gets, and the places it sees them at.
pub struct Trust {
    /// What the system trusts, and the authority.
    pub all: PathBuf,
    /// The system's file, which `all` covers inside the sandbox.
    pub system: PathBuf,
}

/// Writes the files if they are missing or old.
pub fn trust(dir: &Path) -> io::Result<Trust> {
    let (_, cert) = load(dir)?;
    let given = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from).filter(|p| p.is_file());
    let system = BUNDLES.iter().map(Path::new).find_map(|p| fs::canonicalize(p).ok().filter(|p| p.is_file()));
    let system = system.ok_or_else(|| other("this system has no certificate file in a known place"))?;
    let source = given.as_deref().unwrap_or(&system);
    let mut text = fs::read(source).map_err(|e| other(format!("{}: {e}", source.display())))?;
    text.push(b'\n');
    text.extend_from_slice(cert.as_bytes());
    let all = dir.join("all.pem");
    if fs::read(&all).ok().as_deref() != Some(&text) {
        write_new(&all, &text)?;
    }
    Ok(Trust { all, system })
}

/// Signs certificates for the hosts of one proxy.
pub struct Signer {
    issuer: Issuer<'static, KeyPair>,
    key: KeyPair,
}

impl Signer {
    pub fn open(dir: &Path) -> io::Result<Signer> {
        let (key, _) = load(dir)?;
        Ok(Signer { issuer: Issuer::new(authority()?, key), key: new_key()? })
    }

    pub fn certificate(&self, host: &str) -> io::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
        let mut p = CertificateParams::new(vec![host.to_string()]).map_err(other)?;
        p.distinguished_name.push(DnType::CommonName, "Wyatt");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // Some programs refuse a certificate that is valid for years.
        // Python checks for it.
        p.use_authority_key_identifier_extension = true;
        const DAY: Duration = Duration::from_secs(24 * 3600);
        p.not_before = (SystemTime::now() - 2 * DAY).into();
        p.not_after = (SystemTime::now() + 30 * DAY).into();
        let cert = p.signed_by(&self.key, &self.issuer).map_err(other)?;
        Ok((cert.der().clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()))))
    }
}
