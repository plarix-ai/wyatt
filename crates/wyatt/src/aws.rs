//! Requests signed in the manner of AWS (Signature Version 4). A program signs
//! with the stand-in of a key. The proxy checks that signature the way the
//! service would, which also proves that it reads the request the same way, and
//! signs anew with the real key.
//!
//! <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html>

use ring::{digest, hmac};

use crate::disguise::Secret;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const BODY_HASH: &str = "x-amz-content-sha256";
const TOKEN: &str = "x-amz-security-token";

pub type Fields = [(String, Vec<u8>)];

fn mac(key: &[u8], text: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text).as_ref().to_vec()
}

fn sha(data: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, data))
}

fn field(fields: &Fields, name: &str) -> Option<String> {
    let all: Vec<String> = fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| String::from_utf8_lossy(v).split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    (!all.is_empty()).then(|| all.join(","))
}

/// The parts of the `Authorization` header.
struct Signed {
    id: String,
    /// Date, region, service and `aws4_request`.
    scope: String,
    headers: Vec<String>,
    signature: String,
}

fn read(authorization: &str) -> Option<Signed> {
    let rest = authorization.strip_prefix(ALGORITHM)?;
    let part = |name: &str| rest.split([',', ' ']).find_map(|p| p.trim().strip_prefix(name)?.strip_prefix('='));
    let (id, scope) = part("Credential")?.split_once('/')?;
    Some(Signed {
        id: id.into(),
        scope: scope.into(),
        headers: part("SignedHeaders")?.split(';').map(str::to_string).collect(),
        signature: part("Signature")?.into(),
    })
}

/// Whether this request is signed, and whether its body is needed to check it.
pub fn needs_body(fields: &Fields) -> Option<bool> {
    let signed = field(fields, "authorization").is_some_and(|a| a.starts_with(ALGORITHM));
    signed.then(|| field(fields, BODY_HASH).is_none())
}

/// S3 signs the path as it is sent, every other service escapes it once more.
fn paths(path: &str) -> [String; 2] {
    let escaped = path.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    });
    [path.to_string(), escaped.collect()]
}

fn sorted_query(query: &str) -> String {
    let mut all: Vec<(&str, &str)> =
        query.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, ""))).collect();
    all.sort_unstable();
    all.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("&")
}

struct Request<'a> {
    method: &'a str,
    path: String,
    query: String,
    fields: &'a Fields,
    body_hash: String,
}

impl Request<'_> {
    fn signature(&self, headers: &[String], scope: &str, secret: &str) -> Option<String> {
        let lines: String =
            headers.iter().map(|h| Some(format!("{h}:{}\n", field(self.fields, h)?))).collect::<Option<_>>()?;
        let names = headers.join(";");
        let text = [self.method, &self.path, &self.query, &lines, &names, &self.body_hash].join("\n");
        let date = field(self.fields, "x-amz-date")?;
        let text = [ALGORITHM, &date, scope, &sha(text.as_bytes())].join("\n");
        let key = scope.split('/').fold(format!("AWS4{secret}").into_bytes(), |key, part| mac(&key, part.as_bytes()));
        Some(hex::encode(mac(&key, text.as_bytes())))
    }
}

/// Signs `after`, the request as it will be sent, if one of `keys` signed
/// `before`. Changes the session token too, which is part of what is signed.
pub fn resign(
    method: &str,
    target: &str,
    before: &Fields,
    after: &mut Fields,
    body: Option<&[u8]>,
    keys: &[&Secret],
) -> Option<()> {
    let signed = read(&field(before, "authorization")?)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let body_hash = field(before, BODY_HASH).unwrap_or_else(|| sha(body.unwrap_or_default()));
    let query = sorted_query(query);
    let request = |path: &String, fields| Request {
        method,
        path: path.clone(),
        query: query.clone(),
        fields,
        body_hash: body_hash.clone(),
    };
    let (path, key) = paths(path).into_iter().find_map(|path| {
        let old = request(&path, before);
        let signs =
            |k: &Secret| old.signature(&signed.headers, &signed.scope, &k.stand_in).as_ref() == Some(&signed.signature);
        let key = keys.iter().find(|k| signs(k))?;
        Some((path, key))
    })?;
    let real = |text: &str| keys.iter().find(|k| k.stand_in == text).map(|k| k.real.clone());
    for (_, value) in after.iter_mut().filter(|(n, _)| n.eq_ignore_ascii_case(TOKEN)) {
        if let Some(token) = real(&String::from_utf8_lossy(value)) {
            *value = token.into_bytes();
        }
    }
    // Without the headers the proxy has taken out.
    let headers: Vec<String> = signed.headers.iter().filter(|h| field(after, h).is_some()).cloned().collect();
    let signature = request(&path, after).signature(&headers, &signed.scope, &key.real)?;
    let id = real(&signed.id).unwrap_or(signed.id);
    let text = format!(
        "{ALGORITHM} Credential={id}/{}, SignedHeaders={}, Signature={signature}",
        signed.scope,
        headers.join(";")
    );
    let (_, value) = after.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case("authorization"))?;
    *value = text.into_bytes();
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(list: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
        list.iter().map(|(n, v)| ((*n).to_string(), v.as_bytes().to_vec())).collect()
    }

    fn key(stand_in: &str, real: &str) -> Secret {
        let (stand_in, real) = (stand_in.into(), real.into());
        Secret { name: "K".into(), stand_in, real, hosts: Vec::new(), body: false, open: true, signs: true }
    }

    /// The published example: <https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html>
    #[test]
    fn the_example_of_the_manual() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let request = fields(&[
            ("Host", "examplebucket.s3.amazonaws.com"),
            ("Range", "bytes=0-9"),
            ("x-amz-content-sha256", empty),
            ("x-amz-date", "20130524T000000Z"),
        ]);
        let r = Request {
            method: "GET",
            path: "/test.txt".into(),
            query: String::new(),
            fields: &request,
            body_hash: empty.into(),
        };
        let names = ["host", "range", "x-amz-content-sha256", "x-amz-date"].map(String::from);
        let secret = concat!("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
        assert_eq!(
            r.signature(&names, "20130524/us-east-1/s3/aws4_request", secret).unwrap(),
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn a_request_is_signed_anew_only_if_the_stand_in_signed_it() {
        let scope = "20260101/eu-west-1/dynamodb/aws4_request";
        let sign = |list: &[(&str, &str)], secret: &str, id: &str, names: &[&str]| {
            let mut all = fields(list);
            let names: Vec<String> = names.iter().map(|n| (*n).to_string()).collect();
            let r = Request {
                method: "POST",
                path: "/a%2520b".into(),
                query: "a=&b=2".into(),
                fields: &all,
                body_hash: sha(b"{}"),
            };
            let s = r.signature(&names, scope, secret).unwrap();
            let text = format!("{ALGORITHM} Credential={id}/{scope}, SignedHeaders={}, Signature={s}", names.join(";"));
            all.push(("Authorization".into(), text.into_bytes()));
            all
        };
        let base =
            [("Host", "x.amazonaws.com"), ("X-Amz-Date", "20260101T000000Z"), ("X-Amz-Security-Token", "fake-token")];
        let with = [&base[..], &[("Accept-Encoding", "gzip")]].concat();
        let names = ["accept-encoding", "host", "x-amz-date", "x-amz-security-token"];
        let before = sign(&with, "fake-secret", "FAKEID", &names);
        let mut after: Vec<_> = before.iter().filter(|(n, _)| n != "Accept-Encoding").cloned().collect();
        let keys = [
            key("other", "x"),
            key("fake-secret", "real-secret"),
            key("FAKEID", "REALID"),
            key("fake-token", "real-token"),
        ];
        let keys: Vec<&Secret> = keys.iter().collect();
        assert_eq!(needs_body(&before), Some(true));
        let done = resign("POST", "/a%20b?b=2&a", &before, &mut after, Some(b"{}"), &keys);
        assert_eq!(done, Some(()));
        let mut real = base;
        real[2].1 = "real-token";
        let expect = sign(&real, "real-secret", "REALID", &names[1..]);
        assert_eq!(field(&after, "authorization"), field(&expect, "authorization"));
        assert_eq!(field(&after, TOKEN).unwrap(), "real-token");

        let mut same = before.clone();
        for (target, body) in [("/other", &b"{}"[..]), ("/a%20b?b=2&a", b"changed")] {
            assert_eq!(resign("POST", target, &before, &mut same, Some(body), &keys), None);
        }
        assert_eq!(same, before);
    }
}
