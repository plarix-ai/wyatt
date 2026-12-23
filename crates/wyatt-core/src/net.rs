//! URL parsing for rules that read `args.url.host` and friends.
//!
//! The parser is strict on purpose. It accepts http and https only, and it
//! rejects user info (`https://good.com@evil.com`), backslashes, control
//! characters and percent-encoded hosts, which are the usual ways to make two
//! parsers disagree about where a request goes.

use std::net::Ipv6Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Path plus query, always starting with `/`.
    pub target: String,
}

impl Url {
    pub fn parse(s: &str) -> Result<Url, String> {
        if s.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
            return Err("url contains whitespace, control characters or a backslash".into());
        }
        let (scheme, rest) = s.split_once("://").ok_or("url has no scheme")?;
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            other => return Err(format!("scheme `{other}` is not allowed; use http or https")),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains('@') {
            return Err("url carries user info (user@host)".into());
        }
        if authority.contains('%') {
            return Err("percent-encoding in the host is not allowed".into());
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']').ok_or("unclosed IPv6 bracket")?;
            h.parse::<Ipv6Addr>().map_err(|_| format!("`{h}` is not an IPv6 address"))?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or("junk after IPv6 address")?),
            };
            (format!("[{}]", h.to_ascii_lowercase()), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_ascii_lowercase(), Some(p)),
                None => (authority.to_ascii_lowercase(), None),
            }
        };
        let host = host.trim_end_matches('.').to_string();
        if host.is_empty() {
            return Err("url has no host".into());
        }
        if !host.starts_with('[')
            && !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
        {
            return Err(format!("host `{host}` has characters outside [a-z0-9-._]"));
        }
        let port = match port {
            None => default_port,
            Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or(format!("bad port `{p}`"))?,
        };
        let tail = tail.split('#').next().unwrap_or("");
        let target = if tail.starts_with('/') { tail.to_string() } else { format!("/{tail}") };
        let target = fold_dots(&target)?;
        Ok(Url { scheme, host, port, target })
    }

    pub fn default_port(&self) -> bool {
        matches!((self.scheme.as_str(), self.port), ("http", 80) | ("https", 443))
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", self.scheme, self.host)?;
        if !self.default_port() {
            write!(f, ":{}", self.port)?;
        }
        f.write_str(&self.target)
    }
}

/// Folds `.` and `..` segments, also percent-encoded, so a rule sees the path
/// a server will serve. Encoded separators are refused.
fn fold_dots(target: &str) -> Result<String, String> {
    let (path, query) = target.split_at(target.find('?').unwrap_or(target.len()));
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") || path.contains('\\') {
        return Err("path holds an encoded slash or a backslash".into());
    }
    let mut parts: Vec<&str> = Vec::new();
    let mut slash = false;
    for part in path.split('/').skip(1) {
        slash = true;
        match part.to_ascii_lowercase().replace("%2e", ".").as_str() {
            "." => {}
            ".." => {
                parts.pop();
            }
            _ => {
                parts.push(part);
                slash = false;
            }
        }
    }
    let end = if slash && !parts.is_empty() { "/" } else { "" };
    Ok(format!("/{}{end}{query}", parts.join("/")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalises() {
        let u = Url::parse("HTTPS://API.Example.com./v1/x?q=1#frag").unwrap();
        assert_eq!(u.host, "api.example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.to_string(), "https://api.example.com/v1/x?q=1");
        let u = Url::parse("http://[::1]:8080").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.target.as_str()), ("[::1]", 8080, "/"));
    }

    #[test]
    fn rejects_parser_confusion() {
        for bad in [
            "https://good.com@evil.com/",
            "file:///etc/passwd",
            "gopher://x",
            "http://ev%69l.com",
            "http://a.com\\@b.com",
            "http://exa mple.com",
            "http://host:0/",
            "http://host:99999/",
            "//no-scheme",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn dot_segments_cannot_steer_a_path_rule() {
        let target = |s: &str| Url::parse(s).map(|u| u.target);
        assert_eq!(target("https://h/a/x/../b?q=/..").unwrap(), "/a/b?q=/..");
        assert_eq!(target("https://h/a/%2E%2e/b/./c/").unwrap(), "/b/c/");
        assert_eq!(target("https://h/a/..").unwrap(), "/");
        assert!(target("https://h/a%2f..%2Fb").is_err());
        assert!(target("https://h/a%5c..").is_err());
    }
}
