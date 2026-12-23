//! The macOS side: a Seatbelt profile, applied by `/usr/bin/sandbox-exec`.
//!
//! Seatbelt judges every call by path, for the command and all its children.
//! Paths reach the profile only as parameters, never as profile text. Mach
//! services are refused unless listed, which keeps the command away from the
//! Keychain, LaunchServices, preferences and the clipboard: each of them acts
//! outside the sandbox for whoever asks.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Spec, ctx, resolve};

const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// The part that does not depend on the request. In a profile the last rule
/// that matches wins, so the path rules added after it override it.
const BASE: &str = r##"(version 1)
(allow default)
(deny file-write*)
(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper"))
; New pseudo terminals only: the user's own ones stay closed.
(allow pseudo-tty)
(allow file-read* file-write* file-ioctl (literal "/dev/ptmx"))
(allow file-read* file-write* file-ioctl
  (require-all (regex #"^/dev/ttys[0-9]+") (extension "com.apple.sandbox.pty")))
(deny appleevent-send)
(deny job-creation)
(deny lsopen)
; The arguments and environment of a process are a sysctl, not process-info.
(deny sysctl-read (sysctl-name-prefix "kern.procargs"))
(deny process-info*)
(allow process-info* (target same-sandbox))
(deny signal)
(allow signal (target same-sandbox))
(deny mach-lookup)
(allow mach-lookup
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.opendirectoryd.membership")
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.logd")
  (global-name "com.apple.bsd.dirhelper")
  (global-name "com.apple.FSEvents")
  (global-name "com.apple.trustd")
  (global-name "com.apple.trustd.agent"))
"##;

const NETWORK_ON: &str = r#"(allow mach-lookup
  (global-name "com.apple.networkd")
  (global-name "com.apple.ocspd")
  (global-name "com.apple.SystemConfiguration.DNSConfiguration")
  (global-name "com.apple.SystemConfiguration.configd"))
(deny network-outbound)
(allow network-outbound (remote ip "*:*"))
(allow network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))"#;

/// Where macOS keeps passwords. securityd is refused above; this covers the files.
fn keychains() -> [PathBuf; 2] {
    [crate::paths::home().join("Library/Keychains"), "/Library/Keychains".into()]
}

struct Profile {
    text: String,
    params: Vec<OsString>,
}

impl Profile {
    /// Names a path as a parameter and returns the expression that reads it.
    fn param(&mut self, path: &Path) -> String {
        let name = format!("P{}", self.params.len());
        let mut def = OsString::from(format!("{name}="));
        def.push(path);
        self.params.push(def);
        format!("(param \"{name}\")")
    }

    fn rule(&mut self, rule: &str) {
        self.text.push_str(rule);
        self.text.push('\n');
    }
}

fn profile(spec: &Spec, state: &Path) -> io::Result<Profile> {
    let mut hide = spec.hide.clone();
    hide.push(state.to_path_buf());
    hide.extend(keychains());
    let (hide, protect) = (resolve(&hide)?, resolve(&spec.protect)?);

    let mut p = Profile { text: BASE.to_string(), params: Vec::new() };
    p.rule(if spec.net { NETWORK_ON } else { "(deny network*)" });
    for path in &spec.write {
        let real = fs::canonicalize(path).map_err(ctx(format_args!("writable path {}", path.display())))?;
        let at = p.param(&real);
        p.rule(&format!("(allow file-write* (subpath {at}))"));
        // Sockets the command makes for itself live where it can write.
        p.rule(&format!("(allow network-bind (local unix-socket (subpath {at})))"));
        p.rule(&format!("(allow network-outbound (remote unix-socket (subpath {at})))"));
    }
    // The ssh agent and tmux keep their sockets in the shared temp directory.
    p.rule(
        r##"(deny network-outbound (remote unix-socket (path-regex #"^/private/tmp/(com\.apple\.launchd\.|tmux-)")))"##,
    );
    for path in &protect {
        let at = p.param(path);
        p.rule(&format!("(deny file-write* (subpath {at}))"));
        p.rule(&format!("(deny network-outbound (remote unix-socket (subpath {at})))"));
    }
    for path in &hide {
        let at = p.param(path);
        p.rule(&format!("(deny file-read* file-write* (subpath {at}))"));
        p.rule(&format!("(deny network-outbound (remote unix-socket (subpath {at})))"));
    }
    // Rules match paths, so a parent that can be renamed would carry a hidden
    // or protected file out from under its rule.
    let parents: BTreeSet<&Path> = hide.iter().chain(&protect).flat_map(|p| p.ancestors().skip(1)).collect();
    for path in parents {
        let at = p.param(path);
        p.rule(&format!("(deny file-write-unlink (literal {at}))"));
    }
    Ok(p)
}

/// Returns `command` wrapped in `sandbox-exec`. The profile is tried first, so
/// that a profile the kernel refuses is a setup failure and not the command's.
pub fn confine(spec: &Spec, state: &Path, command: &[OsString]) -> io::Result<Command> {
    let p = profile(spec, state)?;
    let sandbox = || {
        let mut c = Command::new(SANDBOX_EXEC);
        c.arg("-p").arg(&p.text);
        for def in &p.params {
            c.arg("-D").arg(def);
        }
        c
    };
    let trial = sandbox().arg("/usr/bin/true").output().map_err(ctx(SANDBOX_EXEC))?;
    if !trial.status.success() {
        let why = String::from_utf8_lossy(&trial.stderr);
        return Err(io::Error::other(format!("{SANDBOX_EXEC} refused the profile: {}", why.trim())));
    }
    let mut c = sandbox();
    // The shell turns a missing program into 127 and one that cannot run into 126.
    c.args(["/bin/sh", "-c", "exec -- \"$0\" \"$@\""]).args(command);
    Ok(c)
}
