//! No user namespace below the sandbox's own: in one the command would hold
//! every capability, which Ubuntu's restriction exists to prevent.
#![cfg(target_os = "linux")]

use std::process::Command;

#[test]
fn the_command_cannot_make_user_namespaces() {
    let d = std::env::temp_dir().join(format!("wyatt-userns-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_wyatt"))
        .args(["exec", "--write"])
        .arg(&d)
        .arg("--state")
        .arg(d.join("state"))
        .args(["--", "bash", "-c"])
        .arg("echo 100 > /proc/sys/user/max_user_namespaces; unshare -Ur true; unshare -U true; echo done")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    // ENOSPC is the limit itself; AppArmor or a missing right would say otherwise.
    assert_eq!(err.matches("No space left on device").count(), 2, "{err}");
    std::fs::remove_dir_all(d).unwrap();
}
