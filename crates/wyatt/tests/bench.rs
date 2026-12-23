//! The private-data score's own check: with the real binary, no private value of
//! the generated files is left after masking. Needs no model.

use std::process::Command;
use std::time::{Duration, Instant};

#[test]
fn no_private_value_of_the_benchmark_files_is_left() {
    let bench = concat!(env!("CARGO_MANIFEST_DIR"), "/../../bench/private/test_bench.py");
    let mut child = Command::new("python3")
        .args(["-I", bench, "Masking"])
        .env("WYATT", env!("CARGO_BIN_EXE_wyatt"))
        .spawn()
        .expect("python3 to start");
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(180) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the benchmark check took more than 3 minutes");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success());
}
