//! `rand` streams its output: 64 MiB written to a pipe arrive whole, read
//! as they come, while the command holds one chunk at a time (the chunks'
//! bound is a unit test of `rand`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(
    clippy::disallowed_methods,
    reason = "runs the built binary and reads its output through a pipe"
)]
use std::{
    io::Read as _,
    process::{Command, Stdio},
};

/// The binary under test, or the one `BALDSSL_BIN` names.
fn binary() -> std::ffi::OsString {
    std::env::var_os("BALDSSL_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_baldssl").into())
}

/// 64 MiB, with a suffix, as `rand` reads it.
const COUNT: &str = "64M";
const BYTES: usize = 64 << 20;

#[test]
fn large_output_through_a_pipe() {
    let mut child = Command::new(binary())
        .args(["rand", COUNT])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0;
    loop {
        let n = stdout.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        total += n;
    }
    assert!(child.wait().unwrap().success());
    assert_eq!(total, BYTES);
}
