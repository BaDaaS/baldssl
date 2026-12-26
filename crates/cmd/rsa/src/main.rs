//! `baldssl-rsa`: the `rsa` command of baldssl alone, as `baldssl rsa` runs
//! it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_rsa::Rsa>()
}
