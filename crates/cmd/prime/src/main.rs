//! `baldssl-prime`: the `prime` command of baldssl alone, as
//! `baldssl prime` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_prime::Prime>()
}
