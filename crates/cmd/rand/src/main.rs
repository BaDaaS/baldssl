//! `baldssl-rand`: the `rand` command of baldssl alone, as
//! `baldssl rand` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_rand::Rand>()
}
