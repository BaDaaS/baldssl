//! `baldssl-ec`: the `ec` command of baldssl alone, as `baldssl ec` runs
//! it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_ec::Ec>()
}
