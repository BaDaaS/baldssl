//! `baldssl-genrsa`: the `genrsa` command of baldssl alone, as
//! `baldssl genrsa` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_genrsa::Genrsa>()
}
