//! `baldssl-enc`: the `enc` command of baldssl alone, as
//! `baldssl enc` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_enc::Enc>()
}
