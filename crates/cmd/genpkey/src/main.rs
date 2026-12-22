//! `baldssl-genpkey`: the `genpkey` command of baldssl alone, as
//! `baldssl genpkey` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_genpkey::Genpkey>()
}
