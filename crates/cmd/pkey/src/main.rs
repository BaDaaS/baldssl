//! `baldssl-pkey`: the `pkey` command of baldssl alone, as
//! `baldssl pkey` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_pkey::PkeyCommand>()
}
