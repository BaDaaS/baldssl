//! `baldssl-verify`: the `verify` command of baldssl alone, as
//! `baldssl verify` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_verify::Verify>()
}
