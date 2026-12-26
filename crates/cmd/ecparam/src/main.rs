//! `baldssl-ecparam`: the `ecparam` command of baldssl alone, as `baldssl ecparam` runs
//! it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_ecparam::Ecparam>()
}
