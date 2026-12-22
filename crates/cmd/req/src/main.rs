//! `baldssl-req`: the `req` command of baldssl alone, as
//! `baldssl req` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_req::Req>()
}
