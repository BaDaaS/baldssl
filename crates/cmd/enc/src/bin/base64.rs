//! `baldssl-base64`: the `base64` command of baldssl alone, as
//! `baldssl base64` runs it (`apps/enc.c` answers to both names).

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_enc::Base64>()
}
