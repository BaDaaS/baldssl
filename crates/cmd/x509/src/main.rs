//! `baldssl-x509`: the `x509` command of baldssl alone, as
//! `baldssl x509` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_x509::X509>()
}
