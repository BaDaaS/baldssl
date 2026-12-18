//! `baldssl-pkeyutl`: the `pkeyutl` command of baldssl alone, as
//! `baldssl pkeyutl` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_pkeyutl::Pkeyutl>()
}
