//! `baldssl-dgst`: the `dgst` command of baldssl alone, as
//! `baldssl dgst` runs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    baldssl_cli::command::run_main::<baldssl_cmd_dgst::Dgst>()
}
