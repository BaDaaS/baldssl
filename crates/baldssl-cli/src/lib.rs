//! What the commands of `baldssl` share, as OpenSSL's applications share
//! `apps/lib`: the option parser ([`args`]), what a command writes
//! ([`outputs`]), reading inputs ([`input`]) and loading credentials
//! ([`load`]), the certificate directories of `-CApath` ([`hash_dir`]), what `req` and `x509` share to issue certificates
//! ([`issuing`]), the key options of `genpkey` and `req` ([`keygen`]), digest names ([`digest`]), random output ([`random`]), base64
//! in lines ([`wrapped_base64`]), the release line the commands imitate
//! ([`line`](mod@line)), which one Cargo feature chooses, and the effects a
//! command performs on the world, typed ([`world`]).
//!
//! A command records what it writes in an [`outputs::Outputs`] and does no
//! output itself; [`finish`] writes it and gives the exit code, so every
//! binary reports errors the same way.
//!
//! Terms: DER (Distinguished Encoding Rules, [X.690]) and PEM
//! (Privacy-Enhanced Mail, [RFC 7468]) encodings; a DRBG (deterministic
//! random bit generator, [NIST SP 800-90A]).
//!
//! Exit codes: 0 on success, 1 on any error, 2 when an input file is missing.
//!
//! [X.690]: https://www.itu.int/rec/T-REC-X.690
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [NIST SP 800-90A]: https://csrc.nist.gov/pubs/sp/800/90/a/r1/final

pub mod args;
pub mod command;
pub mod digest;
pub mod error;
pub mod hash_dir;
pub mod input;
pub mod issuing;
pub mod keygen;
pub mod line;
pub mod load;
pub mod outputs;
pub mod provider;
pub mod random;
pub mod subj;
pub mod world;
pub mod wrapped_base64;

use std::process::ExitCode;

use crate::error::{Error, Result};
use baldssl_crypto::randomness::Randomness;

use crate::outputs::Outputs;

/// Writes what a command recorded in `out` and gives the exit code of its
/// `outcome`. An error is written to standard error after the command's
/// name, `command`, as `<command>: <error>`; a failure the command reported
/// itself ([`Error::Reported`]) adds nothing there, and what it had for
/// standard output still goes there. Random output is drawn from
/// `randomness`.
#[allow(
    clippy::disallowed_methods,
    reason = "finish carries out what a command recorded: it writes the \
              outputs and the error"
)]
pub fn finish<R>(
    command: &str,
    outcome: Result<()>,
    out: Outputs,
    randomness: &mut R,
) -> ExitCode
where
    R: Randomness,
{
    let (extra, outcome) = match outcome {
        Ok(()) => (Vec::new(), Ok(ExitCode::SUCCESS)),
        Err(Error::Reported { code, output }) => {
            (output, Ok(ExitCode::from(code)))
        }
        Err(e) => (Vec::new(), Err(e)),
    };
    // What the command recorded before failing is written all the same,
    // as OpenSSL had written it by then.
    match out.apply(&extra, randomness).and(outcome) {
        Ok(code) => code,
        Err(e) => {
            // Nothing more to do if standard error is gone.
            let _ = baldssl_os::write_stderr(
                format!("{command}: {e}\n").as_bytes(),
            );
            ExitCode::from(e.exit_code())
        }
    }
}
