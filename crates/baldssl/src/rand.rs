//! `baldssl rand`: random bytes from the operating system, written as
//! `openssl rand` writes them (`apps/rand.c`).
//!
//! `rand [num]` writes `num` bytes: raw, in lower-case hexadecimal followed
//! by a newline (`-hex`), or in base64 in lines of 64 characters
//! (`-base64`); the last of `-hex` and `-base64` wins. `-n` (OpenSSL 4.1)
//! drops the newline after `-hex`. Without `num`, nothing is written but
//! that newline. `num` is read as OpenSSL reads it: decimal, or octal after
//! a `0`, and positive (the `x` of `0x10` is read as a suffix, and refused); a
//! suffix `K`, `M`, `G` or `T` multiplies it by `1024`, `1024^2`, `1024^3`
//! or `1024^4`, in upper case only; `max` is `2^61 - 1` bytes, about the
//! most a DRBG (deterministic random bit generator) instance gives. OpenSSL
//! 3.0 has neither the suffixes nor `max`, and reads `0x10` and `+5`, which
//! the later lines refuse; a build for it reads the count as they do.
//!
//! The bytes are drawn when the output is written, a chunk at a time
//! ([`RandomOutput`]), so memory does not grow with `num`.

use std::ffi::OsString;

use baldssl_core::{Error, Result, hex};
use baldssl_crypto::os_rng;
use baldssl_fs::Access;

use crate::{
    args::{self, Kind, Spec, Unknown},
    enc::{self, Layout},
    line::{Apps as _, Line, RandOptions},
    outputs::Outputs,
};

/// The name of the command.
const COMMAND: &str = "rand";

/// The bytes drawn and written at a time: 1024 lines of base64 (48 bytes
/// each), so that chunks encode on whole lines, and below OpenSSL's draws
/// of `2^16` bytes (`buflen` in `apps/rand.c`). The size of a draw does
/// not show in random output.
const CHUNK: usize = 48 * 1024;

/// `max`: `UINT64_MAX >> 3` in `apps/rand.c`, `2^61 - 1` bytes (its
/// comment says `2^61`, the limit of one DRBG instance), and the cap on a
/// count with a suffix.
const MAX_BYTES: u64 = u64::MAX >> 3;

/// The operand that asks for [`MAX_BYTES`].
const MAX_OPERAND: &[u8] = b"max";

/// What `apps/rand.c` prints before a suffix it does not know.
const INVALID_SUFFIX: &str = "Invalid size suffix";

/// What `apps/rand.c` prints after a count whose suffix overflows 64 bits.
const SUFFIX_OVERFLOWS: &str = "bytes with suffix overflows";

/// What `apps/rand.c` prints for a count with a suffix above [`MAX_BYTES`].
const EXCEEDS_MAX: &str = "Request exceeds max allowed output";

/// An option of `baldssl rand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-out`.
    Out(OsString),
    /// `-base64`.
    Base64,
    /// `-hex`.
    Hex,
    /// `-n` (OpenSSL 4.1).
    NoNewline,
    /// An option of OpenSSL's that baldssl does not implement, by name.
    Unsupported(&'static str),
}

/// The options every release line declares (`rand_options`,
/// `apps/rand.c`), with the randomness and provider options of
/// `OPT_R_OPTIONS` and `OPT_PROV_OPTIONS`.
const SPECS: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output file",
    },
    Spec {
        name: "base64",
        kind: Kind::Flag(Opt::Base64),
        help: "Base64 encode output",
    },
    Spec {
        name: "hex",
        kind: Kind::Flag(Opt::Hex),
        help: "Hex encode output",
    },
    Spec {
        name: "rand",
        kind: Kind::Value(|_| Opt::Unsupported("rand")),
        help: "Files to seed the generator from (unsupported)",
    },
    Spec {
        name: "writerand",
        kind: Kind::Value(|_| Opt::Unsupported("writerand")),
        help: "Write random data to a file (unsupported)",
    },
    Spec {
        name: "provider-path",
        kind: Kind::Value(|_| Opt::Unsupported("provider-path")),
        help: "Provider load path (unsupported)",
    },
    Spec {
        name: "provider",
        kind: Kind::Value(|_| Opt::Unsupported("provider")),
        help: "Provider to load (unsupported)",
    },
    Spec {
        name: "provparam",
        kind: Kind::Value(|_| Opt::Unsupported("provparam")),
        help: "Provider parameter (unsupported)",
    },
    Spec {
        name: "propquery",
        kind: Kind::Value(|_| Opt::Unsupported("propquery")),
        help: "Property query (unsupported)",
    },
];

/// `-engine`, declared by the 3.x lines ([`RandOptions::Engine`]).
const ENGINE: Spec<Opt> = Spec {
    name: "engine",
    kind: Kind::Value(|_| Opt::Unsupported("engine")),
    help: "Use engine (unsupported)",
};

/// `-n`, declared from 4.1 ([`RandOptions::NoNewline`]).
const NO_NEWLINE: Spec<Opt> = Spec {
    name: "n",
    kind: Kind::Flag(Opt::NoNewline),
    help: "Do not output the trailing newline",
};

/// The options of this release line: [`SPECS`], and the one
/// [`Line::RAND_OPTIONS`] adds.
fn specs() -> Vec<Spec<Opt>> {
    let mut specs = SPECS.to_vec();
    match Line::RAND_OPTIONS {
        RandOptions::Engine => specs.push(ENGINE),
        RandOptions::Neither => {}
        RandOptions::NoNewline => specs.push(NO_NEWLINE),
    }
    specs
}

/// How the bytes are written; the last of `-hex` and `-base64` wins, as
/// both set `format` in `apps/rand.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// The bytes themselves.
    Raw,
    /// Lower-case hexadecimal, two digits a byte (`-hex`).
    Hex,
    /// Base64 in lines of 64 characters (`-base64`).
    Base64,
}

/// Whether `-hex` ends with a newline. `-n` only moves it down: no option
/// brings it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Newline {
    /// Dropped (`-n`).
    Dropped,
    /// Written, the default.
    Written,
}

/// What `rand` writes, described rather than drawn: `count` random bytes
/// in `form`, drawn [`CHUNK`] bytes at a time when the output is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RandomOutput {
    /// How many bytes.
    count: u64,
    /// How they are written.
    form: Form,
    /// Whether `-hex` ends with a newline.
    newline: Newline,
}

impl RandomOutput {
    /// The chunks of the output, each drawn when it is asked for.
    pub(crate) fn chunks(self) -> RandomChunks {
        RandomChunks {
            output: self,
            left: self.count,
            phase: Phase::Drawing,
        }
    }
}

/// Where [`RandomChunks`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Bytes are left to draw.
    Drawing,
    /// The newline after `-hex` is left.
    Ending,
    /// Everything was given.
    Done,
}

/// The chunks of a [`RandomOutput`]: at most [`CHUNK`] bytes drawn each,
/// then the newline of `-hex`.
#[derive(Debug)]
pub(crate) struct RandomChunks {
    /// What is written.
    output: RandomOutput,
    /// The bytes left to draw.
    left: u64,
    /// Where it is.
    phase: Phase,
}

impl Iterator for RandomChunks {
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Result<Vec<u8>>> {
        match self.phase {
            Phase::Drawing if self.left > 0 => Some(self.draw()),
            Phase::Drawing => {
                self.phase = Phase::Ending;
                self.next()
            }
            Phase::Ending => {
                self.phase = Phase::Done;
                match (self.output.form, self.output.newline) {
                    (Form::Hex, Newline::Written) => Some(Ok(b"\n".to_vec())),
                    (Form::Hex, Newline::Dropped)
                    | (Form::Raw | Form::Base64, _) => None,
                }
            }
            Phase::Done => None,
        }
    }
}

impl RandomChunks {
    /// The next chunk: up to [`CHUNK`] bytes drawn, then written in the
    /// output's form.
    fn draw(&mut self) -> Result<Vec<u8>> {
        // At most CHUNK, which a usize holds: the fallback is never taken.
        let len = usize::try_from(self.left).map_or(CHUNK, |l| l.min(CHUNK));
        let mut bytes = vec![0u8; len];
        if let Err(e) = os_rng::fill(&mut bytes) {
            self.phase = Phase::Done;
            return Err(e.into());
        }
        self.left -= baldssl_core::num::usize_to_u64(len);
        Ok(match self.output.form {
            Form::Raw => bytes,
            Form::Hex => hex::plain(&bytes, hex::Case::Lower).into_bytes(),
            Form::Base64 => enc::encode(&bytes, Layout::Lines),
        })
    }
}

/// The multiplier a suffix names, as a shift: `K`, `M`, `G` and `T`,
/// powers of 1024, in upper case only.
fn suffix_shift_opt(suffix: u8) -> Option<u32> {
    match suffix {
        b'K' => Some(10),
        b'M' => Some(20),
        b'G' => Some(30),
        b'T' => Some(40),
        _ => None,
    }
}

/// A usage error whose first line OpenSSL prints without the command's
/// name (`BIO_printf(bio_err, ...)` before `goto opthelp`): the lines go to
/// standard error here, and the failure carries nothing more.
fn bare_usage(out: &mut Outputs, line: &[u8]) -> Error {
    out.diagnostic(line);
    out.diagnostic(format!("{COMMAND}: Use -help for summary."));
    Error::Reported {
        code: 1,
        output: Vec::new(),
    }
}

/// The count `operand` asks for, as `apps/rand.c` reads it: `max`, or
/// digits with an optional suffix of one character, read by `opt_long`,
/// positive, and with a suffix at most [`MAX_BYTES`].
///
/// # Errors
///
/// OpenSSL's usage errors: an unknown or longer suffix, a number
/// `opt_long` cannot read, a count that is not positive, and a count with
/// a suffix that overflows or passes [`MAX_BYTES`].
fn count(operand: &OsString, out: &mut Outputs) -> Result<u64> {
    let bytes = operand.as_encoded_bytes();
    if bytes == MAX_OPERAND {
        return Ok(MAX_BYTES);
    }
    let digits_end = bytes
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(bytes.len());
    let (digits, suffix) = bytes.split_at(digits_end);
    let shift = match suffix {
        [] => 0,
        [first, rest @ ..] => {
            let (Some(shift), []) = (suffix_shift_opt(*first), rest) else {
                let line = [INVALID_SUFFIX.as_bytes(), b" ", suffix].concat();
                return Err(bare_usage(out, &line));
            };
            shift
        }
    };
    let digits = OsString::from(String::from_utf8_lossy(digits).into_owned());
    let num = args::intmax(COMMAND, &digits)?;
    let Ok(num) = u64::try_from(num) else {
        return Err(args::opthelp(COMMAND, None));
    };
    if num == 0 {
        return Err(args::opthelp(COMMAND, None));
    }
    if shift == 0 {
        return Ok(num);
    }
    if u64::MAX >> shift < num {
        let line = format!("{num} {SUFFIX_OVERFLOWS}");
        return Err(bare_usage(out, line.as_bytes()));
    }
    let scaled = num << shift;
    if scaled > MAX_BYTES {
        return Err(bare_usage(out, EXCEEDS_MAX.as_bytes()));
    }
    Ok(scaled)
}

/// Records the random output `raw` asks for.
///
/// # Errors
///
/// Usage errors and unsupported options; randomness fails when the output
/// is written.
pub(crate) fn run(raw: &[OsString], out: &mut Outputs) -> Result<()> {
    let specs = specs();
    let parsed = args::parse_line(COMMAND, raw, &specs, Unknown::Refused)?;
    parsed.check_at_most_one_operand(COMMAND)?;
    let (opts, operands, pending) = parsed.split();
    let mut form = Form::Raw;
    let mut newline = Newline::Written;
    let mut output = None;
    for given in opts {
        match given.option {
            Opt::Help => {
                out.stdout(args::usage(COMMAND, &specs));
                return Ok(());
            }
            Opt::Out(v) => output = Some(v),
            Opt::Base64 => form = Form::Base64,
            Opt::Hex => form = Form::Hex,
            Opt::NoNewline => newline = newline.min(Newline::Dropped),
            Opt::Unsupported(option) => {
                return Err(Error::unsupported(format!("{COMMAND} -{option}")));
            }
        }
    }
    pending.read(COMMAND, &mut Vec::new())?;
    // At most one operand is left (checked above); none asks for nothing.
    let count = match operands.first() {
        None => 0,
        Some(operand) => count(operand, out)?,
    };
    out.generated(
        output.as_deref(),
        Access::Default,
        RandomOutput {
            count,
            form,
            newline,
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests;
