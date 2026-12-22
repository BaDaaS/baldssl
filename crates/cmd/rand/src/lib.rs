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
//!
//! The crate is a library, whose [`Rand`] the `baldssl` binary runs, and a
//! binary, `baldssl-rand`, that runs it alone.

use std::ffi::OsString;

use baldssl_core::{Error, Result};
use baldssl_os::Access;

use baldssl_cli::{
    args::{self, Kind, Spec, Unknown},
    line::{Apps as _, Line, RandOptions},
    outputs::Outputs,
    random::{Form, Newline, RandomOutput},
};

/// The name of the command.
const COMMAND: &str = "rand";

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

/// `baldssl rand`, as a [`Command`](baldssl_cli::command::Command).
pub struct Rand;

impl baldssl_cli::command::Command for Rand {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "Generate random bytes";

    /// The world is not used: `rand` draws nothing itself, and its output
    /// is drawn from the world's source when it is written.
    fn run<W>(
        args: &[OsString],
        _world: &mut W,
        out: &mut Outputs,
    ) -> Result<()>
    where
        W: baldssl_cli::command::World,
    {
        run(args, out)
    }
}

#[cfg(test)]
mod tests;
