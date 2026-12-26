//! `baldssl prime`: tests numbers for primality and generates primes, as
//! `openssl prime` does (`apps/prime.c`).
//!
//! `prime [number...]` writes, for each number, the number in upper-case
//! hexadecimal (as `BN_print` writes it), then ` (<number>) is prime` or
//! ` (<number>) is not prime`. The numbers are decimal, or hexadecimal with
//! `-hex`. The test is OpenSSL's `BN_check_prime`
//! ([`PrimalityVartime::check_prime_vartime`]): composites are found with
//! certainty, and a number reported prime is prime but with a probability
//! of at most $2^{-128}$, the Miller-Rabin bases drawn from the world's
//! randomness.
//!
//! `prime -generate -bits n` writes a random prime of exactly `n` bits,
//! decimal, or hexadecimal with `-hex` as `BN_bn2hex` writes it (whole
//! bytes, upper case); `-safe` asks for a safe prime, `p` with `(p - 1) / 2`
//! prime. The generation is OpenSSL's `BN_generate_prime_ex`
//! ([`PrimeGenerationVartime::generate_prime_vartime`]). `-checks` is read
//! and ignored, as OpenSSL ignores it.
//!
//! The release lines differ ([`baldssl_cli::line::Apps`]): how a number is read
//! (`PRIME_VALUE`), what follows a number that cannot be read
//! (`PRIME_UNREADABLE`), what is said without a number
//! (`PRIME_MISSING_NUMBERS`), and `-in`, which reads the numbers from files,
//! one a line (`PRIME_OPTIONS`).
//!
//! The crate is a library, whose [`Prime`] the `baldssl` binary runs, and a
//! binary, `baldssl-prime`, that runs it alone.

use std::ffi::{OsStr, OsString};

use baldssl_cli::error::{Error, Result};
use baldssl_crypto::randomness::Randomness;
use baldssl_math::{
    bignum::{
        BigUint,
        prime::{
            Primality, PrimalityVartime, PrimeGenerationVartime, PrimeKind,
        },
    },
    numeral::{FromDecimal, FromHex, ToDecimal, ToHex},
};

use baldssl_cli::{
    args::{self, IntKind, Kind, Spec, Unknown},
    command::World,
    line::{
        Apps as _, Line, PrimeMissingNumbers, PrimeOptions, PrimeUnreadable,
        PrimeValue,
    },
    outputs::Outputs,
};

/// The name of the command.
const COMMAND: &str = "prime";

/// What `apps/prime.c` says before a number it cannot read, in brackets.
const FAILED_TO_PROCESS: &str = "Failed to process value";

/// What `apps/prime.c` says without a number to test, on the lines that
/// say it ([`PrimeMissingNumbers::Said`]).
const MISSING_NUMBERS: &str = "Missing number (s) to check";

/// What `apps/prime.c` says of `-generate` without `-bits`.
const SPECIFY_BITS: &str = "Specify the number of bits.";

/// What `apps/prime.c` says when `BN_generate_prime_ex` fails.
const FAILED_TO_GENERATE: &str = "Failed to generate prime.";

/// What `apps/prime.c` says of a file of `-in` it cannot open.
const ERROR_OPENING: &str = "Error opening file";

/// `BUFSIZE` in `apps/prime.c` (3.6 and later): the buffer `-in` reads a
/// line into, "consistent with RSA modulus size limit and the size of
/// plausible individual primes". `BIO_get_line` reads at most one byte
/// less, and a line that fills it without its newline is too long.
const LINE_BUFFER: usize = 4098;

/// The most a line of `-in` holds that `BIO_get_line` reads at once,
/// `BUFSIZE - 1`.
const LINE_READ: usize = LINE_BUFFER - 1;

/// The most digits a number of `-in` has, `BUFSIZE - 2`, as the message
/// for a longer one says.
const LINE_DIGITS: usize = LINE_BUFFER - 2;

/// The exit code of `apps/prime.c` after a failure: `ret = 1`.
const FAILED: u8 = 1;

/// An option of `baldssl prime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-bits`: the size of the prime to generate.
    Bits(OsString),
    /// `-checks`: read and ignored, as OpenSSL ignores it.
    Checks(OsString),
    /// `-hex`.
    Hex,
    /// `-generate`.
    Generate,
    /// `-safe`.
    Safe,
    /// `-in` (3.6 and later): the operands are files of numbers.
    InFiles,
    /// An option of OpenSSL's that baldssl does not implement, by name.
    Unsupported(&'static str),
}

/// `-help`, `-bits` and `-checks`, which every line declares first.
const GENERAL: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "bits",
        kind: Kind::Value(Opt::Bits),
        help: "Size of number in bits",
    },
    Spec {
        name: "checks",
        kind: Kind::Value(Opt::Checks),
        help: "Number of checks",
    },
];

/// `-hex` with its description to 3.5, among the output options.
const HEX_OUTPUT: Spec<Opt> = Spec {
    name: "hex",
    kind: Kind::Flag(Opt::Hex),
    help: "Hex output",
};

/// `-hex` with its description from 3.6, among the general options.
const HEX_FORMAT: Spec<Opt> = Spec {
    name: "hex",
    kind: Kind::Flag(Opt::Hex),
    help: "Enables hex format for output from prime generation or input to \
           primality checking",
};

/// `-in`, from 3.6 ([`PrimeOptions::InFiles`]).
const IN_FILES: Spec<Opt> = Spec {
    name: "in",
    kind: Kind::Flag(Opt::InFiles),
    help: "Provide file names containing numbers for primality checking",
};

/// `-generate` and `-safe`, the output options every line declares.
const OUTPUT: &[Spec<Opt>] = &[
    Spec {
        name: "generate",
        kind: Kind::Flag(Opt::Generate),
        help: "Generate a prime",
    },
    Spec {
        name: "safe",
        kind: Kind::Flag(Opt::Safe),
        help: "When used with -generate, generate a safe prime",
    },
];

/// The provider options of `OPT_PROV_OPTIONS`, which baldssl does not
/// implement.
const PROVIDER: &[Spec<Opt>] = &[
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
        help: "Set a provider key-value parameter (unsupported)",
    },
    Spec {
        name: "propquery",
        kind: Kind::Value(|_| Opt::Unsupported("propquery")),
        help: "Property query used when fetching algorithms (unsupported)",
    },
];

/// The options of this release line, in the order of its `prime_options`.
fn specs() -> Vec<Spec<Opt>> {
    let mut specs = GENERAL.to_vec();
    match Line::PRIME_OPTIONS {
        PrimeOptions::Base => {
            specs.push(HEX_OUTPUT);
            specs.extend_from_slice(OUTPUT);
        }
        PrimeOptions::InFiles => {
            specs.extend([HEX_FORMAT, IN_FILES]);
            specs.extend_from_slice(OUTPUT);
        }
    }
    specs.extend_from_slice(PROVIDER);
    specs
}

/// A number to test, as `BN_dec2bn` or `BN_hex2bn` reads it: a magnitude,
/// negative only when it is not zero (`BN_dec2bn` sets the sign of a
/// nonzero number alone).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Value {
    /// Whether it is below zero.
    negative: bool,
    /// Its absolute value.
    magnitude: BigUint,
}

/// The base a number is read and written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    /// Decimal digits.
    Decimal,
    /// Hexadecimal digits, in either case (`-hex`).
    Hexadecimal,
}

impl Base {
    /// Whether `byte` is a digit of this base.
    fn is_digit(self, byte: u8) -> bool {
        match self {
            Base::Decimal => byte.is_ascii_digit(),
            Base::Hexadecimal => byte.is_ascii_hexdigit(),
        }
    }

    /// The value of `digits`, which are digits of this base.
    fn read_opt(self, digits: &[u8]) -> Option<BigUint> {
        let text = core::str::from_utf8(digits).ok()?;
        match self {
            Base::Decimal => BigUint::from_decimal(text).ok(),
            Base::Hexadecimal => BigUint::from_hex(text).ok(),
        }
    }

    /// `n` as `apps/prime.c` writes a generated prime: `BN_bn2dec`, or
    /// `BN_bn2hex`, which writes whole bytes in upper case (`0D` for 13).
    fn write(self, n: &BigUint) -> String {
        match self {
            Base::Decimal => n.to_decimal(),
            Base::Hexadecimal => {
                let hex = n.to_hex().to_ascii_uppercase();
                if hex.len() % 2 == 1 {
                    format!("0{hex}")
                } else {
                    hex
                }
            }
        }
    }
}

/// The number `text` is, as this line reads it (`Apps::PRIME_VALUE`),
/// or `None` when it cannot be read.
fn value_opt(text: &[u8], base: Base) -> Option<Value> {
    match Line::PRIME_VALUE {
        // `check_num`, then `BN_dec2bn` or `BN_hex2bn` on all of it; the
        // empty string passes `check_num` and fails the conversion.
        PrimeValue::Whole => {
            if !text.iter().all(|&b| base.is_digit(b)) {
                return None;
            }
            let magnitude = base.read_opt(text)?;
            Some(Value {
                negative: false,
                magnitude,
            })
        }
        // `BN_dec2bn` or `BN_hex2bn` alone: an optional `-`, then the
        // longest prefix of digits, at least one.
        PrimeValue::Prefix => {
            let (minus, rest) = match text.split_first() {
                Some((b'-', rest)) => (true, rest),
                _ => (false, text),
            };
            let end = rest
                .iter()
                .position(|&b| !base.is_digit(b))
                .unwrap_or(rest.len());
            let magnitude = base.read_opt(rest.get(..end)?)?;
            let negative = minus && magnitude != BigUint::from(0u8);
            Some(Value {
                negative,
                magnitude,
            })
        }
    }
}

/// What testing one number gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tested {
    /// It was read and tested, and its line written.
    Written,
    /// It could not be read; the failure is written.
    Unreadable,
}

/// Tests `text` and writes its line (`process_num` in `apps/prime.c`):
/// `BN_print`'s upper-case hexadecimal, a `-` first for a negative number,
/// then ` (<text>) is prime` or ` is not prime`. A number below 2 is not
/// prime ([`PrimalityVartime::check_prime_vartime`]); a negative one is
/// not either, as `BN_check_prime` compares it with 1.
///
/// # Errors
///
/// The randomness's failure.
fn test<R>(
    text: &[u8],
    base: Base,
    randomness: &mut R,
    out: &mut Outputs,
) -> Result<Tested>
where
    R: Randomness,
{
    let Some(value) = value_opt(text, base) else {
        out.diagnostic(
            [FAILED_TO_PROCESS.as_bytes(), b" (", text, b")"].concat(),
        );
        return Ok(Tested::Unreadable);
    };
    let primality = if value.negative {
        Primality::Composite
    } else {
        value
            .magnitude
            .check_prime_vartime(|bytes| randomness.fill(bytes))?
    };
    let sign: &[u8] = if value.negative { b"-" } else { b"" };
    let verdict: &[u8] = match primality {
        Primality::ProbablyPrime => b") is prime\n",
        Primality::Composite => b") is not prime\n",
    };
    let shown = value.magnitude.to_hex().to_ascii_uppercase();
    out.stdout([sign, shown.as_bytes(), b" (", text, verdict].concat());
    Ok(Tested::Written)
}

/// The numbers of a file of `-in`, as `apps/prime.c` reads them: lines of
/// at most [`LINE_READ`] bytes (`BIO_get_line`), each cut at its first
/// character that is not a hexadecimal digit, whatever the base. A line
/// that fills the buffer without its newline is too long: it is reported,
/// and skipped with every following read of a full buffer.
fn file_lines(contents: &[u8]) -> Vec<FileLine<'_>> {
    let mut lines = Vec::new();
    let mut rest = contents;
    let mut skipping = false;
    while !rest.is_empty() {
        let limit = rest.len().min(LINE_READ);
        let end = rest
            .iter()
            .take(limit)
            .position(|&b| b == b'\n')
            .map_or(limit, |newline| newline + 1);
        let (line, after) = rest.split_at(end);
        rest = after;
        let full = line.len() == LINE_READ;
        if skipping {
            // `while (BIO_get_line(...) == BUFSIZE - 1)`: a full read goes
            // on skipping, and the first shorter one ends it, skipped too.
            skipping = full;
            continue;
        }
        if full && line.last() != Some(&b'\n') {
            lines.push(FileLine::TooLong);
            skipping = true;
            continue;
        }
        let digits = line
            .iter()
            .position(|b| !b.is_ascii_hexdigit())
            .unwrap_or(line.len());
        lines.push(FileLine::Number(line.get(..digits).unwrap_or_default()));
    }
    lines
}

/// A line of a file of `-in`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileLine<'a> {
    /// The digits it starts with.
    Number(&'a [u8]),
    /// Over [`LINE_DIGITS`] digits.
    TooLong,
}

/// Tests the numbers of the operands, or of the files they name with
/// `-in`, writing a line for each.
///
/// # Errors
///
/// [`Error::Reported`] with exit code 1 after a number that cannot be read,
/// on the lines that stop there (`Apps::PRIME_UNREADABLE`); the
/// randomness's failure.
fn test_all<W>(
    operands: &[OsString],
    base: Base,
    in_files: bool,
    world: &mut W,
    out: &mut Outputs,
) -> Result<()>
where
    W: World,
{
    let stop = |tested| match (tested, Line::PRIME_UNREADABLE) {
        (Tested::Unreadable, PrimeUnreadable::Stops) => Err(Error::Reported {
            code: FAILED,
            output: Vec::new(),
        }),
        (Tested::Unreadable, PrimeUnreadable::Skipped)
        | (Tested::Written, _) => Ok(()),
    };
    for operand in operands {
        let name = operand.as_encoded_bytes();
        if !in_files {
            stop(test(name, base, world.randomness(), out)?)?;
            continue;
        }
        // `bio_open_default_quiet`: `-` is standard input.
        let path = (name != b"-").then_some(operand.as_os_str());
        let Ok(contents) = world.read_input(path) else {
            out.diagnostic([ERROR_OPENING.as_bytes(), b" ", name].concat());
            continue;
        };
        for line in file_lines(&contents) {
            match line {
                FileLine::Number(digits) => {
                    stop(test(digits, base, world.randomness(), out)?)?;
                }
                FileLine::TooLong => out.diagnostic(
                    [
                        b"Value in ".as_slice(),
                        name,
                        format!(
                            " is over the maximum size ({LINE_DIGITS} digits)"
                        )
                        .as_bytes(),
                    ]
                    .concat(),
                ),
            }
        }
    }
    Ok(())
}

/// Generates a prime of `bits` bits, of `kind`, and writes it in `base`.
///
/// # Errors
///
/// [`Error::Reported`] with exit code 1, after OpenSSL's message, when
/// `bits` was not given, or the generation fails (too few bits for the
/// kind, or the randomness).
fn generate<R>(
    bits: Option<usize>,
    kind: PrimeKind,
    base: Base,
    randomness: &mut R,
    out: &mut Outputs,
) -> Result<()>
where
    R: Randomness,
{
    let failed = |out: &mut Outputs, message: &str| {
        out.diagnostic(message);
        Error::Reported {
            code: FAILED,
            output: Vec::new(),
        }
    };
    let Some(bits) = bits else {
        return Err(failed(out, SPECIFY_BITS));
    };
    let Ok(prime) = BigUint::generate_prime_vartime(
        bits,
        kind,
        |bytes| randomness.fill(bytes),
        &mut (),
    ) else {
        return Err(failed(out, FAILED_TO_GENERATE));
    };
    out.stdout(format!("{}\n", base.write(&prime)));
    Ok(())
}

/// `-bits`' value as `opt_next` checks a positive `int` (`+int`), as a size.
///
/// # Errors
///
/// OpenSSL's usage errors for a value that is not a positive `int`.
fn positive(name: &str, value: &OsStr) -> Result<usize> {
    let n = args::int(COMMAND, name, value, IntKind::Positive)?;
    // A positive i32 fits a usize on every target baldssl builds for.
    usize::try_from(n).map_err(|_| args::opthelp(COMMAND, None))
}

/// Runs `prime` with `raw` in `world`.
///
/// # Errors
///
/// Usage errors and unsupported options, and the failures of testing and
/// generating.
pub(crate) fn run<W>(
    raw: &[OsString],
    world: &mut W,
    out: &mut Outputs,
) -> Result<()>
where
    W: World,
{
    let specs = specs();
    let parsed = args::parse_line(COMMAND, raw, &specs, Unknown::Refused)?;
    // Whether operands are refused depends on `-generate`, read below.
    let operands_refused = parsed.check_no_operands(COMMAND);
    let (options, operands, pending) = parsed.split();
    let mut base = Base::Decimal;
    let mut generating = false;
    let mut kind = PrimeKind::Any;
    let mut bits = None;
    let mut in_files = false;
    for given in options {
        match given.option {
            Opt::Help => {
                out.stdout(args::usage(COMMAND, &specs));
                return Ok(());
            }
            Opt::Bits(value) => bits = Some(positive("bits", &value)?),
            Opt::Checks(value) => {
                positive("checks", &value)?;
            }
            Opt::Hex => base = Base::Hexadecimal,
            Opt::Generate => generating = true,
            Opt::Safe => kind = PrimeKind::Safe,
            Opt::InFiles => in_files = true,
            Opt::Unsupported(option) => {
                return Err(Error::unsupported(format!("{COMMAND} -{option}")));
            }
        }
    }
    pending.read(COMMAND, &mut Vec::new())?;
    if generating {
        operands_refused?;
        return generate(bits, kind, base, world.randomness(), out);
    }
    if operands.is_empty() {
        return Err(match Line::PRIME_MISSING_NUMBERS {
            PrimeMissingNumbers::HintOnly => args::opthelp(COMMAND, None),
            PrimeMissingNumbers::Said => {
                args::opthelp_after(COMMAND, out, MISSING_NUMBERS.as_bytes())
            }
        });
    }
    test_all(&operands, base, in_files, world, out)
}

/// `baldssl prime`, as a [`Command`](baldssl_cli::command::Command).
pub struct Prime;

impl baldssl_cli::command::Command for Prime {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "Compute prime numbers";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: World,
    {
        run(args, world, out)
    }
}

#[cfg(test)]
mod tests;
