//! `baldssl genrsa`: generates an RSA private key, as `openssl genrsa` does
//! (`apps/genrsa.c`).
//!
//! `genrsa [numbits]` writes a new RSA key of `numbits` bits (2048 by
//! default) in PEM: PKCS#8, or the traditional `RSA PRIVATE KEY` with
//! `-traditional`, to standard output or to the file `-out` names, which
//! only its owner may read. The public exponent is 65537 (`-F4`, `-f4`) or
//! 3 (`-3`), the last given winning; `-primes` asks for more than two
//! primes. The key is generated as `openssl genpkey` generates it
//! ([`KeyParameters`] with the `rsa_keygen_*` options), so OpenSSL's choice
//! between FIPS 186-5's generation and the multi-prime one, and its limits,
//! are those of `genpkey`.
//!
//! `genrsa` is quiet unless `-verbose` is given (`static int verbose = 0`);
//! verbose, it writes `Generating RSA key with <numbits> bits`
//! (`app_keygen`), a character per step of the generation (`progress_cb`),
//! and `e is <decimal> (0x<hexadecimal>)`.
//!
//! The release lines differ in their options (`GENRSA_OPTIONS`), in what
//! they say of a size of 0 bits or fewer (`GENRSA_NONPOSITIVE_BITS`), and of
//! a second operand (`GENRSA_EXTRA_OPERANDS`), all items of
//! [`baldssl_cli::line::Apps`].
//!
//! The crate is a library, whose [`Genrsa`] the `baldssl` binary runs, and
//! a binary, `baldssl-genrsa`, that runs it alone.

use std::ffi::{OsStr, OsString};

use baldssl_cli::error::{Error, Result};
use baldssl_core::pem;
use baldssl_math::{
    bignum::{
        BigUint,
        prime::progress::{Progress, Step},
    },
    numeral::{ToDecimal, ToHex},
};
use baldssl_os::Access;
use baldssl_pkey::{RsaGenerationVartime, RsaPrivateKey};

use baldssl_cli::{
    args::{self, IntKind, Kind, Spec, Unknown},
    command::World,
    keygen::{KeyParameters, KeySpec},
    line::{
        Apps as _, GenrsaExtraOperands, GenrsaOptions, Line, NonPositiveBits,
    },
    outputs::Outputs,
};

/// The name of the command.
const COMMAND: &str = "genrsa";

/// `DEFBITS` in `apps/genrsa.c`: the size without an operand.
const DEFAULT_BITS: i32 = 2048;

/// `RSA_MIN_MODULUS_BITS` (`include/crypto/rsa.h`): the smallest size
/// `EVP_PKEY_CTX_set_rsa_keygen_bits` takes.
const MIN_BITS: i32 = 512;

/// `OPENSSL_RSA_MAX_MODULUS_BITS` (`include/openssl/rsa.h`): above it,
/// `genrsa` warns ([`LARGE_KEY_WARNING`]) and goes on.
const MAX_RECOMMENDED_BITS: i32 = 16384;

/// The warning of `apps/genrsa.c` for a size above
/// [`MAX_RECOMMENDED_BITS`], before and after the size.
const LARGE_KEY_WARNING: (&str, &str) = (
    "Warning: It is not recommended to use more than 16384 bit for RSA \
     keys.\n         Your key size is ",
    "! Larger key size may behave not as expected.",
);

/// What `apps/genrsa.c` says when the size is refused.
const ERROR_SETTING_LENGTH: &str = "Error setting RSA length";

/// What `apps/genrsa.c` says of a size of 0 bits or fewer from 4.0, before
/// the size ([`NonPositiveBits::Said`]).
const INVALID_BITS: &str = "Invalid number of bits:";

/// What `apps/genrsa.c` says of a second operand in 3.0
/// ([`GenrsaExtraOperands::Said`]).
const EXTRA_ARGUMENTS: &str = "Extra arguments given.";

/// What `app_keygen` writes before a verbose generation, then the size and
/// [`ANNOUNCEMENT_END`] (`apps/lib/apps.c`).
const ANNOUNCEMENT: &str = "Generating RSA key with ";
/// See [`ANNOUNCEMENT`].
const ANNOUNCEMENT_END: &str = " bits\n";

/// The exit code of `apps/genrsa.c` after a failure: `ret = 1`.
const FAILED: u8 = 1;

/// `RSA_F4`, the public exponent of `-F4` and the default.
const F4: u32 = 65_537;

/// `RSA_3`, the public exponent of `-3`.
const E3: u32 = 3;

/// An option of `baldssl genrsa`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-3`: the public exponent 3.
    E3,
    /// `-F4` or `-f4`: the public exponent 65537.
    F4,
    /// `-out`.
    Out(OsString),
    /// `-primes`.
    Primes(OsString),
    /// `-verbose`.
    Verbose,
    /// `-quiet` (3.5 and later).
    Quiet,
    /// `-traditional`.
    Traditional,
    /// An option of OpenSSL's that baldssl does not implement, by name.
    Unsupported(&'static str),
}

/// `-help`, which every line declares first.
const HELP: Spec<Opt> = Spec {
    name: "help",
    kind: Kind::Flag(Opt::Help),
    help: "Display this summary",
};

/// `-engine`, in the 3.x lines.
const ENGINE: Spec<Opt> = Spec {
    name: "engine",
    kind: Kind::Value(|_| Opt::Unsupported("engine")),
    help: "Use engine, possibly a hardware device (unsupported)",
};

/// The input and output options every line declares, up to `-verbose`.
const SHARED: &[Spec<Opt>] = &[
    Spec {
        name: "3",
        kind: Kind::Flag(Opt::E3),
        help: "(deprecated) Use 3 for the E value",
    },
    Spec {
        name: "F4",
        kind: Kind::Flag(Opt::F4),
        help: "Use the Fermat number F4 (0x10001) for the E value",
    },
    Spec {
        name: "f4",
        kind: Kind::Flag(Opt::F4),
        help: "Use the Fermat number F4 (0x10001) for the E value",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output the key to specified file",
    },
    Spec {
        name: "passout",
        kind: Kind::Value(|_| Opt::Unsupported("passout")),
        help: "Output file pass phrase source (unsupported)",
    },
    Spec {
        name: "primes",
        kind: Kind::Value(Opt::Primes),
        help: "Specify number of primes",
    },
    Spec {
        name: "verbose",
        kind: Kind::Flag(Opt::Verbose),
        help: "Verbose output",
    },
];

/// `-quiet`, from 3.5.
const QUIET: Spec<Opt> = Spec {
    name: "quiet",
    kind: Kind::Flag(Opt::Quiet),
    help: "Terse output",
};

/// `-traditional`, then the randomness and provider options, which every
/// line declares last.
const LAST: &[Spec<Opt>] = &[
    Spec {
        name: "traditional",
        kind: Kind::Flag(Opt::Traditional),
        help: "Use traditional format for private keys",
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
        help: "Set a provider key-value parameter (unsupported)",
    },
    Spec {
        name: "propquery",
        kind: Kind::Value(|_| Opt::Unsupported("propquery")),
        help: "Property query used when fetching algorithms (unsupported)",
    },
];

/// The options of this release line, in the order of its `genrsa_options`.
fn specs() -> Vec<Spec<Opt>> {
    let mut specs = vec![HELP];
    match Line::GENRSA_OPTIONS {
        GenrsaOptions::Engine | GenrsaOptions::EngineAndQuiet => {
            specs.push(ENGINE);
        }
        GenrsaOptions::Quiet => {}
    }
    specs.extend_from_slice(SHARED);
    match Line::GENRSA_OPTIONS {
        GenrsaOptions::EngineAndQuiet | GenrsaOptions::Quiet => {
            specs.push(QUIET);
        }
        GenrsaOptions::Engine => {}
    }
    specs.extend_from_slice(LAST);
    specs
}

/// Whether the generation is reported on standard error. `-verbose` and
/// `-quiet` set it in turn, the last winning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verbosity {
    /// Nothing is reported (the default).
    Quiet,
    /// The announcement, the steps and `e` (`-verbose`).
    Verbose,
}

/// The steps of the generation, a character each, as `progress_cb`
/// (`apps/lib/s_cb.c`) and 3.0's `genrsa_cb` write them when verbose.
struct ProgressCharacters {
    /// Whether they are written.
    verbosity: Verbosity,
    /// The characters so far.
    written: Vec<u8>,
}

impl Progress for ProgressCharacters {
    fn step(&mut self, step: Step) {
        match self.verbosity {
            Verbosity::Quiet => {}
            Verbosity::Verbose => self.written.push(match step {
                Step::Candidate => b'.',
                Step::Round => b'+',
                Step::Found => b'*',
                Step::Prime => b'\n',
            }),
        }
    }
}

/// The form of the key written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    /// PKCS#8 (`PEM_write_bio_PrivateKey`).
    Pkcs8,
    /// The traditional form, `RSA PRIVATE KEY`
    /// (`PEM_write_bio_PrivateKey_traditional`, `-traditional`). No option
    /// clears it.
    Traditional,
}

/// A usage error as `apps/genrsa.c` ends after it (`goto end`, not
/// `goto opthelp`): its first line, without the hint at `-help`, then exit
/// code 1. Any other error is left as it is.
fn without_hint(e: Error, out: &mut Outputs) -> Error {
    match e {
        Error::Usage(message) => {
            let line = message.lines().next().unwrap_or_default();
            out.fail(FAILED, format!("{COMMAND}: {line}"))
        }
        other @ (Error::Reported { .. }
        | Error::NotFound { .. }
        | Error::Io { .. }
        | Error::Library(_)) => other,
    }
}

/// The size an operand gives, as `opt_int` reads it.
///
/// # Errors
///
/// [`Error::Reported`] with exit code 1 after `opt_int`'s message, which
/// `apps/genrsa.c` follows with `goto end`, not the hint at `-help`.
fn bits_of(operand: &OsStr, out: &mut Outputs) -> Result<i32> {
    args::int(COMMAND, "", operand, IntKind::Any)
        .map_err(|e| without_hint(e, out))
}

/// `BN_bn2hex` of `e`: whole bytes, in upper case.
fn bn2hex(e: &BigUint) -> String {
    let hex = e.to_hex().to_ascii_uppercase();
    if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex
    }
}

/// The size the operands give: [`DEFAULT_BITS`] without one, the size one
/// gives (with OpenSSL's warning above [`MAX_RECOMMENDED_BITS`]), and the
/// refusal of a second, `extra` from 3.5 (`opt_check_rest_arg`).
///
/// # Errors
///
/// A size `opt_int` cannot read, a size of 0 or fewer, and a second
/// operand, each as the release line reports it.
fn size(
    operands: &[OsString],
    extra: Result<()>,
    out: &mut Outputs,
) -> Result<i32> {
    Ok(match operands {
        [] => DEFAULT_BITS,
        [operand] => {
            let bits = bits_of(operand, out)?;
            if bits <= 0 {
                return Err(match Line::GENRSA_NONPOSITIVE_BITS {
                    NonPositiveBits::Silent => Error::Reported {
                        code: FAILED,
                        output: Vec::new(),
                    },
                    NonPositiveBits::Said => out.fail(
                        FAILED,
                        format!("{COMMAND}: {INVALID_BITS} {bits}"),
                    ),
                });
            }
            if bits > MAX_RECOMMENDED_BITS {
                let (before, after) = LARGE_KEY_WARNING;
                out.diagnostic(format!("{before}{bits}{after}"));
            }
            bits
        }
        [_, _, ..] => {
            return Err(match Line::GENRSA_EXTRA_OPERANDS {
                GenrsaExtraOperands::Said => args::opthelp_after(
                    COMMAND,
                    out,
                    EXTRA_ARGUMENTS.as_bytes(),
                ),
                GenrsaExtraOperands::Named => {
                    extra.err().unwrap_or_else(|| args::opthelp(COMMAND, None))
                }
            });
        }
    })
}

/// Generates the key of `parameters`, reporting it as `verbosity` asks,
/// and writes it in `form`.
///
/// # Errors
///
/// The generation's refusals, which OpenSSL reports, and the randomness's
/// failure.
fn generate<W>(
    parameters: &KeyParameters,
    bits: i32,
    e: u32,
    verbosity: Verbosity,
    form: Form,
    world: &mut W,
    out: &mut Outputs,
) -> Result<Vec<u8>>
where
    W: World,
{
    // `app_keygen` announces the generation before it runs, and the
    // generation is what refuses the options the setters took.
    if verbosity == Verbosity::Verbose {
        out.stderr(format!("{ANNOUNCEMENT}{bits}{ANNOUNCEMENT_END}"));
    }
    let KeySpec::Rsa(rsa) = parameters
        .key_spec(world)
        .map_err(|e| e.report(COMMAND, out))?
    else {
        // KeyParameters named RSA above, so its key is an RSA key.
        return Err(Error::unsupported(format!(
            "{COMMAND}: a key of another type"
        )));
    };
    let mut progress = ProgressCharacters {
        verbosity,
        written: Vec::new(),
    };
    let key = RsaPrivateKey::generate_vartime(
        &rsa,
        world.randomness(),
        &mut progress,
    );
    // What was written before a failure stays written, as OpenSSL's.
    if !progress.written.is_empty() {
        out.stderr(progress.written);
    }
    let key = key?;
    if verbosity == Verbosity::Verbose {
        let e = BigUint::from(e);
        out.stderr(format!("e is {} (0x{})\n", e.to_decimal(), bn2hex(&e)));
    }
    Ok(match form {
        Form::Pkcs8 => baldssl_core::pem::Pem::to_pem(&key),
        Form::Traditional => {
            pem::encode("RSA PRIVATE KEY", key.traditional().expose())
        }
    }
    .into_bytes())
}

/// Runs `genrsa` with `raw` in `world`.
///
/// # Errors
///
/// Usage errors and unsupported options, and the failures OpenSSL reports:
/// a size it cannot read or refuses, and a generation it refuses.
pub(crate) fn run<W>(
    raw: &[OsString],
    world: &mut W,
    out: &mut Outputs,
) -> Result<()>
where
    W: World,
{
    let specs = specs();
    let parsed = args::parse_line(COMMAND, raw, &specs, Unknown::Ciphers)?;
    let extra = parsed.check_at_most_one_operand(COMMAND);
    let (opts, operands, pending) = parsed.split();
    let mut e = F4;
    let mut output = None;
    let mut primes = None;
    let mut verbosity = Verbosity::Quiet;
    let mut form = Form::Pkcs8;
    for given in opts {
        match given.option {
            Opt::Help => {
                out.stdout(args::usage(COMMAND, &specs));
                return Ok(());
            }
            Opt::E3 => e = E3,
            Opt::F4 => e = F4,
            Opt::Out(v) => output = Some(v),
            Opt::Primes(v) => {
                primes =
                    Some(args::int(COMMAND, "primes", &v, IntKind::Positive)?);
            }
            Opt::Verbose => verbosity = Verbosity::Verbose,
            Opt::Quiet => verbosity = Verbosity::Quiet,
            Opt::Traditional => form = form.max(Form::Traditional),
            Opt::Unsupported(option) => {
                return Err(Error::unsupported(format!("{COMMAND} -{option}")));
            }
        }
    }
    let bits = size(&operands, extra, out)?;
    // The cipher, which baldssl does not encrypt with, refused as OpenSSL
    // refuses an unknown one.
    // `opt_cipher` fails to `end`, after its line.
    pending
        .read(COMMAND, &mut Vec::new())
        .map_err(|e| without_hint(e, out))?;
    // OpenSSL opens the output here (`bio_open_owner`), before it sets the
    // size, so every failure from here on leaves the file `-out` names,
    // empty; a key replaces it.
    out.output(output.as_deref(), Access::OwnerOnly, Vec::new());
    if bits < MIN_BITS {
        return Err(out.fail(FAILED, ERROR_SETTING_LENGTH));
    }
    let mut parameters = KeyParameters::default();
    parameters.set_algorithm(OsStr::new("RSA"))?;
    let mut options = vec![
        format!("rsa_keygen_bits:{bits}"),
        format!("rsa_keygen_pubexp:{e}"),
    ];
    if let Some(primes) = primes {
        options.push(format!("rsa_keygen_primes:{primes}"));
    }
    for option in options {
        parameters
            .pkeyopt(COMMAND, OsStr::new(&option))
            .map_err(|e| e.report(COMMAND, out))?;
    }
    let pem = generate(&parameters, bits, e, verbosity, form, world, out)?;
    out.output(output.as_deref(), Access::OwnerOnly, pem);
    Ok(())
}

/// `baldssl genrsa`, as a [`Command`](baldssl_cli::command::Command).
pub struct Genrsa;

impl baldssl_cli::command::Command for Genrsa {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "Generate an RSA private key";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: World,
    {
        run(args, world, out)
    }
}

#[cfg(test)]
mod tests;
