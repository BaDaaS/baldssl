//! `baldssl ecparam`: names, reads, prints and checks the parameters of an
//! EC curve, and generates a key on it, as `openssl ecparam` does
//! (`apps/ecparam.c`).
//!
//! The parameters are those of the curve `-name` gives, or those `-in` (or
//! standard input) holds, as `EC PARAMETERS` in PEM or as DER (`-inform`,
//! PEM by default and not detected). They are written to `-out` or standard
//! output, in PEM or DER (`-outform`), as SEC 1's `ECParameters` holding
//! the named curve ([RFC 5480, section 2.1.1]), unless `-noout`. Before them
//! come their text (`-text`); `-check` and `-check_named` say "checking
//! elliptic curve parameters: ok" on standard error, as a named curve
//! always passes. `-genkey` then writes a new key on the curve, in SEC 1's
//! `ECPrivateKey` under `EC PRIVATE KEY` ([RFC 5915, section 3]); in DER the
//! key is written alone, as OpenSSL writes no two DER structures one after
//! the other. `-conv_form` changes nothing that is written: a named curve's
//! parameters hold no point, and OpenSSL writes the key's point
//! uncompressed whatever the option says, against its manual (its key
//! generator takes only the group from the parameters), which baldssl
//! reproduces. The output is
//! readable by its owner only when it holds a key.
//!
//! A name is an OpenSSL short name in any case (`prime256v1`) or a NIST
//! name exactly (`P-256`); `secp192r1` and `secp256r1` are taken for
//! `prime192v1` and `prime256v1`, with a line that says so. A name OpenSSL
//! does not know fails with "unable to generate key"; one of a curve
//! OpenSSL knows that baldssl does not implement is unsupported.
//! `-list_curves` lists every curve OpenSSL knows, as it lists them.
//!
//! The release lines differ in `-engine` (`ECPARAM_OPTIONS`) and in when
//! the output is created (`ECPARAM_OUTPUT`), items of
//! [`baldssl_cli::line::Apps`].
//!
//! Not supported, and reported as such: explicit parameters (`-param_enc
//! explicit`, and reading them), the curves baldssl does not implement, `-rand`, `-writerand`, `-engine` and
//! the provider options. `-no_seed` changes nothing, as a named curve has
//! no seed to leave out.
//!
//! Terms: EC (elliptic curve), SEC 1 (Standards for Efficient Cryptography
//! 1, [SEC 1]), NIST (the National Institute of Standards and Technology),
//! PEM (Privacy-Enhanced Mail, [RFC 7468]) and DER (Distinguished Encoding
//! Rules, [X.690]).
//!
//! The crate is a library, whose [`Ecparam`] the `baldssl` binary runs, and
//! a binary, `baldssl-ecparam`, that runs it alone.
//!
//! [RFC 5480, section 2.1.1]: https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1
//! [RFC 5915, section 3]: https://www.rfc-editor.org/rfc/rfc5915#section-3
//! [SEC 1]: https://www.secg.org/sec1-v2.pdf
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [X.690]: https://www.itu.int/rec/T-REC-X.690

mod curves;

use std::ffi::OsString;

use baldssl_cli::error::{Error, Result};
use baldssl_core::{
    encoding::{Decodable, Encodable},
    pem::{self, Pem as _},
    text::Text as _,
};
use baldssl_os::Access;
use baldssl_pkey::{AnyPrivateKey, EcParameters, Pkey};
use baldssl_x509::{Format, TextLayout};

use baldssl_cli::{
    args::{self, Kind, Spec, Unknown},
    command::World,
    ec::{Conversion, ParameterEncoding},
    input::format_value,
    line::{
        Apps as _, DerFiles, EngineOption, Line, MissingInput, OutputOpening,
    },
    outputs::Outputs,
};

use curves::{BUILTIN_CURVES, NIST_NAMES};

/// The name of the command.
const COMMAND: &str = "ecparam";

/// What `apps/ecparam.c` says when the curve a name gives cannot be made
/// (`EVP_PKEY_keygen` with the group name fails), and when the key cannot
/// be generated.
const UNABLE_TO_GENERATE: &str = "unable to generate key";
/// What `apps/ecparam.c` says before the input file's name when the
/// parameters do not load.
const UNABLE_TO_LOAD: &str = "Unable to load parameters from";
/// What the 3.0 loader says of a file that does not open, with no newline,
/// once for each key type `apps/ecparam.c` tries
/// ([`MissingInput::Said`]).
const COULD_NOT_OPEN: &str = "Could not open file or uri for loading";
/// What the 4.x loader says of a file given `-inform DER` that does not
/// decode, before its name, once for each key type `apps/ecparam.c` tries
/// ([`DerFiles::AnyEncoding`]).
const UNABLE_TO_DECODE: &str = "Unable to decode file";
/// The key types `apps/ecparam.c` loads parameters as, in order: EC, then
/// SM2, so that the loader's lines come twice.
const KEY_TYPES_TRIED: usize = 2;
/// What `apps/ecparam.c` says of parameters `EVP_PKEY_param_check` accepts:
/// the start, then the end of the line.
const CHECKING: &str = "checking elliptic curve parameters: ok";
/// The exit code of `apps/ecparam.c` after a failure: `ret = 1`.
const FAILED: u8 = 1;
/// The names `apps/ecparam.c` replaces, with what it says: SECG's names of
/// the X9.62 curves, which `EVP_PKEY_keygen` does not take.
const RENAMED: [(&str, &str); 2] =
    [("secp192r1", "prime192v1"), ("secp256r1", "prime256v1")];

/// An option of `baldssl ecparam`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-list_curves`.
    ListCurves,
    /// `-genkey`.
    Genkey,
    /// `-in`.
    In(OsString),
    /// `-inform`.
    Inform(OsString),
    /// `-out`.
    Out(OsString),
    /// `-outform`.
    Outform(OsString),
    /// `-text`.
    Text,
    /// `-noout`.
    Noout,
    /// `-param_enc`.
    ParamEnc(OsString),
    /// `-check`, and `-check_named`, which checks the same of a named
    /// curve.
    Check,
    /// `-no_seed`.
    NoSeed,
    /// `-name`.
    Name(OsString),
    /// `-conv_form`.
    ConvForm(OsString),
    /// An option of OpenSSL's that baldssl does not implement, by name.
    Unsupported(&'static str),
}

/// The options before `-engine`, in the order of `ecparam_options`.
const GENERAL: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "list_curves",
        kind: Kind::Flag(Opt::ListCurves),
        help: "Prints a list of all curve 'short names'",
    },
];

/// `-engine`, in the 3.x lines.
const ENGINE: Spec<Opt> = Spec {
    name: "engine",
    kind: Kind::Value(|_| Opt::Unsupported("engine")),
    help: "Use engine, possibly a hardware device (unsupported)",
};

/// The options every line declares after `-engine`, in the order of
/// `ecparam_options`.
const SHARED: &[Spec<Opt>] = &[
    Spec {
        name: "genkey",
        kind: Kind::Flag(Opt::Genkey),
        help: "Generate ec key",
    },
    Spec {
        name: "in",
        kind: Kind::Value(Opt::In),
        help: "Input file  - default stdin",
    },
    Spec {
        name: "inform",
        kind: Kind::Value(Opt::Inform),
        help: "Input format - default PEM (DER or PEM)",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output file - default stdout",
    },
    Spec {
        name: "outform",
        kind: Kind::Value(Opt::Outform),
        help: "Output format - default PEM",
    },
    Spec {
        name: "text",
        kind: Kind::Flag(Opt::Text),
        help: "Print the ec parameters in text form",
    },
    Spec {
        name: "noout",
        kind: Kind::Flag(Opt::Noout),
        help: "Do not print the ec parameter",
    },
    Spec {
        name: "param_enc",
        kind: Kind::Value(Opt::ParamEnc),
        help: "Specifies the way the ec parameters are encoded",
    },
    Spec {
        name: "check",
        kind: Kind::Flag(Opt::Check),
        help: "Validate the ec parameters",
    },
    Spec {
        name: "check_named",
        kind: Kind::Flag(Opt::Check),
        help: "Check that named EC curve parameters have not been modified",
    },
    Spec {
        name: "no_seed",
        kind: Kind::Flag(Opt::NoSeed),
        help: "If 'explicit' parameters are chosen do not use the seed",
    },
    Spec {
        name: "name",
        kind: Kind::Value(Opt::Name),
        help: "Use the ec parameters with specified 'short name'",
    },
    Spec {
        name: "conv_form",
        kind: Kind::Value(Opt::ConvForm),
        help: "Specifies the point conversion form ",
    },
    Spec {
        name: "rand",
        kind: Kind::Value(|_| Opt::Unsupported("rand")),
        help: "Load the given file(s) into the random number generator \
               (unsupported)",
    },
    Spec {
        name: "writerand",
        kind: Kind::Value(|_| Opt::Unsupported("writerand")),
        help: "Write random data to the specified file (unsupported)",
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

/// The options of this release line, in the order of its
/// `ecparam_options`.
fn specs() -> Vec<Spec<Opt>> {
    let mut specs = GENERAL.to_vec();
    match Line::ECPARAM_OPTIONS {
        EngineOption::Engine => specs.push(ENGINE),
        EngineOption::Base => {}
    }
    specs.extend_from_slice(SHARED);
    specs
}

/// What `ecparam` does: list the curves, or work on parameters. No option
/// undoes `-list_curves`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Task {
    /// The parameters: written, printed, checked, a key generated.
    #[default]
    Parameters,
    /// The curves OpenSSL knows (`-list_curves`).
    ListCurves,
}

/// Whether a key is generated (`-genkey`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Key {
    /// It is not.
    #[default]
    Nothing,
    /// It is, after the parameters.
    Generated,
}

/// Whether the parameters are written. No option undoes `-noout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Writing {
    /// They are.
    #[default]
    Written,
    /// They are not (`-noout`).
    Nothing,
}

/// Whether the parameters are printed (`-text`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Text {
    /// They are not.
    #[default]
    Nothing,
    /// They are, first.
    Printed,
}

/// Whether the parameters are checked (`-check`, `-check_named`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Check {
    /// They are not.
    #[default]
    Skipped,
    /// They are, on standard error.
    Checked,
}

/// The options, once read.
#[derive(Debug, Default)]
struct Options {
    /// What `ecparam` does.
    task: Task,
    /// The curve `-name` gives, as given.
    name: Option<OsString>,
    /// The file `-in` names; standard input when `None`.
    input: Option<OsString>,
    /// `-inform`, PEM when `None` (`informat = FORMAT_PEM`).
    inform: Option<Format>,
    /// The file `-out` names; standard output when `None`.
    output_path: Option<OsString>,
    /// `-outform`, PEM when `None` (`outformat = FORMAT_PEM`).
    outform: Option<Format>,
    /// Whether a key is generated.
    key: Key,
    /// Whether the parameters are written.
    writing: Writing,
    /// Whether the parameters are printed.
    text: Text,
    /// Whether the parameters are checked.
    check: Check,
    /// `-param_enc`, when given.
    encoding: Option<ParameterEncoding>,
    /// The first option baldssl does not implement, refused once OpenSSL's
    /// own checks of the command line have passed.
    unsupported: Option<&'static str>,
}

impl Options {
    /// Who may read the output: its owner only when it holds a key
    /// (`private = genkey`).
    fn access(&self) -> Access {
        match (self.task, self.key) {
            (Task::Parameters, Key::Generated) => Access::OwnerOnly,
            (Task::ListCurves, _) | (Task::Parameters, Key::Nothing) => {
                Access::Default
            }
        }
    }

    /// The output format: PEM unless `-outform` says otherwise.
    fn format(&self) -> Format {
        // PEM is OpenSSL's default (`outformat = FORMAT_PEM`).
        self.outform.unwrap_or(Format::Pem)
    }
}

/// The options `opts` give, or `None` for `-help`.
///
/// # Errors
///
/// The usage errors OpenSSL reports for a value: a format `opt_format`
/// refuses, a name `opt_string` refuses.
fn read_options(opts: Vec<args::Given<Opt>>) -> Result<Option<Options>> {
    let mut o = Options::default();
    for given in opts {
        match given.option {
            Opt::Help => return Ok(None),
            Opt::ListCurves => o.task = o.task.max(Task::ListCurves),
            Opt::Genkey => o.key = o.key.max(Key::Generated),
            Opt::In(v) => o.input = Some(v),
            Opt::Inform(v) => {
                o.inform = Some(format_value(&v, COMMAND, "inform")?);
            }
            Opt::Out(v) => o.output_path = Some(v),
            Opt::Outform(v) => {
                o.outform = Some(format_value(&v, COMMAND, "outform")?);
            }
            Opt::Text => o.text = o.text.max(Text::Printed),
            Opt::Noout => o.writing = o.writing.max(Writing::Nothing),
            Opt::ParamEnc(v) => {
                o.encoding = Some(args::choice(
                    COMMAND,
                    &v,
                    &ParameterEncoding::CHOICES,
                )?);
            }
            Opt::Check => o.check = o.check.max(Check::Checked),
            // A named curve has no seed to leave out.
            Opt::NoSeed => {}
            Opt::Name(v) => o.name = Some(v),
            // Checked as OpenSSL checks it, and without effect: see the
            // module documentation.
            Opt::ConvForm(v) => {
                let _: Conversion =
                    args::choice(COMMAND, &v, &Conversion::CHOICES)?;
            }
            Opt::Unsupported(name) => {
                o.unsupported = o.unsupported.or(Some(name));
            }
        }
    }
    Ok(Some(o))
}

/// `-list_curves`: each built-in curve as `list_builtin_curves` writes it,
/// `  %-10s: %s`.
fn curve_list() -> Vec<u8> {
    let mut out = Vec::new();
    for (name, comment) in BUILTIN_CURVES {
        out.extend_from_slice(format!("  {name:<10}: {comment}\n").as_bytes());
    }
    out
}

/// Whether OpenSSL knows the curve `name` gives: one of its short names,
/// in any case, or one of its NIST names, exactly.
fn known_to_openssl(name: &str) -> bool {
    NIST_NAMES.contains(&name)
        || BUILTIN_CURVES
            .iter()
            .any(|(short, _)| short.eq_ignore_ascii_case(name))
}

/// The parameters of the curve `-name` gives, after the line that says a
/// SECG name is replaced.
///
/// # Errors
///
/// [`Error::Reported`] after "unable to generate key" for a name OpenSSL
/// does not know; unsupported for one of a curve baldssl does not
/// implement.
fn named(name: &OsString, out: &mut Outputs) -> Result<EcParameters> {
    let given = name.to_string_lossy();
    let name = match RENAMED.iter().find(|(secg, _)| *secg == given) {
        Some((secg, x962)) => {
            out.diagnostic(format!(
                "using curve name {x962} instead of {secg}"
            ));
            (*x962).to_string()
        }
        None => given.into_owned(),
    };
    match name.parse::<EcParameters>() {
        Ok(parameters) => Ok(parameters),
        Err(_) if known_to_openssl(&name) => {
            Err(Error::unsupported(format!("{COMMAND}: EC curve {name}")))
        }
        Err(_) => Err(out.fail(FAILED, UNABLE_TO_GENERATE)),
    }
}

/// The parameters `-in` (or standard input) holds, in `-inform`: PEM by
/// default, not detected, and DER as the release line reads a file in DER
/// ([`DerFiles`]).
///
/// # Errors
///
/// [`Error::Reported`] after "Unable to load parameters from <file>", and
/// the loader's lines before it, for what does not load; unsupported for
/// explicit parameters and the curves baldssl does not implement.
fn loaded<W>(
    o: &Options,
    world: &mut W,
    out: &mut Outputs,
) -> Result<EcParameters>
where
    W: World,
{
    let file = o.input.as_deref().map_or_else(
        || Line::PRINTED_NULL.into(),
        |path| path.to_string_lossy(),
    );
    let unable = format!("{UNABLE_TO_LOAD} {file}");
    let bytes = match world.read_input(o.input.as_deref()) {
        Ok(bytes) => bytes,
        Err(Error::NotFound { .. }) => {
            match Line::ECPARAM_MISSING_INPUT {
                MissingInput::Said => {
                    out.stderr(COULD_NOT_OPEN.repeat(KEY_TYPES_TRIED));
                }
                MissingInput::Silent => {}
            }
            return Err(out.fail(FAILED, unable));
        }
        Err(e) => return Err(e),
    };
    // PEM is OpenSSL's default (`informat = FORMAT_PEM`), and the format is
    // not detected, but by the 4.x decoder of a DER file.
    let (format, decoder) = match (o.inform, &o.input, Line::ECPARAM_DER_FILES)
    {
        (Some(Format::Der), Some(_), DerFiles::AnyEncoding) => (
            Format::given_or_detected(None, &bytes),
            DerFiles::AnyEncoding,
        ),
        (Some(Format::Der), _, _) => (Format::Der, DerFiles::Der),
        (Some(Format::Pem) | None, _, _) => (Format::Pem, DerFiles::Der),
    };
    let read = match format {
        Format::Pem => pem::decode_first(&bytes, &[EcParameters::LABEL])
            .map_err(baldssl_core::Error::from)
            .and_then(|block| EcParameters::decode(&block.contents)),
        Format::Der => EcParameters::decode(&bytes),
    };
    match (read, decoder) {
        (Ok(parameters), _) => Ok(parameters),
        (Err(e @ baldssl_core::Error::Unsupported(_)), _) => Err(e.into()),
        (Err(_), DerFiles::AnyEncoding) => {
            for _ in 0..KEY_TYPES_TRIED {
                out.diagnostic(format!("{UNABLE_TO_DECODE} {file}"));
            }
            Err(out.fail(FAILED, unable))
        }
        (Err(_), DerFiles::Der) => Err(out.fail(FAILED, unable)),
    }
}

/// A new key on the curve, in SEC 1, in `format`, its point uncompressed
/// whatever `-conv_form` gives. OpenSSL's manual says `-conv_form` sets the
/// point form, but its key generator takes only the group from the
/// parameters (`ec_gen_set_template`,
/// `providers/implementations/keymgmt/ec_kmgmt.c`), so the key is written
/// uncompressed in every release line; baldssl reproduces that.
///
/// # Errors
///
/// The randomness's error.
fn generated<W>(
    parameters: &EcParameters,
    format: Format,
    world: &mut W,
) -> Result<Vec<u8>>
where
    W: World,
{
    let key =
        AnyPrivateKey::generate(parameters.algorithm(), world.randomness())?;
    let key = Pkey::Typed(key);
    // Every EC key has a SEC 1 form, so `None` is not reached; it is said to
    // be unsupported rather than written in another form.
    let encoded = match format {
        Format::Pem => key.to_traditional_pem_opt().map(String::into_bytes),
        Format::Der => key.traditional_opt().map(|der| der.expose().to_vec()),
    };
    encoded.ok_or_else(|| {
        Error::unsupported(format!("{COMMAND}: a key without a SEC 1 form"))
    })
}

/// Runs `ecparam` with `raw` in `world`.
///
/// # Errors
///
/// Usage errors and unsupported options, and the failures OpenSSL reports:
/// a name it does not know, parameters that do not load.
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
    let extra = parsed.check_no_operands(COMMAND);
    let (opts, _, _) = parsed.split();
    let Some(o) = read_options(opts)? else {
        out.stdout(args::usage(COMMAND, &specs));
        return Ok(());
    };
    extra?;
    if let Some(option) = o.unsupported {
        return Err(Error::unsupported(format!("{COMMAND} -{option}")));
    }
    let path = o.output_path.as_deref();
    let access = o.access();
    match Line::ECPARAM_OUTPUT {
        OutputOpening::First => out.output(path, access, Vec::new()),
        OutputOpening::AfterParameters => {}
    }
    match o.task {
        Task::ListCurves => {
            out.output(path, access, curve_list());
            return Ok(());
        }
        Task::Parameters => {}
    }
    match o.encoding {
        Some(ParameterEncoding::Explicit) => {
            return Err(Error::unsupported(format!(
                "{COMMAND}: explicit EC parameters"
            )));
        }
        Some(ParameterEncoding::NamedCurve) | None => {}
    }
    let parameters = match &o.name {
        Some(name) => named(name, out)?,
        None => loaded(&o, world, out)?,
    };
    out.output(path, access, Vec::new());
    let mut written = match o.text {
        Text::Nothing => Vec::new(),
        Text::Printed => {
            let layout = TextLayout::of::<Line>().key_layout();
            parameters.to_text(layout)?
        }
    };
    match o.check {
        Check::Skipped => {}
        Check::Checked => out.diagnostic(CHECKING),
    }
    let format = o.format();
    // OpenSSL writes no two DER structures one after the other: with a key
    // in DER, the parameters are left out.
    let writing = match (format, o.key) {
        (Format::Der, Key::Generated) => Writing::Nothing,
        (Format::Der, Key::Nothing) | (Format::Pem, _) => o.writing,
    };
    match (writing, format) {
        (Writing::Nothing, _) => {}
        (Writing::Written, Format::Pem) => {
            written.extend_from_slice(parameters.to_pem().as_bytes());
        }
        (Writing::Written, Format::Der) => {
            written.extend_from_slice(&parameters.encode());
        }
    }
    match o.key {
        Key::Nothing => {}
        Key::Generated => {
            let key = generated(&parameters, format, world)?;
            written.extend_from_slice(&key);
        }
    }
    out.output(path, access, written);
    Ok(())
}

/// `baldssl ecparam`, as a [`Command`](baldssl_cli::command::Command).
pub struct Ecparam;

impl baldssl_cli::command::Command for Ecparam {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "EC parameter manipulation and generation";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: World,
    {
        run(args, world, out)
    }
}

#[cfg(test)]
mod tests;
