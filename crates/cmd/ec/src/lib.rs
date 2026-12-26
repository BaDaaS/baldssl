//! `baldssl ec`: reads an EC key and writes it, its public key or its
//! curve's parameters, as `openssl ec` does (`apps/ec.c`).
//!
//! `ec` reads a private key (a public key with `-pubin`) from `-in` or
//! standard input, in PEM or DER (`-inform`, detected without it), and
//! writes it to `-out` or standard output, in PEM or DER (`-outform`):
//!
//! - the private key in its algorithm's own form, SEC 1's `ECPrivateKey`
//!   under `EC PRIVATE KEY` ([RFC 5915]), by default (OpenSSL's
//!   `type-specific` structure);
//! - its SubjectPublicKeyInfo ([RFC 5480]) with `-pubout`, or when the input
//!   is a public key;
//! - the curve's `ECParameters`, its named curve under `EC PARAMETERS`, with
//!   `-param_out`, which wins over the others;
//! - nothing with `-noout`.
//!
//! `-conv_form compressed` or `uncompressed` writes the point in that form
//! (SEC 1, section 2.3.3), in the keys and in the text; `-no_public` leaves
//! the public key out of a private key, which is written with it otherwise,
//! even when it was read without (`OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC`).
//! `-text` prints the key (the public key with `-pubin`) before what is
//! written, and `-check` says on standard error whether the key is a valid
//! key pair: "EC Key valid." or, for a public key, which holds no pair, "EC
//! Key Invalid!", and goes on. The output is created readable by its owner
//! only when it holds the private key, as the key or as text
//! (`bio_open_owner`).
//!
//! As OpenSSL's, `ec` reads any key `load_key` reads: the point form, the
//! parameter encoding and `-no_public` are left as they are for a key that
//! is not EC, an RSA key is written in PKCS#1's `RSA PRIVATE KEY`, and a key
//! with no form of its own (Ed25519, Ed448, X25519, X448) cannot be written
//! as a private key or as parameters: "unable to write EC key", after the
//! text.
//!
//! The release lines differ in `-engine` (`EC_OPTIONS`) and in the lines
//! "read EC key" and "writing EC key" (`EC_PROGRESS`), items of
//! [`baldssl_cli::line::Apps`].
//!
//! Not supported, and reported as such: the hybrid point form
//! (`-conv_form hybrid`, SEC 1's `0x06` and `0x07` prefixes) and explicit
//! parameters (`-param_enc explicit`) for an EC key, encrypted keys
//! (`-passin`, `-passout`; a cipher is refused as an unknown cipher, as
//! baldssl encrypts no key), `-engine` and the provider options.
//!
//! Terms: EC (elliptic curve), SEC 1 (Standards for Efficient Cryptography
//! 1, [SEC 1]), PEM (Privacy-Enhanced Mail, [RFC 7468]) and DER
//! (Distinguished Encoding Rules, [X.690]).
//!
//! The crate is a library, whose [`Ec`] the `baldssl` binary runs, and a
//! binary, `baldssl-ec`, that runs it alone.
//!
//! [RFC 5915]: https://www.rfc-editor.org/rfc/rfc5915#section-3
//! [RFC 5480]: https://www.rfc-editor.org/rfc/rfc5480#section-2
//! [SEC 1]: https://www.secg.org/sec1-v2.pdf
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [X.690]: https://www.itu.int/rec/T-REC-X.690

use std::ffi::OsString;

use baldssl_cli::error::{Error, Result};
use baldssl_core::{
    der::syntax::RawTlv,
    encoding::{Decodable, Encodable},
    pem::{self, Pem as _},
    text::Text as _,
};
use baldssl_crypto::{
    keys::rsa::FactorPrimalityVartime, randomness::Randomness,
};
use baldssl_math::bignum::prime::Primality;
use baldssl_os::Access;
use baldssl_pkey::{Form, Pkey, PkeyPublic, PublicKeyField};
use baldssl_x509::{Format, TextLayout};

use baldssl_cli::{
    args::{self, Kind, Spec, Unknown},
    command::World,
    input::format_value,
    line::{Apps as _, EcProgress, EngineOption, Line, PublicKeyLoading},
    load::{Credential, LoadFailure, load_line},
    outputs::Outputs,
};

/// The name of the command.
const COMMAND: &str = "ec";

/// What `apps/ec.c` of 3.0 and 3.5 says before it loads the key
/// ([`EcProgress::Said`]).
const READ_EC_KEY: &str = "read EC key";
/// What `apps/ec.c` of 3.0 and 3.5 says before it writes the key
/// ([`EcProgress::Said`]).
const WRITING_EC_KEY: &str = "writing EC key";
/// What `apps/ec.c` says after the loader's line when the key does not
/// load.
const UNABLE_TO_LOAD: &str = "unable to load Key";
/// What `apps/ec.c` says when no encoder writes what is asked
/// (`OSSL_ENCODER_to_bio` fails).
const UNABLE_TO_WRITE: &str = "unable to write EC key";
/// What `apps/ec.c` says of a key `EVP_PKEY_check` accepts.
const KEY_VALID: &str = "EC Key valid.";
/// What `apps/ec.c` says of a key `EVP_PKEY_check` refuses.
const KEY_INVALID: &str = "EC Key Invalid!";
/// What `apps/ec.c` asks `load_key` for, which its message names.
const PRIVATE_KEY_DESC: &str = "private key";
/// What `apps/ec.c` asks `load_pubkey` for with `-pubin`.
const PUBLIC_KEY_DESC: &str = "public key";
/// The name OpenSSL's loader gives standard input in its messages
/// (`load_key_certs_crls`, `apps/lib/apps.c`).
const STDIN_LABEL: &str = "<stdin>";
/// The PEM label of `ECParameters` (`PEM_STRING_ECPARAMETERS`,
/// `include/openssl/pem.h`).
const EC_PARAMETERS_LABEL: &str = "EC PARAMETERS";
/// The exit code of `apps/ec.c` after a failure: `ret = 1`.
const FAILED: u8 = 1;

/// An option of `baldssl ec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-in`.
    In(OsString),
    /// `-inform`.
    Inform(OsString),
    /// `-pubin`.
    Pubin,
    /// `-check`.
    Check,
    /// `-param_enc`.
    ParamEnc(OsString),
    /// `-conv_form`.
    ConvForm(OsString),
    /// `-out`.
    Out(OsString),
    /// `-outform`.
    Outform(OsString),
    /// `-noout`.
    Noout,
    /// `-text`.
    Text,
    /// `-param_out`.
    ParamOut,
    /// `-pubout`.
    Pubout,
    /// `-no_public`.
    NoPublic,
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

/// The options every line declares, after `-help` and `-engine`, in the
/// order of `ec_options`.
const SHARED: &[Spec<Opt>] = &[
    Spec {
        name: "in",
        kind: Kind::Value(Opt::In),
        help: "Input file",
    },
    Spec {
        name: "inform",
        kind: Kind::Value(Opt::Inform),
        help: "Input format (DER/PEM)",
    },
    Spec {
        name: "pubin",
        kind: Kind::Flag(Opt::Pubin),
        help: "Expect a public key in input file",
    },
    Spec {
        name: "passin",
        kind: Kind::Value(|_| Opt::Unsupported("passin")),
        help: "Input file pass phrase source (unsupported)",
    },
    Spec {
        name: "check",
        kind: Kind::Flag(Opt::Check),
        help: "check key consistency",
    },
    Spec {
        name: "param_enc",
        kind: Kind::Value(Opt::ParamEnc),
        help: "Selects between named_curve and explicit EC parameter \
               encoding",
    },
    Spec {
        name: "conv_form",
        kind: Kind::Value(Opt::ConvForm),
        help: "Specifies the point conversion form",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output file",
    },
    Spec {
        name: "outform",
        kind: Kind::Value(Opt::Outform),
        help: "Output format - DER or PEM",
    },
    Spec {
        name: "noout",
        kind: Kind::Flag(Opt::Noout),
        help: "Don't print key out",
    },
    Spec {
        name: "text",
        kind: Kind::Flag(Opt::Text),
        help: "Print the key",
    },
    Spec {
        name: "param_out",
        kind: Kind::Flag(Opt::ParamOut),
        help: "Print the elliptic curve parameters",
    },
    Spec {
        name: "pubout",
        kind: Kind::Flag(Opt::Pubout),
        help: "Output public key, not private",
    },
    Spec {
        name: "no_public",
        kind: Kind::Flag(Opt::NoPublic),
        help: "exclude public key from private key",
    },
    Spec {
        name: "passout",
        kind: Kind::Value(|_| Opt::Unsupported("passout")),
        help: "Output file pass phrase source (unsupported)",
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

/// The options of this release line, in the order of its `ec_options`.
fn specs() -> Vec<Spec<Opt>> {
    let mut specs = vec![HELP];
    match Line::EC_OPTIONS {
        EngineOption::Engine => specs.push(ENGINE),
        EngineOption::Base => {}
    }
    specs.extend_from_slice(SHARED);
    specs
}

/// The point conversion forms `-conv_form` takes
/// (`point_format_options`, `apps/ec.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Conversion {
    /// `uncompressed`: `0x04`, then x and y.
    Uncompressed,
    /// `compressed`: `0x02` or `0x03` by the parity of y, then x.
    Compressed,
    /// `hybrid`: `0x06` or `0x07` by the parity of y, then x and y; baldssl
    /// does not write it.
    Hybrid,
}

impl Conversion {
    /// The names `-conv_form` takes, in OpenSSL's order.
    const CHOICES: [(&'static str, Conversion); 3] = [
        ("uncompressed", Conversion::Uncompressed),
        ("compressed", Conversion::Compressed),
        ("hybrid", Conversion::Hybrid),
    ];
}

/// The parameter encodings `-param_enc` takes (`asn1_encoding_options`,
/// `apps/ec.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParameterEncoding {
    /// `named_curve`: the curve's OID, which is how baldssl writes every
    /// curve.
    NamedCurve,
    /// `explicit`: the curve's field, equation, base point and order;
    /// baldssl does not write it.
    Explicit,
}

impl ParameterEncoding {
    /// The names `-param_enc` takes, in OpenSSL's order.
    const CHOICES: [(&'static str, ParameterEncoding); 2] = [
        ("named_curve", ParameterEncoding::NamedCurve),
        ("explicit", ParameterEncoding::Explicit),
    ];
}

/// What the input holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum KeyInput {
    /// A private key.
    #[default]
    Private,
    /// A public key (`-pubin`).
    Public,
}

/// What is written, unless `-noout`. The options only move it up this order
/// (`-param_out` wins over `-pubout` and `-pubin`, in `apps/ec.c`'s
/// selection), so it is the maximum of what they ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Structure {
    /// The private key, in its algorithm's own form.
    #[default]
    Key,
    /// The SubjectPublicKeyInfo (`-pubout`, or `-pubin`).
    Public,
    /// The curve's parameters (`-param_out`).
    Parameters,
}

/// Whether anything is written. No option undoes `-noout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Writing {
    /// The [`Structure`] asked for.
    #[default]
    Written,
    /// Nothing (`-noout`).
    Nothing,
}

/// Whether the key is printed (`-text`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Text {
    /// It is not.
    #[default]
    Nothing,
    /// It is, before what is written.
    Printed,
}

/// Whether the key is checked (`-check`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Check {
    /// It is not.
    #[default]
    Skipped,
    /// It is, on standard error.
    Checked,
}

/// The options, once read.
#[derive(Debug)]
struct Options {
    /// The file `-in` names; standard input when `None`.
    input: Option<OsString>,
    /// `-inform`; detected from the input when `None`.
    inform: Option<Format>,
    /// Whether the input is a private or a public key.
    key_input: KeyInput,
    /// The file `-out` names; standard output when `None`.
    output_path: Option<OsString>,
    /// `-outform`, PEM by default (`outformat = FORMAT_PEM`).
    outform: Format,
    /// What is written.
    structure: Structure,
    /// Whether it is written.
    writing: Writing,
    /// Whether the key is printed.
    text: Text,
    /// Whether the key is checked.
    check: Check,
    /// `-conv_form`, when given.
    conversion: Option<Conversion>,
    /// `-param_enc`, when given.
    encoding: Option<ParameterEncoding>,
    /// Whether a private key is written with its public key (`-no_public`
    /// leaves it out).
    public_field: PublicKeyField,
    /// The first option baldssl does not implement, refused once OpenSSL's
    /// own checks of the command line have passed.
    unsupported: Option<&'static str>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            input: None,
            inform: None,
            key_input: KeyInput::Private,
            output_path: None,
            outform: Format::Pem,
            structure: Structure::Key,
            writing: Writing::Written,
            text: Text::Nothing,
            check: Check::Skipped,
            conversion: None,
            encoding: None,
            public_field: PublicKeyField::Included,
            unsupported: None,
        }
    }
}

impl Options {
    /// Who may read the output: its owner only when it holds the private
    /// key, as text or as the key (`private = !pubin && (text ||
    /// (!param_out && !pubout))`, `apps/ec.c`).
    fn access(&self) -> Access {
        match (self.key_input, self.text, self.structure) {
            (KeyInput::Private, Text::Printed, _)
            | (KeyInput::Private, Text::Nothing, Structure::Key) => {
                Access::OwnerOnly
            }
            (KeyInput::Public, _, _)
            | (
                KeyInput::Private,
                Text::Nothing,
                Structure::Public | Structure::Parameters,
            ) => Access::Default,
        }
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
            Opt::In(v) => o.input = Some(v),
            Opt::Inform(v) => {
                o.inform = Some(format_value(&v, COMMAND, "inform")?);
            }
            Opt::Pubin => {
                o.key_input = KeyInput::Public;
                o.structure = o.structure.max(Structure::Public);
            }
            Opt::Check => o.check = o.check.max(Check::Checked),
            Opt::ParamEnc(v) => {
                o.encoding = Some(args::choice(
                    COMMAND,
                    &v,
                    &ParameterEncoding::CHOICES,
                )?);
            }
            Opt::ConvForm(v) => {
                o.conversion =
                    Some(args::choice(COMMAND, &v, &Conversion::CHOICES)?);
            }
            Opt::Out(v) => o.output_path = Some(v),
            Opt::Outform(v) => {
                o.outform = format_value(&v, COMMAND, "outform")?;
            }
            Opt::Noout => o.writing = o.writing.max(Writing::Nothing),
            Opt::Text => o.text = o.text.max(Text::Printed),
            Opt::ParamOut => {
                o.structure = o.structure.max(Structure::Parameters);
            }
            Opt::Pubout => o.structure = o.structure.max(Structure::Public),
            Opt::NoPublic => o.public_field = PublicKeyField::Omitted,
            Opt::Unsupported(name) => {
                o.unsupported = o.unsupported.or(Some(name));
            }
        }
    }
    Ok(Some(o))
}

/// A key read: private, or public only (`-pubin`).
enum Key {
    /// A private key.
    Private(Pkey),
    /// A public key.
    Public(PkeyPublic),
}

impl Key {
    /// The `ECParameters` of an EC key's curve; `None` for another key.
    fn ec_parameters_opt(&self) -> Option<RawTlv> {
        match self {
            Key::Private(Pkey::Typed(k)) => k.algorithm().ec_parameters_opt(),
            Key::Public(PkeyPublic::Typed(p)) => {
                p.algorithm().ec_parameters_opt()
            }
            Key::Private(Pkey::Rsa(_))
            | Key::Public(PkeyPublic::Rsa(_) | PkeyPublic::RsaPss(_)) => None,
        }
    }

    /// The public key.
    fn public(&self) -> PkeyPublic {
        match self {
            Key::Private(k) => k.public(),
            Key::Public(p) => p.clone(),
        }
    }

    /// The key as `-conv_form`, `-param_enc` and `-no_public` set it, which
    /// OpenSSL sets as parameters of the key that a key other than EC
    /// ignores.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] for the hybrid form and explicit
    /// parameters of an EC key.
    fn set(self, o: &Options) -> Result<Key> {
        let form = match (self.ec_parameters_opt(), o.conversion, o.encoding) {
            (Some(_), Some(Conversion::Hybrid), _) => {
                return Err(Error::unsupported(format!(
                    "{COMMAND}: the hybrid point form"
                )));
            }
            (Some(_), _, Some(ParameterEncoding::Explicit)) => {
                return Err(Error::unsupported(format!(
                    "{COMMAND}: explicit EC parameters"
                )));
            }
            (_, Some(Conversion::Compressed), _) => Some(Form::Compressed),
            (_, Some(Conversion::Uncompressed), _) => Some(Form::Uncompressed),
            // Hybrid for a key that is not EC, which has one form.
            (None, Some(Conversion::Hybrid), _) | (_, None, _) => None,
        };
        Ok(match (self, form) {
            (Key::Private(Pkey::Typed(k)), form) => {
                let k = match form {
                    Some(form) => k.in_form(form),
                    None => k,
                };
                // OpenSSL sets the public-key field either way, so a key
                // read without its public key is written with it.
                Key::Private(Pkey::Typed(
                    k.with_public_key_field(o.public_field),
                ))
            }
            (Key::Public(PkeyPublic::Typed(p)), Some(form)) => {
                Key::Public(PkeyPublic::Typed(p.in_form(form)))
            }
            (
                key @ (Key::Private(Pkey::Rsa(_))
                | Key::Public(
                    PkeyPublic::Typed(_)
                    | PkeyPublic::Rsa(_)
                    | PkeyPublic::RsaPss(_),
                )),
                _,
            ) => key,
        })
    }

    /// What `EVP_PKEY_check` finds: a key pair, which a public key is not.
    /// The keys other than RSA are checked as they are read; an RSA key is
    /// read with its parts checked to agree, and `RSA_check_key` also tests
    /// its primes.
    ///
    /// # Errors
    ///
    /// The randomness's error.
    fn checked<R>(&self, randomness: &mut R) -> Result<Checked>
    where
        R: Randomness,
    {
        Ok(match self {
            Key::Public(_) => Checked::Invalid,
            Key::Private(Pkey::Typed(_)) => Checked::Valid,
            Key::Private(Pkey::Rsa(k)) => {
                match k.key_pair().check_factors_vartime(
                    |bytes: &mut [u8]| randomness.fill(bytes),
                )? {
                    Primality::ProbablyPrime => Checked::Valid,
                    Primality::Composite => Checked::Invalid,
                }
            }
        })
    }

    /// The key printed, as `EVP_PKEY_print_private` (or, for a public key,
    /// `EVP_PKEY_print_public`) prints it by the release line.
    ///
    /// # Errors
    ///
    /// The printer's.
    fn text(&self) -> Result<Vec<u8>> {
        let layout = TextLayout::of::<Line>().key_layout();
        Ok(match self {
            Key::Private(k) => k.to_text(layout)?,
            Key::Public(p) => p.to_text(layout)?,
        })
    }

    /// What `OSSL_ENCODER_to_bio` writes for `structure` in `format`, or
    /// `None` where OpenSSL has no encoder: a private key with no form of
    /// its own, and the parameters of a key that is not EC.
    fn encoded_opt(
        &self,
        structure: Structure,
        format: Format,
    ) -> Option<Vec<u8>> {
        match (structure, self, format) {
            (Structure::Parameters, _, Format::Pem) => {
                self.ec_parameters_opt().map(|p| {
                    pem::encode(EC_PARAMETERS_LABEL, p.as_bytes()).into_bytes()
                })
            }
            (Structure::Parameters, _, Format::Der) => {
                self.ec_parameters_opt().map(|p| p.as_bytes().to_vec())
            }
            (Structure::Key, Key::Private(k), Format::Pem) => {
                k.to_traditional_pem_opt().map(String::into_bytes)
            }
            (Structure::Key, Key::Private(k), Format::Der) => {
                k.traditional_opt().map(|der| der.expose().to_vec())
            }
            // `-pubin` writes the public key, whatever else is asked.
            (Structure::Key | Structure::Public, _, Format::Pem) => {
                Some(self.public().to_pem().into_bytes())
            }
            (Structure::Key | Structure::Public, _, Format::Der) => {
                Some(self.public().encode())
            }
        }
    }
}

/// What `-check` finds.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checked {
    /// "EC Key valid.".
    Valid,
    /// "EC Key Invalid!".
    Invalid,
}

/// The key `-in` (or standard input) holds, as `load_key` reads a private
/// key and, with `-pubin`, `load_pubkey` a public key, which from 3.2 may be
/// a private key's ([`PublicKeyLoading`]).
///
/// # Errors
///
/// [`Error::Reported`] after the loader's line and "unable to load Key" for
/// a key that does not load; a key baldssl does not read, as unsupported.
fn load<W>(o: &Options, world: &mut W, out: &mut Outputs) -> Result<Key>
where
    W: World,
{
    let label = o
        .input
        .as_deref()
        .map_or_else(|| STDIN_LABEL.into(), |path| path.to_string_lossy());
    let (credential, desc) = match (o.key_input, Line::PUBLIC_KEY_LOADING) {
        (KeyInput::Private, _) => (Credential::PrivateKey, PRIVATE_KEY_DESC),
        (KeyInput::Public, PublicKeyLoading::PublicOnly) => {
            (Credential::PublicKey, PUBLIC_KEY_DESC)
        }
        (KeyInput::Public, PublicKeyLoading::PrivateFallback) => {
            (Credential::PrivateKey, PUBLIC_KEY_DESC)
        }
    };
    let mut fail = |reason| {
        out.diagnostic(load_line(credential, desc, &label, reason));
        out.fail(FAILED, UNABLE_TO_LOAD)
    };
    let bytes = match world.read_input(o.input.as_deref()) {
        Ok(bytes) => bytes,
        Err(Error::NotFound { .. }) => return Err(fail(LoadFailure::Missing)),
        Err(e) => return Err(e),
    };
    let format = Format::given_or_detected(o.inform, &bytes);
    let private = |bytes: &[u8]| match format {
        Format::Pem => Pkey::from_pem(bytes),
        Format::Der => Pkey::decode(bytes),
    };
    let key = match (o.key_input, Line::PUBLIC_KEY_LOADING) {
        (KeyInput::Private, _) => private(&bytes).map(Key::Private),
        (KeyInput::Public, loading) => {
            let public = match format {
                Format::Pem => PkeyPublic::read_pem(&bytes),
                Format::Der => PkeyPublic::read_der(&bytes),
            };
            match (public, loading) {
                (Ok(public), _) => Ok(Key::Public(public)),
                (Err(e), PublicKeyLoading::PublicOnly) => Err(e),
                (Err(_), PublicKeyLoading::PrivateFallback) => {
                    private(&bytes).map(|k| Key::Public(k.public()))
                }
            }
        }
    };
    match key {
        Ok(key) => Ok(key),
        Err(e @ baldssl_core::Error::Unsupported(_)) => Err(e.into()),
        Err(_) => Err(fail(LoadFailure::Undecoded)),
    }
}

/// Runs `ec` with `raw` in `world`.
///
/// # Errors
///
/// Usage errors and unsupported options, and the failures OpenSSL reports:
/// a key that does not load, and one that cannot be written as asked.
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
    let extra = parsed.check_no_operands(COMMAND);
    let (opts, _, pending) = parsed.split();
    let Some(o) = read_options(opts)? else {
        out.stdout(args::usage(COMMAND, &specs));
        return Ok(());
    };
    extra?;
    // The cipher, which baldssl does not encrypt with, refused as OpenSSL
    // refuses an unknown one (`opt_cipher`, then `goto opthelp`).
    pending.read(COMMAND, &mut Vec::new())?;
    if let Some(option) = o.unsupported {
        return Err(Error::unsupported(format!("{COMMAND} -{option}")));
    }
    let progress = Line::EC_PROGRESS;
    match progress {
        EcProgress::Said => out.diagnostic(READ_EC_KEY),
        EcProgress::Silent => {}
    }
    let key = load(&o, world, out)?;
    // OpenSSL opens the output here (`bio_open_owner`), so every failure
    // from here on leaves the file `-out` names, with what was written.
    let access = o.access();
    let path = o.output_path.as_deref();
    out.output(path, access, Vec::new());
    let key = key.set(&o)?;
    let mut written = match o.text {
        Text::Nothing => Vec::new(),
        Text::Printed => key.text()?,
    };
    match o.check {
        Check::Skipped => {}
        Check::Checked => match key.checked(world.randomness())? {
            Checked::Valid => out.diagnostic(KEY_VALID),
            Checked::Invalid => out.diagnostic(KEY_INVALID),
        },
    }
    match o.writing {
        Writing::Nothing => {}
        Writing::Written => {
            match progress {
                EcProgress::Said => out.diagnostic(WRITING_EC_KEY),
                EcProgress::Silent => {}
            }
            let Some(encoded) = key.encoded_opt(o.structure, o.outform) else {
                out.output(path, access, written);
                return Err(out.fail(FAILED, UNABLE_TO_WRITE));
            };
            written.extend_from_slice(&encoded);
        }
    }
    out.output(path, access, written);
    Ok(())
}

/// `baldssl ec`, as a [`Command`](baldssl_cli::command::Command).
pub struct Ec;

impl baldssl_cli::command::Command for Ec {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "Process EC keys";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: World,
    {
        run(args, world, out)
    }
}

#[cfg(test)]
mod tests;
