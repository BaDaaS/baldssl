//! `baldssl rsa`: reads an RSA key and writes it, or its public key, as
//! `openssl rsa` does (`apps/rsa.c`).
//!
//! `rsa` reads a private key (a public key with `-pubin` or
//! `-RSAPublicKey_in`) from `-in` or standard input, in PEM or DER
//! (`-inform`, detected without it), and writes it to `-out` or standard
//! output, in PEM or DER (`-outform`):
//!
//! - the private key in PKCS#8's `PrivateKeyInfo` ([RFC 5208]) under
//!   `PRIVATE KEY` by default, or with `-traditional` in PKCS#1's
//!   `RSAPrivateKey` ([RFC 8017 appendix A.1.2]) under `RSA PRIVATE KEY`;
//! - its SubjectPublicKeyInfo ([RFC 5280 section 4.1.2.7]) under `PUBLIC
//!   KEY` with `-pubout`, or when the input is a public key;
//! - its PKCS#1 `RSAPublicKey` ([RFC 8017 appendix A.1.1]) under `RSA PUBLIC
//!   KEY` with `-RSAPublicKey_out` (`RSA-PSS PUBLIC KEY` for an RSA-PSS
//!   key, whose restrictions it leaves out);
//! - nothing with `-noout`.
//!
//! Before what is written come, in this order: the key printed (`-text`;
//! the public key for a public key), its modulus in upper-case hexadecimal
//! (`-modulus`, `Modulus=...`), and what `-check` finds of a private key,
//! "RSA key ok" (or, on standard error, "RSA key not ok", and `rsa` goes
//! on). `-check` with a public key fails with "Only private keys can be
//! checked" before the key is read. `rsa` says "writing RSA key" on
//! standard error before it writes a key.
//!
//! A public key file is read as OpenSSL's decoders read one, in either
//! form: a SubjectPublicKeyInfo or an `RSAPublicKey`. `-inform` binds the
//! format of a key read with `-pubin` or as a private key; with
//! `-RSAPublicKey_in` it does not, as OpenSSL's loader is given a format
//! (`FORMAT_PEMRSA`, `FORMAT_ASN1RSA`) it does not tell apart from none.
//!
//! A key that is not RSA (or RSA-PSS) is refused with "Not an RSA key". The
//! output is created readable by its owner only when it may hold the
//! private key: when the private key is printed, or when neither
//! `-pubout` nor `-noout` is given, even for a public key input, as
//! OpenSSL decides it (`private = (text && !pubin) || (!pubout &&
//! !noout)`).
//!
//! The release lines differ in `-engine` (`RSA_OPTIONS`), an item of
//! [`baldssl_cli::line::Apps`], and in the messages every command shares
//! (an unknown option, an extra operand).
//!
//! Not supported, and reported as such: encrypted keys (`-passin`,
//! `-passout`; a cipher is refused as an unknown cipher, as baldssl
//! encrypts no key), RSA-PSS private keys, the PVK and MSBLOB formats and
//! the `-pvk-*` options, `-engine` and the provider options.
//!
//! Terms: RSA (Rivest, Shamir and Adleman, [RFC 8017]), PKCS (Public-Key
//! Cryptography Standards), PEM (Privacy-Enhanced Mail, [RFC 7468]) and DER
//! (Distinguished Encoding Rules, [X.690]).
//!
//! The crate is a library, whose [`Rsa`] the `baldssl` binary runs, and a
//! binary, `baldssl-rsa`, that runs it alone.
//!
//! [RFC 5208]: https://www.rfc-editor.org/rfc/rfc5208#section-5
//! [RFC 8017 appendix A.1.2]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.2
//! [RFC 8017 appendix A.1.1]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1
//! [RFC 5280 section 4.1.2.7]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7
//! [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [X.690]: https://www.itu.int/rec/T-REC-X.690

use std::ffi::OsString;

use baldssl_cli::error::{Error, Result};
use baldssl_core::{
    encoding::{Decodable, Encodable},
    pem::{self, Pem as _},
    text::Text as _,
};
use baldssl_crypto::{
    keys::rsa::FactorPrimalityVartime, randomness::Randomness,
};
use baldssl_math::{bignum::prime::Primality, numeral::ToHex as _};
use baldssl_os::Access;
use baldssl_pkey::{
    Pkcs1PublicKey, Pkey, PkeyPublic, RSA_PSS_PUBLIC_KEY_LABEL, RsaPrivateKey,
    RsaPssPublicKey, RsaPublicKey,
};
use baldssl_x509::{Format, TextLayout};

use baldssl_cli::{
    args::{self, Kind, Spec, Unknown},
    command::World,
    input::format_value,
    line::{Apps as _, EngineOption, Line, PublicKeyLoading},
    load::{Credential, LoadFailure, load_line},
    outputs::Outputs,
};

/// The name of the command.
const COMMAND: &str = "rsa";

/// What `apps/rsa.c` says before it writes the key.
const WRITING_RSA_KEY: &str = "writing RSA key";
/// What `apps/rsa.c` says of a key that is neither RSA nor RSA-PSS.
const NOT_AN_RSA_KEY: &str = "Not an RSA key";
/// What `apps/rsa.c` says of `-check` with a public key input.
const ONLY_PRIVATE_KEYS: &str = "Only private keys can be checked";
/// What `apps/rsa.c` writes, to the output, of a key `EVP_PKEY_check`
/// accepts.
const KEY_OK: &str = "RSA key ok\n";
/// What `apps/rsa.c` says of a key `EVP_PKEY_check` refuses.
const KEY_NOT_OK: &str = "RSA key not ok";
/// What `apps/rsa.c` writes before the modulus (`-modulus`).
const MODULUS: &str = "Modulus=";
/// What `apps/rsa.c` asks `load_key` for, which its message names.
const PRIVATE_KEY_DESC: &str = "private key";
/// What `apps/rsa.c` asks `load_pubkey` for with `-pubin`.
const PUBLIC_KEY_DESC: &str = "public key";
/// The name OpenSSL's loader gives standard input in its messages
/// (`load_key_certs_crls`, `apps/lib/apps.c`).
const STDIN_LABEL: &str = "<stdin>";
/// The PEM label of PKCS#1's `RSAPrivateKey` (`PEM_STRING_RSA`,
/// `include/openssl/pem.h`).
const RSA_PRIVATE_KEY_LABEL: &str = "RSA PRIVATE KEY";
/// The exit code of `apps/rsa.c` after a failure: `ret = 1`.
const FAILED: u8 = 1;

/// An option of `baldssl rsa`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-check`.
    Check,
    /// `-in`.
    In(OsString),
    /// `-inform`.
    Inform(OsString),
    /// `-pubin`.
    Pubin,
    /// `-RSAPublicKey_in`.
    RsaPublicKeyIn,
    /// `-out`.
    Out(OsString),
    /// `-outform`.
    Outform(OsString),
    /// `-pubout`.
    Pubout,
    /// `-RSAPublicKey_out`.
    RsaPublicKeyOut,
    /// `-noout`.
    Noout,
    /// `-text`.
    Text,
    /// `-modulus`.
    Modulus,
    /// `-traditional`.
    Traditional,
    /// An option of OpenSSL's that baldssl does not implement, by name.
    Unsupported(&'static str),
}

/// The options before `-engine`, in the order of `rsa_options`.
const GENERAL: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "check",
        kind: Kind::Flag(Opt::Check),
        help: "Verify key consistency",
    },
];

/// `-engine`, in the 3.x lines.
const ENGINE: Spec<Opt> = Spec {
    name: "engine",
    kind: Kind::Value(|_| Opt::Unsupported("engine")),
    help: "Use engine, possibly a hardware device (unsupported)",
};

/// The options every line declares after `-engine`, in the order of
/// `rsa_options`.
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
        name: "RSAPublicKey_in",
        kind: Kind::Flag(Opt::RsaPublicKeyIn),
        help: "Input is an RSAPublicKey",
    },
    Spec {
        name: "passin",
        kind: Kind::Value(|_| Opt::Unsupported("passin")),
        help: "Input file pass phrase source (unsupported)",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output file",
    },
    Spec {
        name: "outform",
        kind: Kind::Value(Opt::Outform),
        help: "Output format, one of DER PEM",
    },
    Spec {
        name: "pubout",
        kind: Kind::Flag(Opt::Pubout),
        help: "Output a public key",
    },
    Spec {
        name: "RSAPublicKey_out",
        kind: Kind::Flag(Opt::RsaPublicKeyOut),
        help: "Output is an RSAPublicKey",
    },
    Spec {
        name: "passout",
        kind: Kind::Value(|_| Opt::Unsupported("passout")),
        help: "Output file pass phrase source (unsupported)",
    },
    Spec {
        name: "noout",
        kind: Kind::Flag(Opt::Noout),
        help: "Don't print key out",
    },
    Spec {
        name: "text",
        kind: Kind::Flag(Opt::Text),
        help: "Print the key in text",
    },
    Spec {
        name: "modulus",
        kind: Kind::Flag(Opt::Modulus),
        help: "Print the RSA key modulus",
    },
    Spec {
        name: "traditional",
        kind: Kind::Flag(Opt::Traditional),
        help: "Use traditional format for private keys",
    },
    Spec {
        name: "pvk-strong",
        kind: Kind::Flag(Opt::Unsupported("pvk-strong")),
        help: "Enable 'Strong' PVK encoding level (unsupported)",
    },
    Spec {
        name: "pvk-weak",
        kind: Kind::Flag(Opt::Unsupported("pvk-weak")),
        help: "Enable 'Weak' PVK encoding level (unsupported)",
    },
    Spec {
        name: "pvk-none",
        kind: Kind::Flag(Opt::Unsupported("pvk-none")),
        help: "Don't enforce PVK encoding (unsupported)",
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

/// The options of this release line, in the order of its `rsa_options`.
fn specs() -> Vec<Spec<Opt>> {
    let mut specs = GENERAL.to_vec();
    match Line::RSA_OPTIONS {
        EngineOption::Engine => specs.push(ENGINE),
        EngineOption::Base => {}
    }
    specs.extend_from_slice(SHARED);
    specs
}

/// What the input holds. `-pubin` and `-RSAPublicKey_in` both set it, the
/// last one given winning (`pubin = 1` or `2`); nothing sets it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum KeyInput {
    /// A private key.
    #[default]
    Private,
    /// A public key (`-pubin`), in the format `-inform` gives.
    Public,
    /// A public key (`-RSAPublicKey_in`), in any format.
    Pkcs1Public,
}

/// What is written of the public key, when it is (`-pubout` and
/// `-RSAPublicKey_out` both set it, the last one given winning).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublicOutput {
    /// The SubjectPublicKeyInfo (`-pubout`).
    Spki,
    /// The `RSAPublicKey` (`-RSAPublicKey_out`).
    Pkcs1,
}

/// The form of a private key written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum PrivateForm {
    /// PKCS#8's `PrivateKeyInfo`.
    #[default]
    Pkcs8,
    /// PKCS#1's `RSAPrivateKey` (`-traditional`).
    Traditional,
}

/// Whether anything is written. No option undoes `-noout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Writing {
    /// The key.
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
    /// It is, first.
    Printed,
}

/// Whether the modulus is printed (`-modulus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Modulus {
    /// It is not.
    #[default]
    Nothing,
    /// It is, after the text.
    Printed,
}

/// Whether the key is checked (`-check`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Check {
    /// It is not.
    #[default]
    Skipped,
    /// It is, after the modulus.
    Checked,
}

/// The options, once read.
#[derive(Debug, Default)]
struct Options {
    /// The file `-in` names; standard input when `None`.
    input: Option<OsString>,
    /// `-inform`; detected from the input when `None`.
    inform: Option<Format>,
    /// What the input holds.
    key_input: KeyInput,
    /// The file `-out` names; standard output when `None`.
    output_path: Option<OsString>,
    /// `-outform`, PEM when `None` (`outformat = FORMAT_PEM`).
    outform: Option<Format>,
    /// What is written of the public key; `None` writes the private key,
    /// unless the input is a public key.
    public_output: Option<PublicOutput>,
    /// The form of a private key written.
    private_form: PrivateForm,
    /// Whether anything is written.
    writing: Writing,
    /// Whether the key is printed.
    text: Text,
    /// Whether the modulus is printed.
    modulus: Modulus,
    /// Whether the key is checked.
    check: Check,
    /// The first option baldssl does not implement, refused once OpenSSL's
    /// own checks of the command line have passed.
    unsupported: Option<&'static str>,
}

impl Options {
    /// Who may read the output: its owner only when it may hold the private
    /// key (`private = (text && !pubin) || (!pubout && !noout)`,
    /// `apps/rsa.c`), which counts a public key input written whole.
    fn access(&self) -> Access {
        match (self.text, self.key_input, self.public_output, self.writing) {
            (Text::Printed, KeyInput::Private, _, _)
            | (_, _, None, Writing::Written) => Access::OwnerOnly,
            (Text::Nothing, _, _, _)
            | (Text::Printed, KeyInput::Public | KeyInput::Pkcs1Public, _, _) => {
                Access::Default
            }
        }
    }
}

/// The options `opts` give, or `None` for `-help`.
///
/// # Errors
///
/// The usage errors OpenSSL reports for a value: a format `opt_format`
/// refuses.
fn read_options(opts: Vec<args::Given<Opt>>) -> Result<Option<Options>> {
    let mut o = Options::default();
    for given in opts {
        match given.option {
            Opt::Help => return Ok(None),
            Opt::Check => o.check = o.check.max(Check::Checked),
            Opt::In(v) => o.input = Some(v),
            Opt::Inform(v) => {
                o.inform = Some(format_value(&v, COMMAND, "inform")?);
            }
            Opt::Pubin => o.key_input = KeyInput::Public,
            Opt::RsaPublicKeyIn => o.key_input = KeyInput::Pkcs1Public,
            Opt::Out(v) => o.output_path = Some(v),
            Opt::Outform(v) => {
                o.outform = Some(format_value(&v, COMMAND, "outform")?);
            }
            Opt::Pubout => o.public_output = Some(PublicOutput::Spki),
            Opt::RsaPublicKeyOut => o.public_output = Some(PublicOutput::Pkcs1),
            Opt::Noout => o.writing = o.writing.max(Writing::Nothing),
            Opt::Text => o.text = o.text.max(Text::Printed),
            Opt::Modulus => o.modulus = o.modulus.max(Modulus::Printed),
            Opt::Traditional => {
                o.private_form = o.private_form.max(PrivateForm::Traditional);
            }
            Opt::Unsupported(name) => {
                o.unsupported = o.unsupported.or(Some(name));
            }
        }
    }
    Ok(Some(o))
}

/// An RSA public key: of `rsaEncryption`, or of RSA-PSS with its
/// restrictions.
#[derive(Debug)]
enum RsaPublic {
    /// An RSA key.
    Rsa(RsaPublicKey),
    /// An RSA-PSS key.
    Pss(RsaPssPublicKey),
}

impl RsaPublic {
    /// The key a public key holds, when it is RSA or RSA-PSS; `None` for
    /// another ("Not an RSA key").
    fn from_pkey_opt(key: PkeyPublic) -> Option<RsaPublic> {
        match key {
            PkeyPublic::Rsa(k) => Some(RsaPublic::Rsa(k)),
            PkeyPublic::RsaPss(k) => Some(RsaPublic::Pss(k)),
            PkeyPublic::Typed(_) => None,
        }
    }

    /// The modulus and the exponent alone.
    fn pkcs1(&self) -> Pkcs1PublicKey {
        match self {
            RsaPublic::Rsa(k) => Pkcs1PublicKey::from(k),
            RsaPublic::Pss(k) => Pkcs1PublicKey::from(k.key()),
        }
    }

    /// The `RSAPublicKey` in PEM, under the label OpenSSL's encoder gives
    /// the key's type.
    fn pkcs1_pem(&self) -> String {
        let label = match self {
            RsaPublic::Rsa(_) => Pkcs1PublicKey::LABEL,
            RsaPublic::Pss(_) => RSA_PSS_PUBLIC_KEY_LABEL,
        };
        pem::encode(label, &self.pkcs1().encode())
    }

    /// The SubjectPublicKeyInfo, DER.
    fn spki(&self) -> Vec<u8> {
        match self {
            RsaPublic::Rsa(k) => k.encode(),
            RsaPublic::Pss(k) => k.encode(),
        }
    }

    /// The SubjectPublicKeyInfo, PEM.
    fn spki_pem(&self) -> String {
        match self {
            RsaPublic::Rsa(k) => k.to_pem(),
            RsaPublic::Pss(k) => k.to_pem(),
        }
    }

    /// The key printed, as `EVP_PKEY_print_public` prints it.
    ///
    /// # Errors
    ///
    /// The printer's.
    fn text(&self, layout: baldssl_pkey::KeyLayout) -> Result<Vec<u8>> {
        Ok(match self {
            RsaPublic::Rsa(k) => k.to_text(layout)?,
            RsaPublic::Pss(k) => k.to_text(layout)?,
        })
    }
}

/// An RSA key read: private, or public only.
#[derive(Debug)]
enum Key {
    /// A private key.
    Private(RsaPrivateKey),
    /// A public key.
    Public(RsaPublic),
}

impl Key {
    /// The public key.
    fn public(&self) -> RsaPublic {
        match self {
            Key::Private(k) => RsaPublic::Rsa(RsaPublicKey::from(k)),
            Key::Public(RsaPublic::Rsa(k)) => RsaPublic::Rsa(k.clone()),
            Key::Public(RsaPublic::Pss(k)) => RsaPublic::Pss(k.clone()),
        }
    }

    /// The key printed, as `EVP_PKEY_print_private` (or, for a public key,
    /// `EVP_PKEY_print_public`) prints it by the release line.
    ///
    /// # Errors
    ///
    /// The printer's.
    fn text(&self) -> Result<Vec<u8>> {
        let layout = TextLayout::of::<Line>().key_layout();
        match self {
            Key::Private(k) => Ok(k.to_text(layout)?),
            Key::Public(p) => p.text(layout),
        }
    }

    /// The line of `-modulus`: the modulus as `BN_print` writes it,
    /// upper-case hexadecimal with no leading zero.
    fn modulus_line(&self) -> String {
        let n = match self.public() {
            RsaPublic::Rsa(k) => k.key().n().to_hex(),
            RsaPublic::Pss(k) => k.key().n().to_hex(),
        };
        format!("{MODULUS}{}\n", n.to_ascii_uppercase())
    }

    /// What `EVP_PKEY_check` finds of a private key: its parts are checked
    /// to agree as it is read, and `RSA_check_key` also tests its primes.
    ///
    /// # Errors
    ///
    /// The randomness's error.
    fn checked<R>(key: &RsaPrivateKey, randomness: &mut R) -> Result<Checked>
    where
        R: Randomness,
    {
        let primality = key
            .key_pair()
            .check_factors_vartime(|bytes: &mut [u8]| randomness.fill(bytes))?;
        Ok(match primality {
            Primality::ProbablyPrime => Checked::Ok,
            Primality::Composite => Checked::NotOk,
        })
    }

    /// What `OSSL_ENCODER_to_bio` writes in `format`: the public key in the
    /// form `public` asks when it asks one or the input is a public key,
    /// the private key in `private` otherwise.
    fn encoded(
        &self,
        public: Option<PublicOutput>,
        private: PrivateForm,
        format: Format,
    ) -> Vec<u8> {
        match (self, public, private, format) {
            (Key::Private(k), None, PrivateForm::Pkcs8, Format::Pem) => {
                k.to_pem().into_bytes()
            }
            (Key::Private(k), None, PrivateForm::Pkcs8, Format::Der) => {
                k.pkcs8().expose().to_vec()
            }
            (Key::Private(k), None, PrivateForm::Traditional, Format::Pem) => {
                pem::encode(RSA_PRIVATE_KEY_LABEL, k.traditional().expose())
                    .into_bytes()
            }
            (Key::Private(k), None, PrivateForm::Traditional, Format::Der) => {
                k.traditional().expose().to_vec()
            }
            // A public key input writes the SubjectPublicKeyInfo, unless
            // -RSAPublicKey_out asks for the RSAPublicKey.
            (
                Key::Public(_),
                None | Some(PublicOutput::Spki),
                _,
                Format::Pem,
            )
            | (Key::Private(_), Some(PublicOutput::Spki), _, Format::Pem) => {
                self.public().spki_pem().into_bytes()
            }
            (
                Key::Public(_),
                None | Some(PublicOutput::Spki),
                _,
                Format::Der,
            )
            | (Key::Private(_), Some(PublicOutput::Spki), _, Format::Der) => {
                self.public().spki()
            }
            (_, Some(PublicOutput::Pkcs1), _, Format::Pem) => {
                self.public().pkcs1_pem().into_bytes()
            }
            (_, Some(PublicOutput::Pkcs1), _, Format::Der) => {
                self.public().pkcs1().encode()
            }
        }
    }
}

/// What `-check` finds.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checked {
    /// "RSA key ok".
    Ok,
    /// "RSA key not ok".
    NotOk,
}

/// The key `-in` (or standard input) holds, as `load_key` reads a private
/// key and, with `-pubin` or `-RSAPublicKey_in`, `load_pubkey` a public
/// key, which from 3.2 may be a private key's ([`PublicKeyLoading`]); or
/// `None` for a key that is not RSA.
///
/// # Errors
///
/// [`Error::Reported`] after the loader's line for a key that does not
/// load; a key baldssl does not read, as unsupported.
fn load<W>(o: &Options, world: &mut W, out: &mut Outputs) -> Result<Option<Key>>
where
    W: World,
{
    let label = o
        .input
        .as_deref()
        .map_or_else(|| STDIN_LABEL.into(), |path| path.to_string_lossy());
    let (credential, desc) = match (o.key_input, Line::PUBLIC_KEY_LOADING) {
        (KeyInput::Private, _) => (Credential::PrivateKey, PRIVATE_KEY_DESC),
        (
            KeyInput::Public | KeyInput::Pkcs1Public,
            PublicKeyLoading::PublicOnly,
        ) => (Credential::PublicKey, PUBLIC_KEY_DESC),
        (
            KeyInput::Public | KeyInput::Pkcs1Public,
            PublicKeyLoading::PrivateFallback,
        ) => (Credential::PrivateKey, PUBLIC_KEY_DESC),
    };
    let mut fail = |reason| {
        out.diagnostic(load_line(credential, desc, &label, reason));
        Error::Reported {
            code: FAILED,
            output: Vec::new(),
        }
    };
    let bytes = match world.read_input(o.input.as_deref()) {
        Ok(bytes) => bytes,
        Err(Error::NotFound { .. }) => return Err(fail(LoadFailure::Missing)),
        Err(e) => return Err(e),
    };
    let given = match o.key_input {
        KeyInput::Private | KeyInput::Public => o.inform,
        KeyInput::Pkcs1Public => None,
    };
    let format = Format::given_or_detected(given, &bytes);
    let private = |bytes: &[u8]| match format {
        Format::Pem => Pkey::from_pem(bytes),
        Format::Der => Pkey::decode(bytes),
    };
    let key = match (o.key_input, Line::PUBLIC_KEY_LOADING) {
        (KeyInput::Private, _) => private(&bytes).map(|key| match key {
            Pkey::Rsa(k) => Some(Key::Private(k)),
            Pkey::Typed(_) => None,
        }),
        (KeyInput::Public | KeyInput::Pkcs1Public, loading) => {
            let public = match format {
                Format::Pem => PkeyPublic::read_pem(&bytes),
                Format::Der => PkeyPublic::read_der(&bytes),
            };
            let public = match (public, loading) {
                (Ok(public), _) => Ok(public),
                (Err(e), PublicKeyLoading::PublicOnly) => Err(e),
                (Err(_), PublicKeyLoading::PrivateFallback) => {
                    private(&bytes).map(|k| k.public())
                }
            };
            public.map(|p| RsaPublic::from_pkey_opt(p).map(Key::Public))
        }
    };
    match key {
        Ok(key) => Ok(key),
        Err(e @ baldssl_core::Error::Unsupported(_)) => Err(e.into()),
        Err(_) => Err(fail(LoadFailure::Undecoded)),
    }
}

/// Runs `rsa` with `raw` in `world`.
///
/// # Errors
///
/// Usage errors and unsupported options, and the failures OpenSSL reports:
/// `-check` with a public key, a key that does not load, and one that is
/// not RSA.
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
    match (o.check, o.key_input) {
        (Check::Checked, KeyInput::Public | KeyInput::Pkcs1Public) => {
            return Err(out.fail(FAILED, ONLY_PRIVATE_KEYS));
        }
        (Check::Checked, KeyInput::Private) | (Check::Skipped, _) => {}
    }
    let Some(key) = load(&o, world, out)? else {
        return Err(out.fail(FAILED, NOT_AN_RSA_KEY));
    };
    // OpenSSL opens the output here (`bio_open_owner`).
    let access = o.access();
    let path = o.output_path.as_deref();
    out.output(path, access, Vec::new());
    let mut written = match o.text {
        Text::Nothing => Vec::new(),
        Text::Printed => key.text()?,
    };
    match o.modulus {
        Modulus::Nothing => {}
        Modulus::Printed => {
            written.extend_from_slice(key.modulus_line().as_bytes());
        }
    }
    match (o.check, &key) {
        (Check::Checked, Key::Private(k)) => {
            match Key::checked(k, world.randomness())? {
                Checked::Ok => written.extend_from_slice(KEY_OK.as_bytes()),
                Checked::NotOk => out.diagnostic(KEY_NOT_OK),
            }
        }
        // A public key with -check was refused before it was read.
        (Check::Checked, Key::Public(_)) | (Check::Skipped, _) => {}
    }
    match o.writing {
        Writing::Nothing => {}
        Writing::Written => {
            out.diagnostic(WRITING_RSA_KEY);
            let format = o.outform.unwrap_or(Format::Pem);
            let encoded = key.encoded(o.public_output, o.private_form, format);
            written.extend_from_slice(&encoded);
        }
    }
    out.output(path, access, written);
    Ok(())
}

/// `baldssl rsa`, as a [`Command`](baldssl_cli::command::Command).
pub struct Rsa;

impl baldssl_cli::command::Command for Rsa {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "RSA key processing";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: World,
    {
        run(args, world, out)
    }
}

#[cfg(test)]
mod tests;
