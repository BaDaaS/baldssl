//! `baldssl pkey`: read, convert, print and check keys, like `openssl
//! pkey`.
//!
//! Supported: `-in` (standard input without it), `-inform PEM|DER`
//! (detected without it), `-pubin` (the input is a public key), `-out`,
//! `-outform PEM|DER`, `-pubout` (write the public key; implied by
//! `-pubin`), `-noout`, `-text` and `-text_pub` (the key as OpenSSL prints
//! it, by the release line baldssl is built for), `-check` and
//! `-pubcheck`. A private key in DER is written as OpenSSL 3.0 to 3.5 write
//! it, in its traditional form when it has one (SEC 1's ECPrivateKey for
//! EC), and as 3.6 and 4 do, in PKCS#8, by the release line
//! ([`Apps::PRIVATE_KEY_DER`](baldssl_cli::line::Apps::PRIVATE_KEY_DER)). As in OpenSSL, the check's
//! "Key is valid" comes first, then the key, then the text, all on the
//! output; a private key written to a file is created readable by its
//! owner only (`bio_open_owner`). RSA keys of two primes are read, written
//! and printed as the others; `-check` of an RSA private key also tests
//! that its primes are probable primes, as OpenSSL's `RSA_check_key` does,
//! and writes "Key is invalid" otherwise.
//!
//! The keys baldssl reads are checked as they are read (a point on its
//! curve, a scalar in range, the public key derived from the secret), so a
//! key that reads is valid. Not supported, and reported as such: encrypted
//! keys (`-passin`, `-passout`, a cipher), `-traditional`, the check of an
//! RSA public key (`-pubcheck`, or `-check` with `-pubin`), and RSA keys of
//! more than two primes.
//!
//! Terms: PKCS#8 (Public-Key Cryptography Standards #8, private keys,
//! [RFC 5958]); PEM (Privacy-Enhanced Mail, [RFC 7468]) and DER
//! (Distinguished Encoding Rules, [X.690]) encodings; EC (elliptic curve)
//! and RSA (Rivest-Shamir-Adleman) keys.
//!
//! The crate is a library, whose [`PkeyCommand`] the `baldssl` binary runs,
//! and a binary, `baldssl-pkey`, that runs it alone.
//!
//! [RFC 5958]: https://www.rfc-editor.org/rfc/rfc5958
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [X.690]: https://www.itu.int/rec/T-REC-X.690

use std::ffi::OsString;

use baldssl_cli::error::{Error, Result};
use baldssl_core::{
    encoding::{Decodable, Encodable},
    pem::Pem,
    text::Text as _,
};
use baldssl_crypto::{
    keys::rsa::FactorPrimalityVartime, randomness::Randomness,
};
use baldssl_math::bignum::prime::Primality;
use baldssl_os::Access;
use baldssl_pkey::{Pkey, PkeyPublic};
use baldssl_x509::{Format, TextLayout};

use baldssl_cli::{
    args::{self, Kind, Spec, Unknown},
    input::format_value,
    line::{Apps as _, Line},
    outputs::Outputs,
    world::{DrawRandomness, ReadInput},
};

/// The name of the command.
const COMMAND: &str = "pkey";

/// What `-check` and `-pubcheck` print before the key (`apps/pkey.c`).
const KEY_IS_VALID: &[u8] = b"Key is valid\n";

/// "Key is invalid", as `apps/pkey.c` writes it on standard error when
/// `EVP_PKEY_check` fails, before OpenSSL's error stack.
const KEY_IS_INVALID: &str = "Key is invalid";
/// `pkey`'s exit code when the check fails (`ret = 1`, `apps/pkey.c`).
const CHECK_FAILED: u8 = 1;

/// An option of `baldssl pkey`.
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
    /// `-out`.
    Out(OsString),
    /// `-outform`.
    Outform(OsString),
    /// `-pubout`.
    Pubout,
    /// `-noout`.
    Noout,
    /// `-text`.
    Text,
    /// `-text_pub`.
    TextPub,
    /// `-check`.
    Check,
    /// `-pubcheck`.
    Pubcheck,
    /// `-passin`.
    Passin(OsString),
    /// `-passout`.
    Passout(OsString),
    /// `-traditional`.
    Traditional,
}

/// Every option `baldssl pkey` accepts.
pub(crate) const SPECS: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "in",
        kind: Kind::Value(Opt::In),
        help: "Key input file (default stdin)",
    },
    Spec {
        name: "inform",
        kind: Kind::Value(Opt::Inform),
        help: "Input format: PEM or DER (default: detect)",
    },
    Spec {
        name: "pubin",
        kind: Kind::Flag(Opt::Pubin),
        help: "The input is a public key",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output file (default stdout)",
    },
    Spec {
        name: "outform",
        kind: Kind::Value(Opt::Outform),
        help: "Output format: PEM or DER (default PEM)",
    },
    Spec {
        name: "pubout",
        kind: Kind::Flag(Opt::Pubout),
        help: "Write the public key",
    },
    Spec {
        name: "noout",
        kind: Kind::Flag(Opt::Noout),
        help: "Do not write the key",
    },
    Spec {
        name: "text",
        kind: Kind::Flag(Opt::Text),
        help: "Print the key in text form",
    },
    Spec {
        name: "text_pub",
        kind: Kind::Flag(Opt::TextPub),
        help: "Print the public key in text form",
    },
    Spec {
        name: "check",
        kind: Kind::Flag(Opt::Check),
        help: "Check the key",
    },
    Spec {
        name: "pubcheck",
        kind: Kind::Flag(Opt::Pubcheck),
        help: "Check the public key",
    },
    Spec {
        name: "passin",
        kind: Kind::Value(Opt::Passin),
        help: "Input pass phrase source (not supported)",
    },
    Spec {
        name: "passout",
        kind: Kind::Value(Opt::Passout),
        help: "Output pass phrase source (not supported)",
    },
    Spec {
        name: "traditional",
        kind: Kind::Flag(Opt::Traditional),
        help: "Traditional format for private keys (not supported)",
    },
];

/// A key read: private, or public only (`-pubin`).
enum Key {
    /// A private key.
    Private(Pkey),
    /// A public key.
    Public(PkeyPublic),
}

impl Key {
    /// The public key.
    fn public(&self) -> PkeyPublic {
        match self {
            Key::Private(k) => k.public(),
            Key::Public(p) => p.clone(),
        }
    }

    /// What `check` finds. A key other than RSA's is valid once read; an
    /// RSA private key is read with its parts checked to agree, and
    /// `RSA_check_key` also tests its primes.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] for the check of an RSA public key, and the
    /// randomness's error.
    fn checked<R>(&self, check: Check, randomness: &mut R) -> Result<Checked>
    where
        R: Randomness,
    {
        match (check, self) {
            (Check::Skipped, _) => Ok(Checked::Nothing),
            (
                Check::Public | Check::Key,
                Key::Private(Pkey::Typed(_))
                | Key::Public(PkeyPublic::Typed(_)),
            ) => Ok(Checked::Valid),
            (Check::Key, Key::Private(Pkey::Rsa(k))) => {
                let pair = k.key_pair();
                Ok(
                    match pair.check_factors_vartime(|bytes: &mut [u8]| {
                        randomness.fill(bytes)
                    })? {
                        Primality::ProbablyPrime => Checked::Valid,
                        Primality::Composite => Checked::Invalid,
                    },
                )
            }
            (Check::Public, Key::Private(Pkey::Rsa(_)))
            | (Check::Public | Check::Key, Key::Public(PkeyPublic::Rsa(_))) => {
                Err(Error::unsupported(format!(
                    "{COMMAND}: the check of an RSA public key"
                )))
            }
            (
                Check::Public | Check::Key,
                Key::Public(PkeyPublic::RsaPss(_)),
            ) => Err(Error::unsupported(format!(
                "{COMMAND}: the check of an RSA-PSS public key"
            ))),
        }
    }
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

/// Which key is written. The options only move it up this order (no later
/// option undoes `-pubout` or `-noout`, as in `apps/pkey.c`), so it is the
/// maximum of what they ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Written {
    /// The key as read.
    #[default]
    AsRead,
    /// Its public key (`-pubout`, or `-pubin`).
    Public,
    /// None (`-noout`).
    Nothing,
}

/// What is printed in text form. As for [`Written`], the options only move
/// it up: `-text_pub` wins over `-text`, in either order. `-pubout` and
/// `-text` together are `-text_pub` (`apps/pkey.c`), so that asking for the
/// public key never prints the private one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Text {
    /// Nothing.
    #[default]
    Nothing,
    /// The key as read (`-text`).
    AsRead,
    /// Its public key (`-text_pub`, or `-text` with `-pubout` or `-pubin`).
    Public,
}

/// Whether `-pubout` is given. It is kept apart from [`Written`], where
/// `-noout` hides it, because it also decides what `-text` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pubout {
    /// It is not.
    Absent,
    /// It is.
    Given,
}

/// What is checked. As for [`Written`], the options only move it up:
/// `-check` wins over `-pubcheck`, in either order, except that with
/// `-pubin` both check the public key (`check && !pubin`, `apps/pkey.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Check {
    /// Nothing.
    #[default]
    Skipped,
    /// The public key (`-pubcheck`, or `-check` with `-pubin`).
    Public,
    /// The whole key (`-check`).
    Key,
}

/// What a check finds.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checked {
    /// Nothing was checked.
    Nothing,
    /// "Key is valid", before the key.
    Valid,
    /// "Key is invalid", on standard error, and nothing else.
    Invalid,
}

/// The options, once read.
#[derive(Debug, Default)]
struct Options {
    /// The file `-in` names; standard input when `None`.
    input: Option<OsString>,
    /// `-inform`: the encoding of the input; detected from the input (PEM
    /// when it holds a `BEGIN` boundary, DER otherwise) when `None`.
    inform: Option<Format>,
    /// Whether the input is a private key or, with `-pubin`, a public key.
    key_input: KeyInput,
    /// The file `-out` names; standard output when `None`.
    output_path: Option<OsString>,
    /// `-outform`: the encoding of the key written, PEM when `None`.
    outform: Option<Format>,
    /// Which key is written: `-pubout` and `-noout` move it up.
    written: Written,
    /// What `-text` or `-text_pub` prints.
    text: Text,
    /// Whether `-check` or `-pubcheck` asks for the key to be checked.
    check: Check,
}

impl Options {
    /// Who may read the output: its owner only when it has the private key,
    /// as the key or as text (`private`, `apps/pkey.c`, which
    /// `bio_open_owner` creates the file by).
    fn access(&self) -> Access {
        match (self.written, self.text) {
            (Written::AsRead, _) | (_, Text::AsRead) => Access::OwnerOnly,
            (
                Written::Public | Written::Nothing,
                Text::Nothing | Text::Public,
            ) => Access::Default,
        }
    }
}

/// The options, or `None` for `-help`.
fn parse_options(raw: &[OsString]) -> Result<Option<Options>> {
    let opts = args::parse(COMMAND, raw, SPECS, Unknown::Ciphers)?;
    let mut o = Options::default();
    let mut pubout = Pubout::Absent;
    for given in opts {
        match given.option {
            Opt::Help => return Ok(None),
            Opt::In(v) => o.input = Some(v),
            Opt::Inform(v) => {
                o.inform = Some(format_value(&v, COMMAND, "inform")?);
            }
            Opt::Pubin => o.key_input = KeyInput::Public,
            Opt::Out(v) => o.output_path = Some(v),
            Opt::Outform(v) => {
                o.outform = Some(format_value(&v, COMMAND, "outform")?);
            }
            Opt::Pubout => {
                pubout = Pubout::Given;
                o.written = o.written.max(Written::Public);
            }
            Opt::Noout => o.written = o.written.max(Written::Nothing),
            Opt::Text => o.text = o.text.max(Text::AsRead),
            Opt::TextPub => o.text = o.text.max(Text::Public),
            Opt::Check => o.check = o.check.max(Check::Key),
            Opt::Pubcheck => o.check = o.check.max(Check::Public),
            Opt::Passin(_) | Opt::Passout(_) | Opt::Traditional => {
                return Err(Error::unsupported(format!(
                    "{COMMAND} -{}",
                    given.name
                )));
            }
        }
    }
    // As in OpenSSL's pkey.c: -pubin implies -pubout and the public key's
    // check, and -pubout with -text is -text_pub.
    o.text = match (o.key_input, pubout, o.text) {
        (KeyInput::Private, Pubout::Absent, text) => text,
        (_, _, Text::Nothing) => Text::Nothing,
        (_, _, Text::AsRead | Text::Public) => Text::Public,
    };
    match o.key_input {
        KeyInput::Private => {}
        KeyInput::Public => {
            o.written = o.written.max(Written::Public);
            o.check = match o.check {
                Check::Skipped => Check::Skipped,
                Check::Public | Check::Key => Check::Public,
            };
        }
    }
    Ok(Some(o))
}

/// The key `bytes` hold, read as `o` asks: public or private, PEM or DER.
fn decode_key(o: &Options, bytes: &[u8]) -> Result<Key> {
    Ok(
        match (o.key_input, Format::given_or_detected(o.inform, bytes)) {
            (KeyInput::Public, Format::Pem) => {
                Key::Public(PkeyPublic::from_pem(bytes)?)
            }
            (KeyInput::Public, Format::Der) => {
                Key::Public(PkeyPublic::decode(bytes)?)
            }
            (KeyInput::Private, Format::Pem) => {
                Key::Private(Pkey::from_pem(bytes)?)
            }
            (KeyInput::Private, Format::Der) => {
                Key::Private(Pkey::decode(bytes)?)
            }
        },
    )
}

/// Reads the key from `world`, and records what `pkey` writes.
///
/// # Errors
///
/// Usage errors, unreadable keys, and unsupported options or keys.
pub(crate) fn run<W>(
    raw: &[OsString],
    world: &mut W,
    outputs: &mut Outputs,
) -> Result<()>
where
    W: DrawRandomness + ReadInput,
{
    let Some(o) = parse_options(raw)? else {
        outputs.stdout(args::usage(COMMAND, SPECS));
        return Ok(());
    };
    let bytes = world.read_input(o.input.as_deref())?;
    let key = decode_key(&o, &bytes)?;
    let mut out = Vec::new();
    match key.checked(o.check, world.randomness())? {
        Checked::Nothing => {}
        Checked::Valid => out.extend_from_slice(KEY_IS_VALID),
        Checked::Invalid => {
            outputs.diagnostic(KEY_IS_INVALID);
            return Err(Error::Reported {
                code: CHECK_FAILED,
                output: Vec::new(),
            });
        }
    }
    // PEM without -outform, as `apps/pkey.c` starts from FORMAT_PEM.
    let outform = o.outform.unwrap_or(Format::Pem);
    match (o.written, &key, outform) {
        (Written::Nothing, _, _) => {}
        (Written::AsRead, Key::Private(k), Format::Pem) => {
            out.extend_from_slice(k.to_pem().as_bytes());
        }
        (Written::AsRead, Key::Private(k), Format::Der) => {
            out.extend_from_slice(k.der(Line::PRIVATE_KEY_DER).expose());
        }
        (Written::AsRead | Written::Public, _, Format::Pem) => {
            out.extend_from_slice(key.public().to_pem().as_bytes());
        }
        (Written::AsRead | Written::Public, _, Format::Der) => {
            out.extend_from_slice(&key.public().encode());
        }
    }
    match (o.text, &key) {
        (Text::Nothing, _) => {}
        (Text::AsRead, Key::Private(k)) => {
            out.extend_from_slice(
                &k.to_text(TextLayout::of::<Line>().key_layout())?,
            );
        }
        (Text::AsRead | Text::Public, _) => {
            out.extend_from_slice(
                &key.public()
                    .to_text(TextLayout::of::<Line>().key_layout())?,
            );
        }
    }
    let access = o.access();
    outputs.output(o.output_path.as_deref(), access, out);
    Ok(())
}

/// `baldssl pkey`, as a [`Command`](baldssl_cli::command::Command).
pub struct PkeyCommand;

impl baldssl_cli::command::Command for PkeyCommand {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "Read, convert, print and check keys";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: baldssl_cli::command::World,
    {
        run(args, world, out)
    }
}

#[cfg(test)]
mod tests;
