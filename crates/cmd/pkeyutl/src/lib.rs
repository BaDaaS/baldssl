//! `baldssl pkeyutl`: derive a shared secret, like `openssl pkeyutl
//! -derive`.
//!
//! Supported: `-derive` with an X25519 or X448 private key (`-inkey`,
//! `-keyform PEM|DER`, detected without it) and the peer's public key
//! (`-peerkey`, `-peerform PEM|DER`), written raw or as a hex dump
//! (`-hexdump`, OpenSSL's `BIO_dump`) to `-out` or standard output. `-in`
//! is accepted and read by no operation baldssl supports, as `-derive`
//! reads no input. As in OpenSSL:
//!
//! - the peer's file may hold a private key from 3.5, whose public key is
//!   taken ([`Apps::PUBLIC_KEY_LOADING`](baldssl_cli::line::Apps::PUBLIC_KEY_LOADING));
//! - a private key is checked before the peer's is read: an Ed25519 key
//!   fails with "Error initializing context", and `-pubin` or `-certin`
//!   with "A private key is needed for this operation";
//! - a peer key of another type is refused, named from 3.5
//!   ([`Apps::PKEYUTL_PEER_TYPE`](baldssl_cli::line::Apps::PKEYUTL_PEER_TYPE));
//! - a peer key of small order, whose shared secret is all zeros ([RFC 7748
//!   section 6.1][s61]), fails with "Key derivation failed", after `-out`'s
//!   file is created, empty;
//! - the output file is created with the default mode, not readable by its
//!   owner only, as `apps/pkeyutl.c` opens it with `bio_open_default`.
//!
//! Every failure exits with 1. Not supported, and reported as such: the
//! other operations (signing, the default, verifying, encrypting,
//! decrypting), `-derive` with an EC key (ECDH), encrypted keys
//! (`-passin`), and the options of other operations and of key derivation
//! functions.
//!
//! The crate is a library, whose [`Pkeyutl`] the `baldssl` binary runs,
//! and a binary, `baldssl-pkeyutl`, that runs it alone.
//!
//! [s61]: https://www.rfc-editor.org/rfc/rfc7748#section-6.1

use std::ffi::OsString;

use baldssl_cli::{
    args::{self, Kind, Spec, Unknown},
    command::World,
    error::{Error, Result},
    input::format_value,
    line::{
        Apps as _, Line, PKEYUTL_ERROR_INITIALIZING, PeerKeyOption,
        PeerTypeCheck, PublicKeyLoading,
    },
    load::{Credential, LoadFailure, load_line},
    outputs::Outputs,
    world::ReadInput,
};
use baldssl_core::{encoding::Decodable, hex};
use baldssl_os::Access;
use baldssl_pkey::{
    AgreementError, AnyPrivateKey, NotAgreeing, PkeyType, PublicKey,
};
use baldssl_x509::Format;

#[cfg(test)]
mod tests;

/// The name of the command.
const COMMAND: &str = "pkeyutl";

/// The exit code of `openssl pkeyutl` when anything fails (`apps/pkeyutl.c`
/// starts from `ret = 1` and sets 0 only on success).
const FAILED: u8 = 1;

/// The usage error for no `-inkey` (`apps/pkeyutl.c`).
const NO_PRIVATE_KEY: &str = "no private key given (-inkey parameter).";
/// The usage error for `-peerkey` without `-derive`, from 3.5.
const PEER_WITHOUT_DERIVE: &str =
    "-peerkey option not allowed without -derive.";
/// The same in 3.0, which says the opposite
/// ([`Apps::PKEYUTL_PEER_OPTION`](baldssl_cli::line::Apps::PKEYUTL_PEER_OPTION)).
const NO_PEER_KEY: &str = "no peer key given (-peerkey parameter).";
/// The usage error for `-derive` without `-peerkey`, from 3.5.
const MISSING_PEER: &str = "missing -peerkey option for -derive operation.";
/// What `get_pkey` (`init_ctx` in 3.0) prints for a public key or a
/// certificate given to an operation that needs a private key.
const PRIVATE_KEY_NEEDED: &str = "A private key is needed for this operation";
/// The description of `-inkey`'s key, for the loader's message.
const PRIVATE_KEY_DESC: &str = "private key";
/// The description of `-peerkey`'s key, for the loader's message.
const PEER_KEY_DESC: &str = "peer key";
/// What `setup_peer` prints after a peer key that does not load, before
/// its file's name.
const ERROR_READING_PEER: &str = "Error reading peer key";
/// What `pkeyutl` prints when the peer key does not load or does not go
/// with the private key.
const ERROR_SETTING_UP_PEER: &str = "Error setting up peer key";
/// What `pkeyutl` prints when the derivation fails.
const DERIVATION_FAILED: &str = "Key derivation failed";
/// What 3.5's `setup_peer` prints of a peer key of another type, before
/// the peer's type and the key's.
const TYPE_OF_PEER: (&str, &str) = (
    "Type of peer public key:",
    "does not match type of private key:",
);

/// An operation of `pkeyutl`; the last one given wins, as OpenSSL sets
/// `pkey_op` for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Operation {
    /// `-sign`, the default.
    #[default]
    Sign,
    /// `-verify`.
    Verify,
    /// `-verifyrecover`.
    VerifyRecover,
    /// `-encrypt`.
    Encrypt,
    /// `-decrypt`.
    Decrypt,
    /// `-derive`.
    Derive,
}

impl Operation {
    /// The option that selects it.
    const fn option(self) -> &'static str {
        match self {
            Operation::Sign => "sign",
            Operation::Verify => "verify",
            Operation::VerifyRecover => "verifyrecover",
            Operation::Encrypt => "encrypt",
            Operation::Decrypt => "decrypt",
            Operation::Derive => "derive",
        }
    }
}

/// What `-inkey` holds; the last of `-pubin` and `-certin` wins, as
/// OpenSSL sets `key_type` for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum KeyInput {
    /// A private key.
    #[default]
    Private,
    /// A public key (`-pubin`).
    Public,
    /// A certificate (`-certin`).
    Certificate,
}

/// How the output is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Written {
    /// The bytes themselves.
    #[default]
    Raw,
    /// A hex dump (`-hexdump`).
    HexDump,
}

/// An option of `baldssl pkeyutl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// An operation.
    Operation(Operation),
    /// `-in`.
    In(OsString),
    /// `-inkey`.
    Inkey(OsString),
    /// `-keyform`.
    Keyform(OsString),
    /// `-pubin`.
    Pubin,
    /// `-certin`.
    Certin,
    /// `-peerkey`.
    Peerkey(OsString),
    /// `-peerform`.
    Peerform(OsString),
    /// `-out`.
    Out(OsString),
    /// `-hexdump`.
    Hexdump,
    /// A flag baldssl does not support.
    UnsupportedFlag,
    /// An option with a value baldssl does not support.
    UnsupportedValue(OsString),
}

/// Every option `baldssl pkeyutl` accepts, those of OpenSSL 3.0 to 4.1
/// (the descriptions are OpenSSL 3.5's).
pub(crate) const SPECS: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "sign",
        kind: Kind::Flag(Opt::Operation(Operation::Sign)),
        help: "Sign input data with private key (not supported)",
    },
    Spec {
        name: "verify",
        kind: Kind::Flag(Opt::Operation(Operation::Verify)),
        help: "Verify with public key (not supported)",
    },
    Spec {
        name: "encrypt",
        kind: Kind::Flag(Opt::Operation(Operation::Encrypt)),
        help: "Encrypt input data with public key (not supported)",
    },
    Spec {
        name: "decrypt",
        kind: Kind::Flag(Opt::Operation(Operation::Decrypt)),
        help: "Decrypt input data with private key (not supported)",
    },
    Spec {
        name: "derive",
        kind: Kind::Flag(Opt::Operation(Operation::Derive)),
        help: "Derive shared secret from own and peer (EC)DH keys",
    },
    Spec {
        name: "in",
        kind: Kind::Value(Opt::In),
        help: "Input file - default stdin",
    },
    Spec {
        name: "inkey",
        kind: Kind::Value(Opt::Inkey),
        help: "Input key, by default private key",
    },
    Spec {
        name: "pubin",
        kind: Kind::Flag(Opt::Pubin),
        help: "Input key is a public key",
    },
    Spec {
        name: "passin",
        kind: Kind::Value(Opt::UnsupportedValue),
        help: "Input file pass phrase source (not supported)",
    },
    Spec {
        name: "peerkey",
        kind: Kind::Value(Opt::Peerkey),
        help: "Peer key file used in key derivation",
    },
    Spec {
        name: "peerform",
        kind: Kind::Value(Opt::Peerform),
        help: "Peer key format (DER/PEM)",
    },
    Spec {
        name: "certin",
        kind: Kind::Flag(Opt::Certin),
        help: "Input is a cert with a public key",
    },
    Spec {
        name: "rev",
        kind: Kind::Flag(Opt::UnsupportedFlag),
        help: "Reverse the order of the input buffer (not supported)",
    },
    Spec {
        name: "sigfile",
        kind: Kind::Value(Opt::UnsupportedValue),
        help: "Signature file (verify operation only; not supported)",
    },
    Spec {
        name: "keyform",
        kind: Kind::Value(Opt::Keyform),
        help: "Private key format (DER/PEM)",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output file - default stdout",
    },
    Spec {
        name: "asn1parse",
        kind: Kind::Flag(Opt::UnsupportedFlag),
        help: "parse the output as ASN.1 data (not supported)",
    },
    Spec {
        name: "hexdump",
        kind: Kind::Flag(Opt::Hexdump),
        help: "Hex dump output",
    },
    Spec {
        name: "verifyrecover",
        kind: Kind::Flag(Opt::Operation(Operation::VerifyRecover)),
        help: "Verify RSA signature, recovering original signature input \
               data (not supported)",
    },
    Spec {
        name: "rawin",
        kind: Kind::Flag(Opt::UnsupportedFlag),
        help: "Indicate that the signature/verification input data is not \
               yet hashed (not supported)",
    },
    Spec {
        name: "digest",
        kind: Kind::Value(Opt::UnsupportedValue),
        help: "The digest algorithm to use for signing/verifying raw input \
               data (not supported)",
    },
    Spec {
        name: "pkeyopt",
        kind: Kind::Value(Opt::UnsupportedValue),
        help: "Public key options as opt:value (not supported)",
    },
    Spec {
        name: "pkeyopt_passin",
        kind: Kind::Value(Opt::UnsupportedValue),
        help: "Public key option that is read as a passphrase argument \
               (not supported)",
    },
    Spec {
        name: "kdf",
        kind: Kind::Value(Opt::UnsupportedValue),
        help: "Use KDF algorithm (not supported)",
    },
    Spec {
        name: "kdflen",
        kind: Kind::Value(Opt::UnsupportedValue),
        help: "KDF algorithm output length (not supported)",
    },
];

/// The options, once read.
#[derive(Debug, Default)]
struct Options {
    /// The operation, the last given.
    operation: Operation,
    /// `-inkey`.
    key: Option<OsString>,
    /// `-keyform`; detected from the file without it.
    keyform: Option<Format>,
    /// What `-inkey` holds.
    key_input: KeyInput,
    /// `-peerkey`.
    peer: Option<OsString>,
    /// `-peerform`; detected from the file without it.
    peerform: Option<Format>,
    /// `-out`; standard output without it.
    output_path: Option<OsString>,
    /// How the output is written.
    written: Written,
}

/// The options, or `None` for `-help`.
fn parse_options(raw: &[OsString]) -> Result<Option<Options>> {
    let opts = args::parse(COMMAND, raw, SPECS, Unknown::Refused)?;
    let mut o = Options::default();
    for given in opts {
        match given.option {
            Opt::Help => return Ok(None),
            Opt::Operation(operation) => o.operation = operation,
            // No operation baldssl supports reads an input.
            Opt::In(_) => {}
            Opt::Inkey(v) => o.key = Some(v),
            Opt::Keyform(v) => {
                o.keyform = Some(format_value(&v, COMMAND, "keyform")?);
            }
            Opt::Pubin => o.key_input = KeyInput::Public,
            Opt::Certin => o.key_input = KeyInput::Certificate,
            Opt::Peerkey(v) => o.peer = Some(v),
            Opt::Peerform(v) => {
                o.peerform = Some(format_value(&v, COMMAND, "peerform")?);
            }
            Opt::Out(v) => o.output_path = Some(v),
            Opt::Hexdump => o.written = Written::HexDump,
            Opt::UnsupportedFlag | Opt::UnsupportedValue(_) => {
                return Err(Error::unsupported(format!(
                    "{COMMAND} -{}",
                    given.name
                )));
            }
        }
    }
    Ok(Some(o))
}

impl Options {
    /// The checks of the options against each other, in OpenSSL's order:
    /// a key, then the peer key against the operation, by the release line
    /// ([`Apps::PKEYUTL_PEER_OPTION`](baldssl_cli::line::Apps::PKEYUTL_PEER_OPTION)).
    /// The key's path.
    fn check(&self) -> Result<&OsString> {
        let Some(key) = &self.key else {
            return Err(args::opthelp(COMMAND, Some(NO_PRIVATE_KEY)));
        };
        let deriving = match self.operation {
            Operation::Derive => true,
            Operation::Sign
            | Operation::Verify
            | Operation::VerifyRecover
            | Operation::Encrypt
            | Operation::Decrypt => false,
        };
        let refusal = match (Line::PKEYUTL_PEER_OPTION, &self.peer, deriving) {
            (PeerKeyOption::Checked, Some(_), false) => {
                Some(PEER_WITHOUT_DERIVE)
            }
            (PeerKeyOption::Inverted, Some(_), false) => Some(NO_PEER_KEY),
            (PeerKeyOption::Checked, None, true) => Some(MISSING_PEER),
            (PeerKeyOption::Inverted, None, true)
            | (
                PeerKeyOption::Checked | PeerKeyOption::Inverted,
                Some(_),
                true,
            )
            | (PeerKeyOption::Checked | PeerKeyOption::Inverted, None, false) => {
                None
            }
        };
        match refusal {
            Some(line) => Err(args::opthelp(COMMAND, Some(line))),
            None => Ok(key),
        }
    }
}

/// The line, with the command's name, `pkeyutl` ends a failure with.
fn command_line(message: &str) -> String {
    format!("{COMMAND}: {message}")
}

/// The private key of `-inkey`: refused before the file is read when
/// `-pubin` or `-certin` says it holds no private key, then as the loader
/// reports a file that does not load.
fn load_key<W>(
    input: &mut W,
    out: &mut Outputs,
    o: &Options,
    path: &OsString,
) -> Result<AnyPrivateKey>
where
    W: ReadInput,
{
    let failure = command_line(Line::PKEYUTL_KEY_FAILURE);
    match o.key_input {
        KeyInput::Private => {}
        KeyInput::Public | KeyInput::Certificate => {
            out.diagnostic(PRIVATE_KEY_NEEDED);
            return Err(out.fail(FAILED, failure));
        }
    }
    let label = path.to_string_lossy();
    let mut fail = |reason| {
        let line =
            load_line(Credential::PrivateKey, PRIVATE_KEY_DESC, &label, reason);
        out.diagnostic(line);
        out.fail(FAILED, &failure)
    };
    let bytes = match input.read_input(Some(path)) {
        Ok(bytes) => bytes,
        Err(Error::NotFound { .. }) => return Err(fail(LoadFailure::Missing)),
        Err(e) => return Err(e),
    };
    let key = match Format::given_or_detected(o.keyform, &bytes) {
        Format::Pem => AnyPrivateKey::from_pem(&bytes),
        Format::Der => AnyPrivateKey::decode(&bytes),
    };
    match key {
        Ok(key) => Ok(key),
        Err(e @ baldssl_core::Error::Unsupported(_)) => Err(e.into()),
        Err(_) => Err(fail(LoadFailure::Undecoded)),
    }
}

/// The peer's public key, from `-peerkey`: a public key, or from 3.5 a
/// private key's ([`Apps::PUBLIC_KEY_LOADING`](baldssl_cli::line::Apps::PUBLIC_KEY_LOADING)),
/// reported as `load_pubkey` and `setup_peer` report a file that does not
/// load.
fn load_peer<W>(
    input: &mut W,
    out: &mut Outputs,
    o: &Options,
    path: &OsString,
) -> Result<PublicKey>
where
    W: ReadInput,
{
    let label = path.to_string_lossy();
    let credential = match Line::PUBLIC_KEY_LOADING {
        PublicKeyLoading::PublicOnly => Credential::PublicKey,
        PublicKeyLoading::PrivateFallback => Credential::PrivateKey,
    };
    let mut fail = |reason| {
        out.diagnostic(load_line(credential, PEER_KEY_DESC, &label, reason));
        out.diagnostic(format!("{ERROR_READING_PEER} {label}"));
        out.fail(FAILED, command_line(ERROR_SETTING_UP_PEER))
    };
    let bytes = match input.read_input(Some(path)) {
        Ok(bytes) => bytes,
        Err(Error::NotFound { .. }) => return Err(fail(LoadFailure::Missing)),
        Err(e) => return Err(e),
    };
    let format = Format::given_or_detected(o.peerform, &bytes);
    let public = match format {
        Format::Pem => PublicKey::from_pem(&bytes),
        Format::Der => PublicKey::decode(&bytes),
    };
    let peer = match (public, Line::PUBLIC_KEY_LOADING) {
        (Ok(public), _) => Ok(public),
        (Err(e @ baldssl_core::Error::Unsupported(_)), _) => {
            return Err(e.into());
        }
        (Err(e), PublicKeyLoading::PublicOnly) => Err(e),
        (Err(_), PublicKeyLoading::PrivateFallback) => match format {
            Format::Pem => AnyPrivateKey::from_pem(&bytes),
            Format::Der => AnyPrivateKey::decode(&bytes),
        }
        .map(|k| PublicKey::from(&k)),
    };
    match peer {
        Ok(peer) => Ok(peer),
        Err(e @ baldssl_core::Error::Unsupported(_)) => Err(e.into()),
        Err(_) => Err(fail(LoadFailure::Undecoded)),
    }
}

/// Reads the keys, and records what `pkeyutl -derive` writes.
///
/// # Errors
///
/// Usage errors, the failures OpenSSL reports (keys that do not load or do
/// not go together, a derivation that fails), and unsupported options,
/// operations or keys.
fn run<W>(raw: &[OsString], world: &mut W, outputs: &mut Outputs) -> Result<()>
where
    W: ReadInput,
{
    let Some(o) = parse_options(raw)? else {
        outputs.stdout(args::usage(COMMAND, SPECS));
        return Ok(());
    };
    let key_path = o.check()?;
    match o.operation {
        Operation::Derive => {}
        operation @ (Operation::Sign
        | Operation::Verify
        | Operation::VerifyRecover
        | Operation::Encrypt
        | Operation::Decrypt) => {
            return Err(Error::unsupported(format!(
                "{COMMAND} -{}",
                operation.option()
            )));
        }
    }
    let key = load_key(world, outputs, &o, key_path)?;
    let agreeing = match key.agreeing() {
        Ok(agreeing) => agreeing,
        Err(NotAgreeing::Signing(_)) => {
            return Err(
                outputs.fail(FAILED, command_line(PKEYUTL_ERROR_INITIALIZING))
            );
        }
        Err(NotAgreeing::Unsupported(algorithm)) => {
            return Err(Error::unsupported(format!(
                "{COMMAND} -derive with {algorithm:?} keys"
            )));
        }
    };
    // 3.0 goes on without a peer key, and fails to derive.
    let peer = match &o.peer {
        Some(path) => Some(load_peer(world, outputs, &o, path)?),
        None => None,
    };
    let secret = match peer.as_ref().map(|peer| agreeing.agree(peer)) {
        Some(Ok(secret)) => secret,
        Some(Err(AgreementError::PeerMismatch { own, peer })) => {
            match Line::PKEYUTL_PEER_TYPE {
                PeerTypeCheck::Library => {}
                PeerTypeCheck::Named => outputs.diagnostic(format!(
                    "{} {} {} {}",
                    TYPE_OF_PEER.0,
                    PkeyType::from(peer).name(),
                    TYPE_OF_PEER.1,
                    PkeyType::from(own).name()
                )),
            }
            return Err(
                outputs.fail(FAILED, command_line(ERROR_SETTING_UP_PEER))
            );
        }
        Some(Err(AgreementError::SmallOrder)) | None => {
            // The output is opened, and its file created, before the
            // derivation.
            outputs.output(
                o.output_path.as_deref(),
                Access::Default,
                Vec::new(),
            );
            return Err(outputs.fail(FAILED, DERIVATION_FAILED));
        }
    };
    let bytes = match o.written {
        Written::Raw => secret.expose().to_vec(),
        Written::HexDump => hex::dump(secret.expose()),
    };
    outputs.output(o.output_path.as_deref(), Access::Default, bytes);
    Ok(())
}

/// `baldssl pkeyutl`, as a [`Command`](baldssl_cli::command::Command).
pub struct Pkeyutl;

impl baldssl_cli::command::Command for Pkeyutl {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str =
        "Derive shared secrets with X25519 and X448 keys";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: World,
    {
        run(args, world, out)
    }
}
