//! `baldssl dgst`: hash, MAC (message authentication code), sign and
//! verify files, like `openssl dgst` (`apps/dgst.c`); and its shortcuts
//! `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha512-224`,
//! `sha512-256` and `sha3-224` to `sha3-512`, which are `dgst -<digest>`.
//!
//! Terms: SHA, the Secure Hash Algorithm family of [FIPS 180-4]; HMAC, the
//! hash-based MAC of [RFC 2104]; ECDSA, the Elliptic Curve Digital
//! Signature Algorithm of [FIPS 186-5]; XOF, an extendable-output function.
//!
//! [FIPS 180-4]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
//! [RFC 2104]: https://www.rfc-editor.org/rfc/rfc2104
//! [FIPS 186-5]: https://csrc.nist.gov/pubs/fips/186-5/final
//!
//! Supported: the files to read as arguments (standard input without
//! one), the digests SHA-1 and SHA-2 (`-sha256` and the others; SHA-256 by
//! default), `-hmac <key>`, `-sign <key>`, `-verify <public key>`,
//! `-prverify <private key>` with `-signature <file>`, `-keyform PEM|DER`,
//! `-out`, `-hex`, `-binary`, `-c` (colons) and `-r` (the coreutils
//! format). Signatures are ECDSA on the key's curve with the digest, and
//! Ed25519, which takes no digest (OpenSSL 3.5 and later; 3.0 cannot sign
//! with it in `dgst`).
//!
//! The output is OpenSSL's, byte for byte: `SHA2-256(file)= <hex>` (but
//! `SHA256` when no digest is named, as OpenSSL's default `EVP_sha256`
//! names itself), the key type in front for a signature or a MAC
//! (`EC-SHA2-256(file)=`, `ED25519(file)=`, `HMAC-SHA256(file)=`) except on
//! standard input, signatures in binary unless `-hex`, and "Verified OK" or
//! "Verification failure". As in OpenSSL, the options end at the first file
//! name, a missing file is reported and the others still processed, a
//! signature file is read up to the longest signature of the key, and a
//! signature that does not verify is told apart from bytes that are not a
//! signature ("Error verifying data").
//!
//! SHAKE128 and SHAKE256 take their output length from `-xoflen`, a positive
//! `int` in any base, read as the release line does
//! ([`Apps::XOFLEN_VALUE`](crate::line::Apps::XOFLEN_VALUE): `0x10` is no
//! length and `010` is 10 to 4.0, 16 and 8 from 4.1); as in OpenSSL 3.4
//! and later, they have no
//! default length, so without `-xoflen` each input fails with nothing
//! reported but OpenSSL's error stack, and they cannot be set on a MAC or
//! a signing key ("Error setting context"). `-xoflen` with any other
//! digest is refused ("Length can only be specified for XOF").
//!
//! Not supported, and reported as such: other digests (RIPEMD-160, SM3,
//! BLAKE2, MD4), `-mac`, `-macopt`, `-sigopt`, `-passin`, `-list`, an
//! `-xoflen` above 16 MiB (OpenSSL allocates up to 2 GiB), and RSA keys.

use std::{ffi::OsString, fmt::Write as _, path::Path};

use baldssl_core::{Error, Result, encoding::Decodable as _};
use baldssl_crypto::{
    hash::Algorithm, secret::SecretBytes, signature::SignatureAlgorithm,
};
use baldssl_fs::{Access, FileKind, opened_kind};
use baldssl_pkey::{AnyPrivateKey, PublicKey, SignatureCheck};
use baldssl_x509::Format;

use crate::{
    args::{self, IntKind, Kind, Spec, Unknown},
    digest::{DigestChoice, DigestName},
    input::{format_value, read_input},
    line::{
        Apps as _, Line, NumberReading, OneshotInput, OneshotSigning,
        PublicKeyLoading,
    },
    load::{Credential, LoadFailure, load_line},
    outputs::Outputs,
};

/// An option of `baldssl dgst` and of its shortcuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-out`.
    Out(OsString),
    /// `-c`.
    Colons,
    /// `-r`.
    Coreutils,
    /// `-hex`.
    Hex,
    /// `-binary`.
    Binary,
    /// `-sign`.
    Sign(OsString),
    /// `-verify`.
    Verify(OsString),
    /// `-prverify`.
    PrVerify(OsString),
    /// `-signature`.
    Signature(OsString),
    /// `-keyform`.
    Keyform(OsString),
    /// `-hmac`.
    Hmac(OsString),
    /// `-xoflen`.
    Xoflen(OsString),
    /// `-passin`.
    Passin(OsString),
    /// `-sigopt`.
    Sigopt(OsString),
    /// `-mac`.
    Mac(OsString),
    /// `-macopt`.
    Macopt(OsString),
    /// `-list`.
    List,
    /// `-<digest>`, a digest baldssl has.
    Digest(DigestChoice),
    /// `-<digest>`, a digest OpenSSL has and baldssl does not.
    UnimplementedDigest,
}

/// Every option `baldssl dgst` accepts, besides `-<digest>`.
pub(crate) const SPECS: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output to filename rather than stdout",
    },
    Spec {
        name: "c",
        kind: Kind::Flag(Opt::Colons),
        help: "Print the digest with separating colons",
    },
    Spec {
        name: "r",
        kind: Kind::Flag(Opt::Coreutils),
        help: "Print the digest in coreutils format",
    },
    Spec {
        name: "hex",
        kind: Kind::Flag(Opt::Hex),
        help: "Print as hex dump",
    },
    Spec {
        name: "binary",
        kind: Kind::Flag(Opt::Binary),
        help: "Print in binary form",
    },
    Spec {
        name: "sign",
        kind: Kind::Value(Opt::Sign),
        help: "Sign digest using private key",
    },
    Spec {
        name: "verify",
        kind: Kind::Value(Opt::Verify),
        help: "Verify a signature using public key",
    },
    Spec {
        name: "prverify",
        kind: Kind::Value(Opt::PrVerify),
        help: "Verify a signature using private key",
    },
    Spec {
        name: "signature",
        kind: Kind::Value(Opt::Signature),
        help: "File with signature to verify",
    },
    Spec {
        name: "keyform",
        kind: Kind::Value(Opt::Keyform),
        help: "Key file format (DER/PEM)",
    },
    Spec {
        name: "hmac",
        kind: Kind::Value(Opt::Hmac),
        help: "Create hashed MAC with key",
    },
    Spec {
        name: "xoflen",
        kind: Kind::Value(Opt::Xoflen),
        help: "Output length for XOF algorithms",
    },
    Spec {
        name: "passin",
        kind: Kind::Value(Opt::Passin),
        help: "Input file pass phrase source (not supported)",
    },
    Spec {
        name: "sigopt",
        kind: Kind::Value(Opt::Sigopt),
        help: "Signature parameter in n:v form (not supported)",
    },
    Spec {
        name: "mac",
        kind: Kind::Value(Opt::Mac),
        help: "Create MAC (not necessarily HMAC) (not supported)",
    },
    Spec {
        name: "macopt",
        kind: Kind::Value(Opt::Macopt),
        help: "MAC algorithm parameters in n:v form (not supported)",
    },
    Spec {
        name: "list",
        kind: Kind::Flag(Opt::List),
        help: "List digests (not supported)",
    },
];

/// The option a `-<digest>` names, if any.
fn digest_option_opt(name: &str) -> Option<Opt> {
    DigestName::from_option_opt(name).map(|digest| match digest {
        DigestName::Implemented(algorithm) => {
            Opt::Digest(DigestChoice::Hash(algorithm))
        }
        DigestName::Xof(xof) => Opt::Digest(DigestChoice::Xof(xof)),
        DigestName::Unimplemented => Opt::UnimplementedDigest,
    })
}

/// The option `-xoflen`, as OpenSSL names it in its messages.
const XOFLEN_OPTION: &str = "xoflen";

/// A `-xoflen` as a length: a `u32` fits a `usize` on every target
/// baldssl builds for (32 and 64 bits).
fn usize_len(len: u32) -> usize {
    baldssl_core::num::u32_to_usize(len)
}

/// The largest input OpenSSL reads into memory for a one-shot signature
/// (Ed25519), 16 MiB (`maxlen` in `do_fp_oneshot_sign`, `apps/dgst.c`):
/// every input to 4.0, standard input only from 4.1
/// ([`Apps::ONESHOT_INPUT`](crate::line::Apps::ONESHOT_INPUT)).
const ONESHOT_MAX: usize = 16 * 1024 * 1024;

/// What `openssl dgst` prints for a signature that verifies (`do_fp` in
/// `apps/dgst.c`).
const VERIFIED_OK: &str = "Verified OK\n";
/// What it prints for a signature that does not verify (`do_fp`).
const VERIFICATION_FAILURE: &str = "Verification failure\n";
/// What it prints on standard error for bytes that are not a signature
/// (`do_fp`).
const ERROR_VERIFYING: &str = "Error verifying data\n";
/// Its error for an Ed25519 key in OpenSSL 3.0, which cannot sign with it
/// in `dgst`.
const KEY_TYPE_UNSUPPORTED: &str = "Key type not supported for this operation";
/// Its error for a digest named with a key that takes none (Ed25519).
const ERROR_SETTING_CONTEXT: &str = "Error setting context";
/// Its error for `-xoflen` with a digest that is not an XOF.
const XOF_ONLY: &str = "Length can only be specified for XOF";
/// The longest `-xoflen` baldssl gives, in bytes: 16 MiB, as for
/// [`ONESHOT_MAX`]. OpenSSL allocates any positive `int` (`do_fp`), up to
/// 2 GiB of output, 4 GiB of hexadecimal; baldssl, which builds its
/// standard output in memory, refuses more as unsupported rather than
/// write something else.
const XOF_MAX: u32 = 16 * 1024 * 1024;
/// Its error for `-verify` or `-prverify` without `-signature`.
const NO_SIGNATURE: &str = "No signature to verify: use the -signature option";
/// Its error for `-hmac` with a signing key.
const MAC_AND_KEY: &str = "MAC and signing key cannot both be specified";
/// Its error, after the command name, for a key with several files.
const ONE_FILE_ONLY: &str = "Can only sign or verify one file.";
/// Its error, before the path, for a signature file it cannot open.
const OPENING_SIGNATURE: &str = "Error opening signature file";
/// Its error, before the path, for an empty signature file.
const READING_SIGNATURE: &str = "Error reading signature file";
/// Its error, before the label, for an Ed25519 input over [`ONESHOT_MAX`]
/// (to 4.0).
const READ_ERROR_IN: &str = "Read error in";
/// The error of `app_mmap_file` (`apps/lib/apps.c`, from 4.1) for a named
/// Ed25519 input that is not a regular file.
const MAPPING_FAILED: &str = "Error: failed to use memory-mapped file";
/// Its error, after the command name, for `-signature` with an HMAC key,
/// which has no signature size (`app_malloc` of zero bytes).
const ZERO_SIGNATURE_BUFFER: &str =
    "Could not allocate 0 bytes for signature buffer";
/// The name OpenSSL's built-in default digest, `EVP_sha256`, prints when no
/// digest is named.
const DEFAULT_DIGEST_NAME: &str = "SHA256";
/// The label of standard input (`apps/dgst.c`).
const STDIN_LABEL: &str = "stdin";
/// The key type OpenSSL prints in front of a MAC
/// (`EVP_PKEY_get0_type_name`); a key's is its algorithm's
/// ([`Algorithm::type_name`](baldssl_pkey::Algorithm::type_name)).
const HMAC_KEY_TYPE: &str = "HMAC";
/// How OpenSSL describes the key it loads (`load_key` and `load_pubkey` in
/// `apps/lib/apps.c`): a private key.
const PRIVATE_KEY_DESC: &str = "private key";
/// See [`PRIVATE_KEY_DESC`]: a public key, also when OpenSSL 3.2 and later
/// fall back to loading a private key for it.
const PUBLIC_KEY_DESC: &str = "public key";

/// How a digest, MAC or signature is printed in hexadecimal (`-c`, `-r`;
/// the last given wins, as in OpenSSL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Separator {
    /// `NAME(file)= 0a1b...`.
    #[default]
    Plain,
    /// `NAME(file)= 0a:1b:...` (`-c`).
    Colons,
    /// `0a1b... *file` (`-r`), as `sha256sum` prints.
    Coreutils,
}

/// How a result is printed: `-hex` or `-binary`, the last given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// `-hex`.
    Hex,
    /// `-binary`.
    Binary,
}

/// What the key of `-sign`, `-verify` or `-prverify` is for. OpenSSL sets
/// sticky flags (`do_verify`, `want_pub`), which no later option clears:
/// the role is the greatest of those given, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum KeyRole {
    /// `-sign`: a private key, to sign.
    Sign,
    /// `-prverify`: a private key, to verify.
    PrVerify,
    /// `-verify`: a public key, to verify.
    Verify,
}

/// What a key is used for: signing or verifying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// It signs.
    Signs,
    /// It verifies.
    Verifies,
}

/// The kind of key a role reads from its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    /// A private key.
    Private,
    /// A public key.
    Public,
}

impl KeyRole {
    /// What the key is for.
    fn purpose(self) -> Purpose {
        match self {
            KeyRole::Sign => Purpose::Signs,
            KeyRole::PrVerify | KeyRole::Verify => Purpose::Verifies,
        }
    }

    /// The kind of key read.
    fn key_kind(self) -> KeyKind {
        match self {
            KeyRole::Sign | KeyRole::PrVerify => KeyKind::Private,
            KeyRole::Verify => KeyKind::Public,
        }
    }
}

/// The options, as OpenSSL's `dgst_main` holds them.
#[derive(Debug, Default)]
struct Options {
    /// The digest named, if any.
    digest: Option<DigestChoice>,
    /// `-hex` or `-binary`, the last given.
    encoding: Option<Encoding>,
    separator: Separator,
    output: Option<OsString>,
    /// `-sign`, `-verify` or `-prverify`: the last key named.
    key_file: Option<OsString>,
    /// What the key is for, once one is named.
    role: Option<KeyRole>,
    signature: Option<OsString>,
    keyform: Option<Format>,
    hmac: Option<OsString>,
    /// `-xoflen`: the output length of an extendable-output function, in
    /// bytes, as `atoi` reads it; `None` when not given or read as 0.
    xoflen: Option<u32>,
    files: Vec<OsString>,
}

impl Options {
    /// A key named for `role`: the last name wins, the role is the
    /// greatest given ([`KeyRole`]).
    fn name_key(&mut self, path: OsString, role: KeyRole) {
        self.key_file = Some(path);
        self.role = Some(self.role.map_or(role, |r| r.max(role)));
    }

    /// What the key, if any, is for.
    fn purpose_opt(&self) -> Option<Purpose> {
        self.role.map(KeyRole::purpose)
    }
}

/// The options of `command`, `dgst` or a shortcut that presets its digest;
/// `None` for `-help`.
fn parse_options(
    command: &str,
    preset: Option<DigestChoice>,
    raw: &[OsString],
) -> Result<Option<Options>> {
    let (opts, files) = args::parse_with_operands(
        command,
        raw,
        SPECS,
        Unknown::Digests(digest_option_opt),
    )?;
    let mut o = Options {
        digest: preset,
        files,
        ..Options::default()
    };
    for given in opts {
        match given.option {
            Opt::Help => return Ok(None),
            Opt::Out(v) => o.output = Some(v),
            Opt::Colons => o.separator = Separator::Colons,
            Opt::Coreutils => o.separator = Separator::Coreutils,
            Opt::Hex => o.encoding = Some(Encoding::Hex),
            Opt::Binary => o.encoding = Some(Encoding::Binary),
            Opt::Sign(v) => o.name_key(v, KeyRole::Sign),
            Opt::Verify(v) => o.name_key(v, KeyRole::Verify),
            Opt::PrVerify(v) => o.name_key(v, KeyRole::PrVerify),
            Opt::Signature(v) => o.signature = Some(v),
            Opt::Keyform(v) => {
                o.keyform = Some(format_value(&v, command, "keyform")?);
            }
            Opt::Hmac(v) => o.hmac = Some(v),
            // `opt_next` checks the value in any base, then `apps/dgst.c`
            // reads it as `Apps::XOFLEN_VALUE` says: a length of 0 (or
            // below, from `atoi`) is no length at all.
            Opt::Xoflen(v) => {
                let checked =
                    args::int(command, XOFLEN_OPTION, &v, IntKind::Positive)?;
                let len = match Line::XOFLEN_VALUE {
                    NumberReading::Atoi => args::atoi(&v),
                    NumberReading::Checked => checked,
                };
                o.xoflen = u32::try_from(len).ok().filter(|&n| n > 0);
            }
            Opt::Digest(algorithm) => o.digest = Some(algorithm),
            Opt::UnimplementedDigest => {
                return Err(Error::unsupported(format!(
                    "digest {}",
                    given.name
                )));
            }
            Opt::Passin(_)
            | Opt::Sigopt(_)
            | Opt::Mac(_)
            | Opt::Macopt(_)
            | Opt::List => {
                return Err(Error::unsupported(format!(
                    "{command} -{}",
                    given.name
                )));
            }
        }
    }
    Ok(Some(o))
}

/// What is done to each input, with the key it needs.
enum Operation {
    /// Hash it.
    Digest,
    /// Its HMAC under this key.
    Hmac(SecretBytes),
    /// Sign it.
    Sign(AnyPrivateKey),
    /// Verify this signature of it under this key.
    Verify(PublicKey, Vec<u8>),
    /// What OpenSSL does with `-sign` and `-signature` together: it sets
    /// the key up to sign, then asks it to verify the signature read,
    /// which never succeeds.
    VerifyWhileSigning(AnyPrivateKey),
}

/// How a key signs: the message itself, in one shot (EdDSA), or its
/// digest (ECDSA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signer {
    /// No key: a digest or a MAC.
    None,
    /// ECDSA, over the digest.
    Digest,
    /// EdDSA, over the message, with no digest: the signature algorithm
    /// of the key, Ed25519 or Ed448.
    Oneshot(SignatureAlgorithm),
    /// No signing at all: an X25519 or X448 key, which agrees keys only.
    /// OpenSSL fails to set up the signing context ("Error setting
    /// context", `apps/dgst.c`), and [`prepare`] refuses it there, so no
    /// later step sees one.
    Agreement,
}

impl Operation {
    /// How its key signs.
    fn signer(&self) -> Signer {
        match self {
            Operation::Digest | Operation::Hmac(_) => Signer::None,
            Operation::Sign(AnyPrivateKey::Ed25519(_))
            | Operation::VerifyWhileSigning(AnyPrivateKey::Ed25519(_))
            | Operation::Verify(PublicKey::Ed25519(_), _) => {
                Signer::Oneshot(SignatureAlgorithm::Ed25519)
            }
            Operation::Sign(AnyPrivateKey::Ed448(_))
            | Operation::VerifyWhileSigning(AnyPrivateKey::Ed448(_))
            | Operation::Verify(PublicKey::Ed448(_), _) => {
                Signer::Oneshot(SignatureAlgorithm::Ed448)
            }
            Operation::Sign(
                AnyPrivateKey::X25519(_) | AnyPrivateKey::X448(_),
            )
            | Operation::VerifyWhileSigning(
                AnyPrivateKey::X25519(_) | AnyPrivateKey::X448(_),
            )
            | Operation::Verify(PublicKey::X25519(_) | PublicKey::X448(_), _) => {
                Signer::Agreement
            }
            Operation::Sign(
                AnyPrivateKey::P256(_)
                | AnyPrivateKey::P384(_)
                | AnyPrivateKey::P521(_)
                | AnyPrivateKey::Secp256k1(_),
            )
            | Operation::VerifyWhileSigning(
                AnyPrivateKey::P256(_)
                | AnyPrivateKey::P384(_)
                | AnyPrivateKey::P521(_)
                | AnyPrivateKey::Secp256k1(_),
            )
            | Operation::Verify(
                PublicKey::P256(_)
                | PublicKey::P384(_)
                | PublicKey::P521(_)
                | PublicKey::Secp256k1(_),
                _,
            ) => Signer::Digest,
        }
    }

    /// The key type OpenSSL prints in front of a result
    /// (`EVP_PKEY_get0_type_name`).
    fn key_type_opt(&self) -> Option<&'static str> {
        match self {
            Operation::Digest => None,
            Operation::Hmac(_) => Some(HMAC_KEY_TYPE),
            Operation::Sign(key) | Operation::VerifyWhileSigning(key) => {
                Some(key.algorithm().type_name())
            }
            Operation::Verify(key, _) => Some(key.algorithm().type_name()),
        }
    }
}

/// The exit code of `openssl dgst` when anything fails (`apps/dgst.c`
/// ends with `ret = 1` on every error path).
const DGST_FAILED: u8 = 1;

/// A failure OpenSSL reports with this line on standard error.
fn report(out: &mut Outputs, line: &str) -> Error {
    out.fail(DGST_FAILED, line)
}

/// The line OpenSSL prints when it cannot load the key of `-sign` or
/// `-prverify` (private) or `-verify` (public) from `path`. A public key
/// that fails to load where OpenSSL falls back to a private key
/// ([`Apps::PUBLIC_KEY_LOADING`](crate::line::Apps::PUBLIC_KEY_LOADING)) is reported as that fallback's failure,
/// a private key described as "public key".
fn key_load_line(path: &str, kind: KeyKind, failure: LoadFailure) -> String {
    let (credential, desc) = match (kind, Line::PUBLIC_KEY_LOADING) {
        (KeyKind::Private, _) => (Credential::PrivateKey, PRIVATE_KEY_DESC),
        (KeyKind::Public, PublicKeyLoading::PublicOnly) => {
            (Credential::PublicKey, PUBLIC_KEY_DESC)
        }
        (KeyKind::Public, PublicKeyLoading::PrivateFallback) => {
            (Credential::PrivateKey, PUBLIC_KEY_DESC)
        }
    };
    load_line(credential, desc, path, failure)
}

/// A private key, PEM or DER.
fn private_key(bytes: &[u8], format: Format) -> Result<AnyPrivateKey> {
    match format {
        Format::Pem => AnyPrivateKey::from_pem(bytes),
        Format::Der => AnyPrivateKey::decode(bytes),
    }
}

/// A public key, PEM or DER.
fn public_key(bytes: &[u8], format: Format) -> Result<PublicKey> {
    match format {
        Format::Pem => PublicKey::from_pem(bytes),
        Format::Der => PublicKey::decode(bytes),
    }
}

/// The key of `-sign`, `-verify` or `-prverify`.
fn load_key(
    out: &mut Outputs,
    o: &Options,
    path: &OsString,
    role: KeyRole,
) -> Result<Operation> {
    let label = path.to_string_lossy();
    let kind = role.key_kind();
    let mut fail = |failure| {
        let line = key_load_line(&label, kind, failure);
        report(out, &line)
    };
    let bytes = match read_input(Some(path)) {
        Ok(bytes) => bytes,
        Err(Error::NotFound { .. }) => return Err(fail(LoadFailure::Missing)),
        Err(e) => return Err(e),
    };
    let format = Format::given_or_detected(o.keyform, &bytes);
    match (kind, Line::PUBLIC_KEY_LOADING) {
        (KeyKind::Private, _) => private_key(&bytes, format)
            .map(Operation::Sign)
            .map_err(|_| fail(LoadFailure::Undecoded)),
        (KeyKind::Public, loading) => {
            match (public_key(&bytes, format), loading) {
                (Ok(public), _) => Ok(Operation::Verify(public, Vec::new())),
                (Err(_), PublicKeyLoading::PublicOnly) => {
                    Err(fail(LoadFailure::Undecoded))
                }
                (Err(_), PublicKeyLoading::PrivateFallback) => {
                    private_key(&bytes, format)
                        .map(|k| {
                            Operation::Verify(PublicKey::from(&k), Vec::new())
                        })
                        .map_err(|_| fail(LoadFailure::Undecoded))
                }
            }
        }
    }
}

/// The signature to verify: the first bytes of the file, up to the longest
/// signature of the key, as OpenSSL reads it.
fn read_signature(
    out: &mut Outputs,
    path: &OsString,
    public: &PublicKey,
) -> Result<Vec<u8>> {
    let label = path.to_string_lossy();
    let Ok(mut bytes) = read_input(Some(path)) else {
        return Err(report(out, &format!("{OPENING_SIGNATURE} {label}")));
    };
    // An agreement key is refused before a signature is read
    // ([`Signer::Agreement`]), so it never reaches here.
    let max = public.max_signature_len().unwrap_or_default();
    bytes.truncate(max);
    if bytes.is_empty() {
        return Err(report(out, &format!("{READING_SIGNATURE} {label}")));
    }
    Ok(bytes)
}

/// Everything to know before reading the inputs, checked in OpenSSL's
/// order.
fn prepare(out: &mut Outputs, command: &str, o: &Options) -> Result<Operation> {
    if o.key_file.is_some() && o.files.len() > 1 {
        return Err(report(out, &format!("{command}: {ONE_FILE_ONLY}")));
    }
    match (o.purpose_opt(), &o.signature) {
        (Some(Purpose::Verifies), None) => {
            return Err(report(out, NO_SIGNATURE));
        }
        (Some(Purpose::Verifies), Some(_))
        | (Some(Purpose::Signs) | None, _) => {}
    }
    // OpenSSL opens the output here (`bio_open_default` in `apps/dgst.c`),
    // after these checks and before the key loads, so every failure from
    // here on leaves the file `-out` names, empty; a result replaces it.
    let nothing_yet = Vec::new();
    out.output(o.output.as_deref(), Access::Default, nothing_yet);
    if o.hmac.is_some() && o.key_file.is_some() {
        return Err(report(out, MAC_AND_KEY));
    }
    let mut operation = match (&o.key_file, o.role, &o.hmac) {
        (Some(path), Some(role), _) => {
            match (load_key(out, o, path, role)?, role.purpose()) {
                (Operation::Sign(private), Purpose::Verifies) => {
                    Operation::Verify(PublicKey::from(&private), Vec::new())
                }
                (key, Purpose::Signs | Purpose::Verifies) => key,
            }
        }
        // The key is the argument's bytes, as OpenSSL takes them.
        (_, _, Some(hmac)) => {
            Operation::Hmac(SecretBytes::new(hmac.as_encoded_bytes().to_vec()))
        }
        (_, _, None) => Operation::Digest,
    };
    // An extendable-output function cannot be set on a MAC or a signing
    // context: OpenSSL fails there, before anything else about the key.
    if let (
        Some(DigestChoice::Xof(_)),
        Operation::Hmac(_)
        | Operation::Sign(_)
        | Operation::Verify(..)
        | Operation::VerifyWhileSigning(_),
    ) = (o.digest, &operation)
    {
        return Err(report(out, ERROR_SETTING_CONTEXT));
    }
    match (operation.signer(), Line::DGST_ONESHOT, o.digest) {
        (Signer::Oneshot(_), OneshotSigning::Refused, _) => {
            return Err(report(out, KEY_TYPE_UNSUPPORTED));
        }
        (Signer::Agreement, _, _)
        | (Signer::Oneshot(_), OneshotSigning::Supported, Some(_)) => {
            return Err(report(out, ERROR_SETTING_CONTEXT));
        }
        (Signer::Oneshot(_), OneshotSigning::Supported, None)
        | (Signer::None | Signer::Digest, _, _) => {}
    }
    // OpenSSL reads `-signature` whenever there is a key, MAC keys too.
    if let Some(path) = &o.signature {
        operation = match operation {
            Operation::Verify(public, _) => {
                let signature = read_signature(out, path, &public)?;
                Operation::Verify(public, signature)
            }
            Operation::Sign(key) => {
                read_signature(out, path, &PublicKey::from(&key))?;
                Operation::VerifyWhileSigning(key)
            }
            Operation::Hmac(_) => {
                if read_input(Some(path)).is_err() {
                    return Err(report(
                        out,
                        &format!(
                            "{OPENING_SIGNATURE} {}",
                            path.to_string_lossy()
                        ),
                    ));
                }
                // A MAC key has no signature size, and OpenSSL fails to
                // allocate a buffer of none.
                return Err(report(
                    out,
                    &format!("{command}: {ZERO_SIGNATURE_BUFFER}"),
                ));
            }
            other @ (Operation::Digest | Operation::VerifyWhileSigning(_)) => {
                other
            }
        };
    }
    match (o.xoflen, o.digest) {
        (Some(len), Some(DigestChoice::Xof(_))) if len > XOF_MAX => {
            return Err(Error::unsupported(format!(
                "-xoflen above {XOF_MAX} bytes"
            )));
        }
        (Some(_), Some(DigestChoice::Xof(_)))
        | (None, Some(DigestChoice::Xof(_) | DigestChoice::Hash(_)) | None) => {
        }
        (Some(_), Some(DigestChoice::Hash(_)) | None) => {
            return Err(report(out, XOF_ONLY));
        }
    }
    Ok(operation)
}

/// What is printed in front of a result: the key type and the digest name,
/// each when there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Labels<'a> {
    /// The key type ([`Operation::key_type_opt`]), for files.
    key_type: Option<&'a str>,
    /// The digest name ([`Options::digest_label_opt`]).
    digest: Option<&'a str>,
}

/// A file name with each newline written `\n` (`newline_escape_filename`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct EscapedName {
    /// The name, escaped.
    text: String,
    /// Whether it had a newline, which marks the line with a backslash.
    escape: Escape,
}

/// Whether a coreutils line starts with a backslash, as it does when its
/// file name had a newline to escape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Escape {
    /// The name is as given.
    None,
    /// A newline was escaped: the line starts with `\`.
    Marked,
}

impl EscapedName {
    /// The escaped form of `file`.
    fn new(file: &str) -> Self {
        EscapedName {
            text: file.replace('\n', "\\n"),
            escape: if file.contains('\n') {
                Escape::Marked
            } else {
                Escape::None
            },
        }
    }
}

impl Options {
    /// The digest name printed: as fetched when named or chosen for a key,
    /// [`DEFAULT_DIGEST_NAME`] for OpenSSL's built-in default otherwise;
    /// none for Ed25519.
    fn digest_label_opt(&self, operation: &Operation) -> Option<&'static str> {
        match (self.digest, operation.signer()) {
            // An agreement key is refused before anything is printed
            // ([`Signer::Agreement`]).
            (_, Signer::Oneshot(_) | Signer::Agreement) => None,
            (Some(d), Signer::None | Signer::Digest) => Some(d.fetched_name()),
            (None, Signer::Digest) => Some(Algorithm::Sha256.fetched_name()),
            (None, Signer::None) => Some(DEFAULT_DIGEST_NAME),
        }
    }

    /// One result as OpenSSL prints it (`print_out`).
    fn print(
        &self,
        out: &mut Vec<u8>,
        result: &[u8],
        encoding: Encoding,
        labels: Labels<'_>,
        file: &str,
    ) {
        match encoding {
            Encoding::Binary => {
                out.extend_from_slice(result);
                return;
            }
            Encoding::Hex => {}
        }
        // Writing to a String cannot fail.
        let mut line = String::new();
        match self.separator {
            Separator::Coreutils => {
                let name = EscapedName::new(file);
                match name.escape {
                    Escape::Marked => line.push('\\'),
                    Escape::None => {}
                }
                for b in result {
                    let _ = write!(line, "{b:02x}");
                }
                let _ = writeln!(line, " *{}", name.text);
            }
            Separator::Plain | Separator::Colons => {
                match (labels.key_type, labels.digest) {
                    (Some(k), Some(d)) => {
                        let _ = write!(line, "{k}-{d}({file})= ");
                    }
                    (Some(name), None) | (None, Some(name)) => {
                        let _ = write!(line, "{name}({file})= ");
                    }
                    (None, None) => {
                        let _ = write!(line, "({file})= ");
                    }
                }
                for (i, b) in result.iter().enumerate() {
                    match (self.separator, i) {
                        (Separator::Colons, 1..) => line.push(':'),
                        (Separator::Colons, 0)
                        | (Separator::Plain | Separator::Coreutils, _) => {}
                    }
                    let _ = write!(line, "{b:02x}");
                }
                line.push('\n');
            }
        }
        out.extend_from_slice(line.as_bytes());
    }
}

/// How processing the inputs ended: done, unless one failed, so that the
/// outcome of several is their maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Outcome {
    /// Its result was written.
    #[default]
    Done,
    /// It failed, and the failure was reported.
    Failed,
}

/// How a named input fails before it is read, from OpenSSL 4.1, for a
/// one-shot signature: it is mapped into memory, which a file that is not
/// a regular file refuses (`app_mmap_file` in `apps/lib/apps.c`). `None`
/// when the input is read.
fn mapping_failure_opt(
    out: &mut Outputs,
    operation: &Operation,
    path: &OsString,
) -> Option<Outcome> {
    match (operation.signer(), Line::ONESHOT_INPUT) {
        (Signer::Oneshot(_), OneshotInput::MappedFiles) => {
            match opened_kind(Path::new(path)) {
                Ok(FileKind::Regular) => None,
                Ok(FileKind::Other) => {
                    out.diagnostic(MAPPING_FAILED);
                    Some(Outcome::Failed)
                }
                Err(e) => {
                    out.diagnostic(e.to_string());
                    Some(Outcome::Failed)
                }
            }
        }
        // An agreement key is refused before any input is read
        // ([`Signer::Agreement`]).
        (Signer::Oneshot(_), OneshotInput::Buffered)
        | (
            Signer::None | Signer::Digest | Signer::Agreement,
            OneshotInput::Buffered | OneshotInput::MappedFiles,
        ) => None,
    }
}

/// Processes one input, writing its result to `results` and what OpenSSL
/// reports to `out`.
fn process(
    out: &mut Outputs,
    results: &mut Vec<u8>,
    o: &Options,
    operation: &Operation,
    data: &[u8],
    file: Option<&str>,
) -> Result<Outcome> {
    // Signatures are binary unless -hex, everything else hex.
    let encoding = o.encoding.unwrap_or(match o.key_file {
        Some(_) => Encoding::Binary,
        None => Encoding::Hex,
    });
    // No file is standard input, which OpenSSL labels so.
    let label = file.unwrap_or(STDIN_LABEL);
    let signer = operation.signer();
    let over_limit = data.len() > ONESHOT_MAX;
    match (signer, Line::ONESHOT_INPUT, file) {
        (Signer::Oneshot(_), OneshotInput::Buffered, _) if over_limit => {
            out.diagnostic(format!("{READ_ERROR_IN} {label}"));
            return Ok(Outcome::Failed);
        }
        // From 4.1, standard input is still read into memory, and
        // bio_to_mem's failure is not reported.
        (Signer::Oneshot(_), OneshotInput::MappedFiles, None) if over_limit => {
            return Ok(Outcome::Failed);
        }
        // An agreement key is refused before any input is read
        // ([`Signer::Agreement`]).
        (
            Signer::Oneshot(_)
            | Signer::None
            | Signer::Digest
            | Signer::Agreement,
            OneshotInput::Buffered | OneshotInput::MappedFiles,
            _,
        ) => {}
    }
    // No digest named is SHA-256, OpenSSL's default; Ed25519 uses none.
    // An extendable-output function never reaches a MAC or a key, which
    // [`prepare`] refuses, so the SHA-256 it is given here is never used.
    let digest = match o.digest {
        Some(DigestChoice::Hash(algorithm)) => algorithm,
        Some(DigestChoice::Xof(_)) | None => Algorithm::Sha256,
    };
    // An agreement key is refused before any input is read
    // ([`Signer::Agreement`]), so its algorithm here is never used.
    let algorithm = match signer {
        Signer::Oneshot(algorithm) => algorithm,
        Signer::None | Signer::Digest | Signer::Agreement => {
            SignatureAlgorithm::Ecdsa(digest)
        }
    };
    let result = match (operation, signer, o.digest) {
        (Operation::Digest, _, Some(DigestChoice::Xof(xof))) => {
            match o.xoflen {
                Some(len) => xof.digest(data, usize_len(len)),
                // SHAKE has no default length since OpenSSL 3.4:
                // `EVP_DigestFinal` fails, and `do_fp` reports nothing but
                // OpenSSL's error stack.
                None => return Ok(Outcome::Failed),
            }
        }
        (Operation::Digest, _, _) => digest.digest(data),
        (Operation::Hmac(key), _, _) => {
            digest.hmac(key.expose(), data).as_bytes().to_vec()
        }
        (Operation::Sign(key), _, _) => key.sign(algorithm, data)?,
        (Operation::VerifyWhileSigning(_), Signer::Oneshot(_), _) => {
            out.diagnostic(ERROR_VERIFYING);
            return Ok(Outcome::Failed);
        }
        // An agreement key is refused before any input is read
        // ([`Signer::Agreement`]).
        (
            Operation::VerifyWhileSigning(_),
            Signer::None | Signer::Digest | Signer::Agreement,
            _,
        ) => {
            results.extend_from_slice(VERIFICATION_FAILURE.as_bytes());
            return Ok(Outcome::Failed);
        }
        (Operation::Verify(public, signature), _, _) => {
            return Ok(
                match public.check_signature(algorithm, data, signature)? {
                    SignatureCheck::Verified => {
                        results.extend_from_slice(VERIFIED_OK.as_bytes());
                        Outcome::Done
                    }
                    SignatureCheck::Failed => {
                        results
                            .extend_from_slice(VERIFICATION_FAILURE.as_bytes());
                        Outcome::Failed
                    }
                    SignatureCheck::Malformed => {
                        out.diagnostic(ERROR_VERIFYING);
                        Outcome::Failed
                    }
                },
            );
        }
    };
    // The key type is printed for files only, and the digest is printed
    // for everything but Ed25519.
    let labels = Labels {
        key_type: file.and(operation.key_type_opt()),
        digest: o.digest_label_opt(operation),
    };
    o.print(results, &result, encoding, labels, label);
    Ok(Outcome::Done)
}

/// Runs `dgst`, or the shortcut `command`, which presets its digest, and
/// records what it writes.
///
/// # Errors
///
/// Usage errors and unsupported options; [`Error::Reported`] with exit
/// code [`DGST_FAILED`] for what OpenSSL reports itself (a file that
/// cannot be read, a signature that does not verify, and the errors of its
/// checks), after recording whatever was computed.
pub(crate) fn run(
    command: &str,
    preset: Option<DigestChoice>,
    raw: &[OsString],
    out: &mut Outputs,
) -> Result<()> {
    let Some(o) = parse_options(command, preset, raw)? else {
        out.stdout(args::usage(command, SPECS));
        return Ok(());
    };
    let operation = prepare(out, command, &o)?;
    let mut results = Vec::new();
    let mut outcome = Outcome::Done;
    if o.files.is_empty() {
        let data = read_input(None)?;
        outcome = outcome.max(process(
            out,
            &mut results,
            &o,
            &operation,
            &data,
            None,
        )?);
    }
    for path in &o.files {
        if let Some(step) = mapping_failure_opt(out, &operation, path) {
            outcome = outcome.max(step);
            continue;
        }
        let step = match read_input(Some(path)) {
            Ok(data) => {
                let file = path.to_string_lossy();
                process(out, &mut results, &o, &operation, &data, Some(&file))?
            }
            Err(e) => {
                out.diagnostic(e.to_string());
                Outcome::Failed
            }
        };
        outcome = outcome.max(step);
    }
    // What was computed is written even when an input failed: to -out, or
    // to standard output.
    out.output(o.output.as_deref(), Access::Default, results);
    match outcome {
        Outcome::Done => Ok(()),
        Outcome::Failed => Err(Error::Reported {
            code: DGST_FAILED,
            output: Vec::new(),
        }),
    }
}

#[cfg(test)]
mod tests;
