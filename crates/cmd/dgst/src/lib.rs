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
//! format), and `-sigopt` with RSA keys. Signatures are ECDSA on the
//! key's curve with the digest; Ed25519, which takes no digest (OpenSSL 3.5
//! and later; 3.0 cannot sign with it in `dgst`); and RSA: RSASSA-PKCS1-v1_5
//! with the digest, or, to verify, RSASSA-PSS with `-sigopt
//! rsa_padding_mode:pss`, its salt length (`rsa_pss_saltlen`) and MGF1's
//! digest (`rsa_mgf1_md`). An RSA key takes no BLAKE2 digest, nor SM3 in
//! OpenSSL 3.0 ("Error setting context").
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
//! ([`Apps::XOFLEN_VALUE`](baldssl_cli::line::Apps::XOFLEN_VALUE): `0x10` is no
//! length and `010` is 10 to 4.0, 16 and 8 from 4.1); as in OpenSSL 3.4
//! and later, they have no
//! default length, so without `-xoflen` each input fails with nothing
//! reported but OpenSSL's error stack, and they cannot be set on a MAC or
//! a signing key ("Error setting context"). `-xoflen` with any other
//! digest is refused ("Length can only be specified for XOF").
//!
//! Not supported, and reported as such: other digests (MD4, MD5-SHA1,
//! KECCAK), `-mac`, `-macopt`, `-passin`, `-list`, an `-xoflen` above
//! 16 MiB (OpenSSL allocates up to 2 GiB), signing with RSASSA-PSS, and the
//! X9.31 padding.
//!
//! Terms: PEM (Privacy-Enhanced Mail, [RFC 7468]) and DER (Distinguished
//! Encoding Rules, [X.690]) encodings; HMAC (hash-based message
//! authentication code, [RFC 2104]); RSA (Rivest-Shamir-Adleman) keys,
//! RSASSA-PSS (the RSA signature scheme with the probabilistic signature
//! scheme, [RFC 8017 section 8.1]); XOF (extendable-output function).
//!
//! The crate is a library, whose [`Dgst`] the `baldssl` binary runs, with
//! [`run`] for the digest shortcuts (`sha256` is `dgst -sha256`), and a
//! binary, `baldssl-dgst`, that runs it alone.
//!
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [X.690]: https://www.itu.int/rec/T-REC-X.690
//! [RFC 2104]: https://www.rfc-editor.org/rfc/rfc2104
//! [RFC 8017 section 8.1]: https://www.rfc-editor.org/rfc/rfc8017#section-8.1

use std::{ffi::OsString, fmt::Write as _};

use baldssl_cli::error::{Error, Result};
use baldssl_core::{encoding::Decodable as _, num::atoi};
use baldssl_crypto::{
    hash::{Algorithm, LegacyAlgorithm},
    signature::{
        SignatureAlgorithm,
        rsa::pss::{PssParameters, SaltLength},
    },
};
use baldssl_math::secret::SecretBytes;
use baldssl_os::{Access, FileKind};
use baldssl_pkey::{Pkey, PkeyPublic, PkeyType, SignatureCheck};
use baldssl_x509::{DigestWithRsa, Format, Profile as _};

use baldssl_cli::{
    args::{self, IntKind, Kind, Spec, Unknown},
    digest::{DigestChoice, DigestName, Preset},
    input::format_value,
    line::{
        Apps as _, Line, NumberReading, OneshotInput, OneshotSigning,
        PublicKeyLoading,
    },
    load::{Credential, LoadFailure, load_line},
    outputs::Outputs,
    provider::{LegacyLookup, Providers},
    world::ReadInput,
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
    /// `-provider-path`.
    ProviderPath(OsString),
    /// `-provider`.
    Provider(OsString),
    /// `-<digest>`, a digest baldssl has.
    Digest(DigestChoice),
    /// `-<digest>`, a digest of the legacy provider, which the provider
    /// options decide on once they are all read.
    LegacyDigest(LegacyAlgorithm),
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
        help: "Signature parameter in n:v form",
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
    Spec {
        name: "provider-path",
        kind: Kind::Value(Opt::ProviderPath),
        help: "Provider load path (must be before 'provider' argument if \
               required)",
    },
    Spec {
        name: "provider",
        kind: Kind::Value(Opt::Provider),
        help: "Provider to load (can be specified multiple times)",
    },
];

/// The option a `-<digest>` names, if any.
fn digest_option_opt(name: &str) -> Option<Opt> {
    DigestName::from_option_opt(name).map(|digest| match digest {
        DigestName::Implemented(algorithm) => {
            Opt::Digest(DigestChoice::Hash(algorithm))
        }
        DigestName::Xof(xof) => Opt::Digest(DigestChoice::Xof(xof)),
        DigestName::Legacy(legacy) => Opt::LegacyDigest(legacy),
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
/// ([`Apps::ONESHOT_INPUT`](baldssl_cli::line::Apps::ONESHOT_INPUT)).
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
/// Its error for a digest named with a key that does not take it: any with
/// Ed25519, and BLAKE2 with RSA.
const ERROR_SETTING_CONTEXT: &str = "Error setting context";
/// Its error for a digest it cannot set up without a key
/// (`EVP_DigestInit_ex` failing in `apps/dgst.c`): a legacy digest named
/// without the legacy provider, to 3.6.
const ERROR_SETTING_DIGEST: &str = "Error setting digest";
/// Its error, before the quoted `-sigopt`, for a signature parameter the
/// key does not take.
const SIGNATURE_PARAMETER_ERROR: &str = "Signature parameter error";
/// Its error for a signature it cannot compute ("digest too big for rsa
/// key").
const ERROR_SIGNING: &str = "Error signing data";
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
/// The key type OpenSSL prints in front of an HMAC
/// (`EVP_PKEY_get0_type_name`); a signing key's is [`PkeyType::name`].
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
    /// A digest of the legacy provider named without it, which 3.x's table
    /// of names accepts ([`LegacyLookup::Unfetchable`]): it fails where
    /// the digest is set up.
    unfetched: Option<LegacyAlgorithm>,
    /// What `-provider` loads.
    providers: Providers,
    /// `-hex` or `-binary`, the last given.
    encoding: Option<Encoding>,
    /// `-c` or `-r`: how a hexadecimal result is laid out, the last given.
    separator: Separator,
    /// The file `-out` names; standard output when `None`.
    output: Option<OsString>,
    /// `-sign`, `-verify` or `-prverify`: the last key named.
    key_file: Option<OsString>,
    /// What the key is for, once one is named.
    role: Option<KeyRole>,
    /// The file `-signature` names: the signature to verify.
    signature: Option<OsString>,
    /// `-keyform`: the encoding of the key file; detected from the file (PEM
    /// when it holds a `BEGIN` boundary, DER otherwise) when `None`.
    keyform: Option<Format>,
    /// `-hmac`: the HMAC key, the argument's bytes as given.
    hmac: Option<OsString>,
    /// `-xoflen`: the output length of an extendable-output function, in
    /// bytes, as `atoi` reads it; `None` when not given or read as 0.
    xoflen: Option<u32>,
    /// `-sigopt`, in the order given.
    sigopts: Vec<OsString>,
    /// The files named after the options, in order; standard input when
    /// empty.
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

    /// The digest of the default provider that hashes, MACs or signs: the
    /// one named, or SHA-256, OpenSSL's default; Ed25519 uses none. An
    /// extendable-output function never reaches a MAC or a key, which
    /// [`prepare`] refuses, so the SHA-256 it is given is never used; nor
    /// is a legacy digest's, which [`process`] computes itself.
    fn default_provider_digest(&self) -> Algorithm {
        match self.digest {
            Some(DigestChoice::Hash(algorithm)) => algorithm,
            Some(DigestChoice::Xof(_) | DigestChoice::Legacy(_)) | None => {
                Algorithm::Sha256
            }
        }
    }
}

/// The options of `command`, `dgst` or a shortcut that presets its digest;
/// `None` for `-help`.
fn parse_options(
    command: &str,
    preset: Preset,
    raw: &[OsString],
) -> Result<Option<Options>> {
    let (opts, files) = args::parse_with_operands(
        command,
        raw,
        SPECS,
        Unknown::Digests(digest_option_opt),
    )?;
    let mut o = Options {
        files,
        providers: Providers::new(preset.fallback()),
        ..Options::default()
    };
    // The digest named last, with its name as given, until the providers
    // are known: `opt_md` reads it after every option. A shortcut's name is
    // the command's. A digest of the legacy provider waits in `legacy`, one
    // of the default provider in `o.digest`, with its name in `default`.
    let mut legacy = None;
    let mut default = None;
    match preset {
        Preset::Nothing => {}
        Preset::Digest(digest) => {
            o.digest = Some(digest);
            default = Some(command.to_owned());
        }
        Preset::LegacyName(algorithm) => {
            legacy = Some((command.to_owned(), algorithm));
        }
    }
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
                    NumberReading::Atoi => atoi(v.as_encoded_bytes()),
                    NumberReading::Checked => checked,
                };
                o.xoflen = u32::try_from(len).ok().filter(|&n| n > 0);
            }
            Opt::Sigopt(v) => o.sigopts.push(v),
            Opt::ProviderPath(path) => o.providers.set_search_path(&path),
            Opt::Provider(name) => o.providers.load(&name)?,
            Opt::Digest(algorithm) => {
                o.digest = Some(algorithm);
                default = Some(given.name);
                legacy = None;
            }
            Opt::LegacyDigest(algorithm) => {
                o.digest = None;
                default = None;
                legacy = Some((given.name, algorithm));
            }
            Opt::UnimplementedDigest => {
                return Err(Error::unsupported(format!(
                    "digest {}",
                    given.name
                )));
            }
            Opt::Passin(_) | Opt::Mac(_) | Opt::Macopt(_) | Opt::List => {
                return Err(Error::unsupported(format!(
                    "{command} -{}",
                    given.name
                )));
            }
        }
    }
    if let Some((name, algorithm)) = legacy {
        match o.providers.legacy_lookup() {
            LegacyLookup::Fetched => {
                o.digest = Some(DigestChoice::Legacy(algorithm));
            }
            LegacyLookup::Unfetchable => o.unfetched = Some(algorithm),
            LegacyLookup::Unknown => {
                return Err(args::unknown_digest(command, &name));
            }
        }
    }
    // A digest of the default provider, which a shortcut's `-provider`
    // options may have left out ([`Preset::fallback`]): no provider fetches
    // it, and a provider option was given, so `opt_md` does not ask the
    // table of names either.
    if let Some(name) = default
        && !o.providers.default_in_use()
    {
        return Err(args::unknown_digest(command, &name));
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
    Sign(Pkey),
    /// Verify this signature of it under this key.
    Verify(PkeyPublic, Vec<u8>),
    /// What OpenSSL does with `-sign` and `-signature` together: it sets
    /// the key up to sign, then asks it to verify the signature read,
    /// which never succeeds.
    VerifyWhileSigning(Pkey),
}

/// How a key signs: the message itself, in one shot (EdDSA), or its
/// digest (ECDSA, RSA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signer {
    /// No key: a digest or a MAC.
    None,
    /// ECDSA or RSA, over the digest.
    Digest,
    /// EdDSA (Ed25519 or Ed448), over the message, with no digest.
    Oneshot,
    /// No signing at all: an X25519 or X448 key, which agrees keys only.
    /// OpenSSL fails to set up the signing context ("Error setting
    /// context", `apps/dgst.c`), and [`prepare`] refuses it there, so no
    /// later step sees one.
    Agreement,
}

/// What [`prepare`] makes of the options: what to do with each input, and
/// how an RSA key signs.
struct Prepared {
    /// What to do with each input.
    operation: Operation,
    /// What the `-sigopt`s set, for an RSA key.
    padding: RsaPadding,
}

impl Operation {
    /// The type of its key, if it has one (not an HMAC key).
    fn key_type_opt(&self) -> Option<PkeyType> {
        match self {
            Operation::Digest | Operation::Hmac(_) => None,
            Operation::Sign(k) | Operation::VerifyWhileSigning(k) => {
                Some(k.key_type())
            }
            Operation::Verify(k, _) => Some(k.key_type()),
        }
    }

    /// How its key signs.
    fn signer(&self) -> Signer {
        match self.key_type_opt() {
            None => Signer::None,
            Some(PkeyType::Ed25519 | PkeyType::Ed448) => Signer::Oneshot,
            Some(PkeyType::Ec | PkeyType::Rsa | PkeyType::RsaPss) => {
                Signer::Digest
            }
            Some(PkeyType::X25519 | PkeyType::X448) => Signer::Agreement,
        }
    }

    /// The key type OpenSSL prints in front of a result
    /// (`EVP_PKEY_get0_type_name`).
    fn key_type_name_opt(&self) -> Option<&'static str> {
        match (self, self.key_type_opt()) {
            (Operation::Hmac(_), _) => Some(HMAC_KEY_TYPE),
            (_, key_type) => key_type.map(PkeyType::name),
        }
    }
}

/// The RSA padding `-sigopt rsa_padding_mode` selects (the names of
/// `padding_item` in `providers/implementations/signature/rsa_sig.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum PaddingMode {
    /// `pkcs1`, RSASSA-PKCS1-v1_5: the default.
    #[default]
    Pkcs1,
    /// `pss`, RSASSA-PSS.
    Pss,
    /// `x931`, ANSI X9.31, which baldssl does not have.
    X931,
}

/// Whether OpenSSL sets `digest` on an RSA key's signature context, as the
/// message's hash or as MGF1's (`ossl_digest_rsa_sign_get_md_nid`,
/// `providers/common/securitycheck_default.c`; `rsa_setup_md` and
/// `rsa_setup_mgf1_md` refuse the others, "digest not allowed").
fn with_rsa(digest: Algorithm) -> DigestWithRsa {
    match digest {
        Algorithm::Blake2b512 | Algorithm::Blake2s256 => DigestWithRsa::Refused,
        Algorithm::Sm3 => Line::SM3_WITH_RSA,
        Algorithm::Md5
        | Algorithm::Sha1
        | Algorithm::Sha224
        | Algorithm::Sha256
        | Algorithm::Sha384
        | Algorithm::Sha512
        | Algorithm::Sha512_224
        | Algorithm::Sha512_256
        | Algorithm::Sha3_224
        | Algorithm::Sha3_256
        | Algorithm::Sha3_384
        | Algorithm::Sha3_512
        | Algorithm::Ripemd160 => DigestWithRsa::Allowed,
    }
}

/// What `-sigopt` sets on an RSA key's signature context: the padding,
/// and the salt length and MGF1 digest, which only PSS takes and which
/// stay set when the padding changes again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct RsaPadding {
    /// `rsa_padding_mode`; PKCS#1 v1.5 when not set.
    mode: PaddingMode,
    /// `rsa_pss_saltlen`; [`SaltLength::Auto`] to verify when not set.
    salt_length: Option<SaltLength>,
    /// `rsa_mgf1_md`; the message digest when not set.
    mgf1: Option<Algorithm>,
}

/// A signature parameter of an RSA key (`-sigopt <name>:<value>`), by the
/// names `EVP_PKEY_CTX_ctrl_str` takes: the legacy control names
/// (`crypto/evp/ctrl_params_translate.c`), compared ignoring ASCII case,
/// or the provider's parameter names (`OSSL_SIGNATURE_PARAM_*`), compared
/// exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RsaParameter {
    /// `rsa_padding_mode`, `pad-mode`.
    PaddingMode,
    /// `rsa_pss_saltlen`, `saltlen`.
    SaltLength,
    /// `rsa_mgf1_md`, `mgf1-digest`.
    Mgf1Digest,
}

impl RsaParameter {
    /// Every parameter, with its legacy and its provider name.
    const ALL: [(RsaParameter, &'static str, &'static str); 3] = [
        (RsaParameter::PaddingMode, "rsa_padding_mode", "pad-mode"),
        (RsaParameter::SaltLength, "rsa_pss_saltlen", "saltlen"),
        (RsaParameter::Mgf1Digest, "rsa_mgf1_md", "mgf1-digest"),
    ];

    /// The parameter `name` names, if any.
    fn from_name_opt(name: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find_map(|(p, legacy, provider)| {
            (name.eq_ignore_ascii_case(legacy.as_bytes())
                || name == provider.as_bytes())
            .then_some(p)
        })
    }
}

/// Why OpenSSL refuses a `-sigopt`.
#[derive(Debug)]
enum SigoptRefusal {
    /// It reports a parameter error.
    Parameter,
    /// A value OpenSSL takes and baldssl does not have.
    Unsupported(Error),
}

/// The MGF1 digest `name` names.
fn mgf1_digest(name: &str) -> core::result::Result<Algorithm, SigoptRefusal> {
    match DigestName::from_option_opt(name) {
        Some(DigestName::Implemented(digest)) => match with_rsa(digest) {
            DigestWithRsa::Allowed => Ok(digest),
            DigestWithRsa::Refused => Err(SigoptRefusal::Parameter),
        },
        Some(DigestName::Legacy(_) | DigestName::Unimplemented) => {
            let option = format!("dgst -sigopt rsa_mgf1_md:{name}");
            Err(SigoptRefusal::Unsupported(Error::unsupported(option)))
        }
        // No MGF1 digest is an extendable-output function.
        Some(DigestName::Xof(_)) | None => Err(SigoptRefusal::Parameter),
    }
}

impl RsaPadding {
    /// The parameters after `sigopt` (`<name>:<value>`, split at the first
    /// colon, as `pkey_ctrl_string` in `apps/lib/apps.c` does).
    fn set(
        &mut self,
        sigopt: &[u8],
    ) -> core::result::Result<(), SigoptRefusal> {
        let colon = sigopt
            .iter()
            .position(|&b| b == b':')
            .ok_or(SigoptRefusal::Parameter)?;
        let (name, value) = sigopt.split_at(colon);
        let value = value.get(1..).unwrap_or_default();
        let parameter = RsaParameter::from_name_opt(name)
            .ok_or(SigoptRefusal::Parameter)?;
        match (parameter, self.mode) {
            (RsaParameter::PaddingMode, _) => {
                // A value that is none of `padding_item`'s leaves the
                // padding as it is; "none" is refused with a digest, which
                // dgst always has.
                match value {
                    b"pkcs1" => self.mode = PaddingMode::Pkcs1,
                    b"pss" => self.mode = PaddingMode::Pss,
                    b"x931" => self.mode = PaddingMode::X931,
                    b"none" => return Err(SigoptRefusal::Parameter),
                    _ => {}
                }
            }
            (RsaParameter::SaltLength, PaddingMode::Pss) => {
                self.salt_length = Some(
                    SaltLength::from_text_opt(value, Line::PSS_SALT_LENGTH)
                        .ok_or(SigoptRefusal::Parameter)?,
                );
            }
            (RsaParameter::Mgf1Digest, PaddingMode::Pss) => {
                let name = core::str::from_utf8(value)
                    .map_err(|_| SigoptRefusal::Parameter)?;
                self.mgf1 = Some(mgf1_digest(name)?);
            }
            // Only PSS takes a salt length or an MGF1 digest.
            (
                RsaParameter::SaltLength | RsaParameter::Mgf1Digest,
                PaddingMode::Pkcs1 | PaddingMode::X931,
            ) => return Err(SigoptRefusal::Parameter),
        }
        Ok(())
    }

    /// The signature algorithm with the message digest `digest`.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] for X9.31.
    fn algorithm(self, digest: Algorithm) -> Result<SignatureAlgorithm> {
        match self.mode {
            PaddingMode::Pkcs1 => Ok(SignatureAlgorithm::RsaPkcs1v15(digest)),
            PaddingMode::Pss => Ok(SignatureAlgorithm::RsaPss(PssParameters {
                hash: digest,
                mgf1: self.mgf1.unwrap_or(digest),
                salt_length: self.salt_length.unwrap_or(SaltLength::Auto),
            })),
            PaddingMode::X931 => {
                Err(Error::unsupported("dgst -sigopt rsa_padding_mode:x931"))
            }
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
/// ([`Apps::PUBLIC_KEY_LOADING`](baldssl_cli::line::Apps::PUBLIC_KEY_LOADING)) is reported as that fallback's failure,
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
fn private_key(bytes: &[u8], format: Format) -> Result<Pkey> {
    match format {
        Format::Pem => Ok(Pkey::from_pem(bytes)?),
        Format::Der => Ok(Pkey::decode(bytes)?),
    }
}

/// A public key, PEM or DER.
///
/// # Errors
///
/// Those of reading it, and [`baldssl_core::Error::Unsupported`] for an
/// RSA-PSS key, which `dgst` does not verify with.
fn public_key(bytes: &[u8], format: Format) -> Result<PkeyPublic> {
    let key = match format {
        Format::Pem => PkeyPublic::from_pem(bytes)?,
        Format::Der => PkeyPublic::decode(bytes)?,
    };
    match key {
        PkeyPublic::RsaPss(_) => Err(Error::unsupported("RSA-PSS keys")),
        PkeyPublic::Typed(_) | PkeyPublic::Rsa(_) => Ok(key),
    }
}

/// The key of `-sign`, `-verify` or `-prverify`.
fn load_key<W>(
    input: &mut W,
    out: &mut Outputs,
    o: &Options,
    path: &OsString,
    role: KeyRole,
) -> Result<Operation>
where
    W: ReadInput,
{
    let label = path.to_string_lossy();
    let kind = role.key_kind();
    let mut fail = |failure| {
        let line = key_load_line(&label, kind, failure);
        report(out, &line)
    };
    let bytes = match input.read_input(Some(path)) {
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
                        .map(|k| Operation::Verify(k.public_key(), Vec::new()))
                        .map_err(|_| fail(LoadFailure::Undecoded))
                }
            }
        }
    }
}

/// The signature to verify: the first bytes of the file, up to the longest
/// signature of the key, as OpenSSL reads it.
fn read_signature<W>(
    input: &mut W,
    out: &mut Outputs,
    path: &OsString,
    public: &PkeyPublic,
) -> Result<Vec<u8>>
where
    W: ReadInput,
{
    let label = path.to_string_lossy();
    let Ok(mut bytes) = input.read_input(Some(path)) else {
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
fn prepare<W>(
    input: &mut W,
    out: &mut Outputs,
    command: &str,
    o: &Options,
) -> Result<Prepared>
where
    W: ReadInput,
{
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
            match (load_key(input, out, o, path, role)?, role.purpose()) {
                (Operation::Sign(private), Purpose::Verifies) => {
                    Operation::Verify(private.public_key(), Vec::new())
                }
                (key, Purpose::Signs | Purpose::Verifies) => key,
            }
        }
        // HMAC keys are the default provider's: without it, making the key
        // (`EVP_PKEY_new_raw_private_key`) fails, and OpenSSL prints only
        // its error stack.
        (_, _, Some(_)) if !o.providers.default_in_use() => {
            return Err(Error::Reported {
                code: DGST_FAILED,
                output: Vec::new(),
            });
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
        (Signer::Oneshot, OneshotSigning::Refused, _) => {
            return Err(report(out, KEY_TYPE_UNSUPPORTED));
        }
        (Signer::Agreement, _, _)
        | (Signer::Oneshot, OneshotSigning::Supported, Some(_)) => {
            return Err(report(out, ERROR_SETTING_CONTEXT));
        }
        (Signer::Oneshot, OneshotSigning::Supported, None)
        | (Signer::None | Signer::Digest, _, _) => {}
    }
    if rsa_refuses(&operation, o.digest) {
        return Err(report(out, ERROR_SETTING_CONTEXT));
    }
    legacy_refusal(out, command, o, &operation)?;
    let padding = sigopts(out, o, &operation)?;
    // OpenSSL reads `-signature` whenever there is a key, MAC keys too.
    if let Some(path) = &o.signature {
        operation = match operation {
            Operation::Verify(public, _) => {
                let signature = read_signature(input, out, path, &public)?;
                Operation::Verify(public, signature)
            }
            Operation::Sign(key) => {
                read_signature(input, out, path, &key.public_key())?;
                Operation::VerifyWhileSigning(key)
            }
            Operation::Hmac(_) => {
                if input.read_input(Some(path)).is_err() {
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
    xoflen_refusal(out, o)?;
    Ok(Prepared { operation, padding })
}

/// Refuses a legacy digest no provider computes, where OpenSSL sets it up:
/// on the key's context, or on the digest itself; and, as unsupported, a
/// legacy digest with a signing key.
fn legacy_refusal(
    out: &mut Outputs,
    command: &str,
    o: &Options,
    operation: &Operation,
) -> Result<()> {
    if o.unfetched.is_some() {
        return Err(report(
            out,
            match *operation {
                Operation::Digest => ERROR_SETTING_DIGEST,
                Operation::Hmac(_)
                | Operation::Sign(_)
                | Operation::Verify(..)
                | Operation::VerifyWhileSigning(_) => ERROR_SETTING_CONTEXT,
            },
        ));
    }
    if let (Some(DigestChoice::Legacy(legacy)), Some(_)) =
        (o.digest, operation.key_type_opt())
    {
        return Err(Error::unsupported(format!(
            "{command} -{} with a signing key",
            legacy.name()
        )));
    }
    Ok(())
}

/// Refuses `-xoflen` with a digest that is not an extendable-output
/// function, and a length baldssl does not give.
fn xoflen_refusal(out: &mut Outputs, o: &Options) -> Result<()> {
    match (o.xoflen, o.digest) {
        (Some(len), Some(DigestChoice::Xof(_))) if len > XOF_MAX => {
            return Err(Error::unsupported(format!(
                "-xoflen above {XOF_MAX} bytes"
            )));
        }
        (Some(_), Some(DigestChoice::Xof(_)))
        | (
            None,
            Some(
                DigestChoice::Xof(_)
                | DigestChoice::Hash(_)
                | DigestChoice::Legacy(_),
            )
            | None,
        ) => {}
        (
            Some(_),
            Some(DigestChoice::Hash(_) | DigestChoice::Legacy(_)) | None,
        ) => {
            return Err(report(out, XOF_ONLY));
        }
    }
    Ok(())
}

/// Whether the operation has an RSA key, which does not take `digest`
/// ([`with_rsa`]).
fn rsa_refuses(operation: &Operation, digest: Option<DigestChoice>) -> bool {
    match (operation.key_type_opt(), digest) {
        (
            Some(PkeyType::Rsa | PkeyType::RsaPss),
            Some(DigestChoice::Hash(digest)),
        ) => match with_rsa(digest) {
            DigestWithRsa::Allowed => false,
            DigestWithRsa::Refused => true,
        },
        // A legacy digest with a key is refused as unsupported later.
        (
            Some(PkeyType::Rsa | PkeyType::RsaPss),
            Some(DigestChoice::Xof(_) | DigestChoice::Legacy(_)) | None,
        )
        | (
            Some(
                PkeyType::Ec
                | PkeyType::Ed25519
                | PkeyType::Ed448
                | PkeyType::X25519
                | PkeyType::X448,
            )
            | None,
            _,
        ) => false,
    }
}

/// The `-sigopt`s, applied to the key's signature context as OpenSSL
/// does after setting it up: ignored without a key, refused by every key
/// but RSA (an HMAC key too), and refused when signing with PSS or X9.31,
/// which baldssl does not have.
fn sigopts(
    out: &mut Outputs,
    o: &Options,
    operation: &Operation,
) -> Result<RsaPadding> {
    let mut padding = RsaPadding::default();
    if matches!(operation, Operation::Digest) {
        return Ok(padding);
    }
    for sigopt in &o.sigopts {
        let refusal = match operation.key_type_opt() {
            Some(PkeyType::Rsa | PkeyType::RsaPss) => {
                match padding.set(sigopt.as_encoded_bytes()) {
                    Ok(()) => continue,
                    Err(refusal) => refusal,
                }
            }
            Some(
                PkeyType::Ec
                | PkeyType::Ed25519
                | PkeyType::Ed448
                | PkeyType::X25519
                | PkeyType::X448,
            )
            | None => SigoptRefusal::Parameter,
        };
        return Err(match refusal {
            SigoptRefusal::Parameter => report(
                out,
                &format!(
                    "{SIGNATURE_PARAMETER_ERROR} \"{}\"",
                    sigopt.to_string_lossy()
                ),
            ),
            SigoptRefusal::Unsupported(e) => e,
        });
    }
    match (operation, padding.mode) {
        (Operation::Sign(_), PaddingMode::Pss) => {
            return Err(Error::unsupported(
                "dgst -sign with -sigopt rsa_padding_mode:pss",
            ));
        }
        (_, PaddingMode::X931) => {
            return Err(Error::unsupported(
                "dgst -sigopt rsa_padding_mode:x931",
            ));
        }
        (_, PaddingMode::Pkcs1 | PaddingMode::Pss) => {}
    }
    Ok(padding)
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
            (_, Signer::Oneshot | Signer::Agreement) => None,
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
fn mapping_failure_opt<W>(
    input: &mut W,
    out: &mut Outputs,
    operation: &Operation,
    path: &OsString,
) -> Option<Outcome>
where
    W: ReadInput,
{
    match (operation.signer(), Line::ONESHOT_INPUT) {
        (Signer::Oneshot, OneshotInput::MappedFiles) => {
            match input.opened_kind(path) {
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
        (Signer::Oneshot, OneshotInput::Buffered)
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
    prepared: &Prepared,
    data: &[u8],
    file: Option<&str>,
) -> Result<Outcome> {
    let Prepared { operation, padding } = prepared;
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
        (Signer::Oneshot, OneshotInput::Buffered, _) if over_limit => {
            out.diagnostic(format!("{READ_ERROR_IN} {label}"));
            return Ok(Outcome::Failed);
        }
        // From 4.1, standard input is still read into memory, and
        // bio_to_mem's failure is not reported.
        (Signer::Oneshot, OneshotInput::MappedFiles, None) if over_limit => {
            return Ok(Outcome::Failed);
        }
        // An agreement key is refused before any input is read
        // ([`Signer::Agreement`]).
        (
            Signer::Oneshot | Signer::None | Signer::Digest | Signer::Agreement,
            OneshotInput::Buffered | OneshotInput::MappedFiles,
            _,
        ) => {}
    }
    let digest = o.default_provider_digest();
    // The algorithm of a key of this type.
    let algorithm = |key_type| match key_type {
        PkeyType::Ed25519 => Ok(SignatureAlgorithm::Ed25519),
        PkeyType::Ed448 => Ok(SignatureAlgorithm::Ed448),
        PkeyType::Ec => Ok(SignatureAlgorithm::Ecdsa(digest)),
        PkeyType::Rsa => padding.algorithm(digest),
        // An RSA-PSS key is refused where it is read ([`public_key`]).
        PkeyType::RsaPss => Err(Error::unsupported("RSA-PSS keys")),
        // An agreement key is refused before any input is read
        // ([`Signer::Agreement`]), so this algorithm is never used.
        PkeyType::X25519 | PkeyType::X448 => {
            Ok(SignatureAlgorithm::Ecdsa(digest))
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
        (Operation::Digest, _, Some(DigestChoice::Legacy(legacy))) => {
            legacy.digest(data)
        }
        (Operation::Digest, _, _) => digest.digest(data),
        (Operation::Hmac(key), _, Some(DigestChoice::Legacy(legacy))) => {
            legacy.hmac(key.expose(), data).as_bytes().to_vec()
        }
        (Operation::Hmac(key), _, _) => {
            digest.hmac(key.expose(), data).as_bytes().to_vec()
        }
        (Operation::Sign(key), _, _) => {
            // The only signature baldssl cannot compute is OpenSSL's too:
            // an RSA key too short for the digest.
            let Ok(signature) = key.sign(algorithm(key.key_type())?, data)
            else {
                out.diagnostic(ERROR_SIGNING);
                return Ok(Outcome::Failed);
            };
            signature
        }
        (Operation::VerifyWhileSigning(_), Signer::Oneshot, _) => {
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
                match public.check_signature(
                    algorithm(public.key_type())?,
                    data,
                    signature,
                )? {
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
        key_type: file.and(operation.key_type_name_opt()),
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
/// code 1 (`DGST_FAILED`) for what OpenSSL reports itself (a file that
/// cannot be read, a signature that does not verify, and the errors of its
/// checks), after recording whatever was computed.
pub fn run<W>(
    command: &str,
    preset: Preset,
    raw: &[OsString],
    world: &mut W,
    out: &mut Outputs,
) -> Result<()>
where
    W: ReadInput,
{
    let Some(o) = parse_options(command, preset, raw)? else {
        out.stdout(args::usage(command, SPECS));
        return Ok(());
    };
    let prepared = prepare(world, out, command, &o)?;
    let mut results = Vec::new();
    let mut outcome = Outcome::Done;
    if o.files.is_empty() {
        let data = world.read_input(None)?;
        outcome = outcome.max(process(
            out,
            &mut results,
            &o,
            &prepared,
            &data,
            None,
        )?);
    }
    for path in &o.files {
        if let Some(step) =
            mapping_failure_opt(world, out, &prepared.operation, path)
        {
            outcome = outcome.max(step);
            continue;
        }
        let step = match world.read_input(Some(path)) {
            Ok(data) => {
                let file = path.to_string_lossy();
                process(out, &mut results, &o, &prepared, &data, Some(&file))?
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

/// `baldssl dgst`, as a [`Command`](baldssl_cli::command::Command).
pub struct Dgst;

impl baldssl_cli::command::Command for Dgst {
    const NAME: &'static str = "dgst";
    const ABOUT: &'static str = "Hash, MAC, sign and verify files";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: baldssl_cli::command::World,
    {
        run(Self::NAME, Preset::Nothing, args, world, out)
    }
}

#[cfg(test)]
mod tests;
