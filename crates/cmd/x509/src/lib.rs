//! `baldssl x509`: the OpenSSL-compatible certificate display command.
//!
//! # Output order
//!
//! As in OpenSSL's `apps/x509.c`, each printing option is numbered when it is
//! seen (`text = ++num`) and the outputs are printed in increasing number. A
//! repeated option therefore prints once, at its last position, and `-dates`
//! counts as `-startdate -enddate`. baldssl keeps the printing options in a
//! list, moving one seen again to the end, which is that order. The certificate itself (PEM, or DER with
//! `-outform DER`) is written last unless `-noout` is given.
//!
//! # Deviations from OpenSSL (intentional, documented in the README)
//!
//! * `-fingerprint` defaults to SHA-256 (OpenSSL: SHA-1). Pass `-sha1` for
//!   the OpenSSL behaviour.
//! * `-fingerprint <digest>` is accepted as well as OpenSSL's
//!   `-fingerprint -<digest>`.
//! * A missing input file exits with 2 (OpenSSL: 1).
//!
//! # Signing requests
//!
//! `-req` reads a certificate request instead of a certificate, checks its
//! signature (printing "Certificate request self-signature ok" and its
//! subject on standard error, as OpenSSL does) and signs a certificate for
//! it with `-CA` and `-CAkey` (the key defaults to the `-CA` file, as in
//! OpenSSL). Its extensions are, in order: the request's that
//! `-copy_extensions` copies (`none` by default, `copy`, `copyall`), then
//! those of a section of `-extfile` (`-extensions`, or the `extensions`
//! value of the default section, or the default section; each replacing
//! one of its kind, which then comes after the others), then the key
//! identifiers OpenSSL adds, by the release line baldssl is built for
//! (see [`baldssl_x509::CertificateTemplate::issued`]). The serial
//! number is
//! `-set_serial` (any INTEGER, as `req -x509` reads it; refused when given
//! twice), or the next one of the serial file (read and written as OpenSSL
//! reads and writes it, see
//! [`baldssl_x509::SerialNumber::following_a2i_opt`]; `-CAserial`, or with
//! `-CAcreateserial` the `-CA` file name with `.srl`), or 159 random bits;
//! the validity is `-days` (30 by default, `DEFAULT_DAYS` in `apps/x509.c`),
//! `-not_before` and `-not_after`.
//! The printing options then apply to the new certificate. Not supported:
//! `-key` (self-signing), `-CA` without `-req`, and the configuration file
//! syntax [`baldssl_x509::Config`] does not read.
//!
//! Terms: X.509 certificates ([RFC 5280]); PEM (Privacy-Enhanced Mail,
//! [RFC 7468]) and DER (Distinguished Encoding Rules, [X.690]) encodings;
//! a CA (certificate authority) issues with `-CA` and `-CAkey`.
//!
//! The crate is a library, whose [`X509`] the `baldssl` binary runs, and a
//! binary, `baldssl-x509`, that runs it alone.
//!
//! [RFC 5280]: https://www.rfc-editor.org/rfc/rfc5280
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [X.690]: https://www.itu.int/rec/T-REC-X.690

use std::{
    ffi::{OsStr, OsString},
    net::IpAddr,
};

use baldssl_cli::error::{Error, Result};
use baldssl_core::{
    hex,
    pem::{self, Pem as _},
    text::Text as _,
};
use baldssl_crypto::Algorithm;
use baldssl_math::numeral::ToHex as _;
use baldssl_os::Access;
use baldssl_pkey::PkeyPublic;
use baldssl_x509::{
    Certificate, CertificateTemplate, CheckFlags, Config, CopyExtensions,
    DateFormat, DuplicateExtensions, EmailForm, ExtensionFile, Extensions,
    Format, IssuedExtensions, NameCheck, NameHash, NameLayout,
    OpensslTime as _, PeerIdentity, Profile as _, SerialNumber, TextLayout,
    VerifyError, certificate_der, fingerprint_line, ip_from_text_opt,
    serial_line,
};

use baldssl_cli::{
    args::{self, Kind, Spec, Unknown, utf8},
    digest::{DigestChoice, DigestName},
    input::{OutputForm, format_value, read_key, read_request},
    issuing::{
        Lifetime, MissingSerialFile, SerialSource, default_serial_file,
        set_serial, signature_algorithm, signing_digest_opt, validity_time,
    },
    line::{
        Apps as _, CertificateCheck, CsrSignatureWarning, EndCheck,
        ExtensionsWithoutFile, Line,
    },
    outputs::Outputs,
    world::{Clock, DrawRandomness, ReadInput},
};

/// The name of the command.
const COMMAND: &str = "x509";

/// What OpenSSL's `apps/x509.c` (and, for one, `apps/lib/apps.c`) prints on
/// standard error, and the prefixes of the printing options' lines.
/// The exit code of a failure x509 reports itself.
const X509_FAILED: u8 = 1;

/// The messages of `apps/x509.c`.
mod message {
    /// What `apps/x509.c` prints when `X509_digest` fails for a
    /// fingerprint, whatever the cause (OpenSSL's bug, #290).
    pub(super) const OUT_OF_MEMORY: &str = "Out of memory";
    /// `-extensions` without `-extfile`, in 3.x.
    pub(super) const EXTENSIONS_IGNORED: &str =
        "Warning: ignoring -extensions option without -extfile";
    /// A section of the extension file that does not hold extensions,
    /// before its name.
    pub(super) const EXTENSION_SECTION: &str =
        "Error checking extension section";
    /// `load_csr` in `apps/lib/apps.c`, from 3.2, for a request whose
    /// signature does not match.
    pub(super) const CSR_SIGNATURE_WARNING: &str =
        "Warning: CSR self-signature does not match the contents";
    /// A request whose signature does not match.
    pub(super) const REQUEST_MISMATCH: &str =
        "Certificate request self-signature did not match the contents";
    /// A request whose signature matches.
    pub(super) const REQUEST_OK: &str = "Certificate request self-signature ok";
    /// A CA certificate whose key is not `-CAkey`.
    pub(super) const CA_KEY_MISMATCH: &str =
        "CA certificate and CA private key do not match";
    /// Before the subject (`-subject`, and after a request is checked).
    pub(super) const SUBJECT: &str = "subject=";
    /// Before the issuer (`-issuer`).
    pub(super) const ISSUER: &str = "issuer=";
    /// Before the start of validity (`-startdate`).
    pub(super) const NOT_BEFORE: &str = "notBefore=";
    /// Before the end of validity (`-enddate`).
    pub(super) const NOT_AFTER: &str = "notAfter=";
    /// Before a `-dateopt` value that names no format.
    pub(super) const INVALID_DATE_FORMAT: &str = "Invalid date format: ";
    /// The answers of `-checkend`.
    pub(super) const WILL_EXPIRE: &str = "Certificate will expire\n";
    /// See [`WILL_EXPIRE`].
    pub(super) const WILL_NOT_EXPIRE: &str = "Certificate will not expire\n";
    /// Before the hash of the subject (`-ocspid`).
    pub(super) const OCSP_NAME: &str = "        Subject OCSP hash: ";
    /// Before the hash of the public key (`-ocspid`).
    pub(super) const OCSP_KEY: &str = "        Public key OCSP hash: ";
    /// Before the modulus (`-modulus`).
    pub(super) const MODULUS: &str = "Modulus=";
    /// In place of the modulus, for a key that is not RSA.
    pub(super) const NO_MODULUS: &str = "No modulus for this public key type";
    /// A public key that does not decode (`-pubkey`, `-modulus`).
    pub(super) const PUBLIC_KEY: &str = "Error getting public key";
    /// What `check_cert_might_be_valid` (`apps/lib/apps.c`, OpenSSL 4.1)
    /// writes on the output before the message of a verification error.
    pub(super) const MAY_NOT_VERIFY: &str =
        "Certificate may not verify: error ";
    /// Before the host name of `-checkhost` (`apps/lib/apps.c`).
    pub(super) const HOSTNAME: &str = "Hostname ";
    /// Before the address of `-checkemail`.
    pub(super) const EMAIL: &str = "Email ";
    /// Before the address of `-checkip`.
    pub(super) const IP: &str = "IP ";
    /// After the identity, when the certificate is for it.
    pub(super) const DOES_MATCH: &str = " does match certificate\n";
    /// After the identity, when it is not.
    pub(super) const DOES_NOT_MATCH: &str = " does NOT match certificate\n";
    /// `check_cert_might_be_valid` (4.1) for a `-checkip` that is no
    /// address, before it.
    pub(super) const INVALID_IP: &str = "Invalid IP address: ";
    /// For a `-checkhost` OpenSSL 4 refuses, before it.
    pub(super) const INVALID_HOST: &str = "Invalid host name: ";
    /// For a `-checkemail` OpenSSL 4 refuses, before it.
    pub(super) const INVALID_EMAIL: &str = "Invalid email address: ";
}

/// An option of `baldssl x509`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-in`.
    In(OsString),
    /// `-inform`.
    Inform(OsString),
    /// `-out`.
    Out(OsString),
    /// `-outform`.
    Outform(OsString),
    /// `-noout`.
    Noout,
    /// `-text`, `-subject` and the other printing options.
    Print(Print),
    /// `-dates`: `-startdate -enddate`.
    Dates,
    /// `-dateopt`.
    DateFormat(OsString),
    /// `-checkend`.
    CheckEnd(OsString),
    /// `-checkhost`.
    CheckHost(OsString),
    /// `-checkemail`.
    CheckEmail(OsString),
    /// `-checkip`.
    CheckIp(OsString),
    /// `-req`.
    Req,
    /// `-CA`.
    Ca(OsString),
    /// `-CAform`.
    CaForm(OsString),
    /// `-CAkey`.
    CaKey(OsString),
    /// `-CAkeyform`.
    CaKeyForm(OsString),
    /// `-CAserial`.
    CaSerial(OsString),
    /// `-CAcreateserial`.
    CaCreateSerial,
    /// `-set_serial`.
    SetSerial(OsString),
    /// `-days`.
    Days(OsString),
    /// `-not_before`.
    NotBefore(OsString),
    /// `-not_after`.
    NotAfter(OsString),
    /// `-extfile`.
    Extfile(OsString),
    /// `-extensions`.
    Extensions(OsString),
    /// `-copy_extensions`.
    CopyExtensions(OsString),
    /// `-key`.
    Key(OsString),
    /// `-<digest>`, a digest baldssl has.
    Digest(DigestChoice),
    /// `-<digest>`, a digest OpenSSL has and baldssl does not.
    UnimplementedDigest,
}

/// Every option `baldssl x509` accepts, besides `-<digest>`.
pub(crate) const SPECS: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "in",
        kind: Kind::Value(Opt::In),
        help: "Certificate input file (default stdin)",
    },
    Spec {
        name: "inform",
        kind: Kind::Value(Opt::Inform),
        help: "Input format: PEM or DER (default: detect)",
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
        name: "noout",
        kind: Kind::Flag(Opt::Noout),
        help: "Do not output the certificate",
    },
    Spec {
        name: "text",
        kind: Kind::Flag(Opt::Print(Print::Text)),
        help: "Print the certificate in text form",
    },
    Spec {
        name: "subject",
        kind: Kind::Flag(Opt::Print(Print::Subject)),
        help: "Print the subject",
    },
    Spec {
        name: "issuer",
        kind: Kind::Flag(Opt::Print(Print::Issuer)),
        help: "Print the issuer",
    },
    Spec {
        name: "serial",
        kind: Kind::Flag(Opt::Print(Print::Serial)),
        help: "Print the serial number",
    },
    Spec {
        name: "startdate",
        kind: Kind::Flag(Opt::Print(Print::StartDate)),
        help: "Print the notBefore date",
    },
    Spec {
        name: "enddate",
        kind: Kind::Flag(Opt::Print(Print::EndDate)),
        help: "Print the notAfter date",
    },
    Spec {
        name: "dates",
        kind: Kind::Flag(Opt::Dates),
        help: "Print both dates",
    },
    Spec {
        name: "dateopt",
        kind: Kind::Value(Opt::DateFormat),
        help: "Datetime format used for printing. (rfc_822/iso_8601). \
               Default is rfc_822.",
    },
    Spec {
        name: "checkend",
        kind: Kind::Value(Opt::CheckEnd),
        help: "Exit with 1 if the certificate expires in this many seconds",
    },
    Spec {
        name: "checkhost",
        kind: Kind::Value(Opt::CheckHost),
        help: "Check certificate matches host",
    },
    Spec {
        name: "checkemail",
        kind: Kind::Value(Opt::CheckEmail),
        help: "Check certificate matches email",
    },
    Spec {
        name: "checkip",
        kind: Kind::Value(Opt::CheckIp),
        help: "Check certificate matches ipaddr",
    },
    Spec {
        name: "fingerprint",
        kind: Kind::Flag(Opt::Print(Print::Fingerprint)),
        help: "Print the fingerprint (default SHA-256; -sha1 for OpenSSL's)",
    },
    Spec {
        name: "pubkey",
        kind: Kind::Flag(Opt::Print(Print::PublicKey)),
        help: "Print the public key in PEM",
    },
    Spec {
        name: "modulus",
        kind: Kind::Flag(Opt::Print(Print::Modulus)),
        help: "Print the RSA modulus",
    },
    Spec {
        name: "hash",
        kind: Kind::Flag(Opt::Print(Print::SubjectHash)),
        help: "Same as -subject_hash",
    },
    Spec {
        name: "subject_hash",
        kind: Kind::Flag(Opt::Print(Print::SubjectHash)),
        help: "Print the hash of the subject, which names it in a -CApath",
    },
    Spec {
        name: "subject_hash_old",
        kind: Kind::Flag(Opt::Print(Print::SubjectHashOld)),
        help: "Print the hash of the subject before OpenSSL 1.0.0 (MD5)",
    },
    Spec {
        name: "issuer_hash",
        kind: Kind::Flag(Opt::Print(Print::IssuerHash)),
        help: "Print the hash of the issuer",
    },
    Spec {
        name: "issuer_hash_old",
        kind: Kind::Flag(Opt::Print(Print::IssuerHashOld)),
        help: "Print the hash of the issuer before OpenSSL 1.0.0 (MD5)",
    },
    Spec {
        name: "email",
        kind: Kind::Flag(Opt::Print(Print::Email)),
        help: "Print the e-mail addresses",
    },
    Spec {
        name: "ocspid",
        kind: Kind::Flag(Opt::Print(Print::OcspId)),
        help: "Print the hashes OCSP names the subject and its key by",
    },
    Spec {
        name: "req",
        kind: Kind::Flag(Opt::Req),
        help: "Input is a certificate request, to sign with -CA",
    },
    Spec {
        name: "CA",
        kind: Kind::Value(Opt::Ca),
        help: "CA certificate that signs the request",
    },
    Spec {
        name: "CAform",
        kind: Kind::Value(Opt::CaForm),
        help: "CA certificate format: PEM or DER (default: detect)",
    },
    Spec {
        name: "CAkey",
        kind: Kind::Value(Opt::CaKey),
        help: "CA private key (default: the -CA file)",
    },
    Spec {
        name: "CAkeyform",
        kind: Kind::Value(Opt::CaKeyForm),
        help: "CA private key format: PEM or DER (default: detect)",
    },
    Spec {
        name: "CAserial",
        kind: Kind::Value(Opt::CaSerial),
        help: "Serial file, read, incremented and written back",
    },
    Spec {
        name: "CAcreateserial",
        kind: Kind::Flag(Opt::CaCreateSerial),
        help: "Create the serial file if it does not exist",
    },
    Spec {
        name: "set_serial",
        kind: Kind::Value(Opt::SetSerial),
        help: "Serial number of the certificate",
    },
    Spec {
        name: "days",
        kind: Kind::Value(Opt::Days),
        help: "Days the certificate is valid for (default 30)",
    },
    Spec {
        name: "not_before",
        kind: Kind::Value(Opt::NotBefore),
        help: "Start of validity: YYMMDDHHMMSSZ, YYYYMMDDHHMMSSZ or today",
    },
    Spec {
        name: "not_after",
        kind: Kind::Value(Opt::NotAfter),
        help: "End of validity, overriding -days: as -not_before",
    },
    Spec {
        name: "extfile",
        kind: Kind::Value(Opt::Extfile),
        help: "Configuration file with the extensions to add",
    },
    Spec {
        name: "extensions",
        kind: Kind::Value(Opt::Extensions),
        help: "Section of -extfile with the extensions (default: default)",
    },
    Spec {
        name: "copy_extensions",
        kind: Kind::Value(Opt::CopyExtensions),
        help: "Request extensions to copy: none (default), copy or copyall",
    },
    Spec {
        name: "key",
        kind: Kind::Value(Opt::Key),
        help: "Self-sign with this key (not supported)",
    },
];

/// What the input is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Source {
    /// A certificate, to print.
    #[default]
    Certificate,
    /// A request, to sign with a CA (`-req`).
    Request,
}

/// The options of `-req`.
#[derive(Debug, Default)]
struct Signing {
    /// `-CA`.
    ca: Option<OsString>,
    /// `-CAform`.
    ca_form: Option<Format>,
    /// `-CAkey`.
    ca_key: Option<OsString>,
    /// `-CAkeyform`.
    ca_key_form: Option<Format>,
    /// `-CAserial`.
    ca_serial: Option<OsString>,
    /// `-CAcreateserial`.
    missing_serial: MissingSerialFile,
    /// `-set_serial`.
    serial: Option<SerialNumber>,
    /// `-days`, `-not_before`, `-not_after`.
    lifetime: Lifetime,
    /// The `-<digest>` option, when one is given.
    digest: Option<DigestChoice>,
    /// `-extfile`.
    extfile: Option<OsString>,
    /// `-extensions`.
    section: Option<String>,
    /// `-copy_extensions`.
    copy: CopyExtensions,
}

/// What a printing option prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Print {
    /// `-issuer`.
    Issuer,
    /// `-subject`.
    Subject,
    /// `-serial`.
    Serial,
    /// `-startdate`.
    StartDate,
    /// `-enddate`.
    EndDate,
    /// `-fingerprint`.
    Fingerprint,
    /// `-text`.
    Text,
    /// `-pubkey`.
    PublicKey,
    /// `-modulus`.
    Modulus,
    /// `-subject_hash` and `-hash`.
    SubjectHash,
    /// `-subject_hash_old`.
    SubjectHashOld,
    /// `-issuer_hash`.
    IssuerHash,
    /// `-issuer_hash_old`.
    IssuerHashOld,
    /// `-email`.
    Email,
    /// `-ocspid`.
    OcspId,
}

/// The digest of `-fingerprint`, and its name as typed, which OpenSSL
/// echoes (`-SHA256` prints `SHA256`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fingerprint {
    /// The digest.
    algorithm: DigestChoice,
    /// Its name as typed.
    label: String,
}

impl Default for Fingerprint {
    /// SHA-256, a deviation from OpenSSL's SHA-1 (see the module
    /// documentation).
    fn default() -> Self {
        Fingerprint {
            algorithm: DigestChoice::Hash(Algorithm::Sha256),
            label: "sha256".into(),
        }
    }
}

/// Parsed `x509` invocation.
#[derive(Debug, Default)]
struct Options {
    /// The file `-in` names: the certificate, or the request with `-req`;
    /// standard input when `None`.
    input: Option<OsString>,
    /// The file `-out` names; standard output when `None`.
    output_path: Option<OsString>,
    /// `-inform`: the encoding of the input; detected from the input (PEM
    /// when it holds a `BEGIN` boundary, DER otherwise) when `None`.
    inform: Option<Format>,
    /// `-outform` and `-noout`: how the certificate is written, PEM by
    /// default.
    output: OutputForm,
    /// The printing options, in the order they print.
    prints: Vec<Print>,
    /// `-checkend`: whether the certificate will have expired this many
    /// seconds from now.
    check_end: Option<i64>,
    /// `-checkhost`, `-checkemail` and `-checkip`.
    identity: Identity,
    /// `-dateopt`: how `-startdate` and `-enddate` print a time, the last
    /// one given wherever it is (`-text` always prints RFC 822).
    date_format: DateFormat,
    /// The digest of `-fingerprint`, set by the last `-<digest>` option;
    /// SHA-256 by default.
    fingerprint: Fingerprint,
    /// Whether the input is a certificate or, with `-req`, a request.
    source: Source,
    /// The options that issue the certificate: its signer (`-CA`,
    /// `-CAkey`), serial number, lifetime, digest and extensions.
    signing: Signing,
}

impl Options {
    /// A printing option seen: it prints after every other one seen so far.
    fn mark(&mut self, print: Print) {
        self.prints.retain(|p| *p != print);
        self.prints.push(print);
    }
}

/// The option a `-<digest>` names, if any.
fn digest_option_opt(name: &str) -> Option<Opt> {
    DigestName::from_option_opt(name).map(|digest| match digest {
        DigestName::Implemented(algorithm) => {
            Opt::Digest(DigestChoice::Hash(algorithm))
        }
        DigestName::Xof(xof) => Opt::Digest(DigestChoice::Xof(xof)),
        // `x509` takes no `-provider`, so baldssl refuses the legacy
        // provider's digests as it refuses the digests it lacks.
        DigestName::Legacy(_) | DigestName::Unimplemented => {
            Opt::UnimplementedDigest
        }
    })
}

/// The spellings of `-fingerprint`.
const FINGERPRINT_OPTIONS: [&str; 2] = ["-fingerprint", "--fingerprint"];

/// The `-fingerprint <digest>` extension: rewrites it to OpenSSL's
/// `-fingerprint -<digest>`.
fn expand_fingerprint_value(args: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(args.len());
    let mut it = args.iter().peekable();
    while let Some(arg) = it.next() {
        out.push(arg.clone());
        let is_fp = arg
            .to_str()
            .is_some_and(|a| FINGERPRINT_OPTIONS.contains(&a));
        if is_fp
            && let Some(next) = it.peek().and_then(|n| n.to_str())
            && !next.starts_with('-')
            && Algorithm::from_name_opt(next).is_some()
        {
            out.push(OsString::from(format!("-{next}")));
            it.next();
        }
    }
    out
}

/// The options; `None` for `-help`.
///
/// # Errors
///
/// Those of the values given, and [`Error::Reported`] for a `-dateopt`
/// that names no format, after OpenSSL's message on `out`.
fn parse_options(
    raw: &[OsString],
    out: &mut Outputs,
) -> Result<Option<Options>> {
    let raw = expand_fingerprint_value(raw);
    let opts =
        args::parse(COMMAND, &raw, SPECS, Unknown::Digests(digest_option_opt))?;
    let mut o = Options::default();
    let mut help = false;
    for given in opts {
        match given.option {
            Opt::Help => help = true,
            Opt::In(v) => o.input = Some(v),
            Opt::Out(v) => o.output_path = Some(v),
            Opt::Inform(v) => {
                o.inform = Some(format_value(&v, COMMAND, "inform")?);
            }
            Opt::Outform(v) => {
                o.output =
                    o.output.with_format(format_value(&v, COMMAND, "outform")?);
            }
            Opt::Noout => o.output = OutputForm::Nothing,
            Opt::Print(p) => o.mark(p),
            Opt::Dates => {
                o.mark(Print::StartDate);
                o.mark(Print::EndDate);
            }
            Opt::DateFormat(v) => o.date_format = date_format(&v, out)?,
            Opt::CheckEnd(v) => {
                o.check_end = Some(args::intmax(COMMAND, &v)?);
            }
            Opt::CheckHost(v) => o.identity.host = Some(v),
            Opt::CheckEmail(v) => o.identity.email = Some(v),
            Opt::CheckIp(v) => o.identity.ip = Some(v),
            Opt::Req => o.source = Source::Request,
            Opt::Ca(v) => o.signing.ca = Some(v),
            Opt::CaForm(v) => {
                o.signing.ca_form = Some(format_value(&v, COMMAND, "CAform")?);
            }
            Opt::CaKey(v) => o.signing.ca_key = Some(v),
            Opt::CaKeyForm(v) => {
                o.signing.ca_key_form =
                    Some(format_value(&v, COMMAND, "CAkeyform")?);
            }
            Opt::CaSerial(v) => o.signing.ca_serial = Some(v),
            Opt::CaCreateSerial => {
                o.signing.missing_serial = MissingSerialFile::Created;
            }
            Opt::SetSerial(v) => {
                o.signing.serial = Some(set_serial(
                    COMMAND,
                    &v,
                    o.signing.serial.as_ref(),
                    out,
                )?);
            }
            Opt::Days(v) => {
                o.signing.lifetime.set_days(COMMAND, &v, Line::X509_DAYS)?;
            }
            Opt::NotBefore(v) => {
                o.signing.lifetime.not_before =
                    Some(validity_time("not_before", &v)?);
            }
            Opt::NotAfter(v) => {
                o.signing.lifetime.not_after =
                    Some(validity_time("not_after", &v)?);
            }
            Opt::Extfile(v) => o.signing.extfile = Some(v),
            Opt::Extensions(v) => {
                o.signing.section = Some(utf8("extensions", &v)?.to_string());
            }
            Opt::CopyExtensions(v) => o.signing.copy = copy_extensions(&v)?,
            Opt::Key(_) => return Err(Error::unsupported("x509 -key")),
            Opt::Digest(algorithm) => {
                o.fingerprint = Fingerprint {
                    algorithm,
                    label: given.name,
                };
                o.signing.digest = Some(algorithm);
            }
            Opt::UnimplementedDigest => {
                return Err(Error::unsupported(format!(
                    "digest {}",
                    given.name
                )));
            }
        }
    }
    match (o.source, o.signing.ca.is_some()) {
        (Source::Request, false) => {
            return Err(Error::unsupported("x509 -req without -CA (-key)"));
        }
        (Source::Certificate, true) => {
            return Err(Error::unsupported("x509 -CA without -req"));
        }
        (Source::Request, true) | (Source::Certificate, false) => {}
    }
    Ok((!help).then_some(o))
}

/// Where the serial number comes from: `-set_serial`, the serial file, or
/// random bits.
fn serial_source(s: &Signing) -> SerialSource {
    match (&s.serial, &s.ca_serial, &s.ca, s.missing_serial) {
        (Some(serial), _, _, _) => SerialSource::Given(serial.clone()),
        (None, Some(path), _, missing) => SerialSource::File {
            path: path.into(),
            missing,
        },
        (None, None, Some(ca), MissingSerialFile::Created) => {
            SerialSource::File {
                path: default_serial_file(ca),
                missing: MissingSerialFile::Created,
            }
        }
        (None, None, Some(_), MissingSerialFile::Refused)
        | (None, None, None, _) => SerialSource::Random,
    }
}

/// The names `-dateopt` takes, in any case, and the layout each chooses
/// (`set_dateopt`, `apps/lib/apps.c`).
const DATE_FORMATS: [(&str, DateFormat); 2] = [
    ("rfc_822", DateFormat::Rfc822),
    ("iso_8601", DateFormat::Iso8601),
];

/// `-dateopt` ([`DATE_FORMATS`]).
///
/// # Errors
///
/// [`Error::Reported`] for any other value, after `apps/x509.c`'s message
/// naming it, byte for byte, on `outputs`.
fn date_format(value: &OsStr, outputs: &mut Outputs) -> Result<DateFormat> {
    let named = value.to_str().and_then(|v| {
        DATE_FORMATS
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(v))
            .map(|(_, format)| format)
    });
    named.ok_or_else(|| {
        let mut line = message::INVALID_DATE_FORMAT.as_bytes().to_vec();
        line.extend_from_slice(value.as_encoded_bytes());
        outputs.diagnostic(line);
        Error::Reported {
            code: X509_FAILED,
            output: Vec::new(),
        }
    })
}

/// `-copy_extensions` (see the `FromStr` of [`CopyExtensions`]).
fn copy_extensions(value: &OsStr) -> Result<CopyExtensions> {
    let text = utf8("copy_extensions", value)?;
    text.parse()
        .map_err(|_| Error::Usage(format!("invalid -copy_extensions {text:?}")))
}

/// The extensions of `-extfile`'s section: `-extensions`, or the
/// `extensions` value of the default section, or the default section, as
/// OpenSSL finds it. Nothing without `-extfile`, where `-extensions` is
/// ignored or looked up in the default configuration file by the release
/// line ([`Apps::EXTENSIONS_WITHOUT_FILE`](baldssl_cli::line::Apps::EXTENSIONS_WITHOUT_FILE)); baldssl does not read that
/// file, so it fails there as OpenSSL does for a missing section.
fn extension_file<W>(
    s: &Signing,
    input: &mut W,
    out: &mut Outputs,
) -> Result<Extensions>
where
    W: ReadInput,
{
    let Some(path) = &s.extfile else {
        match (&s.section, Line::EXTENSIONS_WITHOUT_FILE) {
            (Some(section), ExtensionsWithoutFile::DefaultConfiguration) => {
                out.diagnostic(format!(
                    "{} {section}",
                    message::EXTENSION_SECTION
                ));
                return Err(Error::unsupported(
                    "x509 -extensions without -extfile (the default configuration file)",
                ));
            }
            (Some(_), ExtensionsWithoutFile::Ignored) => {
                out.diagnostic(message::EXTENSIONS_IGNORED);
            }
            (None, _) => {}
        }
        return Ok(Extensions::new());
    };
    let bytes = input.read_input(Some(path))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::Usage("x509 -extfile: not UTF-8".into()))?;
    let config: Config = text.parse()?;
    // OpenSSL's order: -extensions, then the default section's
    // `extensions`, then the default section itself.
    let section = s
        .section
        .as_deref()
        .or_else(|| config.value_opt("default", "extensions"))
        .unwrap_or("default");
    Ok(config.extensions::<Line>(section).inspect_err(|_| {
        out.diagnostic(format!("{} {section}", message::EXTENSION_SECTION));
    })?)
}

/// The certificate `-req` signs: the request of the input, checked, then
/// signed by the CA. Records what OpenSSL prints on standard error.
fn issue<W>(
    o: &Options,
    world: &mut W,
    now: u64,
    out: &mut Outputs,
) -> Result<Vec<u8>>
where
    W: DrawRandomness + ReadInput,
{
    let s = &o.signing;
    // OpenSSL checks the extension file before it reads the request.
    let section = extension_file(s, world, out)?;
    let request = read_request(world, o.input.as_deref(), o.inform)?;
    if !request.verify() {
        match Line::CSR_SIGNATURE_WARNING {
            CsrSignatureWarning::Silent => {}
            CsrSignatureWarning::Printed => {
                out.diagnostic(message::CSR_SIGNATURE_WARNING);
            }
        }
        out.diagnostic(message::REQUEST_MISMATCH);
        return Err(Error::invalid(
            "certificate request self-signature did not match the contents",
        ));
    }
    out.diagnostic(message::REQUEST_OK);
    let mut subject = message::SUBJECT.as_bytes().to_vec();
    subject.extend_from_slice(
        &request.subject_name()?.to_text(NameLayout::of::<Line>())?,
    );
    out.diagnostic(subject);
    let ca_path = s
        .ca
        .as_deref()
        .ok_or_else(|| Error::unsupported("x509 -req without -CA (-key)"))?;
    let ca_der = certificate_der(&world.read_input(Some(ca_path))?, s.ca_form)?;
    let ca = Certificate::from_der(&ca_der)?;
    // Without -CAkey the key is read from the -CA file, as OpenSSL's x509
    // reads it (`CAkeyfile = CAfile`).
    let ca_key =
        read_key(world, s.ca_key.as_deref().unwrap_or(ca_path), s.ca_key_form)?;
    if !ca.matches_private_key(&ca_key) {
        out.diagnostic(message::CA_KEY_MISMATCH);
        return Err(Error::invalid(
            "CA certificate and CA private key do not match",
        ));
    }
    // A SHAKE function has no algorithm identifier for ECDSA in this form,
    // and OpenSSL refuses to sign with it (exit code 1).
    let digest = match s.digest {
        None => None,
        Some(DigestChoice::Hash(d)) => {
            Some(signing_digest_opt(d).ok_or_else(|| {
                Error::unsupported(format!("x509 -req: digest {}", d.name()))
            })?)
        }
        Some(DigestChoice::Xof(x)) => {
            return Err(Error::unsupported(format!(
                "x509 -req: digest {}",
                x.name()
            )));
        }
        // Refused where it is named ([`digest_option_opt`]).
        Some(DigestChoice::Legacy(l)) => {
            return Err(Error::unsupported(format!(
                "x509 -req: digest {}",
                l.name()
            )));
        }
    };
    Ok(CertificateTemplate::issued(
        &request,
        &ca,
        &ca_key,
        serial_source(s).next(world, out)?,
        s.lifetime.validity(now, out)?,
        &IssuedExtensions {
            extensions: s
                .copy
                .apply(&Extensions::new(), &request)?
                .override_with(&section),
            extension_file: match s.extfile {
                Some(_) => ExtensionFile::Given,
                None => ExtensionFile::Absent,
            },
            key_identifiers: Line::DEFAULT_KEY_IDENTIFIERS,
        },
    )?
    .sign(&ca_key, signature_algorithm(&ca_key, digest)?)?)
}

/// The error that the release line's check of the certificate finds
/// ([`Apps::CERTIFICATE_CHECK`](baldssl_cli::line::Apps::CERTIFICATE_CHECK)), of
/// those baldssl checks: from OpenSSL 4.1, two extensions of one type.
fn check_error_opt(cert: &Certificate<'_>) -> Option<VerifyError> {
    match (Line::CERTIFICATE_CHECK, Line::DUPLICATE_EXTENSIONS) {
        (CertificateCheck::MightVerify, DuplicateExtensions::Refused)
            if cert.has_duplicate_extensions() =>
        {
            Some(VerifyError::DuplicateExtension)
        }
        (
            CertificateCheck::Printed
            | CertificateCheck::Attributes
            | CertificateCheck::MightVerify,
            DuplicateExtensions::Refused | DuplicateExtensions::Unchecked,
        ) => None,
    }
}

/// `-checkhost`, `-checkemail` and `-checkip`, each the last given, as
/// bytes (`opt_arg`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Identity {
    /// `-checkhost`.
    host: Option<OsString>,
    /// `-checkemail`.
    email: Option<OsString>,
    /// `-checkip`.
    ip: Option<OsString>,
}

/// What the release line's check of the certificate writes and decides
/// ([`Apps::CERTIFICATE_CHECK`](baldssl_cli::line::Apps::CERTIFICATE_CHECK)).
#[derive(Debug, Default, PartialEq, Eq)]
struct CheckReport {
    /// The lines on the output, after the printing options'.
    output: Vec<u8>,
    /// A line on standard error.
    diagnostic: Option<Vec<u8>>,
    /// Whether `x509` fails, with exit code 1 and without the certificate.
    failed: Failure,
}

/// Whether the check fails `x509`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// It goes on.
    #[default]
    No,
    /// It fails.
    Yes,
}

/// What a check found, as OpenSSL's `X509_check_*` returns it: a match
/// (1), none (0), or an error of the input or the certificate (-1, -2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// 1.
    Match,
    /// 0.
    NoMatch,
    /// -1 or -2.
    Error,
}

/// The [`Found`] of a check; baldssl's own refusal (a certificate it does
/// not read) stays an error of `x509`.
fn found(check: baldssl_x509::Result<NameCheck>) -> Result<Found> {
    match check {
        Ok(NameCheck::Match(_)) => Ok(Found::Match),
        Ok(NameCheck::NoMatch) => Ok(Found::NoMatch),
        Err(baldssl_x509::Error::Core(
            e @ baldssl_core::Error::Unsupported(_),
        )) => Err(e.into()),
        Err(_) => Ok(Found::Error),
    }
}

/// `label`, the identity, and whether the certificate is for it.
fn identity_line(label: &str, value: &OsStr, matches: bool) -> Vec<u8> {
    let mut line = label.as_bytes().to_vec();
    line.extend_from_slice(value.as_encoded_bytes());
    let end = if matches {
        message::DOES_MATCH
    } else {
        message::DOES_NOT_MATCH
    };
    line.extend_from_slice(end.as_bytes());
    line
}

/// `print_cert_checks` (3.0) and `check_cert_attributes` (3.2 to 4.0):
/// a line for each identity given, host, email, then IP. A host is matched
/// on 1 alone; an email or an IP address is said to match on any nonzero
/// result, an error included, which is OpenSSL's bug: `apps/lib/apps.c`
/// tests the result as a truth value, and the check returns -2 for an
/// error, so `-checkip` with a text that is no address prints "does
/// match". Only 3.2 to 4.0 fail, when one is not matched.
fn checked_attributes(
    identity: &Identity,
    cert: &Certificate<'_>,
    check: CertificateCheck,
) -> Result<CheckReport> {
    let mut report = CheckReport::default();
    let mut all = true;
    let none = CheckFlags::NONE;
    if let Some(host) = &identity.host {
        let f = found(cert.check_host::<Line>(host.as_encoded_bytes(), none))?;
        report.output.extend(identity_line(
            message::HOSTNAME,
            host,
            f == Found::Match,
        ));
        all &= f == Found::Match;
    }
    if let Some(email) = &identity.email {
        let f =
            found(cert.check_email::<Line>(email.as_encoded_bytes(), none))?;
        report.output.extend(identity_line(
            message::EMAIL,
            email,
            f != Found::NoMatch,
        ));
        all &= f == Found::Match;
    }
    if let Some(ip) = &identity.ip {
        let f = found(cert.check_ip_text::<Line>(ip.as_encoded_bytes(), none))?;
        report.output.extend(identity_line(
            message::IP,
            ip,
            f != Found::NoMatch,
        ));
        all &= f == Found::Match;
    }
    report.failed = match check {
        CertificateCheck::Attributes if !all => Failure::Yes,
        CertificateCheck::Printed
        | CertificateCheck::Attributes
        | CertificateCheck::MightVerify => Failure::No,
    };
    Ok(report)
}

/// A refusal of `check_cert_might_be_valid` before it verifies: `prefix`
/// and the value on standard error, and `x509` fails.
fn refused(prefix: &str, value: &OsStr) -> CheckReport {
    let mut line = prefix.as_bytes().to_vec();
    line.extend_from_slice(value.as_encoded_bytes());
    CheckReport {
        output: Vec::new(),
        diagnostic: Some(line),
        failed: Failure::Yes,
    }
}

/// The identity `check_cert_might_be_valid` sets for the verification.
struct SetIdentity<'a> {
    /// The host name, when one is given and not empty.
    host: Option<&'a [u8]>,
    /// The email address, and the form OpenSSL 4 keeps it as.
    email: Option<(&'a [u8], EmailForm)>,
    /// The IP address.
    ip: Option<IpAddr>,
}

/// What setting the identity gives: the identity, or `x509`'s refusal.
enum Setting<'a> {
    /// Set.
    Set(SetIdentity<'a>),
    /// Refused, before any verification.
    Refused(CheckReport),
}

/// `X509_VERIFY_PARAM_set1_ip_asc`, `_host` and `_email`, in
/// `check_cert_might_be_valid`'s order, each refusing what OpenSSL 4 does
/// not accept: an IP address that does not read, a host name or an email
/// address that does not validate. An empty host name sets none.
fn set_identity(identity: &Identity) -> Setting<'_> {
    let ip = match &identity.ip {
        Some(text) => {
            let Some(ip) = ip_from_text_opt::<Line>(text.as_encoded_bytes())
            else {
                return Setting::Refused(refused(message::INVALID_IP, text));
            };
            Some(ip)
        }
        None => None,
    };
    let host = match &identity.host {
        Some(name) if !name.is_empty() => {
            let bytes = name.as_encoded_bytes();
            if PeerIdentity::valid_host_opt(bytes).is_none() {
                return Setting::Refused(refused(message::INVALID_HOST, name));
            }
            Some(bytes)
        }
        Some(_) | None => None,
    };
    let email = match &identity.email {
        Some(address) => {
            let bytes = address.as_encoded_bytes();
            let Some(form) = PeerIdentity::email_form_opt(bytes) else {
                return Setting::Refused(refused(
                    message::INVALID_EMAIL,
                    address,
                ));
            };
            Some((bytes, form))
        }
        None => None,
    };
    Setting::Set(SetIdentity { host, email, ip })
}

/// The first error of the verification `check_cert_might_be_valid` makes,
/// in `X509_verify_cert`'s order: the extensions' ([`check_error_opt`]),
/// then the host name, the email address and the IP address (`check_id`).
///
/// The email address is checked as the list `set1_email` put it in says:
/// an `rfc822Name` address against the `rfc822Name`s and the subject, an
/// `SmtpUTF8Mailbox` one against the mailboxes alone (`check_email` of
/// `crypto/x509/x509_vfy.c`).
///
/// # Errors
///
/// Unsupported for a certificate baldssl does not read.
fn first_error_opt(
    cert: &Certificate<'_>,
    set: &SetIdentity<'_>,
) -> Result<Option<VerifyError>> {
    let none = CheckFlags::NONE;
    if let Some(error) = check_error_opt(cert) {
        return Ok(Some(error));
    }
    if let Some(host) = set.host
        && found(cert.check_host::<Line>(host, none))? != Found::Match
    {
        return Ok(Some(VerifyError::HostnameMismatch));
    }
    if let Some((address, form)) = set.email {
        let f = match form {
            EmailForm::Rfc822 => {
                found(cert.check_rfc822::<Line>(address, none))?
            }
            EmailForm::SmtpUtf8 => found(cert.check_smtp_utf8(address, none))?,
        };
        if f != Found::Match {
            return Ok(Some(VerifyError::EmailMismatch));
        }
    }
    if let Some(ip) = set.ip
        && found(cert.check_ip(ip, none))? != Found::Match
    {
        return Ok(Some(VerifyError::IpAddressMismatch));
    }
    Ok(None)
}

/// What `check_cert_might_be_valid` writes after a verification error:
/// its message, then the identity that does not match when it is one.
fn may_not_verify(identity: &Identity, error: VerifyError) -> CheckReport {
    let mut output =
        format!("{}{}\n", message::MAY_NOT_VERIFY, error.message::<Line>())
            .into_bytes();
    let mismatch = match error {
        VerifyError::HostnameMismatch => {
            identity.host.as_ref().map(|v| (message::HOSTNAME, v))
        }
        VerifyError::EmailMismatch => {
            identity.email.as_ref().map(|v| (message::EMAIL, v))
        }
        VerifyError::IpAddressMismatch => {
            identity.ip.as_ref().map(|v| (message::IP, v))
        }
        VerifyError::UnableToGetIssuerCert
        | VerifyError::CertSignatureFailure
        | VerifyError::CertNotYetValid
        | VerifyError::CertHasExpired
        | VerifyError::ErrorInCertNotBeforeField
        | VerifyError::DepthZeroSelfSignedCert
        | VerifyError::SelfSignedCertInChain
        | VerifyError::UnableToGetIssuerCertLocally
        | VerifyError::PathLengthExceeded
        | VerifyError::KeyUsageNoCertSign
        | VerifyError::UnhandledCriticalExtension
        | VerifyError::InvalidCa
        | VerifyError::DuplicateExtension
        | VerifyError::Unspecified
        | VerifyError::PermittedViolation
        | VerifyError::ExcludedViolation
        | VerifyError::SubtreeMinMax
        | VerifyError::UnsupportedConstraintType
        | VerifyError::UnsupportedNameSyntax => None,
    };
    if let Some((label, value)) = mismatch {
        output.extend(identity_line(label, value, false));
    }
    CheckReport {
        output,
        diagnostic: None,
        failed: Failure::Yes,
    }
}

/// `check_cert_might_be_valid` (4.1): the identity is set as the
/// verification's, then the certificate is verified, trusted by itself: on
/// the first error, its message and the identity that does not match;
/// otherwise a line for each identity given.
///
/// # Errors
///
/// Those of [`first_error_opt`].
fn might_verify(
    identity: &Identity,
    cert: &Certificate<'_>,
) -> Result<CheckReport> {
    let set = match set_identity(identity) {
        Setting::Set(set) => set,
        Setting::Refused(report) => return Ok(report),
    };
    if let Some(error) = first_error_opt(cert, &set)? {
        return Ok(may_not_verify(identity, error));
    }
    let mut report = CheckReport::default();
    for (label, value) in [
        (message::HOSTNAME, &identity.host),
        (message::EMAIL, &identity.email),
        (message::IP, &identity.ip),
    ] {
        if let Some(value) = value {
            report.output.extend(identity_line(label, value, true));
        }
    }
    Ok(report)
}

/// The release line's check of the certificate
/// ([`Apps::CERTIFICATE_CHECK`](baldssl_cli::line::Apps::CERTIFICATE_CHECK)).
///
/// # Errors
///
/// A certificate baldssl does not check.
fn check_certificate(
    identity: &Identity,
    cert: &Certificate<'_>,
) -> Result<CheckReport> {
    match Line::CERTIFICATE_CHECK {
        check @ (CertificateCheck::Printed | CertificateCheck::Attributes) => {
            checked_attributes(identity, cert, check)
        }
        CertificateCheck::MightVerify => might_verify(identity, cert),
    }
}

/// The certificate's public key, for the options that print it.
///
/// # Errors
///
/// OpenSSL's message, recorded on standard error, for a key that does not
/// decode, and [`baldssl_core::Error::Unsupported`] for a type baldssl does
/// not read. As in OpenSSL, nothing else is printed then: the lines before
/// are dropped.
fn public_key(
    cert: &Certificate<'_>,
    outputs: &mut Outputs,
) -> Result<PkeyPublic> {
    cert.public_key().map_err(|e| match e {
        baldssl_x509::Error::Core(e @ baldssl_core::Error::Unsupported(_)) => {
            e.into()
        }
        baldssl_x509::Error::Core(
            baldssl_core::Error::Randomness { .. }
            | baldssl_core::Error::Base64(_)
            | baldssl_core::Error::Pem(_)
            | baldssl_core::Error::Der(_)
            | baldssl_core::Error::Invalid(_),
        )
        | baldssl_x509::Error::Config(_)
        | baldssl_x509::Error::Extension(_)
        | baldssl_x509::Error::Parse(_)
        | baldssl_x509::Error::Name(_)
        | baldssl_x509::Error::Validity(_) => {
            outputs.diagnostic(message::PUBLIC_KEY);
            Error::Reported {
                code: X509_FAILED,
                output: Vec::new(),
            }
        }
    })
}

/// The line of `-subject_hash` and the other name hashes.
fn hash_line(hash: NameHash) -> Vec<u8> {
    format!("{hash}\n").into_bytes()
}

/// The lines of `-ocspid` (`X509_ocspid_print` in
/// `crypto/x509/t_x509.c`).
fn ocsp_lines(cert: &Certificate<'_>) -> String {
    let hashes = cert.ocsp_hashes();
    let name = hex::plain(&hashes.name, hex::Case::Upper);
    let key = hex::plain(&hashes.key, hex::Case::Upper);
    format!("{}{name}\n{}{key}\n", message::OCSP_NAME, message::OCSP_KEY)
}

/// The line of `-modulus`: the modulus of an RSA or RSA-PSS key as
/// `BN_print` writes it (upper-case hexadecimal, no leading zero), or that
/// there is none (`apps/x509.c` asks `EVP_PKEY_is_a` for both types).
fn modulus_line(key: &PkeyPublic) -> String {
    let value = match key {
        PkeyPublic::Rsa(k) => k.key().n().to_hex().to_ascii_uppercase(),
        PkeyPublic::RsaPss(k) => k.key().n().to_hex().to_ascii_uppercase(),
        PkeyPublic::Typed(_) => message::NO_MODULUS.into(),
    };
    format!("{}{value}\n", message::MODULUS)
}

/// What the printing options print, in their order.
///
/// # Errors
///
/// Those of printing a name, a text form, a fingerprint or a public key.
fn printed(
    o: &Options,
    cert: &Certificate<'_>,
    outputs: &mut Outputs,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for p in &o.prints {
        match p {
            Print::Issuer => {
                out.extend_from_slice(message::ISSUER.as_bytes());
                out.extend_from_slice(
                    &cert.issuer.to_text(NameLayout::of::<Line>())?,
                );
                out.push(b'\n');
            }
            Print::Subject => {
                out.extend_from_slice(message::SUBJECT.as_bytes());
                out.extend_from_slice(
                    &cert.subject.to_text(NameLayout::of::<Line>())?,
                );
                out.push(b'\n');
            }
            Print::Serial => {
                out.extend_from_slice(serial_line(&cert.serial).as_bytes());
            }
            Print::StartDate => {
                let t = cert.validity.not_before.to_openssl(o.date_format);
                out.extend_from_slice(
                    format!("{}{t}\n", message::NOT_BEFORE).as_bytes(),
                );
            }
            Print::EndDate => {
                let t = cert.validity.not_after.to_openssl(o.date_format);
                out.extend_from_slice(
                    format!("{}{t}\n", message::NOT_AFTER).as_bytes(),
                );
            }
            Print::Fingerprint => match &o.fingerprint {
                Fingerprint {
                    algorithm: DigestChoice::Hash(algorithm),
                    label,
                } => out.extend_from_slice(
                    fingerprint_line(cert.der, *algorithm, label).as_bytes(),
                ),
                // OpenSSL's bug, reproduced (#290): SHAKE has no default
                // length, X509_digest fails, and apps/x509.c reports every
                // failure of it as one of allocation.
                Fingerprint {
                    algorithm: DigestChoice::Xof(_),
                    ..
                } => {
                    outputs.diagnostic(message::OUT_OF_MEMORY);
                    return Err(Error::Reported {
                        code: X509_FAILED,
                        output: out,
                    });
                }
                // Refused where it is named ([`digest_option_opt`]).
                Fingerprint {
                    algorithm: DigestChoice::Legacy(l),
                    ..
                } => {
                    return Err(Error::unsupported(format!(
                        "x509 -fingerprint: digest {}",
                        l.name()
                    )));
                }
            },
            Print::Text => out.extend(cert.to_text(TextLayout::of::<Line>())?),
            // The certificate's own bytes, once they decode: OpenSSL keeps
            // the form of the point.
            Print::PublicKey => {
                public_key(cert, outputs)?;
                out.extend_from_slice(
                    pem::encode(
                        PkeyPublic::LABEL,
                        cert.public_key_info().encoded(),
                    )
                    .as_bytes(),
                );
            }
            Print::Modulus => {
                let key = public_key(cert, outputs)?;
                out.extend_from_slice(modulus_line(&key).as_bytes());
            }
            Print::SubjectHash => {
                out.extend_from_slice(&hash_line(cert.subject.hash()?));
            }
            Print::SubjectHashOld => {
                out.extend_from_slice(&hash_line(cert.subject.hash_old()));
            }
            Print::IssuerHash => {
                out.extend_from_slice(&hash_line(cert.issuer.hash()?));
            }
            Print::IssuerHashOld => {
                out.extend_from_slice(&hash_line(cert.issuer.hash_old()));
            }
            Print::Email => {
                for email in cert.emails() {
                    out.extend_from_slice(email);
                    out.push(b'\n');
                }
            }
            Print::OcspId => {
                out.extend_from_slice(ocsp_lines(cert).as_bytes());
            }
        }
    }
    Ok(out)
}

/// What `-checkend` finds of a certificate.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expiry {
    /// It will have expired.
    WillExpire,
    /// It will not have expired. It may not have started either.
    WillNotExpire,
}

/// What `-checkend` finds of `cert` `at` this many seconds after the Unix
/// epoch, asking as `rule` says ([`Apps::END_CHECK`](baldssl_cli::line::Apps::END_CHECK)), with the line's comparison of times
/// ([`Certificate::has_expired_at`]).
fn expiry(rule: EndCheck, cert: &Certificate<'_>, at: i64) -> Expiry {
    match rule {
        EndCheck::NotBeforeFirst if cert.starts_after_seconds(at) => {
            Expiry::WillNotExpire
        }
        EndCheck::NotAfter | EndCheck::NotBeforeFirst
            if cert.has_expired_at::<Line>(at) =>
        {
            Expiry::WillExpire
        }
        EndCheck::NotAfter | EndCheck::NotBeforeFirst => Expiry::WillNotExpire,
    }
}

/// The moment `-checkend` asks about: `offset` seconds after `now`.
struct EndQuery {
    /// Now, as a `time_t`.
    now: i64,
    /// The offset, in seconds.
    offset: i64,
}

/// `-checkend`: the answer, after what the printing options `printed`, in
/// place of the certificate.
///
/// # Errors
///
/// Exit code 1, with nothing more to print, when the certificate will have
/// expired.
fn check_end(
    o: &Options,
    cert: &Certificate<'_>,
    query: &EndQuery,
    mut printed: Vec<u8>,
    outputs: &mut Outputs,
) -> Result<()> {
    // OpenSSL adds the two as `time_t`, which wraps in its builds: an
    // offset near 2^63 is a time long past.
    let at = query.now.wrapping_add(query.offset);
    let (answer, result) = match expiry(Line::END_CHECK, cert, at) {
        Expiry::WillExpire => (
            message::WILL_EXPIRE,
            Err(Error::Reported {
                code: X509_FAILED,
                output: Vec::new(),
            }),
        ),
        Expiry::WillNotExpire => (message::WILL_NOT_EXPIRE, Ok(())),
    };
    printed.extend_from_slice(answer.as_bytes());
    outputs.output(o.output_path.as_deref(), Access::Default, printed);
    result
}

/// Reads (or issues) the certificate, and records everything `x509`
/// writes.
///
/// # Errors
///
/// Usage, decoding, or unsupported-feature errors.
pub(crate) fn run<W>(
    raw: &[OsString],
    world: &mut W,
    outputs: &mut Outputs,
) -> Result<()>
where
    W: Clock + DrawRandomness + ReadInput,
{
    let Some(o) = parse_options(raw, outputs)? else {
        outputs.stdout(args::usage(COMMAND, SPECS));
        return Ok(());
    };
    let der = match o.source {
        Source::Request => {
            let now = world.unix_now()?;
            issue(&o, world, now, outputs)?
        }
        Source::Certificate => {
            certificate_der(&world.read_input(o.input.as_deref())?, o.inform)?
        }
    };
    let cert = Certificate::from_der(&der)?;

    let mut out = printed(&o, &cert, outputs)?;
    if let Some(offset) = o.check_end {
        let query = EndQuery {
            now: world.posix_now()?,
            offset,
        };
        return check_end(&o, &cert, &query, out, outputs);
    }
    let report = check_certificate(&o.identity, &cert)?;
    out.extend_from_slice(&report.output);
    if report.failed == Failure::Yes {
        outputs.output(o.output_path.as_deref(), Access::Default, out);
        if let Some(line) = report.diagnostic {
            outputs.diagnostic(line);
        }
        return Err(Error::Reported {
            code: X509_FAILED,
            output: Vec::new(),
        });
    }
    match o.output {
        OutputForm::Nothing => {}
        OutputForm::Pem => out.extend_from_slice(
            pem::encode(Certificate::LABEL, cert.der).as_bytes(),
        ),
        OutputForm::Der => out.extend_from_slice(cert.der),
    }
    outputs.output(o.output_path.as_deref(), Access::Default, out);
    Ok(())
}

/// `baldssl x509`, as a [`Command`](baldssl_cli::command::Command).
pub struct X509;

impl baldssl_cli::command::Command for X509 {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "Display X.509 certificates";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: baldssl_cli::command::World,
    {
        run(args, world, out)
    }
}

#[cfg(test)]
mod tests {
    use baldssl_core::der::{
        Integer,
        syntax::{ObjectId, RawTlv},
        tag,
    };
    use baldssl_pkey::{Algorithm as KeyAlgorithm, AnyPrivateKey, Pkey};
    use baldssl_x509::{
        Compat, Extension, ExtensionValue, ObjectNames, SignatureAlgorithm,
        UTF8_ONLY, Validity,
    };

    use super::*;
    use baldssl_cli::{
        subj::{self, InputEncoding, RdnMode},
        world::Fixture,
    };

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// The options of `raw`, with what they write to standard error
    /// dropped.
    fn parse_options_quiet(raw: &[OsString]) -> Result<Option<Options>> {
        parse_options(raw, &mut Outputs::default())
    }

    fn options(v: &[&str]) -> Options {
        parse_options_quiet(&os(v)).unwrap().unwrap()
    }

    /// A self-signed certificate with two extensions of one type, 1.2.3.4:
    /// written as 1.2.3.4 and 1.2.3.5, then renamed in the DER.
    fn duplicated() -> Vec<u8> {
        let key = Pkey::from(
            AnyPrivateKey::from_secret(KeyAlgorithm::Ed25519, &[1; 32])
                .unwrap(),
        );
        let name = subj::parse(
            b"/CN=Dup",
            InputEncoding::Latin1,
            RdnMode::MultiValued,
            UTF8_ONLY,
            ObjectNames::of::<Line>(),
        )
        .unwrap()
        .name;
        let other = |dotted: &str| {
            Extension::new(ExtensionValue::Other {
                oid: ObjectId::from_dotted_opt(dotted).unwrap(),
                der: RawTlv::from_tag_and_contents(tag::NULL, b""),
            })
        };
        let mut template = CertificateTemplate::self_signed(
            &name,
            &(&key).into(),
            SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
            Validity::from_unix_seconds(0, 1),
            Line::SELF_SIGNED_AUTHORITY_KEY_ID,
        );
        template.extensions = template.extensions.override_with(
            &[other("1.2.3.4"), other("1.2.3.5")].into_iter().collect(),
        );
        let mut der = template.sign(&key, SignatureAlgorithm::Ed25519).unwrap();
        let (first, second) = (
            [0x06, 0x03, 0x2a, 0x03, 0x04],
            [0x06, 0x03, 0x2a, 0x03, 0x05],
        );
        let at = der.windows(second.len()).position(|w| w == second).unwrap();
        der.get_mut(at..at + second.len())
            .unwrap()
            .copy_from_slice(&first);
        der
    }

    /// A self-signed certificate of a 777-bit RSA key, made by OpenSSL 3.5.10
    /// (`genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:777`, `req -x509`).
    const RSA_CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBuDCCAUCgAwIBAgIUUsu39/iatXgdpw2/K3FSwf57X8cwDQYJKoZIhvcNAQEL\n\
BQAwDzENMAsGA1UEAwwEcjc3NzAeFw0yNjEyMjExNzAxMzRaFw0zNjEyMTgxNzAx\n\
MzRaMA8xDTALBgNVBAMMBHI3NzcwfTANBgkqhkiG9w0BAQEFAANsADBpAmIBjmLC\n\
2MmHxvE8gH/dwuGOttV8FDofR8UZIc2X0bJgfi6ZFxuWYNK4GrUgw/3NcnCilwLm\n\
2r1t6052b43FHvCIdErNQymgWyrDjb48UlU58E4ezOW106OIr+3kPchXRiYjwQID\n\
AQABo1MwUTAdBgNVHQ4EFgQUiQAVav/bC6vojOPXVaXzATmCs7wwHwYDVR0jBBgw\n\
FoAUiQAVav/bC6vojOPXVaXzATmCs7wwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG\n\
9w0BAQsFAANjAADiZLVNX1xavxtVbCwEfYhzmpeQGEX94Yl2yHdAOYrsL//UcdQR\n\
jMTBDZUt8CjYQMXjrbV42rIfDzw106NUCt2rG8ZLNuMGJ2usxMy6NgnfSifihUCE\n\
kcimuAkRc2Vu0ev6\n\
-----END CERTIFICATE-----\n\
";

    /// What OpenSSL 3.5.10 and 4.1.1 print for `-modulus -pubkey` on
    /// [`RSA_CERTIFICATE`].
    const RSA_PUBLIC_KEY: &str = "\
Modulus=18E62C2D8C987C6F13C807FDDC2E18EB6D57C143A1F47C51921CD97D1B2607E2E99171B9660D2B81AB520C3FDCD7270A29702E6DABD6DEB4E766F8DC51EF088744ACD4329A05B2AC38DBE3C525539F04E1ECCE5B5D3A388AFEDE43DC857462623C1\n\
-----BEGIN PUBLIC KEY-----\n\
MH0wDQYJKoZIhvcNAQEBBQADbAAwaQJiAY5iwtjJh8bxPIB/3cLhjrbVfBQ6H0fF\n\
GSHNl9GyYH4umRcblmDSuBq1IMP9zXJwopcC5tq9betOdm+NxR7wiHRKzUMpoFsq\n\
w42+PFJVOfBOHszltdOjiK/t5D3IV0YmI8ECAwEAAQ==\n\
-----END PUBLIC KEY-----\n\
";

    /// A self-signed certificate of a P-256 key with a compressed point, made
    /// by OpenSSL 3.5.10 (`ec -conv_form compressed`, `req -x509`).
    const COMPRESSED_CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBSzCB86ADAgECAhQ6hyawxMKO2JCwO4JW3+Vn8e6ErjAKBggqhkjOPQQDAjAM\n\
MQowCAYDVQQDDAFjMB4XDTI2MTIyMTE3MDEzNFoXDTM2MTIxODE3MDEzNFowDDEK\n\
MAgGA1UEAwwBYzA5MBMGByqGSM49AgEGCCqGSM49AwEHAyIAAxX4S0KOgO7a4B71\n\
WO1FMGjE5uQWoYC+zmvDaAEIbW9Zo1MwUTAdBgNVHQ4EFgQUv+mECEZ/3/8NgqGu\n\
e8XcG8GvS2owHwYDVR0jBBgwFoAUv+mECEZ/3/8NgqGue8XcG8GvS2owDwYDVR0T\n\
AQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBGcDaDbok4l8zQtWOcrVK5YCzc\n\
rnzogA/QQr0AEFIxdgIgVzeCDVAhV85uESMyhvN9kSTr4KxpyrP3i5PaKflJ2Uc=\n\
-----END CERTIFICATE-----\n\
";

    /// What OpenSSL 3.5.10 and 4.1.1 print for `-pubkey -modulus` on
    /// [`COMPRESSED_CERTIFICATE`].
    const COMPRESSED_PUBLIC_KEY: &str = "\
-----BEGIN PUBLIC KEY-----\n\
MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADFfhLQo6A7trgHvVY7UUwaMTm5Bah\n\
gL7Oa8NoAQhtb1k=\n\
-----END PUBLIC KEY-----\n\
Modulus=No modulus for this public key type\n\
";

    /// The octets of a P-256 coordinate, big-endian: the last ones of a
    /// compressed point (SEC 1 section 2.3.3,
    /// <https://www.secg.org/sec1-v2.pdf>).
    const P256_COORDINATE_LEN: usize = 32;

    /// A certificate with e-mail addresses in its subject and in its
    /// `subjectAltName`, two of them twice, made by OpenSSL 3.5.10.
    const EMAIL_CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBvzCCAXGgAwIBAgIUK9Rxzp/s+Us785+WoP15NV/+AyUwBQYDK2VwMEgxEjAQ\n\
BgkqhkiG9w0BCQEWA3FAeDEKMAgGA1UEAwwBeTESMBAGCSqGSIb3DQEJARYDYkB4\n\
MRIwEAYJKoZIhvcNAQkBFgNxQHgwHhcNMjYxMjIxMTc0MzQ5WhcNMzYxMjE4MTc0\n\
MzQ5WjBIMRIwEAYJKoZIhvcNAQkBFgNxQHgxCjAIBgNVBAMMAXkxEjAQBgkqhkiG\n\
9w0BCQEWA2JAeDESMBAGCSqGSIb3DQEJARYDcUB4MCowBQYDK2VwAyEAbMNJlVCx\n\
QY7skJ5BItZvV1kT/RwbbKfrHZ01t4gj/aGjbTBrMB0GA1UdDgQWBBSaC0OGnklY\n\
HjkpWjQpoMHMJEvyszAfBgNVHSMEGDAWgBSaC0OGnklYHjkpWjQpoMHMJEvyszAP\n\
BgNVHRMBAf8EBTADAQH/MBgGA1UdEQQRMA+BA2JAeIEDYUB4gQNRQHgwBQYDK2Vw\n\
A0EAtf6zPS2yZg1igsiSkIoZNzLLjzlKbyK0odOdK8d09C6Fj7ReE7ZDzkdTkuml\n\
Jzbak2SuiBptFN7DzJMbv3/8BA==\n\
-----END CERTIFICATE-----\n\
";

    /// What OpenSSL 3.5.9 to 4.1.1 print for `-email -ocspid` on
    /// [`EMAIL_CERTIFICATE`].
    const EMAIL_ANSWERS: &str = "\
q@x\n\
b@x\n\
a@x\n\
Q@x\n\
\x20       Subject OCSP hash: C0BDB847CE60BF78A5A3BB69B718C8C2C3808ACF\n\
\x20       Public key OCSP hash: 9A0B43869E49581E39295A3429A0C1CC244BF2B3\n\
";

    /// What `args` print for the certificate `der`, and what is recorded.
    fn print(der: &[u8], args: &[&str]) -> (Result<Vec<u8>>, Outputs) {
        let cert = Certificate::from_der(der).unwrap();
        let mut outputs = Outputs::default();
        let result = printed(&options(args), &cert, &mut outputs);
        (result, outputs)
    }

    /// `-pubkey` and `-modulus` print in the order given, as OpenSSL does,
    /// and a compressed point stays compressed.
    #[test]
    fn public_keys() {
        for (certificate, args, expected) in [
            (RSA_CERTIFICATE, ["-modulus", "-pubkey"], RSA_PUBLIC_KEY),
            (
                COMPRESSED_CERTIFICATE,
                ["-pubkey", "-modulus"],
                COMPRESSED_PUBLIC_KEY,
            ),
        ] {
            let der = certificate_der(certificate.as_bytes(), None).unwrap();
            let (result, _) = print(&der, &args);
            assert_eq!(String::from_utf8(result.unwrap()).unwrap(), expected);
        }
    }

    /// `-email` and `-ocspid`, and what of the addresses is left out: with
    /// the subject's as UTF8Strings, one with a NUL, or a `subjectAltName`
    /// of an unknown kind of name (as 3.5.9 to 4.1.1 answer for each).
    #[test]
    fn emails_and_ocsp_hashes() {
        let der = certificate_der(EMAIL_CERTIFICATE.as_bytes(), None).unwrap();
        let (result, _) = print(&der, &["-email", "-ocspid"]);
        assert_eq!(String::from_utf8(result.unwrap()).unwrap(), EMAIL_ANSWERS);
        let changed = |from: &[u8], to: &[u8]| {
            let mut der = der.clone();
            while let Some(at) = der.windows(from.len()).position(|w| w == from)
            {
                der.splice(at..at + from.len(), to.iter().copied());
            }
            let (result, _) = print(&der, &["-email"]);
            String::from_utf8(result.unwrap()).unwrap()
        };
        let utf8 = changed(b"\x16\x03q@x", b"\x0c\x03q@x");
        assert_eq!(utf8, "b@x\na@x\nQ@x\n");
        let nul = changed(b"\x81\x03a@x", b"\x81\x03\0@x");
        assert_eq!(nul, "q@x\nb@x\nQ@x\n");
        let unknown = changed(b"\x81\x03Q@x", b"\x89\x03Q@x");
        assert_eq!(unknown, "q@x\nb@x\n");
    }

    /// A point off its curve: OpenSSL's message and exit code, and none of
    /// the lines before.
    #[test]
    fn public_key_that_does_not_decode() {
        let whole =
            certificate_der(COMPRESSED_CERTIFICATE.as_bytes(), None).unwrap();
        let cert = Certificate::from_der(&whole).unwrap();
        let key = cert.public_key_info().encoded();
        let end = whole.windows(key.len()).position(|w| w == key).unwrap()
            + key.len();
        // An x-coordinate of 2^256 - 1, above p, is no point of P-256.
        let mut der = whole.clone();
        der.get_mut(end - P256_COORDINATE_LEN..end)
            .unwrap()
            .fill(0xff);
        for option in ["-pubkey", "-modulus"] {
            let (result, out) = print(&der, &["-subject", option]);
            assert_eq!(
                result,
                Err(Error::Reported {
                    code: X509_FAILED,
                    output: Vec::new(),
                })
            );
            assert_eq!(
                out.stderr_bytes(),
                format!("{}\n", message::PUBLIC_KEY).as_bytes()
            );
        }
    }

    /// A self-signed certificate valid from `from` to `to`, seconds after
    /// the Unix epoch.
    fn valid_over(from: u64, to: u64) -> Vec<u8> {
        let key = Pkey::from(
            AnyPrivateKey::from_secret(KeyAlgorithm::Ed25519, &[1; 32])
                .unwrap(),
        );
        let name = subj::parse(
            b"/CN=Times",
            InputEncoding::Latin1,
            RdnMode::MultiValued,
            UTF8_ONLY,
            ObjectNames::of::<Line>(),
        )
        .unwrap()
        .name;
        CertificateTemplate::self_signed(
            &name,
            &(&key).into(),
            SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
            Validity::from_unix_seconds(from, to),
            Line::SELF_SIGNED_AUTHORITY_KEY_ID,
        )
        .sign(&key, SignatureAlgorithm::Ed25519)
        .unwrap()
    }

    /// The two rules of `-checkend` on a certificate that ends before it
    /// starts, between the two: OpenSSL 3 finds it will expire, as its
    /// notAfter has passed; OpenSSL 4 finds it will not, as it is not valid
    /// yet (`apps/x509.c`). Before it starts and after it ends, they agree.
    #[test]
    fn end_check_rules() {
        let der = valid_over(10, 5);
        let cert = Certificate::from_der(&der).unwrap();
        for (at, not_after, not_before_first) in [
            (7, Expiry::WillExpire, Expiry::WillNotExpire),
            (4, Expiry::WillNotExpire, Expiry::WillNotExpire),
            (11, Expiry::WillExpire, Expiry::WillExpire),
        ] {
            assert_eq!(expiry(EndCheck::NotAfter, &cert, at), not_after);
            assert_eq!(
                expiry(EndCheck::NotBeforeFirst, &cert, at),
                not_before_first
            );
        }
    }

    /// A time well after the certificates of the tests start and end: 1
    /// January 2027.
    const NOW: i64 = 1_798_761_600;

    /// `-checkend` on a certificate of the first second of 1970: the answer
    /// follows what is printed, and the exit code is 1 when it is expired. An
    /// offset of `i64::MIN` is before it.
    #[test]
    fn check_end_answers() {
        let der = duplicated();
        let cert = Certificate::from_der(&der).unwrap();
        let expired = Err(Error::Reported {
            code: X509_FAILED,
            output: Vec::new(),
        });
        for (value, answer, result) in [
            ("0", message::WILL_EXPIRE, expired),
            ("-9223372036854775808", message::WILL_NOT_EXPIRE, Ok(())),
        ] {
            let o = options(&["-checkend", value]);
            let mut out = Outputs::default();
            let query = EndQuery {
                now: NOW,
                offset: o.check_end.unwrap(),
            };
            let found =
                check_end(&o, &cert, &query, b"printed\n".to_vec(), &mut out);
            assert_eq!(found, result, "{value}");
            assert_eq!(
                out.stdout_bytes(),
                format!("printed\n{answer}").as_bytes(),
                "{value}"
            );
        }
        assert_eq!(options(&["-checkend", "0x10"]).check_end, Some(16));
        assert!(matches!(
            parse_options_quiet(&os(&["-checkend", "1x"])),
            Err(Error::Usage(_))
        ));
    }

    /// OpenSSL 4.1's x509 refuses a certificate with two extensions of one
    /// type (`check_cert_might_be_valid`, error 104), as 4.1.0 does; the
    /// lines before write it (3.5.9).
    #[test]
    fn might_verify() {
        let der = duplicated();
        let cert = Certificate::from_der(&der).unwrap();
        let expected = match baldssl_cli::line::compat() {
            Compat::V41 => Some(VerifyError::DuplicateExtension),
            Compat::V30 | Compat::V3 | Compat::V36 | Compat::V4 => None,
        };
        assert_eq!(check_error_opt(&cert), expected);
    }

    /// The identity check of each kind of line, on a certificate without
    /// alternative names: an unmatched host, and an IP address that is no
    /// address, which 3.0 to 4.0 say matches (OpenSSL's bug) and 4.1
    /// refuses before verifying.
    #[test]
    fn identity_check() {
        let key = Pkey::from(
            AnyPrivateKey::from_secret(KeyAlgorithm::Ed25519, &[1; 32])
                .unwrap(),
        );
        let name = subj::parse(
            b"/CN=host.test",
            InputEncoding::Latin1,
            RdnMode::MultiValued,
            UTF8_ONLY,
            ObjectNames::of::<Line>(),
        )
        .unwrap()
        .name;
        let der = CertificateTemplate::self_signed(
            &name,
            &(&key).into(),
            SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
            Validity::from_unix_seconds(0, 1),
            Line::SELF_SIGNED_AUTHORITY_KEY_ID,
        )
        .sign(&key, SignatureAlgorithm::Ed25519)
        .unwrap();
        let cert = Certificate::from_der(&der).unwrap();
        let identity = Identity {
            host: Some("other.test".into()),
            email: None,
            ip: Some("not-an-ip".into()),
        };
        let lines = b"Hostname other.test does NOT match certificate\n\
            IP not-an-ip does match certificate\n"
            .to_vec();
        let expected = match Line::CERTIFICATE_CHECK {
            CertificateCheck::Printed => CheckReport {
                output: lines,
                diagnostic: None,
                failed: Failure::No,
            },
            CertificateCheck::Attributes => CheckReport {
                output: lines,
                diagnostic: None,
                failed: Failure::Yes,
            },
            CertificateCheck::MightVerify => CheckReport {
                output: Vec::new(),
                diagnostic: Some(b"Invalid IP address: not-an-ip".to_vec()),
                failed: Failure::Yes,
            },
        };
        assert_eq!(check_certificate(&identity, &cert).unwrap(), expected);
    }

    /// `-dateopt` sets how `-startdate` and `-enddate` print, wherever it
    /// is, the last one winning; `-text` keeps RFC 822; any other value
    /// fails with OpenSSL's message, which names it.
    #[test]
    fn date_formats() {
        assert_eq!(options(&[]).date_format, DateFormat::Rfc822);
        for (args, expected) in [
            (&["-dateopt", "ISO_8601", "-dates"][..], DateFormat::Iso8601),
            (&["-startdate", "-dateopt", "iso_8601"], DateFormat::Iso8601),
            (
                &["-dateopt", "iso_8601", "-dateopt", "Rfc_822"],
                DateFormat::Rfc822,
            ),
        ] {
            assert_eq!(options(args).date_format, expected, "{args:?}");
        }

        let der =
            certificate_der(COMPRESSED_CERTIFICATE.as_bytes(), None).unwrap();
        let cert = Certificate::from_der(&der).unwrap();
        let validity = &cert.validity;
        let (dates, _) = print(&der, &["-enddate", "-dateopt", "iso_8601"]);
        assert_eq!(
            dates.unwrap(),
            format!(
                "{}{}\n",
                message::NOT_AFTER,
                validity.not_after.to_openssl(DateFormat::Iso8601)
            )
            .as_bytes()
        );
        let (text, _) = print(&der, &["-dateopt", "iso_8601", "-text"]);
        let text = String::from_utf8(text.unwrap()).unwrap();
        let rfc822 = validity.not_before.to_openssl(DateFormat::Rfc822);
        assert!(text.contains(&format!("Not Before: {rfc822}\n")));

        let mut out = Outputs::default();
        let refused = parse_options(&os(&["-dateopt", "bogus"]), &mut out);
        assert!(matches!(
            refused,
            Err(Error::Reported {
                code: X509_FAILED,
                ref output,
            }) if output.is_empty()
        ));
        assert_eq!(out.stderr_bytes(), b"Invalid date format: bogus\n");
        // Only the two names, whole: no other spelling.
        for bad in ["", "rfc822", "iso8601", "iso_8601 ", "utc"] {
            let refused = date_format(OsStr::new(bad), &mut Outputs::default());
            assert!(matches!(refused, Err(Error::Reported { .. })), "{bad:?}");
        }
    }

    #[test]
    fn order_follows_last_occurrence() {
        assert_eq!(
            options(&["-enddate", "-subject"]).prints,
            [Print::EndDate, Print::Subject]
        );
        assert_eq!(
            options(&["-subject", "-enddate", "-subject"]).prints,
            [Print::EndDate, Print::Subject]
        );
        assert_eq!(
            options(&["-dates", "-serial"]).prints,
            [Print::StartDate, Print::EndDate, Print::Serial]
        );
        // Two spellings of one option.
        assert_eq!(
            options(&["-hash", "-issuer_hash", "-subject_hash"]).prints,
            [Print::IssuerHash, Print::SubjectHash]
        );
    }

    #[test]
    fn help_lists_every_option() {
        let mut out = Outputs::default();
        run(&os(&["-help"]), &mut Fixture::default(), &mut out).unwrap();
        let text = String::from_utf8(out.stdout_bytes()).unwrap();
        assert!(text.starts_with("Usage: baldssl x509 [options]\n"));
        for spec in SPECS {
            assert!(
                text.contains(&format!(" -{}", spec.name)),
                "{}",
                spec.name
            );
        }
        assert!(text.contains(" -in val"));
    }

    #[test]
    fn digests() {
        let fp = |v: &[&str]| {
            let Fingerprint { algorithm, label } = options(v).fingerprint;
            (algorithm, label)
        };
        assert_eq!(
            fp(&["-fingerprint"]),
            (DigestChoice::Hash(Algorithm::Sha256), "sha256".into())
        );
        assert_eq!(
            fp(&["-SHA384", "-fingerprint"]),
            (DigestChoice::Hash(Algorithm::Sha384), "SHA384".into())
        );
        assert_eq!(
            fp(&["-fingerprint", "sha1"]),
            (DigestChoice::Hash(Algorithm::Sha1), "sha1".into())
        );
        assert!(matches!(
            parse_options_quiet(&os(&["-md5-sha1"])),
            Err(Error::Library(baldssl_core::Error::Unsupported(_)))
        ));
        assert!(matches!(
            parse_options_quiet(&os(&["-inform", "XML"])),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            parse_options_quiet(&os(&["-fingerprint", "x"])),
            Err(Error::Usage(_))
        ));
    }

    /// `-noout` wins over `-outform`, in either order.
    #[test]
    fn noout_wins() {
        for order in [["-noout", "-outform"], ["-outform", "-noout"]] {
            let mut args = order.to_vec();
            args.insert(
                args.iter().position(|a| *a == "-outform").unwrap() + 1,
                "DER",
            );
            assert_eq!(options(&args).output, OutputForm::Nothing, "{args:?}");
        }
        assert_eq!(options(&["-outform", "DER"]).output, OutputForm::Der);
    }

    /// `-req` takes `-CA`, `-CA` takes `-req`, and the serial comes from
    /// `-set_serial`, the serial file, or random bits, in that order.
    #[test]
    fn signing_options() {
        let o = options(&["-req", "-CA", "ca.crt", "-days", "90", "-sha384"]);
        assert_eq!(o.source, Source::Request);
        assert_eq!(o.signing.lifetime.days, 90);
        assert_eq!(
            o.signing.digest,
            Some(DigestChoice::Hash(Algorithm::Sha384))
        );
        assert_eq!(serial_source(&o.signing), SerialSource::Random);
        let o = options(&["-req", "-CA", "ca.crt", "-CAcreateserial"]);
        assert_eq!(
            serial_source(&o.signing),
            SerialSource::File {
                path: "ca.srl".into(),
                missing: MissingSerialFile::Created,
            }
        );
        let o = options(&["-req", "-CA", "ca.crt", "-CAserial", "s.srl"]);
        assert_eq!(
            serial_source(&o.signing),
            SerialSource::File {
                path: "s.srl".into(),
                missing: MissingSerialFile::Refused,
            }
        );
        let o = options(&[
            "-req",
            "-CA",
            "ca.crt",
            "-CAserial",
            "s.srl",
            "-set_serial",
            "5",
        ]);
        assert!(matches!(
            serial_source(&o.signing),
            SerialSource::Given(s) if s.as_integer().magnitude() == [5]
        ));
        for refused in [&["-req"][..], &["-CA", "ca.crt"], &["-key", "k.pem"]] {
            assert!(
                matches!(
                    parse_options_quiet(&os(refused)),
                    Err(Error::Library(baldssl_core::Error::Unsupported(_)))
                ),
                "{refused:?}"
            );
        }
    }

    /// `-extensions` without `-extfile`: a warning in 3.x, an error naming
    /// the section in 4.
    #[test]
    fn extensions_without_a_file() {
        let o = options(&["-req", "-CA", "ca.crt", "-extensions", "v3"]);
        for (compat, stderr, fails) in [
            (
                Compat::V30,
                format!("{}\n", message::EXTENSIONS_IGNORED),
                false,
            ),
            (
                Compat::V3,
                format!("{}\n", message::EXTENSIONS_IGNORED),
                false,
            ),
            (
                Compat::V36,
                format!("{}\n", message::EXTENSIONS_IGNORED),
                false,
            ),
            (
                Compat::V4,
                format!("{} v3\n", message::EXTENSION_SECTION),
                true,
            ),
            (
                Compat::V41,
                format!("{} v3\n", message::EXTENSION_SECTION),
                true,
            ),
        ] {
            if compat != baldssl_cli::line::compat() {
                continue;
            }
            let mut out = Outputs::default();
            let result =
                extension_file(&o.signing, &mut Fixture::default(), &mut out);
            assert_eq!(result.is_err(), fails, "{compat:?}");
            assert_eq!(out.stderr_bytes(), stderr.as_bytes(), "{compat:?}");
        }
    }

    /// A self-signed P-256 CA certificate of baldssl's test fixtures
    /// (`certs/p256-full.crt`).
    const P256_FULL: &str = "-----BEGIN CERTIFICATE-----
MIICZTCCAgqgAwIBAgIUWsvR+Dxjl+bz4NmN7iPBxUpKQWUwCgYIKoZIzj0EAwIw
NTELMAkGA1UEBhMCQkUxDzANBgNVBAoMBkJhRGFhUzEVMBMGA1UEAwwMZnVsbC5l
eGFtcGxlMB4XDTI2MTEyMTEyMjkyNloXDTM2MTExODEyMjkyNlowNTELMAkGA1UE
BhMCQkUxDzANBgNVBAoMBkJhRGFhUzEVMBMGA1UEAwwMZnVsbC5leGFtcGxlMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEjrtDaDoBYMOScr7NjBocgsClFst9o9fQ
C/DVyfflWsuW7bVccneYFtedjGPvhzPC0Ecvj17k0LbBK26A7M3GRKOB9zCB9DBh
BgNVHREEWjBYgglhLmV4YW1wbGWCCWIuZXhhbXBsZYcECgAAAYcQIAENuAAAAAAA
AAAAAAAAAYENeEBleGFtcGxlLmNvbYYUaHR0cHM6Ly9leGFtcGxlLmNvbS+IAyoD
BDAPBgNVHQ8BAf8EBQMDB/+AMEsGA1UdJQREMEIGCCsGAQUFBwMBBggrBgEFBQcD
AgYIKwYBBQUHAwMGCCsGAQUFBwMEBggrBgEFBQcDCAYIKwYBBQUHAwkGBCoDBAUw
EgYDVR0TAQH/BAgwBgEB/wIBAjAdBgNVHQ4EFgQU1PxlosQDYy23wcSYYmsoOaAT
lUIwCgYIKoZIzj0EAwIDSQAwRgIhAOYsJfpN6fKEPCGo9ljXmEsu3O6jcX7PYdl9
1Km4buCPAiEA0RajfI9dMDc8rShYIo8xVtzhypX2Ij1gQ1YXlJqhDkA=
-----END CERTIFICATE-----
";

    /// What `openssl x509 -noout -serial` (OpenSSL 3.5.10) writes for
    /// [`P256_FULL`].
    const P256_FULL_SERIAL: &[u8] =
        b"serial=5ACBD1F83C6397E6F3E0D98DEE23C1C54A4A4165\n";

    /// `x509` reads its certificate through its world: from standard
    /// input without `-in`, from the file `-in` names, and a missing file
    /// is reported as missing.
    #[test]
    fn reads_through_its_world() {
        let serial_of = |args: &[&str]| {
            let mut world = Fixture::default()
                .with_file("cert.pem", P256_FULL.as_bytes())
                .with_stdin(P256_FULL.as_bytes());
            let mut out = Outputs::default();
            run(&os(args), &mut world, &mut out).map(|()| out.stdout_bytes())
        };
        assert_eq!(
            serial_of(&["-noout", "-serial"]).unwrap(),
            P256_FULL_SERIAL
        );
        assert_eq!(
            serial_of(&["-noout", "-serial", "-in", "cert.pem"]).unwrap(),
            P256_FULL_SERIAL
        );
        assert!(matches!(
            serial_of(&["-noout", "-serial", "-in", "missing.pem"]),
            Err(Error::NotFound { .. })
        ));
    }
}
