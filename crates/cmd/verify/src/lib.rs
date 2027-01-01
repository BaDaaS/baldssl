//! `baldssl verify`: verify certificate chains, like `openssl verify`.
//!
//! Supported: the certificates to verify as arguments (PEM or DER; standard
//! input without one), `-CAfile` (trust anchors, a PEM file of any number
//! of certificates; the last one given, as `verify_main` keeps it),
//! `-untrusted` (intermediates, likewise, every one given) and
//! `-attime` (the time to check validity at, in seconds since the epoch,
//! read as OpenSSL's `opt_intmax` reads numbers; the last one given, and
//! the current time without one), and `-verify_hostname`, `-verify_email`
//! and `-verify_ip`, whom the certificate must be for (errors 62 to 64),
//! each the last one given, set as the release line's `opt_verify` sets
//! them: a value it refuses (an IP address that does not read, and from
//! OpenSSL 4 a host name or an email address that does not validate) ends
//! the command with exit code 1 and no output.
//! Each certificate that verifies prints `<file>: OK`; one that does not
//! prints, on standard error as OpenSSL does, the subject of the
//! certificate at fault, `error <n> at <depth> depth lookup: <message>`,
//! and `error <file>: verification failed`, and the command exits 2. The
//! checks are those of [`baldssl_x509::TrustStore::verify`], with OpenSSL's error
//! numbers and messages by the release line baldssl is built for.
//!
//! Files load as OpenSSL loads them, and those that do not are reported
//! with its loader's lines (see the `load` module). An `-untrusted` file
//! loads when its option is read and the last `-CAfile` once all options
//! are,
//! and either failing ends the command with exit code 1 (`Error loading
//! file <file>` for a `-CAfile`, from `setup_verify` in `apps/lib/apps.c`).
//! A certificate to verify that does not load is reported, and the others
//! are still verified, as `check` in `apps/verify.c` does; the command then
//! exits 2.
//!
//! `-CApath` names a directory of trust anchors filed by subject name hash
//! (`<hash>.0`, `<hash>.1`, ..., as `openssl rehash` makes them); the last
//! one given is read, and a value that is not a directory is a usage
//! error, as `opt_next` refuses it. The directory is consulted as
//! OpenSSL's store consults it: for the issuer of each certificate the
//! chain reaches, when no anchor has that subject. What it gives stays a
//! trust anchor for the certificates verified after, as OpenSSL keeps one
//! store for them all (see `baldssl_cli::hash_dir` and
//! [`baldssl_x509::AnchorLookup`]).
//!
//! Unlike OpenSSL, baldssl has no default trust store: without `-CAfile`
//! or `-CApath` nothing is trusted. Not supported, and reported as such:
//! `-CAstore`, CRLs, policies and purposes, and the chains
//! [`baldssl_x509::TrustStore::verify`] refuses.
//!
//! Terms: PEM (Privacy-Enhanced Mail, [RFC 7468]) and DER (Distinguished
//! Encoding Rules, [X.690]) encodings; CRLs (certificate revocation lists,
//! [RFC 5280 section 5]).
//!
//! The crate is a library, whose [`Verify`] the `baldssl` binary runs, and
//! a binary, `baldssl-verify`, that runs it alone.
//!
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [X.690]: https://www.itu.int/rec/T-REC-X.690
//! [RFC 5280 section 5]: https://www.rfc-editor.org/rfc/rfc5280#section-5

use std::ffi::{OsStr, OsString};

use baldssl_cli::error::{Error, Result};
use baldssl_core::{der::syntax::RawTlv, text::Text as _};
use baldssl_x509::{
    AnchorLookup as _, Callback, Certificate, CertificateBuf, NameLayout,
    PeerIdentity, Profile, Reported, TrustStore, Verification, VerifyError,
    certificate_der, certificates_der,
};

use baldssl_cli::{
    args::{self, Given, Kind, Spec},
    hash_dir::HashDirectories,
    line::{Apps as _, CertificateLoadSummary, Line},
    load::{Credential, LoadFailure, load_line},
    outputs::Outputs,
    world::{Clock, ReadInput},
};

/// The verify callback of `openssl verify` (`cb` in `apps/verify.c`): it
/// prints each error and accepts errors 10, 18, 25, 34 and 79 (the expired
/// certificate, the self-signed one at depth 0, the path too long, the
/// unhandled critical extension, the issuer that is not a CA), so that
/// verification goes on and later errors are reported too. It ends at the
/// others.
struct OpensslVerify;

impl Callback for OpensslVerify {
    fn accepts(&self, reported: Reported) -> bool {
        match reported.error {
            VerifyError::CertHasExpired
            | VerifyError::DepthZeroSelfSignedCert
            | VerifyError::InvalidCa
            | VerifyError::PathLengthExceeded
            | VerifyError::UnhandledCriticalExtension => true,
            VerifyError::UnableToGetIssuerCert
            | VerifyError::CertSignatureFailure
            | VerifyError::CertNotYetValid
            | VerifyError::ErrorInCertNotBeforeField
            | VerifyError::SelfSignedCertInChain
            | VerifyError::UnableToGetIssuerCertLocally
            | VerifyError::KeyUsageNoCertSign
            | VerifyError::HostnameMismatch
            | VerifyError::EmailMismatch
            | VerifyError::IpAddressMismatch
            | VerifyError::DuplicateExtension
            | VerifyError::Unspecified
            | VerifyError::PermittedViolation
            | VerifyError::ExcludedViolation
            | VerifyError::SubtreeMinMax
            | VerifyError::UnsupportedConstraintType
            | VerifyError::UnsupportedNameSyntax => false,
        }
    }
}

/// The name of the command.
const COMMAND: &str = "verify";

/// The label of standard input in `verify`'s messages (`apps/verify.c`).
const STDIN_LABEL: &str = "stdin";
/// The name of standard input in the loader's messages
/// (`load_key_certs_crls` in `apps/lib/apps.c`).
const STDIN_URI: &str = "<stdin>";
/// How `check` describes a certificate to verify (`apps/verify.c`).
const TARGET_DESC: &str = "certificate file";
/// How `-untrusted` describes its certificates (`apps/verify.c`).
const UNTRUSTED_DESC: &str = "untrusted certificates";
/// What `setup_verify` (`apps/lib/apps.c`) prints before a `-CAfile` that
/// does not load.
const ERROR_LOADING_FILE: &str = "Error loading file";
/// What `load_cert` (`apps/lib/apps.c`) prints before the description of a
/// certificate it could not load, where it does
/// ([`Apps::CERTIFICATE_LOAD_SUMMARY`](baldssl_cli::line::Apps::CERTIFICATE_LOAD_SUMMARY)).
const UNABLE_TO_LOAD: &str = "Unable to load";

/// An option of `baldssl verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-CAfile`.
    CaFile(OsString),
    /// `-untrusted`.
    Untrusted(OsString),
    /// `-attime`.
    AtTime(OsString),
    /// `-CApath`.
    CaPath(OsString),
    /// `-CAstore`.
    CaStore(OsString),
    /// `-verify_hostname`.
    VerifyHostname(OsString),
    /// `-verify_email`.
    VerifyEmail(OsString),
    /// `-verify_ip`.
    VerifyIp(OsString),
}

/// Every option `baldssl verify` accepts.
pub(crate) const SPECS: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "CAfile",
        kind: Kind::Value(Opt::CaFile),
        help: "A file of trusted certificates",
    },
    Spec {
        name: "untrusted",
        kind: Kind::Value(Opt::Untrusted),
        help: "A file of untrusted (intermediate) certificates",
    },
    Spec {
        name: "attime",
        kind: Kind::Value(Opt::AtTime),
        help: "Verification time, in seconds since the epoch",
    },
    Spec {
        name: "CApath",
        kind: Kind::Value(Opt::CaPath),
        help: "A directory of trusted certificates, by subject name hash",
    },
    Spec {
        name: "CAstore",
        kind: Kind::Value(Opt::CaStore),
        help: "A store of trusted certificates (not supported)",
    },
    Spec {
        name: "verify_hostname",
        kind: Kind::Value(Opt::VerifyHostname),
        help: "expected peer hostname",
    },
    Spec {
        name: "verify_email",
        kind: Kind::Value(Opt::VerifyEmail),
        help: "expected peer email",
    },
    Spec {
        name: "verify_ip",
        kind: Kind::Value(Opt::VerifyIp),
        help: "expected peer IP address",
    },
];

/// The exit code of `openssl verify` when a certificate does not verify
/// or does not load (`apps/verify.c`: `ret = 2` unless every certificate
/// verifies).
const VERIFY_FAILED: u8 = 2;

/// The exit code of `openssl verify` when an `-untrusted` or `-CAfile`
/// file does not load: `ret` is still 1, its first value in `apps/verify.c`.
const LOAD_FAILED: u8 = 1;

/// The exit code of `openssl verify` when `opt_verify` refuses a value
/// (`X509_VERIFY_PARAM_set1_*` fails): `ret` is still 1, and nothing but
/// the error stack is printed.
const PARAM_REFUSED: u8 = 1;

/// `-verify_hostname`, `-verify_email` or `-verify_ip`'s value set on
/// `peer` as `opt_verify` sets it (`apps/lib/opt.c`), each replacing the
/// one before.
///
/// # Errors
///
/// [`Error::Reported`] with exit code 1 and no output for a value the
/// release line refuses.
fn set_peer<P>(peer: &mut PeerIdentity, option: &Opt) -> Result<()>
where
    P: Profile,
{
    let set = match option {
        Opt::VerifyHostname(v) => peer.set_host::<P>(v.as_encoded_bytes()),
        Opt::VerifyEmail(v) => peer.set_email::<P>(v.as_encoded_bytes()),
        Opt::VerifyIp(v) => peer.set_ip_text::<P>(v.as_encoded_bytes()),
        Opt::Help
        | Opt::CaFile(_)
        | Opt::Untrusted(_)
        | Opt::AtTime(_)
        | Opt::CaPath(_)
        | Opt::CaStore(_) => Ok(()),
    };
    // Every refusal of the setters is OpenSSL's: `set1` returned 0.
    set.map_err(|_| Error::Reported {
        code: PARAM_REFUSED,
        output: Vec::new(),
    })
}

/// Why a file gave no certificates.
enum Unloaded {
    /// OpenSSL's loader reports it ([`load_line`]).
    Reported(LoadFailure),
    /// Anything else, which baldssl reports as its own error.
    Error(Error),
}

impl From<Error> for Unloaded {
    fn from(e: Error) -> Self {
        Unloaded::Error(e)
    }
}

/// The bytes of `path`, or standard input without one.
fn read<W>(
    input: &mut W,
    path: Option<&OsStr>,
) -> core::result::Result<Vec<u8>, Unloaded>
where
    W: ReadInput,
{
    match input.read_input(path) {
        Err(Error::NotFound { .. }) => {
            Err(Unloaded::Reported(LoadFailure::Missing))
        }
        other => Ok(other?),
    }
}

/// Whether `der` decodes as a certificate.
fn decodes(der: &[u8]) -> core::result::Result<(), Unloaded> {
    Certificate::from_der(der)
        .map(|_| ())
        .map_err(|_| Unloaded::Reported(LoadFailure::Undecoded))
}

/// The certificates of a file of them, every one decoding; a file with
/// none, or one that does not decode, does not load, as `load_certs` in
/// `apps/lib/apps.c` refuses it.
fn certificates_of<W>(
    input: &mut W,
    path: &OsStr,
) -> core::result::Result<Vec<RawTlv>, Unloaded>
where
    W: ReadInput,
{
    let ders = certificates_der(&read(input, Some(path))?)
        .map_err(|_| Unloaded::Reported(LoadFailure::Undecoded))?;
    if ders.is_empty() {
        return Err(Unloaded::Reported(LoadFailure::Undecoded));
    }
    for der in &ders {
        decodes(der.as_bytes())?;
    }
    Ok(ders)
}

/// The certificate to verify in `path`, or standard input without one.
/// What baldssl does not read (a `TRUSTED CERTIFICATE`) stays its own
/// error; anything else that does not decode does not load.
fn target_of<W>(
    input: &mut W,
    path: Option<&OsStr>,
) -> core::result::Result<Vec<u8>, Unloaded>
where
    W: ReadInput,
{
    let der = match certificate_der(&read(input, path)?, None) {
        Ok(der) => der,
        Err(
            e @ baldssl_x509::Error::Core(baldssl_core::Error::Unsupported(_)),
        ) => {
            return Err(Unloaded::Error(e.into()));
        }
        Err(_) => return Err(Unloaded::Reported(LoadFailure::Undecoded)),
    };
    decodes(&der)?;
    Ok(der)
}

/// The intermediates in `path`, or the loader's line and exit code 1.
fn load_untrusted<W>(
    input: &mut W,
    outputs: &mut Outputs,
    path: &OsStr,
) -> Result<Vec<RawTlv>>
where
    W: ReadInput,
{
    certificates_of(input, path).map_err(|unloaded| match unloaded {
        Unloaded::Error(e) => e,
        Unloaded::Reported(failure) => {
            outputs.diagnostic(load_line(
                Credential::Certificates,
                UNTRUSTED_DESC,
                &path.to_string_lossy(),
                failure,
            ));
            Error::Reported {
                code: LOAD_FAILED,
                output: Vec::new(),
            }
        }
    })
}

/// The trust anchors in `path`, or `setup_verify`'s line and exit code 1.
fn load_trusted<W>(
    input: &mut W,
    outputs: &mut Outputs,
    path: &OsStr,
) -> Result<Vec<RawTlv>>
where
    W: ReadInput,
{
    certificates_of(input, path).map_err(|unloaded| match unloaded {
        Unloaded::Error(e) => e,
        Unloaded::Reported(_) => {
            outputs.diagnostic(format!(
                "{ERROR_LOADING_FILE} {}",
                path.to_string_lossy()
            ));
            Error::Reported {
                code: LOAD_FAILED,
                output: Vec::new(),
            }
        }
    })
}

/// What OpenSSL prints for a certificate to verify that did not load from
/// `file`: the loader's line, then `load_cert`'s where the release line
/// prints it.
fn target_report(file: &str, failure: LoadFailure) -> String {
    let line = load_line(Credential::Certificate, TARGET_DESC, file, failure);
    match Line::CERTIFICATE_LOAD_SUMMARY {
        CertificateLoadSummary::Printed => {
            format!("{line}\n{UNABLE_TO_LOAD} {TARGET_DESC}\n")
        }
        CertificateLoadSummary::Omitted => format!("{line}\n"),
    }
}

/// Parses DER certificates.
fn parse_all(ders: &[RawTlv]) -> Result<Vec<Certificate<'_>>> {
    Ok(ders
        .iter()
        .map(|d| Certificate::from_der(d.as_bytes()))
        .collect::<baldssl_x509::Result<_>>()?)
}

/// The trust anchors: those of the `-CAfile`s, then those the directories
/// gave so far.
fn anchors<'a>(
    trusted: &[Certificate<'a>],
    loaded: &'a [CertificateBuf],
) -> Result<Vec<Certificate<'a>>> {
    let mut anchors = trusted.to_vec();
    for owned in loaded {
        anchors.push(owned.view()?);
    }
    Ok(anchors)
}

/// Verifies each certificate named, and records what `verify` writes.
///
/// # Errors
///
/// Usage errors, unreadable files, what baldssl cannot check, and
/// [`Error::Reported`] with exit code 2 when a certificate does not
/// verify, as OpenSSL exits.
pub(crate) fn run<W>(
    raw: &[OsString],
    world: &mut W,
    outputs: &mut Outputs,
) -> Result<()>
where
    W: Clock + ReadInput,
{
    run_as::<Line, W>(raw, world, outputs)
}

/// What `verify`'s options set.
struct Settings {
    /// The last `-CAfile`, loaded once the options are read, as
    /// `setup_verify` loads it: `verify_main` keeps one (`CAfile =
    /// opt_arg()`), so an earlier one is neither loaded nor trusted.
    trusted_path: Option<OsString>,
    /// The last `-CApath`, read as `setup_verify` adds it.
    directories: Option<OsString>,
    /// The `-untrusted` certificates, loaded as the option is read.
    untrusted_ders: Vec<RawTlv>,
    /// The `-attime`, when given.
    at_time: Option<i64>,
    /// Whom the certificate must be for.
    peer: PeerIdentity,
}

/// What applying `verify`'s options gives.
enum Applied {
    /// The settings to verify with.
    Run(Settings),
    /// `-help`, whose text is written: nothing else is done.
    Help,
}

/// The options applied in order, as `verify_main`'s `opt_next` loop applies
/// them: an `-untrusted` file that does not load, an `-attime` that does
/// not read, or a value the release line `P` refuses ends the command at
/// that option.
///
/// # Errors
///
/// As each option's.
fn apply_options<P, W>(
    options: Vec<Given<Opt>>,
    world: &mut W,
    outputs: &mut Outputs,
) -> Result<Applied>
where
    P: Profile,
    W: ReadInput,
{
    let mut settings = Settings {
        trusted_path: None,
        directories: None,
        untrusted_ders: Vec::new(),
        at_time: None,
        peer: PeerIdentity::default(),
    };
    for given in options {
        match given.option {
            Opt::Help => {
                outputs.stdout(args::usage(COMMAND, SPECS));
                return Ok(Applied::Help);
            }
            Opt::CaFile(v) => settings.trusted_path = Some(v),
            Opt::Untrusted(v) => {
                let ders = load_untrusted(world, outputs, &v)?;
                settings.untrusted_ders.extend(ders);
            }
            Opt::AtTime(v) => {
                settings.at_time = Some(args::intmax(COMMAND, &v)?);
            }
            Opt::CaPath(v) => {
                args::directory(COMMAND, &*world, &v)?;
                settings.directories = Some(v);
            }
            Opt::CaStore(_) => {
                return Err(Error::unsupported(format!(
                    "{COMMAND} -{}",
                    given.name
                )));
            }
            ref option @ (Opt::VerifyHostname(_)
            | Opt::VerifyEmail(_)
            | Opt::VerifyIp(_)) => {
                set_peer::<P>(&mut settings.peer, option)?;
            }
        }
    }
    Ok(Applied::Run(settings))
}

/// `verify` as the release line `P` does it.
fn run_as<P, W>(
    raw: &[OsString],
    world: &mut W,
    outputs: &mut Outputs,
) -> Result<()>
where
    P: Profile,
    W: Clock + ReadInput,
{
    // Each option is applied as it is read, as `verify_main`'s `opt_next`
    // loop applies it: a refused value or an untrusted file that does not
    // load ends the command before a usage error further on is seen.
    let args::InOrder { options, operands } =
        args::parse_in_order(COMMAND, raw, SPECS);
    let Settings {
        trusted_path,
        directories,
        untrusted_ders,
        at_time,
        peer,
    } = match apply_options::<P, W>(options, world, outputs)? {
        Applied::Run(settings) => settings,
        Applied::Help => return Ok(()),
    };
    let files = operands?;
    let trusted_ders = match &trusted_path {
        Some(path) => load_trusted(world, outputs, path)?,
        None => Vec::new(),
    };
    let trusted = parse_all(&trusted_ders)?;
    let untrusted = parse_all(&untrusted_ders)?;
    let directories = directories
        .as_deref()
        .map(HashDirectories::new)
        .transpose()?;
    // What the directories gave stays in the store for the next
    // certificate, as OpenSSL's store keeps it.
    let mut loaded: Vec<CertificateBuf> = Vec::new();
    let now = match at_time {
        Some(seconds) => seconds,
        None => world.posix_now()?,
    };
    let targets: Vec<Option<OsString>> = if files.is_empty() {
        vec![None]
    } else {
        files.into_iter().map(Some).collect()
    };
    let mut out = Vec::new();
    let mut failed = false;
    for path in targets {
        let label = path.as_ref().map_or_else(
            || STDIN_LABEL.into(),
            |p| p.to_string_lossy().into_owned(),
        );
        let der = match target_of(world, path.as_deref()) {
            Ok(der) => der,
            Err(Unloaded::Error(e)) => return Err(e),
            Err(Unloaded::Reported(failure)) => {
                failed = true;
                let file = path
                    .as_ref()
                    .map_or_else(|| STDIN_URI.into(), |p| p.to_string_lossy());
                outputs.stderr(target_report(&file, failure));
                continue;
            }
        };
        let target = Certificate::from_der(&der)?;
        if let Some(directories) = &directories {
            let anchors = anchors(&trusted, &loaded)?;
            let found = directories
                .in_world(&*world)
                .load_for::<P>(&target, &anchors, &untrusted, now)?;
            loaded.extend(found);
        }
        let anchors = anchors(&trusted, &loaded)?;
        let store = TrustStore::new(&anchors, &untrusted)?;
        match store.verify_with::<P, _>(&target, now, &peer, &OpensslVerify)? {
            Verification::Verified(_) => {
                out.extend_from_slice(format!("{label}: OK\n").as_bytes());
            }
            Verification::Failed(failure) => {
                failed = true;
                let mut report = Vec::new();
                for Reported { error, depth } in &failure.errors {
                    // An error at a depth past the chain built is about
                    // the certificate being verified.
                    let cert =
                        failure.chain.get(*depth).copied().unwrap_or(&target);
                    report.extend(cert.subject.to_text(NameLayout::of::<P>())?);
                    report.extend_from_slice(
                        format!(
                            "\nerror {} at {depth} depth lookup: {}\n",
                            error.code(),
                            error.message::<P>()
                        )
                        .as_bytes(),
                    );
                }
                report.extend_from_slice(
                    format!("error {label}: verification failed\n").as_bytes(),
                );
                outputs.stderr(report);
            }
        }
    }
    if failed {
        // What verified is still printed.
        return Err(Error::Reported {
            code: VERIFY_FAILED,
            output: out,
        });
    }
    outputs.stdout(out);
    Ok(())
}

/// `baldssl verify`, as a [`Command`](baldssl_cli::command::Command).
pub struct Verify;

impl baldssl_cli::command::Command for Verify {
    const NAME: &'static str = COMMAND;
    const ABOUT: &'static str = "Verify certificate chains";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: baldssl_cli::command::World,
    {
        run(args, world, out)
    }
}

#[cfg(test)]
mod tests;
