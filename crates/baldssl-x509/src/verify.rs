//! Certificate path validation, as `openssl verify` does it
//! (`crypto/x509/x509_vfy.c`), for the chains baldssl can check: build a
//! chain from the target to a trusted certificate, then check its
//! extensions, its signatures and its validity times, and report the
//! errors with their OpenSSL numbers and depths.
//!
//! Certificates form a directed graph, an edge from each certificate to
//! the certificates that may have issued it (the issuer's subject is the
//! certificate's issuer, as names are compared canonically, the key
//! identifiers agree, and the issuer's key is of the type the certificate's
//! signature algorithm signs with, as the release line pairs them:
//! [`Profile::ECDSA_WITH_SHA3`], [`Profile::RSA_WITH_TRUNCATED_SHA512`]). A
//! chain is a path in that graph from the target to
//! a trust anchor; building is a search for one, trusted certificates
//! first, as OpenSSL 3 searches. Validation is then a set of predicates on
//! the path, checked in OpenSSL's order ([RFC 5280 section 6], as OpenSSL
//! implements it):
//!
//! 1. the chain reaches a trusted certificate (errors 2, 18, 19, 20);
//! 2. no certificate has two extensions of one type (104, in OpenSSL 4.1
//!    only, [`Profile::DUPLICATE_EXTENSIONS`]), every critical extension is
//!    one OpenSSL handles (34), every issuer is a CA (79), and path length
//!    constraints hold (25);
//! 3. from the top down, each issuer's key usage allows signing
//!    certificates (32), each signature verifies under its issuer's key
//!    (7), and each certificate is valid now (9, 10);
//! 4. from the top down, each certificate's names are within the name
//!    constraints of the certificates above it (1, 47, 48, 49, 51, 53:
//!    see the `name_constraints` module).
//!
//! How validity times compare with the verification time depends on the
//! release line ([`Profile::CERTIFICATE_TIMES`]): OpenSSL 3.0 to 3.6
//! convert the verification
//! time to an ASN.1 time, report a time outside the years 0 to 9999 as
//! error 13 and stop, and count a certificate expired at its notAfter;
//! OpenSSL 4 compares any time, includes notAfter, and never expires a
//! certificate whose notAfter is 99991231235959Z.
//!
//! Whether an error ends verification is the caller's [`Callback`], as
//! in OpenSSL, where `X509_verify_cert` calls the store's verify callback
//! after each error and goes on when it accepts it. Without one, OpenSSL's
//! `null_callback` accepts none, and neither does [`StopAtFirst`]. A
//! failure is the sequence of errors up to the first the callback does
//! not accept, or all of them.
//!
//! A [`TrustStore`] holds the trust anchors and the intermediates, with
//! the canonical form of every name computed once; [`TrustStore::verify`]
//! gives a [`Verification`].
//!
//! Not checked, and refused as unsupported rather than passed:
//! revocation, policies, purposes, signatures baldssl does not verify, and
//! an `SmtpUTF8Mailbox` name under an `rfc822Name` constraint. The strength of hashes and keys is not checked, as
//! `openssl verify` does not by default (`-auth_level`).
//!
//! [RFC 5280 section 6]: https://www.rfc-editor.org/rfc/rfc5280#section-6

use core::fmt;
use std::{
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::error::{Error, Result};
use baldssl_core::der::{Reader, syntax::ObjectId, tag};
use baldssl_crypto::signature::SignatureAlgorithm;

use crate::{
    AlgorithmPair, BasicConstraints, Certificate, CertificateTimes, CheckFlags,
    DuplicateExtensions, EmailCheck, EmailForm, IdentityFlags, NameCheck,
    Profile, algorithm,
    extension::KeyUsage,
    name::CanonicalName,
    oid::{
        ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS,
        ID_CE_CERTIFICATE_POLICIES, ID_CE_EXT_KEY_USAGE,
        ID_CE_INHIBIT_ANY_POLICY, ID_CE_KEY_USAGE, ID_CE_NAME_CONSTRAINTS,
        ID_CE_POLICY_CONSTRAINTS, ID_CE_POLICY_MAPPINGS,
        ID_CE_SUBJECT_ALT_NAME, ID_PE_AUTONOMOUS_SYS_IDS, ID_PE_IP_ADDR_BLOCKS,
        ID_PE_PROXY_CERT_INFO, NETSCAPE_CERT_TYPE,
    },
    profile::NOT_YET_VALID,
};

/// `authorityKeyIdentifier`'s `keyIdentifier [0] IMPLICIT`
/// ([RFC 5280 section 4.2.1.1]).
///
/// [RFC 5280 section 4.2.1.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
const AKI_KEY_IDENTIFIER: u8 = tag::context(0);

/// The verification times OpenSSL 3.0 to 3.6 can compare, in seconds after
/// the Unix epoch: 0000-01-01T00:00:00Z through 9999-12-31T23:59:59Z.
/// `X509_cmp_time` writes the time as a GeneralizedTime whose year is
/// printed with `%04d` (`ossl_asn1_time_from_tm` in `crypto/asn1/a_time.c`),
/// and `ASN1_TIME_diff` reads back four digits of year only, so a time in
/// any other year fails; OpenSSL 3.5.9 gives error 13 one second outside
/// either end and compares the times at both ends.
const ASN1_TIMES: core::ops::RangeInclusive<i64> =
    -62_167_219_200..=NO_WELL_DEFINED_EXPIRATION;

/// 99991231235959Z in seconds after the Unix epoch: the notAfter RFC 5280
/// assigns to a certificate with no well-defined expiration date
/// ([RFC 5280, section 4.1.2.5][rfc5280]), which OpenSSL 4 never expires.
///
/// [rfc5280]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
const NO_WELL_DEFINED_EXPIRATION: i64 = 253_402_300_799;

/// The time a chain is verified at, and how the release line compares
/// certificate times with it.
#[derive(Debug, Clone, Copy)]
struct VerificationTime {
    /// Seconds after the Unix epoch.
    seconds: i64,
    /// How validity times compare with it.
    times: CertificateTimes,
}

/// Why a chain does not verify: OpenSSL's `X509_V_ERR_*` for each check
/// baldssl makes, each with its number in `include/openssl/x509_vfy.h.in`
/// as its discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum VerifyError {
    /// A certificate has so many names, and its issuers so many name
    /// constraints, that OpenSSL does not compare them
    /// (`NAME_CONSTRAINTS_check`, `crypto/x509/v3_ncons.c`).
    Unspecified = 1,
    /// The chain reaches a trusted certificate that is not self-signed, and
    /// no issuer of it is found.
    UnableToGetIssuerCert = 2,
    /// A signature does not verify under its issuer's key.
    CertSignatureFailure = 7,
    /// `notBefore` is after now.
    CertNotYetValid = 9,
    /// The certificate has expired: `notAfter` is before now, or, in
    /// OpenSSL 3.0 to 3.6, is now (see the module).
    CertHasExpired = 10,
    /// OpenSSL 3.0 to 3.6: the verification time is outside the years 0 to
    /// 9999, which an ASN.1 time holds, and `X509_cmp_time` fails on the
    /// first certificate checked (see the module).
    ErrorInCertNotBeforeField = 13,
    /// The target is self-signed and not trusted.
    DepthZeroSelfSignedCert = 18,
    /// The chain ends in a self-signed certificate that is not trusted.
    SelfSignedCertInChain = 19,
    /// No issuer is found for the chain's last certificate.
    UnableToGetIssuerCertLocally = 20,
    /// An issuer's path length constraint is exceeded.
    PathLengthExceeded = 25,
    /// An issuer's key usage does not allow signing certificates.
    KeyUsageNoCertSign = 32,
    /// A critical extension OpenSSL does not handle.
    UnhandledCriticalExtension = 34,
    /// The target is for none of the host names asked for
    /// ([`PeerIdentity::hosts`]).
    HostnameMismatch = 62,
    /// The target is not for the email address asked for
    /// ([`PeerIdentity::email`]).
    EmailMismatch = 63,
    /// The target is not for the IP address asked for
    /// ([`PeerIdentity::ip`]).
    IpAddressMismatch = 64,
    /// A name is outside every permitted subtree of its kind.
    PermittedViolation = 47,
    /// A name is inside an excluded subtree.
    ExcludedViolation = 48,
    /// A subtree of the kind of a name has a `maximum`, or a `minimum`
    /// other than 0.
    SubtreeMinMax = 49,
    /// A subtree of the kind of a name is of a kind OpenSSL does not compare
    /// (`otherName`, `x400Address`, `ediPartyName`, `registeredID`).
    UnsupportedConstraintType = 51,
    /// A name, or the base of a subtree of its kind, does not have the
    /// syntax OpenSSL compares: an email address without `@`, a URI without
    /// a host, an IP address or range of the wrong length, a subject email
    /// attribute that is not an IA5String, a common name with a NUL byte.
    UnsupportedNameSyntax = 53,
    /// An issuer is not a CA.
    InvalidCa = 79,
    /// OpenSSL 4.1: a certificate has two extensions of one type.
    DuplicateExtension = 104,
}

impl VerifyError {
    /// OpenSSL's error number, the discriminant.
    #[must_use]
    #[allow(
        clippy::as_conversions,
        reason = "an enum's discriminant is read only with `as`, and the \
                  discriminants are OpenSSL's numbers"
    )]
    pub fn code(self) -> u32 {
        self as u32
    }

    /// OpenSSL's message (`X509_verify_cert_error_string` in
    /// `crypto/x509/x509_txt.c`), by release line: from 3.6, error 9 adds
    /// "or the system clock is incorrect" ([`Profile::NOT_YET_VALID`]).
    #[must_use]
    pub fn message<P>(self) -> &'static str
    where
        P: Profile,
    {
        self.message_with(P::NOT_YET_VALID)
    }

    /// OpenSSL's message, with `not_yet_valid` as error 9's, the one
    /// message the release lines word differently.
    fn message_with(self, not_yet_valid: &'static str) -> &'static str {
        match self {
            VerifyError::Unspecified => {
                "unspecified certificate verification error"
            }
            VerifyError::UnableToGetIssuerCert => {
                "unable to get issuer certificate"
            }
            VerifyError::CertSignatureFailure => {
                "certificate signature failure"
            }
            VerifyError::CertNotYetValid => not_yet_valid,
            VerifyError::CertHasExpired => "certificate has expired",
            VerifyError::ErrorInCertNotBeforeField => {
                "format error in certificate's notBefore field"
            }
            VerifyError::DepthZeroSelfSignedCert => "self-signed certificate",
            VerifyError::SelfSignedCertInChain => {
                "self-signed certificate in certificate chain"
            }
            VerifyError::UnableToGetIssuerCertLocally => {
                "unable to get local issuer certificate"
            }
            VerifyError::PathLengthExceeded => {
                "path length constraint exceeded"
            }
            VerifyError::KeyUsageNoCertSign => {
                "key usage does not include certificate signing"
            }
            VerifyError::UnhandledCriticalExtension => {
                "unhandled critical extension"
            }
            VerifyError::HostnameMismatch => "hostname mismatch",
            VerifyError::EmailMismatch => "email address mismatch",
            VerifyError::IpAddressMismatch => "IP address mismatch",
            VerifyError::PermittedViolation => "permitted subtree violation",
            VerifyError::ExcludedViolation => "excluded subtree violation",
            VerifyError::SubtreeMinMax => {
                "name constraints minimum and maximum not supported"
            }
            VerifyError::UnsupportedConstraintType => {
                "unsupported name constraint type"
            }
            VerifyError::UnsupportedNameSyntax => {
                "unsupported or invalid name syntax"
            }
            VerifyError::InvalidCa => "invalid CA certificate",
            VerifyError::DuplicateExtension => {
                "Certificate includes more than one instance of a particular \
                 extension"
            }
        }
    }
}

/// OpenSSL's message in the wording the release lines share: error 9 as
/// up to OpenSSL 3.5, without the hint about the clock. The exact message
/// of a line is [`VerifyError::message`].
impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message_with(NOT_YET_VALID))
    }
}

impl std::error::Error for VerifyError {}

/// One error found, and the depth of the certificate it is about (0 for
/// the target).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reported {
    /// What failed.
    pub error: VerifyError,
    /// Where: the certificate's place in the chain.
    pub depth: usize,
}

/// What decides, after each error, whether verification goes on: the
/// verify callback of OpenSSL's store (`X509_STORE_CTX_set_verify_cb`),
/// which `X509_verify_cert` calls with `ok` 0 after recording an error
/// (`verify_cb_cert` in `crypto/x509/x509_vfy.c`), and which goes on when
/// it returns 1.
///
/// It is not sealed: it is the caller's policy, as OpenSSL's applications
/// set their own, and verification is sound whatever it answers, since
/// every error found is reported.
pub trait Callback {
    /// Whether verification goes on after `reported`, so that later
    /// errors are reported too.
    fn accepts(&self, reported: Reported) -> bool;
}

/// The callback OpenSSL uses when the caller sets none (`null_callback`
/// in `crypto/x509/x509_vfy.c` returns `ok`, 0 after an error): it accepts
/// no error, so verification ends at the first.
#[derive(Debug, Clone, Copy, Default)]
pub struct StopAtFirst;

impl Callback for StopAtFirst {
    fn accepts(&self, _reported: Reported) -> bool {
        false
    }
}

/// A verification that failed: its errors in the order found, and the
/// chain built, target first.
#[derive(Debug, Clone)]
pub struct Failure<'c, 'a> {
    /// What failed, and where: every error but the last continued
    /// verification; the last ended it, or was the last found.
    pub errors: Vec<Reported>,
    /// The chain as far as it was built.
    pub chain: Vec<&'c Certificate<'a>>,
}

/// What verifying a certificate gives.
#[derive(Debug, Clone)]
pub enum Verification<'c, 'a> {
    /// It verifies: the chain, target first, ending in a trust anchor.
    Verified(Vec<&'c Certificate<'a>>),
    /// It does not.
    Failed(Failure<'c, 'a>),
}

/// Why the checks stopped before their end: an error the [`Callback`] does
/// not accept, or a certificate
/// baldssl cannot check. One type for both, so that `?` stops either way.
enum Halt {
    /// Verification ends; the errors are recorded.
    Stop,
    /// What baldssl cannot check (see the module).
    Error(Error),
}

impl From<Error> for Halt {
    fn from(error: Error) -> Self {
        Halt::Error(error)
    }
}

/// The errors found so far, and the callback that decides whether each
/// ends verification.
struct Report<'k, C> {
    /// The errors, in the order found.
    errors: Vec<Reported>,
    /// The caller's callback.
    callback: &'k C,
}

impl<C> Report<'_, C>
where
    C: Callback,
{
    /// Records an error, and stops unless the callback accepts it.
    fn record(
        &mut self,
        error: VerifyError,
        depth: usize,
    ) -> core::result::Result<(), Halt> {
        let reported = Reported { error, depth };
        self.errors.push(reported);
        if self.callback.accepts(reported) {
            Ok(())
        } else {
            Err(Halt::Stop)
        }
    }
}

/// The extensions OpenSSL handles when critical (`X509_supported_extension`
/// in `crypto/x509/v3_purp.c`): Netscape certificate type, key usage,
/// subject alternative name, basic constraints, certificate policies,
/// extended key usage, policy constraints, proxy certificate information,
/// name constraints, policy mappings, inhibit any-policy, and the
/// [RFC 3779 section 2.2.1] address and [RFC 3779 section 3.2.1] AS
/// identifier blocks.
///
/// [RFC 3779 section 2.2.1]: https://www.rfc-editor.org/rfc/rfc3779#section-2.2.1
/// [RFC 3779 section 3.2.1]: https://www.rfc-editor.org/rfc/rfc3779#section-3.2.1
const HANDLED_CRITICAL: [ObjectId; 13] = [
    NETSCAPE_CERT_TYPE,
    ID_CE_KEY_USAGE,
    ID_CE_SUBJECT_ALT_NAME,
    ID_CE_BASIC_CONSTRAINTS,
    ID_CE_CERTIFICATE_POLICIES,
    ID_CE_EXT_KEY_USAGE,
    ID_CE_POLICY_CONSTRAINTS,
    ID_PE_PROXY_CERT_INFO,
    ID_CE_NAME_CONSTRAINTS,
    ID_CE_POLICY_MAPPINGS,
    ID_CE_INHIBIT_ANY_POLICY,
    ID_PE_IP_ADDR_BLOCKS,
    ID_PE_AUTONOMOUS_SYS_IDS,
];

/// What `X509_check_ca` makes of a certificate, by the value it returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaKind {
    /// 0: not a CA, or a key usage that does not allow signing certificates.
    NotCa,
    /// 1: basic constraints with `cA` true.
    Ca,
    /// 3: a version 1 self-signed certificate, without basic constraints.
    V1SelfSignedRoot,
    /// 4: a key usage allowing certificate signing, without basic
    /// constraints.
    KeyUsageOnly,
}

/// What verification reads of a certificate.
impl Certificate<'_> {
    /// The key identifier of `authorityKeyIdentifier`, when it has one.
    fn authority_key_id_opt(&self) -> Result<Option<&[u8]>> {
        let Some(view) = self.extension_opt(&ID_CE_AUTHORITY_KEY_IDENTIFIER)
        else {
            return Ok(None);
        };
        let mut top = Reader::new(view.value);
        let mut seq = top.sequence()?;
        top.finish()?;
        Ok(seq.optional(AKI_KEY_IDENTIFIER)?.map(|t| t.value()))
    }

    /// Whether the key usage, if any, allows signing certificates.
    fn may_sign_certificates(&self) -> Result<bool> {
        Ok(self
            .key_usage()?
            .is_none_or(|usage| usage.contains(KeyUsage::KEY_CERT_SIGN)))
    }

    /// Whether the certificate will have expired `at` this many seconds
    /// after the Unix epoch, as the release line `P` compares the times
    /// ([`CertificateTimes`]): OpenSSL 3's `X509_cmp_time` on the notAfter,
    /// whose error for a time outside the years 0 to 9999 is not "before";
    /// or OpenSSL 4's comparison of `time_t`s, under which a notAfter of
    /// 99991231235959Z never passes.
    #[must_use]
    pub fn has_expired_at<P>(&self, at: i64) -> bool
    where
        P: Profile,
    {
        self.has_expired(VerificationTime {
            seconds: at,
            times: P::CERTIFICATE_TIMES,
        })
    }

    /// Whether the certificate starts after `at`, seconds after the Unix
    /// epoch: whether it is not valid yet then.
    #[must_use]
    pub fn starts_after_seconds(&self, at: i64) -> bool {
        self.validity.not_before.to_unix_seconds() > at
    }

    /// Whether the certificate starts after `at`.
    fn starts_after(&self, at: VerificationTime) -> bool {
        self.starts_after_seconds(at.seconds)
    }

    /// Whether the certificate has expired at `at`, as the release line
    /// compares the times ([`CertificateTimes`]). A time OpenSSL 3 cannot
    /// compare is not one it has expired at.
    fn has_expired(&self, at: VerificationTime) -> bool {
        let not_after = self.validity.not_after.to_unix_seconds();
        match at.times {
            CertificateTimes::Asn1Compared => {
                ASN1_TIMES.contains(&at.seconds) && not_after <= at.seconds
            }
            CertificateTimes::PosixCompared => {
                not_after < at.seconds
                    && not_after != NO_WELL_DEFINED_EXPIRATION
            }
        }
    }

    /// Whether the certificate is valid at `at`: `None`, or the error, as
    /// the release line compares the times ([`CertificateTimes`]).
    fn time_error_opt(&self, at: VerificationTime) -> Option<VerifyError> {
        match at.times {
            CertificateTimes::Asn1Compared
                if !ASN1_TIMES.contains(&at.seconds) =>
            {
                Some(VerifyError::ErrorInCertNotBeforeField)
            }
            CertificateTimes::Asn1Compared
            | CertificateTimes::PosixCompared
                if self.starts_after(at) =>
            {
                Some(VerifyError::CertNotYetValid)
            }
            CertificateTimes::Asn1Compared
            | CertificateTimes::PosixCompared
                if self.has_expired(at) =>
            {
                Some(VerifyError::CertHasExpired)
            }
            CertificateTimes::Asn1Compared
            | CertificateTimes::PosixCompared => None,
        }
    }
}

/// A certificate with the canonical forms of its names, computed once:
/// chain building compares them for every candidate at every step.
struct Node<'c, 'a> {
    /// The certificate.
    cert: &'c Certificate<'a>,
    /// Its subject, canonical.
    subject: CanonicalName,
    /// Its issuer, canonical.
    issuer: CanonicalName,
}

impl<'c, 'a> Node<'c, 'a> {
    /// The node of a certificate.
    fn new(cert: &'c Certificate<'a>) -> Result<Self> {
        Ok(Node {
            cert,
            subject: cert.subject.canonical()?,
            issuer: cert.issuer.canonical()?,
        })
    }

    /// Whether the subject is the issuer, as names compare.
    fn is_self_issued(&self) -> bool {
        self.subject == self.issuer
    }

    /// Whether `self` likely issued `subject` (`ossl_x509_likely_issued`):
    /// names chain, the authority key identifier, when both are there, is
    /// `self`'s subject key identifier, and `self`'s key is of the type that
    /// signs with `subject`'s signature algorithm.
    fn likely_issued<P>(&self, subject: &Node<'_, '_>) -> Result<bool>
    where
        P: Profile,
    {
        if self.subject != subject.issuer {
            return Ok(false);
        }
        let identifiers_agree = match (
            subject.cert.authority_key_id_opt()?,
            self.cert.subject_key_identifier_opt(),
        ) {
            (Some(akid), Some(skid)) => akid == skid.as_slice(),
            _ => true,
        };
        Ok(identifiers_agree && self.key_signs::<P>(subject))
    }

    /// Whether `self`'s key is of the type that signs with `subject`'s
    /// signature algorithm (`check_sig_alg_match`, `crypto/x509/v3_purp.c`).
    /// An algorithm or a key baldssl does not read counts as one: checking
    /// the signature then refuses it, with the reason.
    fn key_signs<P>(&self, subject: &Node<'_, '_>) -> bool
    where
        P: Profile,
    {
        let algorithm =
            SignatureAlgorithm::try_from(&subject.cert.signature_algorithm);
        let key = self.cert.public_key();
        match (algorithm, key) {
            (Ok(algorithm), Ok(key)) => match algorithm::pair::<P>(algorithm) {
                AlgorithmPair::Listed => key.signs_with(algorithm),
                AlgorithmPair::Missing => false,
            },
            (Err(_), _) | (_, Err(_)) => true,
        }
    }

    /// Self-signed as OpenSSL means it (`EXFLAG_SS`, no signature check):
    /// self-issued, with consistent key identifiers, and a key usage that
    /// allows signing certificates.
    fn is_self_signed<P>(&self) -> Result<bool>
    where
        P: Profile,
    {
        Ok(self.likely_issued::<P>(self)?
            && self.cert.may_sign_certificates()?)
    }

    /// `X509_check_ca`.
    fn ca_kind<P>(&self) -> Result<CaKind>
    where
        P: Profile,
    {
        if !self.cert.may_sign_certificates()? {
            return Ok(CaKind::NotCa);
        }
        Ok(match self.cert.basic_constraints()? {
            Some(BasicConstraints { ca: true, .. }) => CaKind::Ca,
            None if self.cert.version.known_opt() == Some(0)
                && self.is_self_signed::<P>()? =>
            {
                CaKind::V1SelfSignedRoot
            }
            None if self.cert.key_usage()?.is_some() => CaKind::KeyUsageOnly,
            Some(BasicConstraints { ca: false, .. }) | None => CaKind::NotCa,
        })
    }
}

/// The node of `pool` that likely issued `subject`, not already in the
/// chain: one valid at `at` when there is one, as OpenSSL prefers.
fn find_issuer<'n, 'c, 'a, P>(
    subject: &Node<'_, '_>,
    pool: &'n [Node<'c, 'a>],
    chain: &[&Node<'c, 'a>],
    at: VerificationTime,
) -> Result<Option<&'n Node<'c, 'a>>>
where
    P: Profile,
{
    let mut first = None;
    for candidate in pool {
        if chain.iter().any(|c| c.cert.der == candidate.cert.der)
            || !candidate.likely_issued::<P>(subject)?
        {
            continue;
        }
        if candidate.cert.time_error_opt(at).is_none() {
            return Ok(Some(candidate));
        }
        first = first.or(Some(candidate));
    }
    Ok(first)
}

/// The seconds from the Unix epoch to `time`, rounded down: negative before
/// the epoch. A count past what an `i64` holds, some 292 billion years
/// away, saturates, which keeps its order against every certificate time
/// (years 0 to 9999).
fn unix_seconds_floor(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
        Err(before) => {
            let before = before.duration();
            let whole = before.as_secs();
            let seconds = if before.subsec_nanos() == 0 {
                whole
            } else {
                whole.saturating_add(1)
            };
            i64::try_from(seconds).map_or(i64::MIN, |s| -s)
        }
    }
}

/// Whom the target must be for, as `X509_VERIFY_PARAM` holds it
/// (`-verify_hostname`, `-verify_email`, `-verify_ip`): checked after the
/// extensions and before the signatures, as `check_id` is in OpenSSL's
/// `verify_chain` (`crypto/x509/x509_vfy.c`). The default asks for nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Host names, one of which the target must be for
    /// ([`Certificate::check_host`]); none asks for nothing.
    pub hosts: Vec<Vec<u8>>,
    /// An email address the target must be for: as
    /// [`Certificate::check_email`] checks it up to OpenSSL 3.6; from 4.0,
    /// as [`Certificate::check_rfc822`] or [`Certificate::check_smtp_utf8`],
    /// by the form it validates as ([`PeerIdentity::email_form_opt`]).
    pub email: Option<Vec<u8>>,
    /// An IP address the target must be for ([`Certificate::check_ip`]).
    pub ip: Option<IpAddr>,
    /// The flags of the checks: of the host check alone, or of all three,
    /// as the release line says ([`Profile::IDENTITY_FLAGS`]).
    pub flags: CheckFlags,
}

impl PeerIdentity {
    /// `check_id`: records error 62, 63 or 64 at depth 0 for each identity
    /// the target is not for. A check that fails (a NUL byte in the
    /// identity, a subject string that does not convert) is a mismatch, as
    /// OpenSSL takes every result but a match.
    fn check<P, C>(
        &self,
        target: &Certificate<'_>,
        report: &mut Report<'_, C>,
    ) -> core::result::Result<(), Halt>
    where
        P: Profile,
        C: Callback,
    {
        let matched =
            |found: Result<NameCheck>| matches!(found, Ok(NameCheck::Match(_)));
        let other_flags = match P::IDENTITY_FLAGS {
            IdentityFlags::HostOnly => CheckFlags::NONE,
            IdentityFlags::All => self.flags,
        };
        if !self.hosts.is_empty()
            && !self
                .hosts
                .iter()
                .any(|host| matched(target.check_host::<P>(host, self.flags)))
        {
            report.record(VerifyError::HostnameMismatch, 0)?;
        }
        if let Some(email) = &self.email
            && !matched(PeerIdentity::check_email::<P>(
                target,
                email,
                other_flags,
            ))
        {
            report.record(VerifyError::EmailMismatch, 0)?;
        }
        if let Some(ip) = self.ip
            && !matched(target.check_ip(ip, other_flags))
        {
            report.record(VerifyError::IpAddressMismatch, 0)?;
        }
        Ok(())
    }
}

impl PeerIdentity {
    /// `check_email` of `check_id`: up to OpenSSL 3.6, `X509_check_email`;
    /// from 4.0, the check of the list `set1_email` put the address in, the
    /// `rfc822Name` one or the `SmtpUTF8Mailbox` one.
    fn check_email<P>(
        target: &Certificate<'_>,
        email: &[u8],
        flags: CheckFlags,
    ) -> Result<NameCheck>
    where
        P: Profile,
    {
        match P::EMAIL_CHECK {
            EmailCheck::OneLoop => target.check_email::<P>(email, flags),
            EmailCheck::TwoPasses => {
                match PeerIdentity::email_form_opt(email) {
                    Some(EmailForm::Rfc822) => {
                        target.check_rfc822::<P>(email, flags)
                    }
                    Some(EmailForm::SmtpUtf8) => {
                        target.check_smtp_utf8(email, flags)
                    }
                    // An address of neither form is one OpenSSL 4 cannot hold
                    // (`set1_email` refuses it, as `set_email` does): it is
                    // reported as a mismatch rather than the identity asked
                    // for being dropped.
                    None => Ok(NameCheck::NoMatch),
                }
            }
        }
    }
}

/// The trust anchors and the intermediates a certificate is verified
/// against, as `-CAfile` and `-untrusted` give them.
pub struct TrustStore<'c, 'a> {
    /// The trust anchors.
    trusted: Vec<Node<'c, 'a>>,
    /// The intermediates.
    untrusted: Vec<Node<'c, 'a>>,
}

impl<'c, 'a> TrustStore<'c, 'a> {
    /// The store of these trust anchors and intermediates.
    ///
    /// # Errors
    ///
    /// A name that does not convert to UTF-8.
    pub fn new(
        trusted: &'c [Certificate<'a>],
        untrusted: &'c [Certificate<'a>],
    ) -> Result<Self> {
        Ok(TrustStore {
            trusted: trusted.iter().map(Node::new).collect::<Result<_>>()?,
            untrusted: untrusted
                .iter()
                .map(Node::new)
                .collect::<Result<_>>()?,
        })
    }

    /// [`TrustStore::verify`] at the system time `at`, to the second below
    /// (a time before 1970 is a negative count, which the checks compare as
    /// any other).
    ///
    /// # Errors
    ///
    /// What baldssl cannot check (see the module).
    pub fn verify_at<P, C>(
        &self,
        target: &'c Certificate<'a>,
        at: SystemTime,
        callback: &C,
    ) -> Result<Verification<'c, 'a>>
    where
        P: Profile,
        C: Callback,
    {
        self.verify::<P, C>(target, unix_seconds_floor(at), callback)
    }

    /// [`TrustStore::verify_with`] at the system time `at`, to the second
    /// below, as [`TrustStore::verify_at`] takes it.
    ///
    /// # Errors
    ///
    /// What baldssl cannot check (see the module).
    pub fn verify_at_with<P, C>(
        &self,
        target: &'c Certificate<'a>,
        at: SystemTime,
        peer: &PeerIdentity,
        callback: &C,
    ) -> Result<Verification<'c, 'a>>
    where
        P: Profile,
        C: Callback,
    {
        self.verify_with::<P, C>(target, unix_seconds_floor(at), peer, callback)
    }

    /// Verifies `target` at `now`, seconds after the Unix epoch, as the
    /// release line `P` compares times (see the module), going on after
    /// the errors `callback` accepts.
    ///
    /// # Errors
    ///
    /// What baldssl cannot check (see the module).
    pub fn verify<P, C>(
        &self,
        target: &'c Certificate<'a>,
        now: i64,
        callback: &C,
    ) -> Result<Verification<'c, 'a>>
    where
        P: Profile,
        C: Callback,
    {
        self.verify_with::<P, C>(
            target,
            now,
            &PeerIdentity::default(),
            callback,
        )
    }

    /// [`TrustStore::verify`], the target also checked against `peer`.
    ///
    /// # Errors
    ///
    /// What baldssl cannot check (see the module).
    pub fn verify_with<P, C>(
        &self,
        target: &'c Certificate<'a>,
        now: i64,
        peer: &PeerIdentity,
        callback: &C,
    ) -> Result<Verification<'c, 'a>>
    where
        P: Profile,
        C: Callback,
    {
        let at = VerificationTime {
            seconds: now,
            times: P::CERTIFICATE_TIMES,
        };
        let target = Node::new(target)?;
        let mut report = Report {
            errors: Vec::new(),
            callback,
        };
        let mut chain = vec![&target];
        // The names asked of the trusted store matter to a directory lookup
        // alone ([`AnchorLookup`]).
        let mut asked = Vec::new();
        let outcome = self
            .build::<P, C>(&mut chain, at, &mut report, &mut asked)
            .and_then(|()| check::<P, C>(&chain, at, peer, &mut report));
        if let Err(Halt::Error(error)) = outcome {
            return Err(error);
        }
        let chain: Vec<&'c Certificate<'a>> =
            chain.iter().map(|n| n.cert).collect();
        Ok(if report.errors.is_empty() {
            Verification::Verified(chain)
        } else {
            Verification::Failed(Failure {
                errors: report.errors,
                chain,
            })
        })
    }

    /// Extends `chain` from its target, trusted certificates first, then
    /// the untrusted ones, recording the error of an untrusted end. Every
    /// name the trusted store is asked for goes in `asked`, in order: the
    /// issuer of each certificate reached, a self-signed one's too, as
    /// `build_chain` asks the store for the issuer of each
    /// (`get1_trusted_issuer`, `crypto/x509/x509_vfy.c`).
    fn build<'n, P, C>(
        &'n self,
        chain: &mut Vec<&'n Node<'c, 'a>>,
        at: VerificationTime,
        report: &mut Report<'_, C>,
        asked: &mut Vec<CanonicalName>,
    ) -> core::result::Result<(), Halt>
    where
        P: Profile,
        C: Callback,
    {
        let mut trusted_count = 0usize;
        let anchored = loop {
            let Some(last) = chain.last().copied() else {
                return Ok(());
            };
            asked.push(last.issuer.clone());
            if last.is_self_signed::<P>()? {
                break self.trusted.iter().any(|t| t.cert.der == last.cert.der);
            }
            if let Some(issuer) =
                find_issuer::<P>(last, &self.trusted, chain, at)?
            {
                chain.push(issuer);
                trusted_count = trusted_count.saturating_add(1);
            } else if let Some(issuer) =
                find_issuer::<P>(last, &self.untrusted, chain, at)?
            {
                chain.push(issuer);
            } else {
                break false;
            }
        };
        if anchored {
            return Ok(());
        }
        let top = chain.len().saturating_sub(1);
        let Some(last) = chain.last() else {
            return Ok(());
        };
        let error = if last.is_self_signed::<P>()? {
            if top == 0 {
                VerifyError::DepthZeroSelfSignedCert
            } else {
                VerifyError::SelfSignedCertInChain
            }
        } else if trusted_count > 0 {
            VerifyError::UnableToGetIssuerCert
        } else {
            VerifyError::UnableToGetIssuerCertLocally
        };
        report.record(error, top)
    }
}

/// The checks of a built chain, recording errors.
fn check<P, C>(
    chain: &[&Node<'_, '_>],
    at: VerificationTime,
    peer: &PeerIdentity,
    report: &mut Report<'_, C>,
) -> core::result::Result<(), Halt>
where
    P: Profile,
    C: Callback,
{
    let top = chain.len().saturating_sub(1);
    // Extensions, from the target up.
    let mut path_length = 0u64;
    for (i, node) in chain.iter().enumerate() {
        let cert = node.cert;
        match P::DUPLICATE_EXTENSIONS {
            DuplicateExtensions::Refused if cert.has_duplicate_extensions() => {
                report.record(VerifyError::DuplicateExtension, i)?;
            }
            DuplicateExtensions::Refused | DuplicateExtensions::Unchecked => {}
        }
        for e in &cert.extensions {
            if e.critical && !HANDLED_CRITICAL.iter().any(|id| e.oid == *id) {
                report.record(VerifyError::UnhandledCriticalExtension, i)?;
            }
        }
        if i > 0 {
            // Only the top may be a CA other than by basic constraints.
            let ca = node.ca_kind::<P>()?;
            if ca == CaKind::NotCa || (i < top && ca != CaKind::Ca) {
                report.record(VerifyError::InvalidCa, i)?;
            }
        }
        if i > 1
            && let Some(BasicConstraints {
                path_length: Some(limit),
                ..
            }) = cert.basic_constraints()?
            && path_length > limit
        {
            report.record(VerifyError::PathLengthExceeded, i)?;
        }
        if i > 0 && !node.is_self_issued() {
            path_length = path_length.saturating_add(1);
        }
    }
    // Whom the target is for.
    if let Some(target) = chain.first() {
        peer.check::<P, C>(target.cert, report)?;
    }
    // From the top down: the issuer may sign certificates, the signature
    // verifies, the certificate is valid now. The trust anchor's own
    // signature is not checked, as by default in OpenSSL.
    for (n, node) in chain.iter().enumerate().rev() {
        let cert = node.cert;
        if let Some(issuer) = chain.get(n.saturating_add(1)) {
            if !issuer.cert.may_sign_certificates()? {
                report.record(
                    VerifyError::KeyUsageNoCertSign,
                    n.saturating_add(1),
                )?;
            }
            if !issuer.cert.verifies(cert)? {
                report.record(VerifyError::CertSignatureFailure, n)?;
            }
        }
        if let Some(error) = cert.time_error_opt(at) {
            report.record(error, n)?;
        }
    }
    // The names against the constraints of the certificates above them.
    name_constraints::check::<P, C>(chain, peer.flags, report)
}

mod lookup;
mod name_constraints;
pub use lookup::AnchorLookup;

#[cfg(test)]
mod tests;
