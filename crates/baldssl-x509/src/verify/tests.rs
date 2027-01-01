//! Verification of chains baldssl builds itself, with fixed keys and
//! dates: each error as OpenSSL reports it (the interop tests compare with
//! OpenSSL), and the law that a chain verifies exactly at the times every
//! certificate is valid.

mod identity;
mod name_constraints;

use baldssl_core::der::{
    Integer,
    syntax::{ObjectId, RawTlv},
    tag,
};
use baldssl_crypto::{
    Algorithm as Hash, keys::rsa::RsaKeyParameters,
    randomness::SeededRandomness,
};
use baldssl_math::bignum::BigUint;
use baldssl_pkey::{
    Algorithm, AnyPrivateKey, KeySpec, Pkey, PkeyGenerationVartime, PkeyPublic,
};
use proptest::prelude::*;
use std::time::{Duration, UNIX_EPOCH};

use super::{
    Callback, HANDLED_CRITICAL, Node, Reported, StopAtFirst, TrustStore,
    Verification, VerifyError, unix_seconds_floor,
};
use crate::{
    Certificate, CertificateTemplate, CertificateTimes, CertificationRequest,
    Compat, DefaultKeyIdentifiers, Extension, ExtensionFile, ExtensionValue,
    Extensions, IssuedExtensions, Profile, SelfSignedAuthorityKeyId,
    SerialNumber, SignatureAlgorithm, Validity, WithProfile,
    dn::DistinguishedName, profile::AnyProfile,
};

/// What a profile says: how it compares times, and its message for a
/// verification error.
struct Says(VerifyError);

impl WithProfile for Says {
    type Output = (CertificateTimes, &'static str);

    fn call<P>(self) -> Self::Output
    where
        P: Profile,
    {
        (P::CERTIFICATE_TIMES, self.0.message::<P>())
    }
}

/// The release lines compiled in.
fn lines() -> Vec<Compat> {
    Compat::ALL
        .into_iter()
        .filter(|c| c.run(Says(VerifyError::CertHasExpired)).is_ok())
        .collect()
}

/// How the line `compat` compares times.
fn times(compat: Compat) -> CertificateTimes {
    compat.run(Says(VerifyError::CertHasExpired)).unwrap().0
}

/// The line `compat`'s message for `error`.
fn message(error: VerifyError, compat: Compat) -> &'static str {
    compat.run(Says(error)).unwrap().1
}

fn key(seed: u8) -> Pkey {
    Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[seed; 32]).unwrap(),
    )
}

fn name(subj: &str) -> DistinguishedName {
    DistinguishedName::from_test_text(subj)
}

/// A root valid over `[from, to]`.
fn root(k: &Pkey, from: u64, to: u64) -> Vec<u8> {
    CertificateTemplate::self_signed(
        &name("/CN=Root"),
        &PkeyPublic::from(k),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(from, to),
        SelfSignedAuthorityKeyId::Written,
    )
    .sign(k, SignatureAlgorithm::Ed25519)
    .unwrap()
}

/// A certificate for `subject` issued by `ca` over `[from, to]`, a CA or
/// not.
fn issue(
    subject: &str,
    k: &Pkey,
    ca: &[u8],
    ca_key: &Pkey,
    (from, to): (u64, u64),
    is_ca: bool,
) -> Vec<u8> {
    let request = CertificationRequest::sign(
        &name(subject),
        k,
        SignatureAlgorithm::Ed25519,
        &Extensions::new(),
    )
    .unwrap();
    let extensions: Extensions =
        [Extension::critical(ExtensionValue::BasicConstraints {
            ca: is_ca,
            path_length: None,
        })]
        .into_iter()
        .collect();
    CertificateTemplate::issued(
        &request,
        &Certificate::from_der(ca).unwrap(),
        ca_key,
        SerialNumber::from(Integer::from_sign_magnitude(false, &[2])),
        Validity::from_unix_seconds(from, to),
        &IssuedExtensions {
            extensions,
            extension_file: ExtensionFile::Given,
            key_identifiers: DefaultKeyIdentifiers::AtSigning,
        },
    )
    .unwrap()
    .sign(ca_key, SignatureAlgorithm::Ed25519)
    .unwrap()
}

/// Parses DER certificates, each borrowing its bytes.
fn parse<'a>(ders: &[&'a [u8]]) -> Vec<Certificate<'a>> {
    ders.iter()
        .map(|d| Certificate::from_der(d).unwrap())
        .collect()
}

/// The errors of verifying `target` at `now` as OpenSSL 3.5 does, or none.
fn errors(
    target: &[u8],
    trusted: &[&[u8]],
    untrusted: &[&[u8]],
    now: i64,
) -> Vec<(u32, usize)> {
    errors_as(target, trusted, untrusted, now, Compat::default())
}

/// The errors of verifying `target` at `now` as the release line `compat`
/// does, or none.
fn errors_as(
    target: &[u8],
    trusted: &[&[u8]],
    untrusted: &[&[u8]],
    now: i64,
    compat: Compat,
) -> Vec<(u32, usize)> {
    compat
        .run(ErrorsAt {
            target,
            trusted,
            untrusted,
            now,
            callback: &OpensslVerify,
        })
        .unwrap()
}

/// The errors of a verification, for the profile it is applied to.
struct ErrorsAt<'x, C> {
    /// The certificate verified, DER.
    target: &'x [u8],
    /// The trusted certificates, DER.
    trusted: &'x [&'x [u8]],
    /// The untrusted intermediates, DER.
    untrusted: &'x [&'x [u8]],
    /// The time of verification, in seconds since the Unix epoch.
    now: i64,
    /// What decides whether each error ends verification.
    callback: &'x C,
}

impl<C> WithProfile for ErrorsAt<'_, C>
where
    C: Callback,
{
    type Output = Vec<(u32, usize)>;

    fn call<P>(self) -> Self::Output
    where
        P: Profile,
    {
        let (trusted, untrusted) = (parse(self.trusted), parse(self.untrusted));
        let target = Certificate::from_der(self.target).unwrap();
        let store = TrustStore::new(&trusted, &untrusted).unwrap();
        match store
            .verify::<P, C>(&target, self.now, self.callback)
            .unwrap()
        {
            Verification::Verified(_) => Vec::new(),
            Verification::Failed(f) => f
                .errors
                .iter()
                .map(|Reported { error, depth }| (error.code(), *depth))
                .collect(),
        }
    }
}

/// The callback of `openssl verify` (`cb` in `apps/verify.c`), which the
/// known answers here come from: it accepts errors 10, 18, 25, 34 and 79
/// and goes on. The command's own copy is in `baldssl-cmd-verify`; this
/// one exists because the library's tests check its known answers
/// without depending on the command.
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

const DAY: u64 = 86_400;

/// The errors a verification reports, as `(code, depth)`.
type Errors = &'static [(u32, usize)];

#[test]
fn outcomes() {
    let (rk, mk, lk) = (key(1), key(2), key(3));
    let span = (DAY, 100 * DAY);
    let root = root(&rk, span.0, span.1);
    let mid = issue("/CN=Mid", &mk, &root, &rk, span, true);
    let leaf = issue("/CN=Leaf", &lk, &mid, &mk, span, false);
    let now = i64::try_from(10 * DAY).unwrap();
    assert_eq!(errors(&leaf, &[&root], &[&mid], now), []);
    // The issuer missing: OpenSSL's 20 at the top of what was built.
    assert_eq!(errors(&leaf, &[&root], &[], now), [(20, 0)]);
    // A trusted intermediate without its root: 2.
    assert_eq!(errors(&leaf, &[&mid], &[], now), [(2, 1)]);
    // Self-signed and untrusted: 18 at depth 0 (which goes on), 19 above.
    assert_eq!(errors(&root, &[], &[], now), [(18, 0)]);
    assert_eq!(errors(&leaf, &[], &[&mid, &root], now), [(19, 2)]);
    // Issued by a certificate that is not a CA: 79, which goes on.
    let not_ca = issue("/CN=NotCA", &mk, &root, &rk, span, false);
    let under = issue("/CN=Leaf", &lk, &not_ca, &mk, span, false);
    assert_eq!(errors(&under, &[&root], &[&not_ca], now), [(79, 1)]);
    // A signature that does not verify: 7, where it is.
    let mut bad = leaf.clone();
    if let Some(last) = bad.last_mut() {
        *last ^= 1;
    }
    assert_eq!(errors(&bad, &[&root], &[&mid], now), [(7, 0)]);
    let _ = message(VerifyError::KeyUsageNoCertSign, Compat::default());
}

/// The bounds of the validity period, by release line, as OpenSSL 3.5.9 and
/// 4.1.0 verify with `-attime`: valid at notBefore and not one second
/// before; through notAfter in OpenSSL 4, and only to the second before it
/// in 3.0 to 3.6, whose `X509_cmp_time` compares with `<=`.
#[test]
fn validity_bounds() {
    let (rk, lk) = (key(1), key(3));
    let (from, to) = (DAY, 2 * DAY);
    let root = root(&rk, 0, 3 * DAY);
    let leaf = issue("/CN=Leaf", &lk, &root, &rk, (from, to), false);
    for compat in lines() {
        let at = |t: u64| {
            errors_as(&leaf, &[&root], &[], i64::try_from(t).unwrap(), compat)
        };
        assert_eq!(at(from - 1), [(9, 0)], "{compat:?}");
        assert_eq!(at(from), [], "{compat:?}");
        assert_eq!(at(to - 1), [], "{compat:?}");
        assert_eq!(at(to + 1), [(10, 0)], "{compat:?}");
        let expected: Errors = match times(compat) {
            CertificateTimes::Asn1Compared => &[(10, 0)],
            CertificateTimes::PosixCompared => &[],
        };
        assert_eq!(at(to), expected, "{compat:?}");
    }
}

/// Without a callback that accepts errors, as libcrypto's default
/// (`null_callback`), verification ends at the first error: of the three
/// expired certificates `openssl verify` reports, only the top one.
#[test]
fn stop_at_first() {
    let (rk, mk, lk) = (key(1), key(2), key(3));
    let span = (DAY, 100 * DAY);
    let root = root(&rk, span.0, span.1);
    let mid = issue("/CN=Mid", &mk, &root, &rk, span, true);
    let leaf = issue("/CN=Leaf", &lk, &mid, &mk, span, false);
    let now = i64::try_from(200 * DAY).unwrap();
    let all = errors(&leaf, &[&root], &[&mid], now);
    assert_eq!(all, [(10, 2), (10, 1), (10, 0)]);
    let first = Compat::default()
        .run(ErrorsAt {
            target: &leaf,
            trusted: &[&root],
            untrusted: &[&mid],
            now,
            callback: &StopAtFirst,
        })
        .unwrap();
    assert_eq!(first, [(10, 2)]);
}

/// OpenSSL 3.0 to 3.6 at a time outside the years 0 to 9999: error 13 at
/// the top of the chain, and nothing after it. At the ends of that range,
/// and in OpenSSL 4 at any time, the times are compared (as OpenSSL 3.5.9
/// and 4.1.0 verify with `-attime`).
#[test]
fn times_outside_asn1() {
    let (rk, mk, lk) = (key(1), key(2), key(3));
    let span = (DAY, 100 * DAY);
    let root = root(&rk, span.0, span.1);
    let mid = issue("/CN=Mid", &mk, &root, &rk, span, true);
    let leaf = issue("/CN=Leaf", &lk, &mid, &mk, span, false);
    let (first, last) = (-62_167_219_200, 253_402_300_799);
    for compat in lines() {
        let at = |now: i64| errors_as(&leaf, &[&root], &[&mid], now, compat);
        assert_eq!(at(first), [(9, 2)], "{compat:?}");
        assert_eq!(at(last), [(10, 2), (10, 1), (10, 0)], "{compat:?}");
        for now in [first - 1, last + 1, i64::MIN, i64::MAX] {
            let expected: Errors = match times(compat) {
                CertificateTimes::Asn1Compared => &[(13, 2)],
                CertificateTimes::PosixCompared if now < first => &[(9, 2)],
                CertificateTimes::PosixCompared => &[(10, 2), (10, 1), (10, 0)],
            };
            assert_eq!(at(now), expected, "{compat:?} at {now}");
        }
    }
}

/// A notAfter of 99991231235959Z, RFC 5280's "no well-defined expiration
/// date": OpenSSL 4 never expires it; OpenSSL 3.0 to 3.6 expire it at that
/// second, and cannot compare a later time (as OpenSSL 3.5.9 and 4.1.0
/// verify with `-attime`).
#[test]
fn no_well_defined_expiration() {
    let rk = key(1);
    let forever = root(&rk, DAY, 253_402_300_799);
    for compat in lines() {
        let at = |now: i64| errors_as(&forever, &[&forever], &[], now, compat);
        let (at_end, after): (Errors, Errors) = match times(compat) {
            CertificateTimes::Asn1Compared => (&[(10, 0)], &[(13, 0)]),
            CertificateTimes::PosixCompared => (&[], &[]),
        };
        assert_eq!(at(253_402_300_798), [], "{compat:?}");
        assert_eq!(at(253_402_300_799), at_end, "{compat:?}");
        assert_eq!(at(253_402_300_800), after, "{compat:?}");
        assert_eq!(at(i64::MAX), after, "{compat:?}");
    }
}

/// Whether a certificate has expired at a time, under a release line.
struct HasExpired<'c, 'a>(&'c Certificate<'a>, i64);

impl WithProfile for HasExpired<'_, '_> {
    type Output = bool;

    fn call<P>(self) -> bool
    where
        P: Profile,
    {
        self.0.has_expired_at::<P>(self.1)
    }
}

/// Expiry and the start at the bounds of the validity, at the ends of the
/// years 0 to 9999 and past them, for a certificate with no well-defined
/// expiration, and for one that ends before it starts: `X509_cmp_time`'s
/// answer (OpenSSL 3.0.22, 3.5.9 and 3.6.5), and the comparison of
/// `time_t`s (4.1.1).
#[test]
fn expiry_and_start_by_line() {
    let (from, to) = (1_577_836_800, 2_208_988_800);
    let (first, last) = (-62_167_219_200, 253_402_300_799);
    let k = key(1);
    let bounded = root(&k, from, to);
    let forever = root(&k, from, 253_402_300_799);
    let reversed = root(&k, to, from);
    let (from, to) = (i64::try_from(from).unwrap(), i64::try_from(to).unwrap());
    // The certificate, the time, whether it has expired as OpenSSL 3 and as
    // OpenSSL 4 compare, and whether it starts after the time.
    for (der, at, asn1, posix, starts_after) in [
        (&bounded, from - 1, false, false, true),
        (&bounded, from, false, false, false),
        (&bounded, to - 1, false, false, false),
        (&bounded, to, true, false, false),
        (&bounded, to + 1, true, true, false),
        (&bounded, first - 1, false, false, true),
        (&bounded, first, false, false, true),
        (&bounded, last, true, true, false),
        (&bounded, last + 1, false, true, false),
        (&reversed, from - 1, false, false, true),
        (&reversed, from + 1, true, true, true),
        (&reversed, to + 1, true, true, false),
        (&forever, last, true, false, false),
        (&forever, last + 1, false, false, false),
    ] {
        let cert = Certificate::from_der(der).unwrap();
        assert_eq!(cert.starts_after_seconds(at), starts_after, "at {at}");
        for compat in lines() {
            let expected = match times(compat) {
                CertificateTimes::Asn1Compared => asn1,
                CertificateTimes::PosixCompared => posix,
            };
            let found = compat.run(HasExpired(&cert, at)).unwrap();
            assert_eq!(found, expected, "{compat:?} at {at}");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Expiry agrees with verification at the same time: the certificate
    /// has expired exactly where the self-signed certificate fails as
    /// expired, within the years 0 to 9999.
    #[test]
    fn expiry_is_verification_at_that_time(
        start in 0u64..50,
        length in 1u64..50,
        now in 0i64..120,
        compat in prop::sample::select(lines()),
    ) {
        let der = root(&key(1), start * DAY, (start + length) * DAY);
        let cert = Certificate::from_der(&der).unwrap();
        let now = now * i64::try_from(DAY).unwrap();
        let errors = errors_as(&der, &[&der], &[], now, compat);
        let found = compat.run(HasExpired(&cert, now)).unwrap();
        prop_assert_eq!(errors.contains(&(10, 0)), found);
    }

    /// A chain verifies exactly at the times in the intersection of its
    /// validity intervals, and otherwise fails with "not yet valid" or
    /// "expired" at the topmost certificate not valid then. Each interval
    /// is closed at both ends in OpenSSL 4, and open at notAfter in 3.0 to
    /// 3.6.
    #[test]
    fn valid_exactly_on_the_intersection(
        starts in prop::array::uniform3(0u64..50),
        lengths in prop::array::uniform3(1u64..50),
        now in 0i64..120,
        compat in prop::sample::select(lines()),
    ) {
        let interval = |i: usize| (starts[i] * DAY, (starts[i] + lengths[i]) * DAY);
        let (rk, mk, lk) = (key(1), key(2), key(3));
        let root = root(&rk, interval(2).0, interval(2).1);
        let mid = issue("/CN=Mid", &mk, &root, &rk, interval(1), true);
        let leaf = issue("/CN=Leaf", &lk, &mid, &mk, interval(0), false);
        let now = now * i64::try_from(DAY).unwrap();
        let valid = |i: usize| {
            let (from, to) = interval(i);
            let (from, to) = (i64::try_from(from).unwrap(), i64::try_from(to).unwrap());
            from <= now
                && match times(compat) {
                    CertificateTimes::Asn1Compared => now < to,
                    CertificateTimes::PosixCompared => now <= to,
                }
        };
        let found = errors_as(&leaf, &[&root], &[&mid], now, compat);
        if valid(0) && valid(1) && valid(2) {
            prop_assert!(found.is_empty(), "{found:?}");
        } else {
            // Top down, as OpenSSL checks; expiry goes on, so later expiries
            // follow, and "not yet valid" ends it.
            let first = (0..3).rev().find(|&i| !valid(i)).unwrap();
            prop_assert!(matches!(found.first(), Some(&(9 | 10, d)) if d == first), "{found:?}");
        }
    }
}

/// The critical extensions OpenSSL handles, by the dotted OIDs of
/// `X509_supported_extension` (`crypto/x509/v3_purp.c`).
#[test]
fn handled_critical_extensions() {
    let dotted: Vec<String> = HANDLED_CRITICAL
        .iter()
        .map(|id| id.to_dotted().unwrap())
        .collect();
    assert_eq!(
        dotted,
        [
            "2.16.840.1.113730.1.1",
            "2.5.29.15",
            "2.5.29.17",
            "2.5.29.19",
            "2.5.29.32",
            "2.5.29.37",
            "2.5.29.36",
            "1.3.6.1.5.5.7.1.14",
            "2.5.29.30",
            "2.5.29.33",
            "2.5.29.54",
            "1.3.6.1.5.5.7.1.7",
            "1.3.6.1.5.5.7.1.8",
        ]
    );
}

/// The error numbers are OpenSSL's (`include/openssl/x509_vfy.h.in`).
#[test]
fn error_numbers() {
    for (error, code) in [
        (VerifyError::UnableToGetIssuerCert, 2),
        (VerifyError::CertSignatureFailure, 7),
        (VerifyError::CertNotYetValid, 9),
        (VerifyError::CertHasExpired, 10),
        (VerifyError::ErrorInCertNotBeforeField, 13),
        (VerifyError::DepthZeroSelfSignedCert, 18),
        (VerifyError::SelfSignedCertInChain, 19),
        (VerifyError::UnableToGetIssuerCertLocally, 20),
        (VerifyError::PathLengthExceeded, 25),
        (VerifyError::KeyUsageNoCertSign, 32),
        (VerifyError::UnhandledCriticalExtension, 34),
        (VerifyError::HostnameMismatch, 62),
        (VerifyError::EmailMismatch, 63),
        (VerifyError::IpAddressMismatch, 64),
        (VerifyError::InvalidCa, 79),
        (VerifyError::DuplicateExtension, 104),
        (VerifyError::Unspecified, 1),
        (VerifyError::PermittedViolation, 47),
        (VerifyError::ExcludedViolation, 48),
        (VerifyError::SubtreeMinMax, 49),
        (VerifyError::UnsupportedConstraintType, 51),
        (VerifyError::UnsupportedNameSyntax, 53),
    ] {
        assert_eq!(error.code(), code, "{error:?}");
    }
}

/// Error 9's message gained "or the system clock is incorrect" in OpenSSL
/// 3.6 (`crypto/x509/x509_txt.c`).
#[test]
fn not_yet_valid_message() {
    let short = "certificate is not yet valid";
    let long = "certificate is not yet valid or the system clock is incorrect";
    for compat in lines() {
        let expected = match compat {
            Compat::V30 | Compat::V3 => short,
            Compat::V36 | Compat::V4 | Compat::V41 => long,
        };
        assert_eq!(
            message(VerifyError::CertNotYetValid, compat),
            expected,
            "{compat:?}"
        );
    }
}

/// A trusted root with two extensions of one type, 1.2.3.4: OpenSSL 4.1
/// refuses it with error 104 at depth 0, and the lines before verify it
/// (OpenSSL 3.5.9 and 4.1.0 on such a root made with `openssl req -x509`,
/// whose second extension was renamed in the DER). The rename breaks the
/// signature, which is not checked on a trust anchor.
#[test]
fn duplicate_extensions() {
    let (rk, span) = (key(1), (DAY, 100 * DAY));
    let other = |dotted: &str| {
        Extension::new(ExtensionValue::Other {
            oid: ObjectId::from_dotted_opt(dotted).unwrap(),
            der: RawTlv::from_tag_and_contents(tag::IA5_STRING, b"a"),
        })
    };
    let mut template = CertificateTemplate::self_signed(
        &name("/CN=Root"),
        &PkeyPublic::from(&rk),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(span.0, span.1),
        SelfSignedAuthorityKeyId::Written,
    );
    template.extensions = template.extensions.override_with(
        &[other("1.2.3.4"), other("1.2.3.5")].into_iter().collect(),
    );
    let mut der = template.sign(&rk, SignatureAlgorithm::Ed25519).unwrap();
    let (first, second) = (
        [0x06, 0x03, 0x2a, 0x03, 0x04],
        [0x06, 0x03, 0x2a, 0x03, 0x05],
    );
    let at = der.windows(second.len()).position(|w| w == second).unwrap();
    der.get_mut(at..at + second.len())
        .unwrap()
        .copy_from_slice(&first);
    assert!(
        Certificate::from_der(&der)
            .unwrap()
            .has_duplicate_extensions()
    );
    assert!(
        !Certificate::from_der(&root(&rk, span.0, span.1))
            .unwrap()
            .has_duplicate_extensions()
    );
    let now = i64::try_from(10 * DAY).unwrap();
    for compat in lines() {
        let expected: Errors = match compat {
            Compat::V41 => &[(104, 0)],
            Compat::V30 | Compat::V3 | Compat::V36 | Compat::V4 => &[],
        };
        assert_eq!(
            errors_as(&der, &[&der], &[], now, compat),
            expected,
            "{compat:?}"
        );
    }
    assert_eq!(
        message(VerifyError::DuplicateExtension, Compat::default()),
        "Certificate includes more than one instance of a particular extension"
    );
}

/// An issuer's key must be of the type its signature algorithm signs with:
/// an EC root does not issue what an Ed25519 key of the same name signed,
/// nor the other way round, and each issues what its own key signed.
#[test]
fn issuer_key_type() {
    let (ed, span) = (key(1), (DAY, 100 * DAY));
    let ec = Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::P256, &[1; 32]).unwrap(),
    );
    let edwards_root = root(&ed, span.0, span.1);
    let p256_root = CertificateTemplate::self_signed(
        &name("/CN=Root"),
        &PkeyPublic::from(&ec),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(span.0, span.1),
        SelfSignedAuthorityKeyId::Written,
    )
    .sign(
        &ec,
        SignatureAlgorithm::Ecdsa(baldssl_crypto::Algorithm::Sha256),
    )
    .unwrap();
    let certificates = parse(&[&edwards_root, &p256_root]);
    let nodes: Vec<Node<'_, '_>> =
        certificates.iter().map(|c| Node::new(c).unwrap()).collect();

    for (i, issuer) in nodes.iter().enumerate() {
        for (j, subject) in nodes.iter().enumerate() {
            let signs = issuer.key_signs::<AnyProfile>(subject);
            assert_eq!(signs, i == j, "{i} issues {j}");
        }
    }
}

/// Every error, for the tests that range over them.
const ERRORS: [VerifyError; 22] = [
    VerifyError::UnableToGetIssuerCert,
    VerifyError::CertSignatureFailure,
    VerifyError::CertNotYetValid,
    VerifyError::CertHasExpired,
    VerifyError::ErrorInCertNotBeforeField,
    VerifyError::DepthZeroSelfSignedCert,
    VerifyError::SelfSignedCertInChain,
    VerifyError::UnableToGetIssuerCertLocally,
    VerifyError::PathLengthExceeded,
    VerifyError::KeyUsageNoCertSign,
    VerifyError::UnhandledCriticalExtension,
    VerifyError::HostnameMismatch,
    VerifyError::EmailMismatch,
    VerifyError::IpAddressMismatch,
    VerifyError::InvalidCa,
    VerifyError::DuplicateExtension,
    VerifyError::Unspecified,
    VerifyError::PermittedViolation,
    VerifyError::ExcludedViolation,
    VerifyError::SubtreeMinMax,
    VerifyError::UnsupportedConstraintType,
    VerifyError::UnsupportedNameSyntax,
];

/// `Display` is every line's message, except error 9, where it is the
/// shared start of the lines' messages.
#[test]
fn display_is_the_shared_message() {
    for error in ERRORS {
        let shown = error.to_string();
        for compat in lines() {
            let exact = message(error, compat);
            match error {
                VerifyError::CertNotYetValid => {
                    assert!(exact.starts_with(&shown), "{compat:?}");
                }
                VerifyError::UnableToGetIssuerCert
                | VerifyError::CertSignatureFailure
                | VerifyError::CertHasExpired
                | VerifyError::ErrorInCertNotBeforeField
                | VerifyError::DepthZeroSelfSignedCert
                | VerifyError::SelfSignedCertInChain
                | VerifyError::UnableToGetIssuerCertLocally
                | VerifyError::PathLengthExceeded
                | VerifyError::KeyUsageNoCertSign
                | VerifyError::UnhandledCriticalExtension
                | VerifyError::HostnameMismatch
                | VerifyError::EmailMismatch
                | VerifyError::IpAddressMismatch
                | VerifyError::InvalidCa
                | VerifyError::DuplicateExtension
                | VerifyError::Unspecified
                | VerifyError::PermittedViolation
                | VerifyError::ExcludedViolation
                | VerifyError::SubtreeMinMax
                | VerifyError::UnsupportedConstraintType
                | VerifyError::UnsupportedNameSyntax => {
                    assert_eq!(exact, shown, "{compat:?}");
                }
            }
        }
    }
}

/// A system time is the seconds of the Unix epoch to it, rounded down, also
/// before the epoch.
#[test]
fn system_time_seconds() {
    let after = |s: u64, ms: u64| {
        UNIX_EPOCH + Duration::from_secs(s) + Duration::from_millis(ms)
    };
    let before = |s: u64, ms: u64| {
        UNIX_EPOCH - Duration::from_secs(s) - Duration::from_millis(ms)
    };
    assert_eq!(unix_seconds_floor(UNIX_EPOCH), 0);
    assert_eq!(unix_seconds_floor(after(1, 500)), 1);
    assert_eq!(unix_seconds_floor(before(0, 500)), -1);
    assert_eq!(unix_seconds_floor(before(1, 0)), -1);
    assert_eq!(unix_seconds_floor(before(1, 500)), -2);
}

/// A day in seconds, signed, for times on both sides of the epoch.
const SIGNED_DAY: i64 = 86_400;

/// What a verification gives, comparable: the chain's length, or the
/// errors.
fn outcome(verification: Verification<'_, '_>) -> Result<usize, Vec<Reported>> {
    match verification {
        Verification::Verified(chain) => Ok(chain.len()),
        Verification::Failed(failure) => Err(failure.errors),
    }
}

/// Whether verifying `target` at the system time `at` gives what verifying
/// at its rounded seconds gives, for the profile it is applied to.
struct AtSystemTime<'x> {
    /// The trust anchor, DER.
    root: &'x [u8],
    /// The certificate verified, DER.
    target: &'x [u8],
    /// The system time.
    at: std::time::SystemTime,
}

impl WithProfile for AtSystemTime<'_> {
    type Output = bool;

    fn call<P>(self) -> bool
    where
        P: Profile,
    {
        let trusted = parse(&[self.root]);
        let target = Certificate::from_der(self.target).unwrap();
        let store = TrustStore::new(&trusted, &[]).unwrap();
        let by_time = store
            .verify_at::<P, _>(&target, self.at, &StopAtFirst)
            .unwrap();
        let by_seconds = store
            .verify::<P, _>(&target, unix_seconds_floor(self.at), &StopAtFirst)
            .unwrap();
        outcome(by_time) == outcome(by_seconds)
    }
}

proptest! {
    /// Verifying at a system time is verifying at its seconds, rounded
    /// down, on both sides of the chain's validity and of the epoch, for
    /// every release line compiled in.
    #[test]
    fn verify_at_is_verify_at_its_seconds(
        seconds in -2 * SIGNED_DAY..4 * SIGNED_DAY,
        millis in 0u64..1_000,
        compat in prop::sample::select(lines()),
    ) {
        let root_key = key(1);
        let leaf_key = key(2);
        let ca = root(&root_key, 0, 2 * DAY);
        let leaf = issue(
            "/CN=leaf",
            &leaf_key,
            &ca,
            &root_key,
            (DAY, 3 * DAY),
            false,
        );
        let whole = Duration::from_secs(seconds.unsigned_abs());
        let at = if seconds < 0 {
            UNIX_EPOCH - whole + Duration::from_millis(millis)
        } else {
            UNIX_EPOCH + whole + Duration::from_millis(millis)
        };
        prop_assert_eq!(unix_seconds_floor(at), seconds);
        let agrees = compat
            .run(AtSystemTime { root: &ca, target: &leaf, at })
            .unwrap();
        prop_assert!(agrees);
    }
}

/// A self-signed certificate of `k`, signed with `algorithm`.
fn self_signed_with(k: &Pkey, algorithm: SignatureAlgorithm) -> Vec<u8> {
    CertificateTemplate::self_signed(
        &name("/CN=Self"),
        &PkeyPublic::from(k),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(DAY, 2 * DAY),
        SelfSignedAuthorityKeyId::Omitted,
    )
    .sign(k, algorithm)
    .unwrap()
}

/// `der` with the last octet, the signature's last, flipped in its lowest
/// bit.
fn flipped(der: &[u8]) -> Vec<u8> {
    let mut der = der.to_vec();
    if let Some(last) = der.last_mut() {
        *last ^= 1;
    }
    der
}

/// The issuer's key verifies what it signed, and not what another key
/// signed, nor a signature with one bit changed.
#[test]
fn verifies_a_signature_alone() {
    let (ca_key, span) = (key(1), (DAY, 100 * DAY));
    let ca = root(&ca_key, span.0, span.1);
    let leaf = issue("/CN=leaf", &key(2), &ca, &ca_key, span, false);
    let other = root(&key(3), span.0, span.1);
    let tampered = flipped(&leaf);
    let [ca, leaf, other, tampered] =
        <[Certificate<'_>; 4]>::try_from(parse(&[
            &ca, &leaf, &other, &tampered,
        ]))
        .unwrap();
    assert_eq!(ca.verifies(&leaf), Ok(true));
    assert_eq!(ca.verifies(&ca), Ok(true));
    assert_eq!(leaf.verifies(&leaf), Ok(false));
    assert_eq!(other.verifies(&leaf), Ok(false));
    assert_eq!(ca.verifies(&tampered), Ok(false));
}

/// A BIT STRING with unused bits holds no signature, even where the
/// octets would verify.
#[test]
fn unused_bits_do_not_verify() {
    let k = key(1);
    let mut der = self_signed_with(&k, SignatureAlgorithm::Ed25519);
    // An Ed25519 signature is 64 octets, after the unused-bits octet.
    let unused = der.len() - 65;
    assert_eq!(der[unused], 0);
    der[unused] = 1;
    if let Some(last) = der.last_mut() {
        *last &= 0xfe;
    }
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(cert.verifies(&cert), Ok(false));
}

/// Each signature algorithm baldssl signs with: a self-signed certificate
/// verifies under its own key, and not with a signature bit changed.
#[test]
fn verifies_every_algorithm() {
    // A secret of `len` octets, each 5: below every curve's order.
    let typed = |algorithm, len: usize| {
        let secret = vec![5; len];
        Pkey::from(AnyPrivateKey::from_secret(algorithm, &secret).unwrap())
    };
    let rsa = Pkey::generate_vartime(
        &KeySpec::Rsa(RsaKeyParameters {
            bits: 1024,
            e: BigUint::from(65_537u64),
            primes: 2,
        }),
        &mut SeededRandomness::numbered(1),
        &mut (),
    )
    .unwrap();
    let cases = [
        (typed(Algorithm::Ed25519, 32), SignatureAlgorithm::Ed25519),
        (typed(Algorithm::Ed448, 57), SignatureAlgorithm::Ed448),
        (
            typed(Algorithm::P256, 32),
            SignatureAlgorithm::Ecdsa(Hash::Sha256),
        ),
        (
            typed(Algorithm::P384, 48),
            SignatureAlgorithm::Ecdsa(Hash::Sha384),
        ),
        (rsa, SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256)),
    ];
    for (k, algorithm) in cases {
        let der = self_signed_with(&k, algorithm);
        let cert = Certificate::from_der(&der).unwrap();
        assert_eq!(cert.verifies(&cert), Ok(true), "{algorithm:?}");
        let tampered = flipped(&der);
        let bad = Certificate::from_der(&tampered).unwrap();
        assert_eq!(cert.verifies(&bad), Ok(false), "{algorithm:?}");
    }
}
