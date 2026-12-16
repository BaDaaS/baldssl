//! Issued certificates against the ones OpenSSL writes.
//!
//! Known answers: `req/certificates.txt` of the fixtures
//! (`scripts/gen/certificates.py`): the self-signed certificate `openssl
//! req -x509` writes for every fixture key, three subjects and three
//! (serial, validity) cases. Ed25519 signing is deterministic, so baldssl's
//! Ed25519 certificates are OpenSSL's byte for byte; ECDSA nonces are
//! random in OpenSSL, so an ECDSA certificate matches in its
//! `TBSCertificate`, and each side's signature verifies.

use baldssl_core::{
    Error,
    der::{
        Integer,
        syntax::{Any, BitString, RawTlv, Sequence, decode},
    },
    encoding::Decodable,
};
use baldssl_pkey::{Algorithm, AnyPrivateKey, PublicKey};
use baldssl_test_utils::{fixture, hex};
use proptest::prelude::*;

use super::{
    CertificateTemplate, CopyExtensions, IssuedExtensions, SerialNumber,
};
#[cfg(feature = "openssl-4")]
use crate::OpenSsl4;
#[cfg(feature = "openssl-3-0")]
use crate::OpenSsl30;
#[cfg(feature = "openssl-3-5")]
use crate::OpenSsl35;
#[cfg(feature = "openssl-3-6")]
use crate::OpenSsl36;
#[cfg(feature = "openssl-4-1")]
use crate::OpenSsl41;
use crate::{
    Certificate, CertificationRequest, Profile, SignatureAlgorithm,
    cert::Validity,
    dn::{DistinguishedName, InputEncoding, RdnMode, UTF8_ONLY},
    extension::{ExtensionValue, Extensions},
    profile::AnyProfile,
};

/// The parts of a DER certificate: what is signed, and the signature.
fn split(der: &[u8]) -> (RawTlv, Vec<u8>) {
    let syntax = Sequence((Any, (Any, (BitString, ()))));
    let (tbs, (_, (signature, ()))) = decode(&syntax, der).unwrap();
    (tbs, signature)
}

/// baldssl's certificate against OpenSSL 3.5's, for every fixture line.
#[cfg(feature = "openssl-3-5")]
#[test]
fn matches_openssl() {
    let mut count = 0;
    for line in fixture("req/certificates.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split(' ').collect();
        let algorithm = match f[0] {
            "P-256" => Algorithm::P256,
            "P-384" => Algorithm::P384,
            "P-521" => Algorithm::P521,
            _ => Algorithm::Ed25519,
        };
        let key = AnyPrivateKey::from_secret(algorithm, &hex(f[1])).unwrap();
        let subject = DistinguishedName::from_subj(
            &hex(f[2]),
            InputEncoding::Latin1,
            RdnMode::MultiValued,
            UTF8_ONLY,
        )
        .unwrap()
        .name;
        let serial =
            SerialNumber::from(Integer::from_sign_magnitude(false, &hex(f[3])));
        let validity = Validity::from_unix_seconds(
            f[4].parse().unwrap(),
            f[5].parse().unwrap(),
        );
        let theirs = hex(f[6]);
        let public = PublicKey::from(&key);
        let signature_algorithm = key.default_signature_algorithm();
        let ours = CertificateTemplate::self_signed::<OpenSsl35>(
            &subject, &public, serial, validity,
        )
        .sign(&key, signature_algorithm)
        .unwrap();
        let what = format!("{line:.60}");
        if signature_algorithm == SignatureAlgorithm::Ed25519 {
            assert_eq!(ours, theirs, "{what}: byte for byte");
        }
        let (our_tbs, our_signature) = split(&ours);
        let (their_tbs, their_signature) = split(&theirs);
        assert_eq!(our_tbs, their_tbs, "{what}: TBSCertificate");
        for signature in [our_signature, their_signature] {
            assert!(
                public.verify(
                    signature_algorithm,
                    our_tbs.as_bytes(),
                    &signature
                ),
                "{what}: signature"
            );
        }
        count += 1;
    }
    assert_eq!(count, 144);
}

/// OpenSSL 4's default `v3_ca` leaves the authority key identifier out of
/// a self-signed certificate; OpenSSL 3's (and 3.0's) puts it in.
#[test]
fn authority_key_identifier_by_release() {
    let key = AnyPrivateKey::from_secret(Algorithm::Ed25519, &[7; 32]).unwrap();
    let public = PublicKey::from(&key);
    let subject = DistinguishedName::from_subj(
        b"/CN=x",
        InputEncoding::Latin1,
        RdnMode::MultiValued,
        UTF8_ONLY,
    )
    .unwrap()
    .name;
    let has_authority = |template: CertificateTemplate| {
        template.extensions.as_slice().iter().any(|e| {
            matches!(e.value, ExtensionValue::AuthorityKeyIdentifier(_))
        })
    };
    let serial =
        || SerialNumber::from(Integer::from_sign_magnitude(false, &[1]));
    let validity = || Validity::from_unix_seconds(0, 1);
    #[cfg(feature = "openssl-3-0")]
    assert!(has_authority(
        CertificateTemplate::self_signed::<OpenSsl30>(
            &subject,
            &public,
            serial(),
            validity(),
        )
    ));
    #[cfg(feature = "openssl-3-5")]
    assert!(has_authority(
        CertificateTemplate::self_signed::<OpenSsl35>(
            &subject,
            &public,
            serial(),
            validity(),
        )
    ));
    #[cfg(feature = "openssl-3-6")]
    assert!(has_authority(
        CertificateTemplate::self_signed::<OpenSsl36>(
            &subject,
            &public,
            serial(),
            validity(),
        )
    ));
    #[cfg(feature = "openssl-4")]
    assert!(!has_authority(
        CertificateTemplate::self_signed::<OpenSsl4>(
            &subject,
            &public,
            serial(),
            validity(),
        )
    ));
    #[cfg(feature = "openssl-4-1")]
    assert!(!has_authority(
        CertificateTemplate::self_signed::<OpenSsl41>(
            &subject,
            &public,
            serial(),
            validity(),
        )
    ));
}

/// baldssl's certificate for a request against the one `openssl x509 -req`
/// of each release line issues: `x509-req/issued-<line>.txt` of the
/// fixtures (`scripts/gen/issued.py`), one CA per curve and every fixture
/// key as the subject, the CA's own key included.
#[test]
fn issued_matches_openssl() {
    #[cfg(feature = "openssl-3-0")]
    issued_matches::<OpenSsl30>("x509-req/issued-v30.txt");
    #[cfg(feature = "openssl-3-5")]
    issued_matches::<OpenSsl35>("x509-req/issued-v3.txt");
    #[cfg(feature = "openssl-4")]
    issued_matches::<OpenSsl4>("x509-req/issued-v4.txt");
    #[cfg(feature = "openssl-4-1")]
    issued_matches::<OpenSsl41>("x509-req/issued-v4.txt");
}

/// The certificates of the fixture `file`, recorded from the release line
/// `P`, against baldssl's.
#[allow(
    dead_code,
    reason = "unused when none of the lines with a fixture is compiled in"
)]
fn issued_matches<P>(file: &str)
where
    P: Profile,
{
    {
        let mut count = 0;
        for line in fixture(file).lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = line.split(' ').collect();
            let algorithm = match f[0] {
                "P-256" => Algorithm::P256,
                "P-384" => Algorithm::P384,
                "P-521" => Algorithm::P521,
                _ => Algorithm::Ed25519,
            };
            let ca_key =
                AnyPrivateKey::from_secret(algorithm, &hex(f[1])).unwrap();
            let ca_der = hex(f[2]);
            let ca = Certificate::from_der(&ca_der).unwrap();
            let request = CertificationRequest::decode(&hex(f[3])).unwrap();
            let theirs = hex(f[4]);
            let validity = Certificate::from_der(&theirs).unwrap().validity;
            let signature_algorithm = ca_key.default_signature_algorithm();
            let ours = CertificateTemplate::issued::<P>(
                &request,
                &ca,
                &ca_key,
                SerialNumber::from(Integer::from_sign_magnitude(
                    false,
                    &[1, 2],
                )),
                validity,
                &IssuedExtensions::default(),
            )
            .unwrap()
            .sign(&ca_key, signature_algorithm)
            .unwrap();
            let what = format!("{file} {count}");
            if signature_algorithm == SignatureAlgorithm::Ed25519 {
                assert_eq!(ours, theirs, "{what}: byte for byte");
            }
            let (our_tbs, our_signature) = split(&ours);
            let (their_tbs, their_signature) = split(&theirs);
            assert_eq!(our_tbs, their_tbs, "{what}: TBSCertificate");
            let ca_public = PublicKey::from(&ca_key);
            for signature in [our_signature, their_signature] {
                assert!(
                    ca_public.verify(
                        signature_algorithm,
                        our_tbs.as_bytes(),
                        &signature
                    ),
                    "{what}: signature"
                );
            }
            count += 1;
        }
        assert_eq!(count, 64, "{file}");
    }
}

/// A CA key that is not the CA certificate's is refused, as OpenSSL does.
#[test]
fn issued_needs_the_ca_key() {
    let line = fixture("x509-req/issued-v3.txt")
        .lines()
        .find(|l| !l.starts_with('#'))
        .unwrap()
        .to_owned();
    let f: Vec<&str> = line.split(' ').collect();
    let ca_der = hex(f[2]);
    let ca = Certificate::from_der(&ca_der).unwrap();
    let request = CertificationRequest::decode(&hex(f[3])).unwrap();
    let other =
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[9; 32]).unwrap();
    assert!(
        CertificateTemplate::issued::<AnyProfile>(
            &request,
            &ca,
            &other,
            SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
            Validity::from_unix_seconds(0, 1),
            &IssuedExtensions::default(),
        )
        .is_err()
    );
}

/// A CA certificate without a subject key identifier is refused: OpenSSL
/// would name the issuer and serial in the authority key identifier.
#[test]
fn issued_needs_a_ca_key_identifier() {
    let ca_key =
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[5; 32]).unwrap();
    let name = |subj: &[u8]| {
        DistinguishedName::from_subj(
            subj,
            InputEncoding::Latin1,
            RdnMode::MultiValued,
            UTF8_ONLY,
        )
        .unwrap()
        .name
    };
    let mut ca = CertificateTemplate::self_signed::<AnyProfile>(
        &name(b"/CN=CA"),
        &PublicKey::from(&ca_key),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(0, 1),
    );
    ca.extensions = crate::extension::Extensions::new();
    let ca_der = ca.sign(&ca_key, SignatureAlgorithm::Ed25519).unwrap();
    let ca = Certificate::from_der(&ca_der).unwrap();
    let leaf =
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[6; 32]).unwrap();
    let request = CertificationRequest::sign(
        &name(b"/CN=leaf"),
        &leaf,
        SignatureAlgorithm::Ed25519,
        &Extensions::new(),
    )
    .unwrap();
    let refused = |issued: Result<CertificateTemplate, Error>| {
        matches!(issued, Err(Error::Unsupported(_)))
    };
    let serial =
        || SerialNumber::from(Integer::from_sign_magnitude(false, &[2]));
    let validity = || Validity::from_unix_seconds(0, 1);
    let extensions = IssuedExtensions::default();
    // At signing (3.2 to 3.6) and from the configuration (4) alike. 3.0
    // adds no key identifier to a certificate without extensions, so it
    // has none to look for.
    #[cfg(feature = "openssl-3-0")]
    assert!(!refused(CertificateTemplate::issued::<OpenSsl30>(
        &request,
        &ca,
        &ca_key,
        serial(),
        validity(),
        &extensions,
    )));
    #[cfg(feature = "openssl-3-5")]
    assert!(refused(CertificateTemplate::issued::<OpenSsl35>(
        &request,
        &ca,
        &ca_key,
        serial(),
        validity(),
        &extensions,
    )));
    #[cfg(feature = "openssl-3-6")]
    assert!(refused(CertificateTemplate::issued::<OpenSsl36>(
        &request,
        &ca,
        &ca_key,
        serial(),
        validity(),
        &extensions,
    )));
    #[cfg(feature = "openssl-4")]
    assert!(refused(CertificateTemplate::issued::<OpenSsl4>(
        &request,
        &ca,
        &ca_key,
        serial(),
        validity(),
        &extensions,
    )));
    #[cfg(feature = "openssl-4-1")]
    assert!(refused(CertificateTemplate::issued::<OpenSsl41>(
        &request,
        &ca,
        &ca_key,
        serial(),
        validity(),
        &extensions,
    )));
}

/// Any INTEGER is a serial number, as OpenSSL writes them: zero, negative
/// and longer than 20 octets included, and its encoding is DER's.
#[test]
fn serial_numbers() {
    let der = |s: &SerialNumber| {
        baldssl_core::der::syntax::encode(
            &baldssl_core::der::syntax::Signed,
            s.as_integer(),
        )
    };
    let n = |negative, m: &[u8]| {
        SerialNumber::from(Integer::from_sign_magnitude(negative, m))
    };
    assert_eq!(der(&n(false, &[])), [0x02, 0x01, 0x00]);
    assert_eq!(der(&n(false, &[0x80])), [0x02, 0x02, 0x00, 0x80]);
    assert_eq!(der(&n(true, &[0x80])), [0x02, 0x01, 0x80]);
    assert_eq!(der(&n(true, &[5])), [0x02, 0x01, 0xfb]);
    assert_eq!(der(&n(false, &[0x80; 20])).len(), 2 + 21);
}

/// Random serials are positive and at most 20 octets, as RFC 5280
/// section 4.1.2.2 requires.
#[test]
fn random_serials() {
    for _ in 0..64 {
        let serial = SerialNumber::random().unwrap();
        assert!(!serial.as_integer().is_negative());
        let bytes = serial.as_integer().magnitude();
        assert!(bytes.len() <= 20);
        assert!(bytes.len() < 20 || bytes[0] < 0x80);
    }
}

/// `-copy_extensions` names, in any case, as OpenSSL's `set_ext_copy`.
#[test]
fn copy_extension_modes() {
    for (name, mode) in [
        ("none", CopyExtensions::None),
        ("COPY", CopyExtensions::Copy),
        ("CopyAll", CopyExtensions::CopyAll),
    ] {
        assert_eq!(name.parse::<CopyExtensions>(), Ok(mode), "{name}");
    }
    assert!(matches!(
        "all".parse::<CopyExtensions>(),
        Err(baldssl_core::Error::Usage(_))
    ));
}

/// `-set_serial` as `s2i_ASN1_INTEGER` reads it; the expected values are
/// what `openssl x509 -serial` printed of OpenSSL 3.5.10's and 4.1.1's
/// certificates.
#[test]
fn set_serial_values() {
    let s = |v: &str| v.parse::<SerialNumber>();
    let n = |negative, m: &[u8]| {
        SerialNumber::from(Integer::from_sign_magnitude(negative, m))
    };
    for (text, negative, magnitude) in [
        ("258", false, &[1u8, 2][..]),
        ("0x0102", false, &[1, 2]),
        ("0X1f", false, &[0x1f]),
        ("00012", false, &[0x0c]),
        ("0x00ff", false, &[0xff]),
        ("128", false, &[0x80]),
        ("18446744073709551616", false, &[1, 0, 0, 0, 0, 0, 0, 0, 0]),
        ("--5", true, &[5]),
        ("0x-5", true, &[5]),
        ("-0x80", true, &[0x80]),
        ("-0", false, &[]),
        ("--0", false, &[]),
        ("-0x0", false, &[]),
        ("-00", false, &[]),
        ("0", false, &[]),
    ] {
        assert_eq!(s(text), Ok(n(negative, magnitude)), "{text}");
    }
    for bad in ["", "-", "0x", "+5", " 5", "5 ", "0x 5", "12a", "0xg"] {
        assert!(matches!(s(bad), Err(Error::Usage(_))), "{bad:?}");
    }
}

/// A serial file's number is read as `a2i_ASN1_INTEGER` reads it,
/// incremented, and written back as `save_serial` writes it. Every answer
/// is what `openssl x509 -req -CAserial` left in the file, in 3.5.10 and
/// 4.1.1 alike.
#[test]
fn serial_files() {
    let ff20 = format!("{}\n", "FF".repeat(20));
    let carried = format!("01{}\n", "00".repeat(20));
    for (held, written) in [
        ("0A\n", "0B\n"),
        ("ff", "0100\n"),
        ("0A", "0B\n"),
        ("0a\n", "0B\n"),
        ("0A\r\n", "0B\n"),
        ("0A\r\r\n", "0B\n"),
        ("0A\n0B\n", "0B\n"),
        ("0A\n\n", "0B\n"),
        ("0A zz\n", "0B\n"),
        ("000A\n", "0B\n"),
        ("00\n", "01\n"),
        ("0A0\\\n0C\n", "0A0D\n"),
        (ff20.as_str(), carried.as_str()),
    ] {
        let next = SerialNumber::following_file_opt(held.as_bytes());
        assert_eq!(
            next.map(|n| n.to_serial_file()).as_deref(),
            Some(written),
            "{held:?}"
        );
    }
    for bad in [
        "",
        "\n",
        "xyz\n",
        "ABC\n",
        " 0A \n",
        "-05\n",
        "0\n",
        "0A0B\\\n0C\n",
    ] {
        assert_eq!(
            SerialNumber::following_file_opt(bad.as_bytes()),
            None,
            "{bad:?}"
        );
    }
}

proptest! {
    /// A line longer than `BIO_gets` reads is cut at 1023 bytes: an even
    /// number of digits up to the limit reads whole, and 1024 digits read
    /// as 1023, an odd count, which fails.
    #[test]
    fn serial_lines_are_cut(pairs in 1usize..=511) {
        let held = format!("{}\n", "AB".repeat(pairs));
        prop_assert!(SerialNumber::following_file_opt(held.as_bytes()).is_some());
    }
}

/// Past 35 bytes, `save_serial` continues the number on the next line,
/// as OpenSSL 3.5.10 and 4.1.1 wrote it from `AB` 36 times; and the file
/// cannot be read back, as in OpenSSL.
#[test]
fn long_serial_files() {
    let held = format!("{}\n", "AB".repeat(36));
    let next = SerialNumber::following_file_opt(held.as_bytes()).unwrap();
    let written = next.to_serial_file();
    assert_eq!(written, format!("{}\\\nAC\n", "AB".repeat(35)));
    assert_eq!(SerialNumber::following_file_opt(written.as_bytes()), None);
}

#[test]
fn serial_line_limit() {
    let long = format!("{}\n", "AB".repeat(512));
    assert_eq!(SerialNumber::following_file_opt(long.as_bytes()), None);
}
