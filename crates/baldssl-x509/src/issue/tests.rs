//! Issued certificates against the ones OpenSSL writes.
//!
//! Known answers: `req/certificates.txt` of the fixtures
//! (`scripts/gen/certificates.py`): the self-signed certificate `openssl
//! req -x509` writes for every fixture key, three subjects and three
//! (serial, validity) cases. Ed25519 signing is deterministic, so baldssl's
//! Ed25519 certificates are OpenSSL's byte for byte; ECDSA nonces are
//! random in OpenSSL, so an ECDSA certificate matches in its
//! `TBSCertificate`, and each side's signature verifies.

use crate::error::{Error, ExtensionError, ParseError};
use baldssl_core::{
    der::{
        Integer,
        syntax::{Any, BitString, RawTlv, Sequence, Signed, decode, encode},
    },
    encoding::Decodable,
};
use baldssl_crypto::randomness::SeededRandomness;
use baldssl_pkey::{Algorithm, AnyPrivateKey, Pkey, PkeyPublic};
use baldssl_test_utils::{fixture, hex};
use proptest::prelude::*;

mod constrained;
mod leaf;
mod serial;
mod validity;

use super::{
    CertificateTemplate, CopyExtensions, DefaultKeyIdentifiers, ExtensionFile,
    IssuedExtensions, SelfSignedAuthorityKeyId, SerialNumber,
};
use crate::{
    Certificate, CertificationRequest, SignatureAlgorithm,
    cert::Validity,
    dn::DistinguishedName,
    extension::{Extension, ExtensionValue, Extensions},
};

/// The parts of a DER certificate: what is signed, and the signature.
fn split(der: &[u8]) -> (RawTlv, Vec<u8>) {
    let syntax = Sequence((Any, (Any, (BitString, ()))));
    let (tbs, (_, (signature, ()))) = decode(&syntax, der).unwrap();
    (tbs, signature)
}

/// baldssl's certificate against OpenSSL 3.5's, for every fixture line.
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
        let key = Pkey::from(
            AnyPrivateKey::from_secret(algorithm, &hex(f[1])).unwrap(),
        );
        let subject = DistinguishedName::from_test_text(
            core::str::from_utf8(&hex(f[2])).unwrap(),
        );
        let serial =
            SerialNumber::from(Integer::from_sign_magnitude(false, &hex(f[3])));
        let validity = Validity::from_unix_seconds(
            f[4].parse().unwrap(),
            f[5].parse().unwrap(),
        );
        let theirs = hex(f[6]);
        let public = PkeyPublic::from(&key);
        let signature_algorithm = key.default_signature_algorithm().unwrap();
        let ours = CertificateTemplate::self_signed(
            &subject,
            &public,
            serial,
            validity,
            SelfSignedAuthorityKeyId::Written,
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

/// Without an authority key identifier, as OpenSSL 4's default `v3_ca`
/// writes a self-signed certificate, and with one, as OpenSSL 3's does.
#[test]
fn self_signed_authority_key_identifier() {
    let key = Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[7; 32]).unwrap(),
    );
    let public = PkeyPublic::from(&key);
    let subject = DistinguishedName::from_test_text("/CN=x");
    let has_authority = |authority_key_id| {
        CertificateTemplate::self_signed(
            &subject,
            &public,
            SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
            Validity::from_unix_seconds(0, 1),
            authority_key_id,
        )
        .extensions
        .as_slice()
        .iter()
        .any(|e| matches!(e.value, ExtensionValue::AuthorityKeyIdentifier(_)))
    };
    assert!(has_authority(SelfSignedAuthorityKeyId::Written));
    assert!(!has_authority(SelfSignedAuthorityKeyId::Omitted));
}

/// The `basicConstraints` extension OpenSSL 4.1.1 writes for
/// `req -x509 -addext "basicConstraints=critical,CA:TRUE,pathlen:0"`.
const CA_PATH_LENGTH_0: &str = "30120603551d130101ff040830060101ff020100";

/// A self-signed CA template, of OpenSSL 4's default extensions.
fn self_signed_ca() -> CertificateTemplate {
    let key = Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[7; 32]).unwrap(),
    );
    CertificateTemplate::self_signed(
        &DistinguishedName::from_test_text("/CN=ca.example.com"),
        &PkeyPublic::from(&key),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(0, 1),
        SelfSignedAuthorityKeyId::Omitted,
    )
}

/// A path length replaces the basic constraints in their place, critical,
/// as OpenSSL writes them, and leaves every other extension as it was.
#[test]
fn with_path_length() {
    let ca = self_signed_ca();
    let limited = ca.clone().with_path_length(0).unwrap();
    let before = ca.extensions.as_slice();
    let after = limited.extensions.as_slice();
    assert_eq!(before.len(), after.len());
    for (b, a) in before.iter().zip(after) {
        match &a.value {
            ExtensionValue::BasicConstraints { .. } => {
                assert_eq!(a.to_raw().as_bytes(), hex(CA_PATH_LENGTH_0));
            }
            ExtensionValue::SubjectKeyIdentifier(_)
            | ExtensionValue::AuthorityKeyIdentifier(_)
            | ExtensionValue::KeyUsage(_)
            | ExtensionValue::SubjectAltName(_)
            | ExtensionValue::ExtendedKeyUsage(_)
            | ExtensionValue::NameConstraints(_)
            | ExtensionValue::Other { .. } => assert_eq!(a, b),
        }
    }
    assert_eq!(
        CertificateTemplate {
            extensions: ca.extensions.clone(),
            ..limited.clone()
        },
        ca
    );
    // The last one given wins, and the largest length encodes.
    let twice = limited.with_path_length(u64::MAX).unwrap();
    assert!(twice.extensions.iter().any(|e| e.value
        == ExtensionValue::BasicConstraints {
            ca: true,
            path_length: Some(u64::MAX),
        }));
}

/// Without basic constraints saying CA, a path length is refused.
#[test]
fn path_length_needs_a_ca() {
    let refused = Err(Error::from(ExtensionError::PathLengthWithoutCa));
    let none = CertificateTemplate {
        extensions: Extensions::new(),
        ..self_signed_ca()
    };
    assert_eq!(none.with_path_length(0), refused);
    let leaf = CertificateTemplate {
        extensions: [Extension::critical(ExtensionValue::BasicConstraints {
            ca: false,
            path_length: None,
        })]
        .into_iter()
        .collect(),
        ..self_signed_ca()
    };
    assert_eq!(leaf.with_path_length(0), refused);
}

/// No extension given, the key identifiers added as `key_identifiers`
/// says.
fn no_extensions(key_identifiers: DefaultKeyIdentifiers) -> IssuedExtensions {
    IssuedExtensions {
        extensions: Extensions::new(),
        extension_file: ExtensionFile::Absent,
        key_identifiers,
    }
}

/// baldssl's certificate for a request against the one `openssl x509 -req`
/// of each release line issues: `x509-req/issued-<line>.txt` of the
/// fixtures (`scripts/gen/issued.py`), one CA per curve and every fixture
/// key as the subject, the CA's own key included.
#[test]
fn issued_matches_openssl() {
    issued_matches(
        "x509-req/issued-v30.txt",
        DefaultKeyIdentifiers::AtSigningWithExtensions,
    );
    issued_matches("x509-req/issued-v3.txt", DefaultKeyIdentifiers::AtSigning);
    issued_matches(
        "x509-req/issued-v4.txt",
        DefaultKeyIdentifiers::FromConfiguration,
    );
}

/// The certificates of the fixture `file`, recorded from a release line
/// that adds key identifiers as `key_identifiers` says, against baldssl's.
fn issued_matches(file: &str, key_identifiers: DefaultKeyIdentifiers) {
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
            let ca_key = Pkey::from(
                AnyPrivateKey::from_secret(algorithm, &hex(f[1])).unwrap(),
            );
            let ca_der = hex(f[2]);
            let ca = Certificate::from_der(&ca_der).unwrap();
            let request = CertificationRequest::decode(&hex(f[3])).unwrap();
            let theirs = hex(f[4]);
            let validity = Certificate::from_der(&theirs).unwrap().validity;
            let signature_algorithm =
                ca_key.default_signature_algorithm().unwrap();
            let ours = CertificateTemplate::issued(
                &request,
                &ca,
                &ca_key,
                SerialNumber::from(Integer::from_sign_magnitude(
                    false,
                    &[1, 2],
                )),
                validity,
                &no_extensions(key_identifiers),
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
            let ca_public = PkeyPublic::from(&ca_key);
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
    let other = Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[9; 32]).unwrap(),
    );
    assert!(
        CertificateTemplate::issued(
            &request,
            &ca,
            &other,
            SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
            Validity::from_unix_seconds(0, 1),
            &no_extensions(DefaultKeyIdentifiers::AtSigning),
        )
        .is_err()
    );
}

/// A CA certificate without a subject key identifier is refused: OpenSSL
/// would name the issuer and serial in the authority key identifier.
#[test]
fn issued_needs_a_ca_key_identifier() {
    let ca_key = Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[5; 32]).unwrap(),
    );
    let name = |subj: &[u8]| {
        DistinguishedName::from_test_text(core::str::from_utf8(subj).unwrap())
    };
    let mut ca = CertificateTemplate::self_signed(
        &name(b"/CN=CA"),
        &PkeyPublic::from(&ca_key),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(0, 1),
        SelfSignedAuthorityKeyId::Written,
    );
    ca.extensions = crate::extension::Extensions::new();
    let ca_der = ca.sign(&ca_key, SignatureAlgorithm::Ed25519).unwrap();
    let ca = Certificate::from_der(&ca_der).unwrap();
    let leaf = Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[6; 32]).unwrap(),
    );
    let request = CertificationRequest::sign(
        &name(b"/CN=leaf"),
        &leaf,
        SignatureAlgorithm::Ed25519,
        &Extensions::new(),
    )
    .unwrap();
    let refused = |issued: Result<CertificateTemplate, Error>| {
        matches!(
            issued,
            Err(Error::Core(baldssl_core::Error::Unsupported(_)))
        )
    };
    let serial =
        || SerialNumber::from(Integer::from_sign_magnitude(false, &[2]));
    let validity = || Validity::from_unix_seconds(0, 1);
    let issued = |key_identifiers| {
        CertificateTemplate::issued(
            &request,
            &ca,
            &ca_key,
            serial(),
            validity(),
            &no_extensions(key_identifiers),
        )
    };
    // At signing (3.2 to 3.6) and from the configuration (4) alike. 3.0
    // adds no key identifier to a certificate without extensions, so it
    // has none to look for.
    assert!(!refused(issued(
        DefaultKeyIdentifiers::AtSigningWithExtensions
    )));
    assert!(refused(issued(DefaultKeyIdentifiers::AtSigning)));
    assert!(refused(issued(DefaultKeyIdentifiers::FromConfiguration)));
}

/// Any INTEGER is a serial number, as OpenSSL writes them: zero, negative
/// and longer than 20 octets included, and its encoding is DER's.
#[test]
fn serial_numbers() {
    let der = |s: &SerialNumber| encode(&Signed, s.as_integer());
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
/// section 4.1.2.2 asks.
#[test]
fn random_serials() {
    let mut randomness = SeededRandomness::numbered(1);
    for _ in 0..64 {
        let serial = SerialNumber::random(&mut randomness).unwrap();
        assert!(!serial.as_integer().is_negative());
        let bytes = serial.as_integer().magnitude();
        assert!(bytes.len() <= 20);
        assert!(bytes.len() < 20 || bytes[0] < 0x80);
    }
}

/// A random serial is a function of its randomness: the same seed gives
/// the same serial, and another seed another.
#[test]
fn random_serial_is_a_function_of_the_seed() {
    let serial = |seed: u8| {
        let mut randomness = SeededRandomness::new(&[seed; 32]).unwrap();
        SerialNumber::random(&mut randomness).unwrap()
    };
    assert_eq!(serial(1), serial(1));
    assert_ne!(serial(1), serial(2));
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
        Err(Error::Parse(ParseError::CopyMode { .. }))
    ));
}

/// `-set_serial` as `s2i_ASN1_INTEGER` reads it; the expected values are
/// what `openssl x509 -serial` printed of OpenSSL 3.5.10's and 4.1.1's
/// certificates.
#[test]
fn set_serial_values() {
    let s = |v: &str| v.parse::<SerialNumber>().ok();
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
        assert_eq!(s(text), Some(n(negative, magnitude)), "{text}");
    }
    for bad in ["", "-", "0x", "+5", " 5", "5 ", "0x 5", "12a", "0xg"] {
        assert!(
            matches!(
                bad.parse::<SerialNumber>(),
                Err(Error::Parse(ParseError::SerialNumber { .. }))
            ),
            "{bad:?}"
        );
    }
}

/// The line limit `load_serial` (`apps/lib/apps.c`) gives
/// `a2i_ASN1_INTEGER`: a buffer of 1024, less the NUL.
const LINE: usize = 1023;

/// A serial file's number is read as `a2i_ASN1_INTEGER` reads it,
/// incremented, and written back as `i2a_ASN1_INTEGER` writes it. Every
/// answer is what `openssl x509 -req -CAserial` left in the file (less
/// `save_serial`'s newline), in 3.5.10 and 4.1.1 alike.
#[test]
fn a2i_and_i2a() {
    let ff20 = format!("{}\n", "FF".repeat(20));
    let carried = format!("01{}", "00".repeat(20));
    for (held, written) in [
        ("0A\n", "0B"),
        ("ff", "0100"),
        ("0A", "0B"),
        ("0a\n", "0B"),
        ("0A\r\n", "0B"),
        ("0A\r\r\n", "0B"),
        ("0A\n0B\n", "0B"),
        ("0A\n\n", "0B"),
        ("0A zz\n", "0B"),
        ("000A\n", "0B"),
        ("00\n", "01"),
        ("0A0\\\n0C\n", "0A0D"),
        (ff20.as_str(), carried.as_str()),
    ] {
        let next = SerialNumber::following_a2i_opt(held.as_bytes(), LINE);
        assert_eq!(
            next.map(|n| n.to_i2a()).as_deref(),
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
            SerialNumber::following_a2i_opt(bad.as_bytes(), LINE),
            None,
            "{bad:?}"
        );
    }
}

/// Zero and negative numbers, as `i2a_ASN1_INTEGER` writes them.
#[test]
fn i2a_signs() {
    let n = |negative, m: &[u8]| {
        SerialNumber::from(Integer::from_sign_magnitude(negative, m))
    };
    assert_eq!(n(false, &[]).to_i2a(), "00");
    assert_eq!(n(true, &[5]).to_i2a(), "-05");
}

proptest! {
    /// A line longer than the limit is cut there: an even number of
    /// digits up to the limit reads whole.
    #[test]
    fn a2i_lines_up_to_the_limit(pairs in 1usize..=511) {
        let held = format!("{}\n", "AB".repeat(pairs));
        prop_assert!(SerialNumber::following_a2i_opt(held.as_bytes(), LINE).is_some());
    }
}

/// 1024 digits read as 1023 at the limit of `load_serial`, an odd count,
/// which fails; with a smaller limit, the cut comes earlier.
#[test]
fn a2i_line_limit() {
    let long = format!("{}\n", "AB".repeat(512));
    assert_eq!(SerialNumber::following_a2i_opt(long.as_bytes(), LINE), None);
    assert_eq!(SerialNumber::following_a2i_opt(b"ABCD\n", 3), None);
    assert!(SerialNumber::following_a2i_opt(b"ABCD\n", 4).is_some());
}

/// Past 35 bytes, `i2a_ASN1_INTEGER` continues the number on the next
/// line, as OpenSSL 3.5.10 and 4.1.1 wrote it from `AB` 36 times; and the
/// text cannot be read back, as in OpenSSL.
#[test]
fn long_i2a() {
    let held = format!("{}\n", "AB".repeat(36));
    let next = SerialNumber::following_a2i_opt(held.as_bytes(), LINE).unwrap();
    let written = next.to_i2a();
    assert_eq!(written, format!("{}\\\nAC", "AB".repeat(35)));
    let file = format!("{written}\n");
    assert_eq!(SerialNumber::following_a2i_opt(file.as_bytes(), LINE), None);
}
