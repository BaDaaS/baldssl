//! Issued certificates against the ones OpenSSL writes.
//!
//! Known answers: `req/certificates.txt` of the fixtures
//! (`scripts/gen/certificates.py`): the self-signed certificate `openssl
//! req -x509` writes for every fixture key, three subjects and three
//! (serial, validity) cases. Ed25519 signing is deterministic, so baldssl's
//! Ed25519 certificates are OpenSSL's byte for byte; ECDSA nonces are
//! random in OpenSSL, so an ECDSA certificate matches in its
//! `TBSCertificate`, and each side's signature verifies.

use crate::error::{Error, ParseError};
use baldssl_core::{
    der::{
        Integer,
        syntax::{Any, BitString, RawTlv, Sequence, Signed, decode, encode},
    },
    encoding::Decodable,
};
use baldssl_crypto::randomness::SeededRandomness;
use baldssl_pkey::{Algorithm, AnyPrivateKey, PublicKey};
use baldssl_test_utils::{fixture, hex};

use super::{
    CertificateTemplate, CopyExtensions, DefaultKeyIdentifiers, ExtensionFile,
    IssuedExtensions, SelfSignedAuthorityKeyId, SerialNumber,
};
use crate::{
    Certificate, CertificationRequest, SignatureAlgorithm,
    cert::Validity,
    dn::DistinguishedName,
    extension::{ExtensionValue, Extensions},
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
        let key = AnyPrivateKey::from_secret(algorithm, &hex(f[1])).unwrap();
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
        let public = PublicKey::from(&key);
        let signature_algorithm = key.default_signature_algorithm();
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
    let key = AnyPrivateKey::from_secret(Algorithm::Ed25519, &[7; 32]).unwrap();
    let public = PublicKey::from(&key);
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
            let ca_key =
                AnyPrivateKey::from_secret(algorithm, &hex(f[1])).unwrap();
            let ca_der = hex(f[2]);
            let ca = Certificate::from_der(&ca_der).unwrap();
            let request = CertificationRequest::decode(&hex(f[3])).unwrap();
            let theirs = hex(f[4]);
            let validity = Certificate::from_der(&theirs).unwrap().validity;
            let signature_algorithm = ca_key.default_signature_algorithm();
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
    let ca_key =
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[5; 32]).unwrap();
    let name = |subj: &[u8]| {
        DistinguishedName::from_test_text(core::str::from_utf8(subj).unwrap())
    };
    let mut ca = CertificateTemplate::self_signed(
        &name(b"/CN=CA"),
        &PublicKey::from(&ca_key),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(0, 1),
        SelfSignedAuthorityKeyId::Written,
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

/// The successor of a serial file's number, of any length: OpenSSL writes
/// past 20 octets as well.
#[test]
fn following_hex() {
    let positive =
        |m: &[u8]| SerialNumber::from(Integer::from_sign_magnitude(false, m));
    for (held, next) in [("0A", &[0x0b][..]), ("ff", &[1, 0]), ("0", &[1])] {
        let serial = SerialNumber::following_hex(held).unwrap();
        assert_eq!(serial, positive(next), "{held}");
    }
    for bad in ["", " 0A", "xyz", "0x10"] {
        assert!(
            matches!(
                SerialNumber::following_hex(bad),
                Err(Error::Core(baldssl_core::Error::Invalid(_)))
            ),
            "{bad:?}"
        );
    }
    // The successor of 20 octets of ones carries into a 21st octet.
    let carries = "FF".repeat(20);
    let mut expected = vec![1u8];
    expected.extend([0u8; 20]);
    assert_eq!(
        SerialNumber::following_hex(&carries).unwrap(),
        positive(&expected)
    );
}
