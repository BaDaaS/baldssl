//! Certificate requests against the ones OpenSSL writes.
//!
//! Known answers: `req/requests.txt` of the fixtures
//! (`scripts/gen/requests.py`): the request `openssl req -new` writes for
//! every fixture key and three subjects. Ed25519 signing is deterministic,
//! so baldssl's Ed25519 requests are OpenSSL's byte for byte; ECDSA nonces
//! are random in OpenSSL, so an ECDSA request matches everywhere but in the
//! signature, and OpenSSL's verifies under baldssl.

use crate::error::Error;
use baldssl_core::encoding::{Decodable, Encodable};
use baldssl_crypto::hash::Algorithm as Hash;
use baldssl_pkey::{Algorithm, AnyPrivateKey, Pkey};
use baldssl_test_utils::{fixture, hex};

use std::net::{IpAddr, Ipv4Addr};

use super::{CertificationRequest, LeafRequest, SignatureAlgorithm};
use crate::{
    Certificate, CertificateTemplate, Leaf, LeafPurpose, LeafSubject,
    SerialNumber, Validity,
    dn::DistinguishedName,
    extension::{Extensions, GeneralName},
    issue::{LeafExtensions, SERVER_WITHOUT_NAME},
    test_vectors::{
        CA, CA_SECRET, CLIENT_REQUEST, LEAF_SECRET, NOT_AFTER, NOT_BEFORE,
        SERVER, SERVER_REQUEST,
    },
};

/// One fixture line: the key, the subject argument, OpenSSL's request.
struct Case {
    /// The key's algorithm.
    algorithm: Algorithm,
    /// The key the request is signed with.
    key: Pkey,
    /// The bytes of the `-subj` argument.
    subject: Vec<u8>,
    /// The request OpenSSL writes, DER.
    openssl: Vec<u8>,
}

fn cases() -> Vec<Case> {
    fixture("req/requests.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split(' ').collect();
            let algorithm = match f[0] {
                "P-256" => Algorithm::P256,
                "P-384" => Algorithm::P384,
                "P-521" => Algorithm::P521,
                _ => Algorithm::Ed25519,
            };
            Case {
                algorithm,
                key: Pkey::from(
                    AnyPrivateKey::from_secret(algorithm, &hex(f[1])).unwrap(),
                ),
                subject: hex(f[2]),
                openssl: hex(f[3]),
            }
        })
        .collect()
}

fn subject(arg: &[u8]) -> DistinguishedName {
    DistinguishedName::from_test_text(core::str::from_utf8(arg).unwrap())
}

/// baldssl's request against OpenSSL's, for every key and subject.
#[test]
fn matches_openssl() {
    let all = cases();
    assert_eq!(all.len(), 48);
    for case in &all {
        let what = format!(
            "{:?} {}",
            case.algorithm,
            String::from_utf8_lossy(&case.subject)
        );
        let algorithm = case.key.default_signature_algorithm().unwrap();
        let ours = CertificationRequest::sign(
            &subject(&case.subject),
            &case.key,
            algorithm,
            &Extensions::new(),
        )
        .unwrap();
        assert!(ours.verify(), "{what}: ours verifies");
        let theirs = CertificationRequest::decode(&case.openssl).unwrap();
        assert!(theirs.verify(), "{what}: OpenSSL's verifies");
        assert_eq!(theirs.encode(), case.openssl, "{what}: re-encodes");
        assert_eq!(theirs.algorithm(), algorithm, "{what}: algorithm");
        if algorithm == SignatureAlgorithm::Ed25519 {
            assert_eq!(ours.encode(), case.openssl, "{what}: byte for byte");
        } else {
            assert_eq!(ours.info, theirs.info, "{what}: the signed part");
            assert_eq!(
                CertificationRequest::decode(&ours.encode()),
                Ok(ours.clone())
            );
        }
    }
}

/// A request does not verify once any byte of what was signed changes, or
/// under another key's signature.
#[test]
fn tampering() {
    let all = cases();
    for case in all.iter().step_by(7) {
        let request = CertificationRequest::decode(&case.openssl).unwrap();
        let mut changed = request.clone();
        let mut info = changed.info.as_bytes().to_vec();
        let last = info.len() - 1;
        info[last] ^= 1;
        changed.info = baldssl_core::der::syntax::RawTlv::parse(&info).unwrap();
        assert!(!changed.verify());
        let mut other = request.clone();
        let middle = other.signature.len() / 2;
        other.signature[middle] ^= 1;
        assert!(!other.verify());
    }
}

/// The algorithm must match the key, and decoding refuses what OpenSSL
/// would not write: another version, signature parameters.
#[test]
fn rejections() {
    let all = cases();
    let ec = all.iter().find(|c| c.algorithm == Algorithm::P256).unwrap();
    let ed = all
        .iter()
        .find(|c| c.algorithm == Algorithm::Ed25519)
        .unwrap();
    let name = subject(b"/CN=x");
    let mismatch = Some(Error::invalid(
        "the signature algorithm does not match the key",
    ));
    assert_eq!(
        CertificationRequest::sign(
            &name,
            &ec.key,
            SignatureAlgorithm::Ed25519,
            &Extensions::new()
        )
        .err(),
        mismatch
    );
    assert_eq!(
        CertificationRequest::sign(
            &name,
            &ed.key,
            SignatureAlgorithm::Ecdsa(Hash::Sha256),
            &Extensions::new(),
        )
        .err(),
        mismatch
    );
    for algorithm in [
        SignatureAlgorithm::Ecdsa(Hash::Sha224),
        SignatureAlgorithm::Ecdsa(Hash::Sha384),
        SignatureAlgorithm::Ecdsa(Hash::Sha512),
    ] {
        let request = CertificationRequest::sign(
            &name,
            &ec.key,
            algorithm,
            &Extensions::new(),
        )
        .unwrap();
        assert!(request.verify(), "{algorithm:?}");
        assert_eq!(
            CertificationRequest::decode(&request.encode())
                .map(|r| r.algorithm()),
            Ok(algorithm)
        );
    }

    // Version 1: the INTEGER after the info's header is 01.
    let mut v1 = ed.openssl.clone();
    let at = v1.windows(3).position(|w| w == [0x02, 0x01, 0x00]).unwrap();
    v1[at + 2] = 1;
    assert_eq!(
        CertificationRequest::decode(&v1).err(),
        Some(Error::invalid("certificate request: version 1"))
    );
}

/// The leaf key and the subject of one common name.
fn leaf_key() -> Pkey {
    Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &LEAF_SECRET).unwrap(),
    )
}

/// A subject of one common name.
fn common_name(name: &str) -> DistinguishedName {
    DistinguishedName::builder()
        .common_name(name)
        .unwrap()
        .build()
}

/// The server's names, as [`SERVER_REQUEST`] asks for them.
fn server_names() -> Vec<GeneralName> {
    vec![
        GeneralName::Dns("example.com".parse().unwrap()),
        GeneralName::Dns("www.example.com".parse().unwrap()),
        GeneralName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
    ]
}

/// A server's and a client's request, as OpenSSL writes them, and the names
/// and extensions read back from OpenSSL's.
#[test]
fn leaf_requests_match_openssl() {
    let key = leaf_key();
    let server_name = common_name("example.com");
    let client_name = common_name("client");
    for (request, expected, names) in [
        (
            LeafRequest {
                name: &server_name,
                purpose: LeafPurpose::Server,
                names: server_names(),
            },
            SERVER_REQUEST,
            server_names(),
        ),
        (
            LeafRequest {
                name: &client_name,
                purpose: LeafPurpose::Client,
                names: Vec::new(),
            },
            CLIENT_REQUEST,
            Vec::new(),
        ),
    ] {
        let ours = CertificationRequest::leaf(
            request,
            &key,
            SignatureAlgorithm::Ed25519,
        )
        .unwrap();
        let theirs = CertificationRequest::decode(&hex(expected)).unwrap();
        assert_eq!(ours.encode(), theirs.encode());
        assert_eq!(theirs.subject_alt_names().unwrap(), names);
        assert_eq!(theirs.extensions().unwrap(), ours.extensions().unwrap());
    }
}

/// The extensions read from a request are the ones it was asked to carry,
/// in order, and a request without any asks for none.
#[test]
fn requested_extensions_round_trip() {
    let key = leaf_key();
    let name = common_name("example.com");
    let request = LeafRequest {
        name: &name,
        purpose: LeafPurpose::Server,
        names: server_names(),
    };
    let LeafExtensions { usage, .. } =
        LeafPurpose::Server.extensions(server_names()).unwrap();
    let signed =
        CertificationRequest::leaf(request, &key, SignatureAlgorithm::Ed25519)
            .unwrap();
    // The usage extensions read back typed; the names, which the typed
    // reading keeps opaque, through their own reader.
    let read = signed.extensions().unwrap();
    assert_eq!(read.get(..3), Some(&usage[..]));
    assert_eq!(read.len(), 4);
    assert_eq!(signed.subject_alt_names().unwrap(), server_names());
    let bare = CertificationRequest::sign(
        &name,
        &key,
        SignatureAlgorithm::Ed25519,
        &Extensions::default(),
    )
    .unwrap();
    assert_eq!(bare.extensions().unwrap(), Vec::new());
    assert_eq!(bare.subject_alt_names().unwrap(), Vec::new());
}

/// A server's request needs a name, as a server's certificate does.
#[test]
fn server_request_without_name() {
    let name = common_name("example.com");
    let request = LeafRequest {
        name: &name,
        purpose: LeafPurpose::Server,
        names: Vec::new(),
    };
    let refused = CertificationRequest::leaf(
        request,
        &leaf_key(),
        SignatureAlgorithm::Ed25519,
    );
    assert!(
        matches!(refused, Err(Error::Core(baldssl_core::Error::Invalid(m))) if m == SERVER_WITHOUT_NAME)
    );
}

/// Requesting then issuing with the requested names gives the certificate
/// the CA issues for the same name, key and names directly ([`SERVER`]):
/// the square of the two paths commutes.
#[test]
fn request_then_issue_is_issue() {
    let ca_der = hex(CA);
    let ca = Certificate::from_der(&ca_der).unwrap();
    let ca_key = Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &CA_SECRET).unwrap(),
    );
    let name = common_name("example.com");
    let request = CertificationRequest::leaf(
        LeafRequest {
            name: &name,
            purpose: LeafPurpose::Server,
            names: server_names(),
        },
        &leaf_key(),
        SignatureAlgorithm::Ed25519,
    )
    .unwrap();
    let leaf = Leaf {
        subject: LeafSubject::Request(&request),
        purpose: LeafPurpose::Server,
        names: request.subject_alt_names().unwrap(),
        serial: SerialNumber::from(2_u8),
        validity: Validity::from_unix_seconds(NOT_BEFORE, NOT_AFTER),
    };
    let issued = CertificateTemplate::leaf(leaf, &ca, &ca_key)
        .unwrap()
        .sign(&ca_key, SignatureAlgorithm::Ed25519)
        .unwrap();
    assert_eq!(issued, hex(SERVER));
}
