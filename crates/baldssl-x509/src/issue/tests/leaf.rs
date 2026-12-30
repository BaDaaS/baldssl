//! `CertificateTemplate::leaf` against the certificates OpenSSL writes with
//! the same extensions, and its refusals. Ed25519 signatures are
//! deterministic, so whole certificates compare.

use std::net::{IpAddr, Ipv4Addr};

use baldssl_core::{der::Integer, encoding::Decodable};
use baldssl_crypto::signature::SignatureAlgorithm;
use baldssl_pkey::{Algorithm, AnyPrivateKey, Pkey, PkeyPublic};
use baldssl_test_utils::hex;

use crate::{
    Certificate, CertificateTemplate, CertificationRequest, DistinguishedName,
    GeneralName, Leaf, LeafPurpose, LeafSubject, SerialNumber, Validity,
    error::Error,
    issue::{CA_KEY_MISMATCH, REQUEST_SIGNATURE_FAILS, SERVER_WITHOUT_NAME},
    test_vectors::{
        CA, CA_SECRET, CLIENT, CLIENT_WITHOUT_NAMES, LEAF_SECRET, NOT_AFTER,
        NOT_BEFORE, SERVER,
    },
};

/// An Ed25519 key from its secret.
fn key(secret: &[u8; 32]) -> Pkey {
    Pkey::from(AnyPrivateKey::from_secret(Algorithm::Ed25519, secret).unwrap())
}

/// A positive serial number.
fn serial(n: u8) -> SerialNumber {
    SerialNumber::from(Integer::from_sign_magnitude(false, &[n]))
}

/// A subject of one common name.
fn subject(common_name: &str) -> DistinguishedName {
    DistinguishedName::builder()
        .common_name(common_name)
        .unwrap()
        .build()
}

/// The certificate `leaf` makes, signed by the CA.
fn issue(
    leaf: Leaf<'_>,
    ca: &Certificate<'_>,
    ca_key: &Pkey,
) -> Result<Vec<u8>, Error> {
    CertificateTemplate::leaf(leaf, ca, ca_key)?
        .sign(ca_key, SignatureAlgorithm::Ed25519)
}

/// A server certificate and two client certificates, as OpenSSL writes
/// them.
#[test]
fn matches_openssl() {
    let ca_der = hex(CA);
    let ca = Certificate::from_der(&ca_der).unwrap();
    let ca_key = key(&CA_SECRET);
    let public_key = PkeyPublic::from(&key(&LEAF_SECRET));
    let validity = Validity::from_unix_seconds(NOT_BEFORE, NOT_AFTER);
    let server = subject("example.com");
    let server_names = vec![
        GeneralName::Dns("example.com".parse().unwrap()),
        GeneralName::Dns("www.example.com".parse().unwrap()),
        GeneralName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
    ];
    let leaf = Leaf {
        subject: LeafSubject::Key {
            name: &server,
            public_key: &public_key,
        },
        purpose: LeafPurpose::Server,
        names: server_names,
        serial: serial(2),
        validity: validity.clone(),
    };
    assert_eq!(issue(leaf, &ca, &ca_key).unwrap(), hex(SERVER));
    let client = subject("client");
    let email = GeneralName::Email("client@example.com".parse().unwrap());
    let with_names = Leaf {
        subject: LeafSubject::Key {
            name: &client,
            public_key: &public_key,
        },
        purpose: LeafPurpose::Client,
        names: vec![email],
        serial: serial(3),
        validity: validity.clone(),
    };
    assert_eq!(
        issue(with_names.clone(), &ca, &ca_key).unwrap(),
        hex(CLIENT)
    );
    let without = Leaf {
        names: Vec::new(),
        ..with_names
    };
    assert_eq!(
        issue(without, &ca, &ca_key).unwrap(),
        hex(CLIENT_WITHOUT_NAMES)
    );
}

/// A server certificate without a name, and a CA key that is not the CA's,
/// are refused.
#[test]
fn refusals() {
    let ca_der = hex(CA);
    let ca = Certificate::from_der(&ca_der).unwrap();
    let ca_key = key(&CA_SECRET);
    let leaf_key = key(&LEAF_SECRET);
    let public_key = PkeyPublic::from(&leaf_key);
    let server = subject("example.com");
    let nameless = Leaf {
        subject: LeafSubject::Key {
            name: &server,
            public_key: &public_key,
        },
        purpose: LeafPurpose::Server,
        names: Vec::new(),
        serial: serial(2),
        validity: Validity::from_unix_seconds(NOT_BEFORE, NOT_AFTER),
    };
    assert_eq!(
        CertificateTemplate::leaf(nameless.clone(), &ca, &ca_key),
        Err(Error::invalid(SERVER_WITHOUT_NAME))
    );
    let named = Leaf {
        names: vec![GeneralName::Dns("example.com".parse().unwrap())],
        ..nameless
    };
    assert_eq!(
        CertificateTemplate::leaf(named, &ca, &leaf_key),
        Err(Error::invalid(CA_KEY_MISMATCH))
    );
}

/// `openssl req -new -key leaf -subj /CN=example.com -outform DER`, the leaf
/// key's request, the same in OpenSSL 3.5.10 and 4.1.1.
const REQUEST: &str = "308195304902010030163114301206035504030c0b6578616d7\
    06c652e636f6d302a300506032b65700321008139770ea87d175f56a35466c34c7ecccb8d8a\
    91b4ee37a25df60f5b8fc9b394a000300506032b6570034100c38644b7eeb45f4ad0475915b\
    117b9d7c27ba8c95864dad30d57b57565042ef9a91795965aae5c26cecc6b28040432266f50\
    4f2c84a4f2e1c5d28fa87ae55f0c";

/// The server certificate of a request is the one `openssl x509 -req -in
/// request -CA ca -CAkey ca -set_serial 2 -not_before 20270101000000Z
/// -not_after 20280101000000Z -extfile ... -extensions v3` writes, which is
/// [`SERVER`] (OpenSSL 3.5.10 and 4.1.1); a request whose signature does not
/// verify is refused.
#[test]
fn from_a_request() {
    let ca_der = hex(CA);
    let ca = Certificate::from_der(&ca_der).unwrap();
    let ca_key = key(&CA_SECRET);
    let request = CertificationRequest::decode(&hex(REQUEST)).unwrap();
    let names = vec![
        GeneralName::Dns("example.com".parse().unwrap()),
        GeneralName::Dns("www.example.com".parse().unwrap()),
        GeneralName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
    ];
    let leaf = Leaf {
        subject: LeafSubject::Request(&request),
        purpose: LeafPurpose::Server,
        names,
        serial: serial(2),
        validity: Validity::from_unix_seconds(NOT_BEFORE, NOT_AFTER),
    };
    assert_eq!(issue(leaf.clone(), &ca, &ca_key).unwrap(), hex(SERVER));
    let mut forged = hex(REQUEST);
    if let Some(last) = forged.last_mut() {
        *last ^= 1;
    }
    let forged = CertificationRequest::decode(&forged).unwrap();
    let leaf = Leaf {
        subject: LeafSubject::Request(&forged),
        ..leaf
    };
    assert_eq!(
        CertificateTemplate::leaf(leaf, &ca, &ca_key),
        Err(Error::invalid(REQUEST_SIGNATURE_FAILS))
    );
}
