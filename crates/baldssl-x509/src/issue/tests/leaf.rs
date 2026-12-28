//! `CertificateTemplate::leaf` against the certificates OpenSSL writes with
//! the same extensions, and its refusals. Ed25519 signatures are
//! deterministic, so whole certificates compare.

use std::net::{IpAddr, Ipv4Addr};

use baldssl_core::{der::Integer, encoding::Decodable};
use baldssl_crypto::signature::SignatureAlgorithm;
use baldssl_pkey::{Algorithm, AnyPrivateKey, PublicKey};
use baldssl_test_utils::hex;

use crate::{
    Certificate, CertificateTemplate, CertificationRequest, DistinguishedName,
    GeneralName, Leaf, LeafPurpose, LeafSubject, SerialNumber, Validity,
    error::Error,
    issue::{CA_KEY_MISMATCH, REQUEST_SIGNATURE_FAILS, SERVER_WITHOUT_NAME},
};

/// The CA key's secret.
const CA_SECRET: [u8; 32] = [0x01; 32];
/// The leaf key's secret.
const LEAF_SECRET: [u8; 32] = [0x02; 32];
/// 2027-01-01T00:00:00Z, seconds after the Unix epoch.
const NOT_BEFORE: u64 = 1_798_761_600;
/// 2028-01-01T00:00:00Z.
const NOT_AFTER: u64 = 1_830_297_600;

/// The CA: `openssl req -x509 -new -key ca -subj "/O=Example/CN=Example CA"
/// -set_serial 1 -not_before 20270101000000Z -not_after 20370101000000Z`,
/// with the Ed25519 key whose secret is 32 bytes `01`.
const CA: &str = "3082015030820102a003020102020101300506032b657030273110300e060\
    355040a0c074578616d706c653113301106035504030c0a4578616d706c65204341301e170d\
    3237303130313030303030305a170d3337303130313030303030305a30273110300e0603550\
    40a0c074578616d706c653113301106035504030c0a4578616d706c65204341302a30050603\
    2b65700321008a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5\
    ca3533051301d0603551d0e041604149ad19e0f16eef714cb90c6f195dbce66e94580f9301f\
    0603551d230418301680149ad19e0f16eef714cb90c6f195dbce66e94580f9300f0603551d1\
    30101ff040530030101ff300506032b6570034100385e0846d3219fbe21d8d199ea100af5f3\
    017b7045dfa2da166c09d0e4052d51cdba67380d57ecca343550d1a0c578bc31b0f709f8400\
    9a43ffa9c0322b9bb0b";

/// `openssl x509 -new -subj /CN=example.com -force_pubkey leaf.pub -CA ca
/// -CAkey ca -set_serial 2 -not_before 20270101000000Z -not_after
/// 20280101000000Z -extfile ... -extensions v3`, the leaf's Ed25519 key's
/// secret 32 bytes `02`, and the extension section `basicConstraints =
/// critical, CA:FALSE`, `keyUsage = critical, digitalSignature`,
/// `extendedKeyUsage = serverAuth`, `subjectKeyIdentifier = hash`,
/// `authorityKeyIdentifier = keyid`, `subjectAltName = DNS:example.com,
/// DNS:www.example.com, IP:192.0.2.1`. OpenSSL 3.5.10, 3.6.5 and 4.1.1
/// write the same bytes.
const SERVER: &str = "3082019230820144a003020102020102300506032b657030273110300\
    e060355040a0c074578616d706c653113301106035504030c0a4578616d706c65204341301e\
    170d3237303130313030303030305a170d3238303130313030303030305a301631143012060\
    35504030c0b6578616d706c652e636f6d302a300506032b65700321008139770ea87d175f56\
    a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394a381a53081a2300c0603551d13010\
    1ff04023000300e0603551d0f0101ff04040302078030130603551d25040c300a06082b0601\
    0505070301301d0603551d0e0416041469684e51da55f16e535caadcc0c5c5ac1773c3a7301\
    f0603551d230418301680149ad19e0f16eef714cb90c6f195dbce66e94580f9302d0603551d\
    1104263024820b6578616d706c652e636f6d820f7777772e6578616d706c652e636f6d8704c\
    0000201300506032b6570034100adcb49d762513429cdcc252cf46adc4ec5809f1bb95a49ae\
    70c56e7d806c7061e01fe7158a1d06844152cbf9ec5df92ea2d2d03e9b8d81b07e71c951afb\
    9eb0b";

/// As [`SERVER`], with subject `/CN=client`, serial 3, `extendedKeyUsage =
/// clientAuth` and `subjectAltName = email:client@example.com`.
const CLIENT: &str = "3082017d3082012fa003020102020103300506032b657030273110300\
    e060355040a0c074578616d706c653113301106035504030c0a4578616d706c65204341301e\
    170d3237303130313030303030305a170d3238303130313030303030305a3011310f300d060\
    35504030c06636c69656e74302a300506032b65700321008139770ea87d175f56a35466c34c\
    7ecccb8d8a91b4ee37a25df60f5b8fc9b394a38195308192300c0603551d130101ff0402300\
    0300e0603551d0f0101ff04040302078030130603551d25040c300a06082b06010505070302\
    301d0603551d0e0416041469684e51da55f16e535caadcc0c5c5ac1773c3a7301f0603551d2\
    30418301680149ad19e0f16eef714cb90c6f195dbce66e94580f9301d0603551d1104163014\
    8112636c69656e74406578616d706c652e636f6d300506032b65700341004c7610f7925f5f9\
    b7eac92c16a1d51ebca2677a619639b0e2f660de6a3576b93c5cbeb6279eabeda303caa3d20\
    2bcc70f4cb3bbf9dea08a516e8e22ccac4d10a";

/// As [`CLIENT`], without `subjectAltName`.
const CLIENT_WITHOUT_NAMES: &str = "3082015c3082010ea003020102020103300506032b6\
    57030273110300e060355040a0c074578616d706c653113301106035504030c0a4578616d70\
    6c65204341301e170d3237303130313030303030305a170d3238303130313030303030305a3\
    011310f300d06035504030c06636c69656e74302a300506032b65700321008139770ea87d17\
    5f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394a3753073300c0603551d13010\
    1ff04023000300e0603551d0f0101ff04040302078030130603551d25040c300a06082b0601\
    0505070302301d0603551d0e0416041469684e51da55f16e535caadcc0c5c5ac1773c3a7301\
    f0603551d230418301680149ad19e0f16eef714cb90c6f195dbce66e94580f9300506032b65\
    70034100857e76bd9e9173ea204f21ef4561efe3adf16345838020d9389dbce90a1c48e3dc9\
    757997c65711102b31caf39a8634d7a5f6a401e9c9124f966093773ca9c03";

/// An Ed25519 key from its secret.
fn key(secret: &[u8; 32]) -> AnyPrivateKey {
    AnyPrivateKey::from_secret(Algorithm::Ed25519, secret).unwrap()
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
    ca_key: &AnyPrivateKey,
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
    let public_key = PublicKey::from(&key(&LEAF_SECRET));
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
    let public_key = PublicKey::from(&leaf_key);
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
