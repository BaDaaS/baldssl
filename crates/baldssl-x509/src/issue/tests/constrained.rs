//! The helpers for a DNS-constrained authority and its server
//! certificates: each is its long form, byte for byte; the authority is
//! what OpenSSL 3.5.10 writes for the same key, serial, dates and
//! extensions; and path validation accepts a server inside the constraint
//! and refuses one outside.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use baldssl_core::der::Integer;
use baldssl_crypto::signature::SignatureAlgorithm;
use baldssl_pkey::{Algorithm, AnyPrivateKey, Pkey, PkeyPublic};
use baldssl_test_utils::hex;

use crate::{
    Certificate, CertificateBuf, CertificateTemplate, ConstrainedAuthority,
    DistinguishedName, GeneralName, Ia5String, IpRange, Leaf, LeafPurpose,
    LeafSubject, NameConstraints, SelfSignedAuthorityKeyId, SerialNumber,
    ServerLeaf, StopAtFirst, SubtreeBase, TrustStore, Validity, Verification,
    VerifyError,
    error::{Error, ExtensionError},
    extension::{Extension, ExtensionValue, Extensions, KeyUsage},
    profile::AnyProfile,
};

/// `openssl req -x509 -new -key k.der -keyform DER -subj "/CN=Example CA"
/// -set_serial 1 -not_before 20270101000000Z -not_after 20280101000000Z
/// -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext
/// "keyUsage=critical,keyCertSign,cRLSign" -addext "nameConstraints=critical,permitted;DNS:example.com,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"
/// -outform DER` with OpenSSL 3.5.10, `k.der` the Ed25519 key of the
/// secret `[7; 32]`.
const AUTHORITY: &str = concat!(
    "3082019230820144a003020102020101300506032b6570301531133011060355",
    "04030c0a4578616d706c65204341301e170d3237303130313030303030305a17",
    "0d3238303130313030303030305a30153113301106035504030c0a4578616d70",
    "6c65204341302a300506032b6570032100ea4a6c63e29c520abef5507b132ec5",
    "f9954776aebebe7b92421eea691446d22ca381b83081b5301d0603551d0e0416",
    "04144c5ece4023a0341ee2acffcc4d17154a854f02e5301f0603551d23041830",
    "1680144c5ece4023a0341ee2acffcc4d17154a854f02e530120603551d130101",
    "ff040830060101ff020100300e0603551d0f0101ff040403020106304f060355",
    "1d1e0101ff04453043a00f300d820b6578616d706c652e636f6da130300a8708",
    "0000000000000000302287200000000000000000000000000000000000000000",
    "000000000000000000000000300506032b65700341007ac1362a410db7b455bd",
    "7840cb3c04cf74100f58eb8720b14bbbabb96a1bfb673b28b914d05601e2eec5",
    "1daf12add9d058d7abd81ad8dc88478c65be803a6e0d",
);

/// 2027-01-01T00:00:00Z and 2028-01-01T00:00:00Z.
const NOT_BEFORE: u64 = 1_798_761_600;
const NOT_AFTER: u64 = 1_830_297_600;

fn key(seed: u8) -> Pkey {
    Pkey::from(
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[seed; 32]).unwrap(),
    )
}

fn serial(n: u8) -> SerialNumber {
    SerialNumber::from(Integer::from_sign_magnitude(false, &[n]))
}

fn validity() -> Validity {
    Validity::from_unix_seconds(NOT_BEFORE, NOT_AFTER)
}

fn ia5(text: &str) -> Ia5String {
    text.parse().unwrap()
}

/// The authority of the known answer, through the helper.
fn authority(k: &Pkey) -> CertificateBuf {
    let subject = DistinguishedName::from_common_name("Example CA").unwrap();
    CertificateTemplate::constrained_authority(ConstrainedAuthority {
        subject: &subject,
        public_key: &PkeyPublic::from(k),
        serial: serial(1),
        validity: validity(),
        dns_names: vec![ia5("example.com")],
        path_length: 0,
    })
    .unwrap()
    .sign_certificate(k, SignatureAlgorithm::Ed25519)
    .unwrap()
}

/// The ranges of every address are the prefixes of length 0.
#[test]
fn every_address() {
    let v4 = IpRange::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap();
    let v6 = IpRange::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).unwrap();
    assert_eq!(IpRange::ALL_V4, v4);
    assert_eq!(IpRange::ALL_V6, v6);
}

/// DNS-only constraints permit the names and exclude every address; no
/// name is refused, as it would permit every DNS name.
#[test]
fn dns_only() {
    let names = [ia5("example.com"), ia5("example.org")];
    let long = NameConstraints::new(
        names.iter().cloned().map(SubtreeBase::Dns).collect(),
        vec![
            SubtreeBase::Ip(IpRange::ALL_V4),
            SubtreeBase::Ip(IpRange::ALL_V6),
        ],
    )
    .unwrap();
    assert_eq!(NameConstraints::dns_only(names).unwrap(), long);
    assert!(matches!(
        NameConstraints::dns_only([]),
        Err(Error::Extension(ExtensionError::NoDnsName))
    ));
}

/// Name constraints go on a CA template only, once, critical.
#[test]
fn with_name_constraints() {
    let k = key(7);
    let ca = CertificateTemplate::self_signed(
        &DistinguishedName::from_common_name("Example CA").unwrap(),
        &PkeyPublic::from(&k),
        serial(1),
        validity(),
        SelfSignedAuthorityKeyId::Written,
    );
    let constraints =
        || NameConstraints::dns_only([ia5("example.com")]).unwrap();
    let constrained = ca.clone().with_name_constraints(constraints()).unwrap();
    let last = constrained.extensions.as_slice().last().unwrap();
    assert!(last.critical);
    assert!(matches!(last.value, ExtensionValue::NameConstraints(_)));
    assert!(matches!(
        constrained.with_name_constraints(constraints()),
        Err(Error::Extension(ExtensionError::Duplicate { .. }))
    ));
    let not_ca = CertificateTemplate {
        extensions: Extensions::new(),
        ..ca
    };
    assert!(matches!(
        not_ca.with_name_constraints(constraints()),
        Err(Error::Extension(ExtensionError::NameConstraintsWithoutCa))
    ));
}

/// The constrained authority is its long form, and OpenSSL's certificate.
#[test]
fn constrained_authority() {
    let k = key(7);
    let subject = DistinguishedName::builder()
        .common_name("Example CA")
        .unwrap()
        .build();
    let mut long = CertificateTemplate::self_signed(
        &subject,
        &PkeyPublic::from(&k),
        serial(1),
        validity(),
        SelfSignedAuthorityKeyId::Written,
    )
    .with_path_length(0)
    .unwrap();
    long.extensions
        .push_new(Extension::critical(ExtensionValue::KeyUsage(
            KeyUsage::KEY_CERT_SIGN.union(KeyUsage::CRL_SIGN),
        )))
        .unwrap();
    let permitted = vec![SubtreeBase::Dns(ia5("example.com"))];
    let excluded = vec![
        SubtreeBase::Ip(IpRange::new(Ipv4Addr::UNSPECIFIED.into(), 0).unwrap()),
        SubtreeBase::Ip(IpRange::new(Ipv6Addr::UNSPECIFIED.into(), 0).unwrap()),
    ];
    long.extensions
        .push_new(Extension::critical(ExtensionValue::NameConstraints(
            NameConstraints::new(permitted, excluded).unwrap(),
        )))
        .unwrap();
    let long_der = long.sign(&k, SignatureAlgorithm::Ed25519).unwrap();
    let short = authority(&k);
    assert_eq!(short.as_der(), long_der.as_slice());
    assert_eq!(short.as_der(), hex(AUTHORITY).as_slice());
}

/// The server certificate is its long form: the host once, as the common
/// name and the only alternative name; a host too long for a common name
/// is refused.
#[test]
fn server() {
    let (ck, lk) = (key(7), key(8));
    let ca_buf = authority(&ck);
    let ca = ca_buf.view().unwrap();
    let host = ia5("www.example.com");
    let public = PkeyPublic::from(&lk);
    let short = CertificateTemplate::server(
        ServerLeaf {
            host: &host,
            public_key: &public,
            serial: serial(2),
            validity: validity(),
        },
        &ca,
        &ck,
    )
    .unwrap();
    let subject = DistinguishedName::builder()
        .common_name("www.example.com")
        .unwrap()
        .build();
    let long = CertificateTemplate::leaf(
        Leaf {
            subject: LeafSubject::Key {
                name: &subject,
                public_key: &public,
            },
            purpose: LeafPurpose::Server,
            names: vec![GeneralName::Dns(host.clone())],
            serial: serial(2),
            validity: validity(),
        },
        &ca,
        &ck,
    )
    .unwrap();
    assert_eq!(short, long);
    let long_host = ia5(&format!("{}.example.com", "a".repeat(60)));
    let refused = CertificateTemplate::server(
        ServerLeaf {
            host: &long_host,
            public_key: &public,
            serial: serial(2),
            validity: validity(),
        },
        &ca,
        &ck,
    );
    assert!(matches!(refused, Err(Error::Name(_))));
}

/// One common name is the builder's name of one common name.
#[test]
fn from_common_name() {
    let built = DistinguishedName::builder()
        .common_name("Example")
        .unwrap()
        .build();
    assert_eq!(
        DistinguishedName::from_common_name("Example").unwrap(),
        built
    );
    assert!(DistinguishedName::from_common_name("").is_err());
}

/// Signing to a certificate is signing, then reading the DER.
#[test]
fn sign_certificate() {
    let k = key(7);
    let template = CertificateTemplate::self_signed(
        &DistinguishedName::from_common_name("Example CA").unwrap(),
        &PkeyPublic::from(&k),
        serial(1),
        validity(),
        SelfSignedAuthorityKeyId::Written,
    );
    let der = template.sign(&k, SignatureAlgorithm::Ed25519).unwrap();
    let buf = template
        .sign_certificate(&k, SignatureAlgorithm::Ed25519)
        .unwrap();
    assert_eq!(buf, CertificateBuf::try_from(der).unwrap());
}

/// Path validation accepts a server under the authority inside its
/// constraint and refuses one outside it (error 47), as `openssl verify
/// -x509_strict` does on 3.0.22, 3.5.10, 3.6.5, 4.0.4 and 4.1.1.
#[test]
fn verifies_inside_only() {
    let (ck, lk) = (key(7), key(8));
    let ca_buf = authority(&ck);
    let ca = ca_buf.view().unwrap();
    let public = PkeyPublic::from(&lk);
    let now = i64::try_from(NOT_BEFORE + 86_400).unwrap();
    for (name, expected) in [
        ("www.example.com", None),
        ("other.test", Some(VerifyError::PermittedViolation)),
    ] {
        let host = ia5(name);
        let leaf = CertificateTemplate::server(
            ServerLeaf {
                host: &host,
                public_key: &public,
                serial: serial(2),
                validity: validity(),
            },
            &ca,
            &ck,
        )
        .unwrap()
        .sign_certificate(&ck, SignatureAlgorithm::Ed25519)
        .unwrap();
        let trusted = [ca_buf.view().unwrap()];
        let store = TrustStore::new(&trusted, &[]).unwrap();
        let leaf: Certificate<'_> = leaf.view().unwrap();
        let got = match store
            .verify::<AnyProfile, _>(&leaf, now, &StopAtFirst)
            .unwrap()
        {
            Verification::Verified(_) => None,
            Verification::Failed(failure) => {
                failure.errors.first().map(|r| r.error)
            }
        };
        assert_eq!(got, expected, "{name}");
    }
}
