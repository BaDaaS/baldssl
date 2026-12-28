//! A CA and a server certificate made through the facade, read back from a
//! PEM bundle, verify with `verify_latest` within their validity, and fail
//! before it and without the CA.

use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use baldssl::{
    certificate::{
        Certificate, CertificateTemplate, GeneralName, Leaf, LeafPurpose,
        LeafSubject, SelfSignedAuthorityKeyId, SerialNumber,
        SignatureAlgorithm, Validity,
    },
    identity::{CheckFlags, CheckLatest, NameCheck},
    key::{Algorithm, AnyPrivateKey, PublicKey},
    name::DistinguishedName,
    pem,
    verify::{
        PeerIdentity, Reported, TrustStore, Verification, VerifyError,
        VerifyLatest,
    },
};

/// A day.
const DAY: Duration = Duration::from_hours(24);
/// 2027-01-01T00:00:00Z: when the CA starts.
const START: Duration = Duration::from_hours(499_656);

/// An Ed25519 key from its secret.
fn key(seed: u8) -> Result<AnyPrivateKey, Box<dyn Error>> {
    Ok(AnyPrivateKey::from_secret(Algorithm::Ed25519, &[seed; 32])?)
}

/// `UNIX_EPOCH + START + days`.
fn day(days: u32) -> SystemTime {
    UNIX_EPOCH + START + DAY * days
}

/// The PEM bundle of a CA valid for ten years and a server certificate it
/// issues, valid from its second day for a year: the CA first.
fn bundle() -> Result<String, Box<dyn Error>> {
    let ca_key = key(1)?;
    let ca_name = DistinguishedName::builder()
        .common_name("Example CA")?
        .build();
    let ca_der = CertificateTemplate::self_signed(
        &ca_name,
        &PublicKey::from(&ca_key),
        SerialNumber::from(1u8),
        Validity::between(day(0), day(3_650))?,
        SelfSignedAuthorityKeyId::Written,
    )
    .sign(&ca_key, SignatureAlgorithm::Ed25519)?;
    let ca = Certificate::from_der(&ca_der)?;
    let subject = DistinguishedName::builder()
        .common_name("example.com")?
        .build();
    let public_key = PublicKey::from(&key(2)?);
    let leaf = Leaf {
        subject: LeafSubject::Key {
            name: &subject,
            public_key: &public_key,
        },
        purpose: LeafPurpose::Server,
        names: vec![GeneralName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))],
        serial: SerialNumber::from(2u8),
        validity: Validity::starting_at(day(1), DAY * 365)?,
    };
    let leaf_der = CertificateTemplate::leaf(leaf, &ca, &ca_key)?
        .sign(&ca_key, SignatureAlgorithm::Ed25519)?;
    Ok(pem::encode(Certificate::LABEL, &ca_der)
        + &pem::encode(Certificate::LABEL, &leaf_der))
}

/// What a verification gives, comparable: the chain's length, or the
/// errors.
fn outcome(verification: Verification<'_, '_>) -> Result<usize, Vec<Reported>> {
    match verification {
        Verification::Verified(chain) => Ok(chain.len()),
        Verification::Failed(failure) => Err(failure.errors),
    }
}

#[test]
fn verifies_within_its_validity() {
    let text = bundle().unwrap();
    let blocks =
        pem::decode_all(text.as_bytes(), &[Certificate::LABEL]).unwrap();
    let certificates: Vec<Certificate<'_>> = blocks
        .iter()
        .map(|block| Certificate::from_der(&block.contents).unwrap())
        .collect();
    let [ca, leaf] = certificates.as_slice() else {
        panic!("two certificates");
    };
    assert_eq!(
        leaf.subject_alt_names().unwrap(),
        [GeneralName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))]
    );
    assert!(ca.is_ca().unwrap() && !leaf.is_ca().unwrap());
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(
        leaf.check_ip(ip, CheckFlags::NONE).unwrap(),
        NameCheck::Match(vec![192, 0, 2, 1])
    );
    assert_eq!(
        leaf.check_host_latest(b"192.0.2.1", CheckFlags::NONE)
            .unwrap(),
        NameCheck::NoMatch
    );
    let trusted = [ca.clone()];
    let store = TrustStore::new(&trusted, &[]).unwrap();
    let verify = |at| outcome(store.verify_latest(leaf, at).unwrap());
    assert_eq!(verify(day(30)), Ok(2));
    assert_eq!(
        verify(day(0)),
        Err(vec![Reported {
            error: VerifyError::CertNotYetValid,
            depth: 0,
        }])
    );
    let peer = |host: &str| PeerIdentity {
        hosts: vec![host.as_bytes().to_vec()],
        ..PeerIdentity::default()
    };
    let with = |host| {
        outcome(
            store
                .verify_latest_with(leaf, day(30), &peer(host))
                .unwrap(),
        )
    };
    assert_eq!(
        with("other.example"),
        Err(vec![Reported {
            error: VerifyError::HostnameMismatch,
            depth: 0,
        }])
    );
    let ip = PeerIdentity {
        ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        ..PeerIdentity::default()
    };
    assert_eq!(
        outcome(store.verify_latest_with(leaf, day(30), &ip).unwrap()),
        Ok(2)
    );
    let empty = TrustStore::new(&[], &[]).unwrap();
    assert_eq!(
        outcome(empty.verify_latest(leaf, day(30)).unwrap()),
        Err(vec![Reported {
            error: VerifyError::UnableToGetIssuerCertLocally,
            depth: 0,
        }])
    );
}
