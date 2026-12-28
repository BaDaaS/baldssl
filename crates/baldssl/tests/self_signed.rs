//! A self-signed certificate made through the facade alone reads back as
//! one: its issuer is its subject, and its subject is the name built.

use baldssl::{
    certificate::{
        Certificate, CertificateTemplate, Hash, SelfSignedAuthorityKeyId,
        SerialNumber, SignatureAlgorithm, Validity,
    },
    key::{Algorithm, AnyPrivateKey, PublicKey},
    name::DistinguishedName,
    random::OsRandomness,
};

/// 2027-01-01T00:00:00Z, seconds after the Unix epoch.
const NOT_BEFORE: u64 = 1_798_761_600;
/// A year later.
const NOT_AFTER: u64 = NOT_BEFORE + 365 * 86_400;

#[test]
#[allow(
    clippy::disallowed_types,
    reason = "the test is a caller of the library, which draws from the \
              operating system"
)]
fn self_signed_reads_back() {
    let key =
        AnyPrivateKey::generate(Algorithm::P256, &mut OsRandomness).unwrap();
    let subject = DistinguishedName::builder()
        .organization("Example")
        .unwrap()
        .common_name("example.com")
        .unwrap()
        .build();
    let template = CertificateTemplate::self_signed(
        &subject,
        &PublicKey::from(&key),
        SerialNumber::random(&mut OsRandomness).unwrap(),
        Validity::from_unix_seconds(NOT_BEFORE, NOT_AFTER),
        SelfSignedAuthorityKeyId::Written,
    );
    let der = template
        .sign(&key, SignatureAlgorithm::Ecdsa(Hash::Sha256))
        .unwrap();
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.issuer, certificate.subject);
    let name = subject.to_raw();
    assert!(
        der.windows(name.as_bytes().len())
            .any(|w| w == name.as_bytes()),
        "the certificate holds the subject's DER"
    );
}
