//! The builders' errors convert into the crate's, keeping the value.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use baldssl_core::der::Integer;
use baldssl_pkey::{Algorithm, AnyPrivateKey, Pkey, PkeyPublic};

use super::Error;
use crate::{
    CertificateTemplate, DistinguishedName, NameError,
    SelfSignedAuthorityKeyId, SerialNumber, SignatureAlgorithm, ValidityError,
    ValueError, cert::Validity, dn::Attribute,
};

/// A certificate for `country`, valid from `start` for `duration`: one `?`
/// for the name, the validity and the signature.
fn certificate(
    country: &str,
    start: SystemTime,
    duration: Duration,
) -> Result<Vec<u8>, Error> {
    let subject = DistinguishedName::builder().country(country)?.build();
    let validity = Validity::starting_at(start, duration)?;
    let key =
        Pkey::from(AnyPrivateKey::from_secret(Algorithm::Ed25519, &[7; 32])?);
    CertificateTemplate::self_signed(
        &subject,
        &PkeyPublic::from(&key),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        validity,
        SelfSignedAuthorityKeyId::Omitted,
    )
    .sign(&key, SignatureAlgorithm::Ed25519)
}

#[test]
fn builders_convert() {
    let hour = Duration::from_secs(3600);
    assert!(certificate("XX", UNIX_EPOCH, hour).is_ok());
    // A country of three letters: the name's error, kept.
    let name = NameError {
        attribute: Attribute::Country,
        reason: ValueError::TooLong { max: 2 },
    };
    assert_eq!(certificate("XXX", UNIX_EPOCH, hour), Err(Error::Name(name)));
    // Past the year 9999: the validity's error, kept.
    let far = Duration::from_secs(u64::MAX / 4);
    let validity = Validity::starting_at(UNIX_EPOCH, far).unwrap_err();
    assert!(matches!(validity, ValidityError::Time(_)));
    assert_eq!(
        certificate("XX", UNIX_EPOCH, far),
        Err(Error::Validity(validity))
    );
    // Each prints as the error it wraps.
    assert_eq!(Error::Name(name).to_string(), name.to_string());
    assert_eq!(Error::Validity(validity).to_string(), validity.to_string());
}
