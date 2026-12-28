//! Generates a P-256 key and a self-signed certificate for `example.com`,
//! and writes both as PEM on standard output, the certificate first:
//!
//! ```sh
//! cargo run -p baldssl --example self_signed > cert.pem
//! openssl verify -CAfile cert.pem cert.pem
//! ```

use std::error::Error;

use baldssl::{
    certificate::{
        Certificate, CertificateTemplate, Hash, SelfSignedAuthorityKeyId,
        SerialNumber, SignatureAlgorithm, Validity,
    },
    key::{Algorithm, AnyPrivateKey, PublicKey},
    name::DistinguishedName,
    pem::{self, Pem},
    random::OsRandomness,
    time::unix_now,
};

/// A year, in seconds: the validity period of the certificate.
const YEAR_SECONDS: u64 = 365 * 86_400;

#[allow(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "an example program is the edge: it draws from the operating \
              system, reads its clock and writes standard output"
)]
fn main() -> Result<(), Box<dyn Error>> {
    let key = AnyPrivateKey::generate(Algorithm::P256, &mut OsRandomness)?;
    let subject = DistinguishedName::builder()
        .organization("Example")?
        .common_name("example.com")?
        .build();
    let public = PublicKey::from(&key);
    let serial = SerialNumber::random(&mut OsRandomness)?;
    let now = unix_now()?;
    let end = now
        .checked_add(YEAR_SECONDS)
        .ok_or("the clock is too late")?;
    let validity = Validity::from_unix_seconds(now, end);
    let template = CertificateTemplate::self_signed(
        &subject,
        &public,
        serial,
        validity,
        SelfSignedAuthorityKeyId::Written,
    );
    let algorithm = SignatureAlgorithm::Ecdsa(Hash::Sha256);
    let der = template.sign(&key, algorithm)?;
    print!("{}", pem::encode(Certificate::LABEL, &der));
    print!("{}", key.to_pem());
    Ok(())
}
