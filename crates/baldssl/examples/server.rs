//! Makes a CA and a TLS server certificate it issues for `example.com`,
//! `www.example.com` and `192.0.2.1`, each with a new P-256 key, and
//! writes the two certificates as PEM to `ca.pem` and `server.pem` in the
//! directory given:
//!
//! ```sh
//! cargo run -p baldssl --example server -- out
//! openssl verify -CAfile out/ca.pem out/server.pem
//! ```

use std::{
    env,
    error::Error,
    fs,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::{Duration, SystemTime},
};

use baldssl::{
    certificate::{
        Certificate, CertificateTemplate, GeneralName, Hash, Leaf, LeafPurpose,
        LeafSubject, SelfSignedAuthorityKeyId, SerialNumber,
        SignatureAlgorithm, Validity,
    },
    key::{Algorithm, AnyPrivateKey, PublicKey},
    name::DistinguishedName,
    pem,
    random::OsRandomness,
};

/// A year: the server certificate's validity period.
const YEAR: Duration = Duration::from_hours(365 * 24);
/// Ten years: the CA's.
const DECADE: Duration = Duration::from_hours(10 * 365 * 24);

#[allow(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "an example program is the edge: it draws from the operating \
              system, reads its clock and writes files"
)]
fn main() -> Result<(), Box<dyn Error>> {
    let dir = PathBuf::from(env::args_os().nth(1).ok_or("usage: server DIR")?);
    let algorithm = SignatureAlgorithm::Ecdsa(Hash::Sha256);
    let now = SystemTime::now();

    let ca_key = AnyPrivateKey::generate(Algorithm::P256, &mut OsRandomness)?;
    let ca_name = DistinguishedName::builder()
        .organization("Example")?
        .common_name("Example CA")?
        .build();
    let ca_der = CertificateTemplate::self_signed(
        &ca_name,
        &PublicKey::from(&ca_key),
        SerialNumber::random(&mut OsRandomness)?,
        Validity::starting_at(now, DECADE)?,
        SelfSignedAuthorityKeyId::Written,
    )
    .sign(&ca_key, algorithm)?;
    let ca = Certificate::from_der(&ca_der)?;

    let server_key =
        AnyPrivateKey::generate(Algorithm::P256, &mut OsRandomness)?;
    let subject = DistinguishedName::builder()
        .common_name("example.com")?
        .build();
    let public_key = PublicKey::from(&server_key);
    let leaf = Leaf {
        subject: LeafSubject::Key {
            name: &subject,
            public_key: &public_key,
        },
        purpose: LeafPurpose::Server,
        names: vec![
            GeneralName::Dns("example.com".parse()?),
            GeneralName::Dns("www.example.com".parse()?),
            GeneralName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        ],
        serial: SerialNumber::random(&mut OsRandomness)?,
        validity: Validity::starting_at(now, YEAR)?,
    };
    let server_der = CertificateTemplate::leaf(leaf, &ca, &ca_key)?
        .sign(&ca_key, algorithm)?;

    fs::create_dir_all(&dir)?;
    fs::write(dir.join("ca.pem"), pem::encode(Certificate::LABEL, &ca_der))?;
    fs::write(
        dir.join("server.pem"),
        pem::encode(Certificate::LABEL, &server_der),
    )?;
    Ok(())
}
