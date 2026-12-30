//! The two sides of a certificate request: a server makes a P-256 key and
//! a request for `example.com` and `192.0.2.1`; a CA checks the request
//! and issues a server certificate for the names it asks for. Writes
//! `ca.pem`, `request.pem` and `server.pem` in the directory given:
//!
//! ```sh
//! cargo run -p baldssl --example request -- out
//! openssl req -in out/request.pem -noout -verify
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
        Certificate, CertificateTemplate, CertificationRequest, GeneralName,
        Hash, Leaf, LeafPurpose, LeafRequest, LeafSubject,
        SelfSignedAuthorityKeyId, SerialNumber, SignatureAlgorithm, Validity,
    },
    key::{Algorithm, AnyPrivateKey, PublicKey},
    name::DistinguishedName,
    pem::{self, Pem},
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
    let dir = PathBuf::from(env::args_os().nth(1).ok_or("usage: request DIR")?);
    let algorithm = SignatureAlgorithm::Ecdsa(Hash::Sha256);
    let now = SystemTime::now();

    // The server: its key never leaves it; the request carries the public
    // key, the names, and a signature proving it holds the private key.
    let server_key =
        AnyPrivateKey::generate(Algorithm::P256, &mut OsRandomness)?;
    let subject = DistinguishedName::builder()
        .common_name("example.com")?
        .build();
    let request = CertificationRequest::leaf(
        LeafRequest {
            name: &subject,
            purpose: LeafPurpose::Server,
            names: vec![
                GeneralName::Dns("example.com".parse()?),
                GeneralName::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            ],
        },
        &server_key,
        algorithm,
    )?;

    // The CA: a self-signed certificate, then the server's certificate for
    // the request, whose signature `CertificateTemplate::leaf` checks. The
    // names are copied from the request by choice: a CA decides what it
    // certifies.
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
    let leaf = Leaf {
        subject: LeafSubject::Request(&request),
        purpose: LeafPurpose::Server,
        names: request.subject_alt_names()?,
        serial: SerialNumber::random(&mut OsRandomness)?,
        validity: Validity::starting_at(now, YEAR)?,
    };
    let server_der = CertificateTemplate::leaf(leaf, &ca, &ca_key)?
        .sign(&ca_key, algorithm)?;

    fs::create_dir_all(&dir)?;
    fs::write(dir.join("ca.pem"), pem::encode(Certificate::LABEL, &ca_der))?;
    fs::write(dir.join("request.pem"), request.to_pem())?;
    fs::write(
        dir.join("server.pem"),
        pem::encode(Certificate::LABEL, &server_der),
    )?;
    Ok(())
}
