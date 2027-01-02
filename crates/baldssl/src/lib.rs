//! baldssl as a Rust library: what a program needs to generate keys and
//! issue X.509 certificates ([RFC 5280]) without the command line, from one
//! crate. Times are [`std::time::SystemTime`]. The `baldssl` binary is the package `baldssl-bin`; this crate
//! re-exports the libraries it is built on (`baldssl-pkey`,
//! `baldssl-x509`, `baldssl-os`), grouped by task.
//!
//! A self-signed certificate, written as PEM (Privacy-Enhanced Mail,
//! [RFC 7468]): base64 of its DER (Distinguished Encoding Rules,
//! [X.690]) encoding between `BEGIN` and `END` lines.
//!
//! ```
//! use baldssl::{
//!     certificate::{
//!         Certificate, CertificateTemplate, Hash, SelfSignedAuthorityKeyId,
//!         SerialNumber, SignatureAlgorithm, Validity,
//!     },
//!     key::{Algorithm, PrivateKey, PublicKey},
//!     name::DistinguishedName,
//!     pem,
//!     random::OsRandomness,
//! };
//! use std::time::{Duration, SystemTime};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let key = PrivateKey::generate(Algorithm::P256, &mut OsRandomness)?;
//! let subject = DistinguishedName::builder()
//!     .organization("Example")?
//!     .common_name("example.com")?
//!     .build();
//! let year = Duration::from_hours(365 * 24);
//! let template = CertificateTemplate::self_signed(
//!     &subject,
//!     &PublicKey::from(&key),
//!     SerialNumber::random(&mut OsRandomness)?,
//!     Validity::starting_at(SystemTime::now(), year)?,
//!     SelfSignedAuthorityKeyId::Written,
//! );
//! let der = template.sign(&key, SignatureAlgorithm::Ecdsa(Hash::Sha256))?;
//! let text = pem::encode(Certificate::LABEL, &der);
//! assert!(text.starts_with("-----BEGIN CERTIFICATE-----\n"));
//! # Ok(())
//! # }
//! ```
//!
//! Where a library's output differs between OpenSSL release lines, this
//! crate builds the latest line (the `openssl-4-1` feature of
//! `baldssl-x509`).
//!
//! [RFC 5280]: https://www.rfc-editor.org/rfc/rfc5280
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [X.690]: https://www.itu.int/rec/T-REC-X.690

/// Distinguished names: the subject and the issuer of a certificate, built
/// from typed attributes.
pub mod name {
    pub use baldssl_x509::{
        Attribute, DistinguishedName, NameBuilder, NameError, ValueError,
    };
}

/// Private and public keys of every algorithm: [`key::PrivateKey`] and
/// [`key::PublicKey`]. A key of a typed algorithm (EC, EdDSA, Montgomery)
/// is generated with `PrivateKey::generate`, and any key, RSA's included,
/// from a [`key::KeySpec`] with
/// [`key::PkeyGenerationVartime::generate_vartime`]: an RSA key's primes
/// are searched for in variable time. Both read and write PEM and DER, and
/// sign and verify.
pub mod key {
    pub use baldssl_crypto::keys::rsa::RsaKeyParameters;
    pub use baldssl_pkey::{
        Algorithm, KeySpec, Pkey as PrivateKey, PkeyGenerationVartime,
        PkeyPublic as PublicKey,
    };
}

/// Certificates: what one says before it is signed, signing it, and reading
/// one. [`certificate::CertificateBuf`] owns a certificate's DER (a chain
/// read from a file with `read_all`, PEM with `to_pem`), and
/// [`certificate::Certificate`] is its view, whose readers give its extensions
/// (`subject_alt_names`, `key_usage`, `extended_key_usage`,
/// `basic_constraints`, `is_ca`) and its `fingerprint`. A CA issues a leaf
/// for a name and a key, or for a [`certificate::CertificationRequest`]
/// ([`certificate::LeafSubject`]), which the holder of the key makes with
/// [`certificate::CertificationRequest::leaf`] and whose names the CA reads
/// with `subject_alt_names`.
///
/// An authority limited to the names under `example.com`, every IP
/// address excluded and no intermediate below it
/// ([`certificate::CertificateTemplate::constrained_authority`]); a server
/// certificate it issues for one of those names
/// ([`certificate::CertificateTemplate::server`]); and when that
/// certificate ends, as a [`std::time::SystemTime`]. A template's
/// [`certificate::Extensions`] also take any [`certificate::Extension`]
/// for other cases.
///
/// ```
/// use baldssl::{
///     certificate::{
///         CertificateTemplate, ConstrainedAuthority, Hash, SerialNumber,
///         ServerLeaf, SignatureAlgorithm, Validity,
///     },
///     key::{Algorithm, PrivateKey, PublicKey},
///     name::DistinguishedName,
///     random::OsRandomness,
/// };
/// use std::time::{Duration, SystemTime};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let day = Duration::from_hours(24);
/// let algorithm = SignatureAlgorithm::Ecdsa(Hash::Sha256);
/// let ca_key = PrivateKey::generate(Algorithm::P256, &mut OsRandomness)?;
/// let authority = CertificateTemplate::constrained_authority(
///     ConstrainedAuthority {
///         subject: &DistinguishedName::from_common_name("Example CA")?,
///         public_key: &PublicKey::from(&ca_key),
///         serial: SerialNumber::random(&mut OsRandomness)?,
///         validity: Validity::starting_at(SystemTime::now(), 365 * day)?,
///         dns_names: vec!["example.com".parse()?],
///         path_length: 0,
///     },
/// )?
/// .sign_certificate(&ca_key, algorithm)?;
///
/// let key = PrivateKey::generate(Algorithm::P256, &mut OsRandomness)?;
/// let server = CertificateTemplate::server(
///     ServerLeaf {
///         host: &"www.example.com".parse()?,
///         public_key: &PublicKey::from(&key),
///         serial: SerialNumber::random(&mut OsRandomness)?,
///         validity: Validity::starting_at(SystemTime::now(), 30 * day)?,
///     },
///     &authority.view()?,
///     &ca_key,
/// )?
/// .sign_certificate(&ca_key, algorithm)?;
///
/// let ends = SystemTime::try_from(&server.view()?.validity.not_after)?;
/// assert!(ends > SystemTime::now());
/// # Ok(())
/// # }
/// ```
pub mod certificate {
    pub use baldssl_core::der::{
        Time,
        syntax::{ObjectId, RawTlv},
    };
    pub use baldssl_crypto::hash::Algorithm as Hash;
    pub use baldssl_x509::{
        BasicConstraints, Certificate, CertificateBuf, CertificateTemplate,
        CertificationRequest, ConstrainedAuthority, Extension, ExtensionValue,
        Extensions, GeneralName, Ia5String, IpRange, KeyUsage, Leaf,
        LeafPurpose, LeafRequest, LeafSubject, NameConstraints,
        SelfSignedAuthorityKeyId, SerialNumber, ServerLeaf, SignatureAlgorithm,
        SubtreeBase, Validity, ValidityError,
    };
}

/// Canonical encodings: [`encoding::Encodable`] writes a value's bytes
/// (the DER of a name, a general name, a key or a certificate), and
/// [`encoding::Decodable`] reads them back, refusing any other encoding of
/// the value.
///
/// ```
/// use baldssl::{
///     certificate::GeneralName,
///     encoding::{Decodable, Encodable},
/// };
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let name = GeneralName::Dns("example.com".parse()?);
/// let der = name.encode();
/// assert_eq!(der[0], 0x82); // dNSName [2], IMPLICIT
/// assert_eq!(GeneralName::decode(&der)?, name);
/// # Ok(())
/// # }
/// ```
pub mod encoding {
    pub use baldssl_core::encoding::{Decodable, Encodable};
}

/// PEM armour: [`pem::encode`] writes a block, [`pem::decode_all`] reads
/// every block of a file ([`certificate::CertificateBuf::read_all`] reads
/// the certificates of a bundle), and the
/// [`pem::Pem`] trait gives the armour of a type that has one (a private or
/// public key).
pub mod pem {
    pub use baldssl_core::pem::{Pem, PemBlock, decode_all, encode};
}

/// Whether a certificate is for a host name, an email address or an IP
/// address: [`identity::CheckLatest`] checks as the latest OpenSSL release
/// line does, which consults the subject's common name only when asked
/// ([`identity::CheckFlag::AlwaysCheckSubject`]), as [RFC 9525 section 1.3]
/// recommends; `Certificate::check_ip` needs no release line.
///
/// ```
/// use baldssl::identity::{CheckFlags, CheckLatest, NameCheck};
/// # use baldssl::certificate::Certificate;
/// # fn check(leaf: &Certificate<'_>) -> Result<(), baldssl::error::X509Error> {
/// match leaf.check_host_latest(b"www.example.com", CheckFlags::NONE)? {
///     NameCheck::Match(name) => assert!(!name.is_empty()),
///     NameCheck::NoMatch => {}
/// }
/// # Ok(())
/// # }
/// ```
///
/// [RFC 9525 section 1.3]: https://www.rfc-editor.org/rfc/rfc9525#section-1.3
pub mod identity {
    use baldssl_x509::{Certificate, OpenSsl41, Result};

    pub use baldssl_x509::{CheckFlag, CheckFlags, NameCheck};

    /// Keeps [`CheckLatest`] implemented by [`Certificate`] alone.
    mod sealed {
        /// The types [`super::CheckLatest`] is implemented for.
        pub trait Sealed {}

        impl Sealed for super::Certificate<'_> {}
    }

    /// The host and email checks as the latest OpenSSL release line (4.1)
    /// makes them, without naming the line.
    pub trait CheckLatest: sealed::Sealed {
        /// Whether the certificate is for the host name `host`.
        ///
        /// # Errors
        ///
        /// A host name with a NUL byte, and a subject common name that
        /// does not convert to UTF-8 when it is consulted.
        fn check_host_latest(
            &self,
            host: &[u8],
            flags: CheckFlags,
        ) -> Result<NameCheck>;

        /// Whether the certificate is for the email address `email`.
        ///
        /// # Errors
        ///
        /// An address with a NUL byte, and a string that does not convert
        /// to UTF-8 where it is compared.
        fn check_email_latest(
            &self,
            email: &[u8],
            flags: CheckFlags,
        ) -> Result<NameCheck>;
    }

    impl CheckLatest for Certificate<'_> {
        fn check_host_latest(
            &self,
            host: &[u8],
            flags: CheckFlags,
        ) -> Result<NameCheck> {
            self.check_host::<OpenSsl41>(host, flags)
        }

        fn check_email_latest(
            &self,
            email: &[u8],
            flags: CheckFlags,
        ) -> Result<NameCheck> {
            self.check_email::<OpenSsl41>(email, flags)
        }
    }
}

/// Verifying a certificate: a [`verify::TrustStore`] of trust anchors and
/// intermediates, and [`verify::VerifyLatest::verify_latest`], which checks
/// a certificate at a time as the latest OpenSSL release line does.
///
/// ```
/// use baldssl::verify::{TrustStore, Verification, VerifyLatest};
/// use std::time::SystemTime;
/// # use baldssl::certificate::Certificate;
/// # fn check(ca: &Certificate<'_>, leaf: &Certificate<'_>)
/// #     -> Result<(), baldssl::error::X509Error> {
/// let trusted = [ca.clone()];
/// let store = TrustStore::new(&trusted, &[])?;
/// match store.verify_latest(leaf, SystemTime::now())? {
///     Verification::Verified(chain) => assert_eq!(chain.len(), 2),
///     Verification::Failed(failure) => {
///         for reported in failure.errors {
///             eprintln!("error {} at depth {}", reported.error, reported.depth);
///         }
///     }
/// }
/// # Ok(())
/// # }
/// ```
pub mod verify {
    use std::time::SystemTime;

    use baldssl_x509::{Certificate, OpenSsl41, Result};

    pub use baldssl_x509::{
        AnchorLookup, Callback, Failure, PeerIdentity, Reported, StopAtFirst,
        TrustStore, Verification, VerifyError,
    };

    /// Keeps [`VerifyLatest`] implemented by [`TrustStore`] alone.
    mod sealed {
        /// The types [`super::VerifyLatest`] is implemented for.
        pub trait Sealed {}

        impl Sealed for super::TrustStore<'_, '_> {}
    }

    /// Verification as the latest OpenSSL release line does it (4.1),
    /// without naming the line.
    pub trait VerifyLatest<'c, 'a>: sealed::Sealed {
        /// Verifies `target` at `at`, ending at the first error, as
        /// `openssl verify` does by default.
        ///
        /// # Errors
        ///
        /// A chain baldssl cannot judge: a signature algorithm or a key it
        /// does not verify with, an extension it reads that does not
        /// decode, and an `SmtpUTF8Mailbox` name under an `rfc822Name`
        /// constraint. Name constraints are checked; revocation, policies
        /// and purposes are not.
        fn verify_latest(
            &self,
            target: &'c Certificate<'a>,
            at: SystemTime,
        ) -> Result<Verification<'c, 'a>>;

        /// [`VerifyLatest::verify_latest`], the target also checked against
        /// `peer`: error 62, 63 or 64 when it is not for the host names,
        /// the email address or the IP address asked for.
        ///
        /// # Errors
        ///
        /// As [`VerifyLatest::verify_latest`].
        fn verify_latest_with(
            &self,
            target: &'c Certificate<'a>,
            at: SystemTime,
            peer: &PeerIdentity,
        ) -> Result<Verification<'c, 'a>>;
    }

    impl<'c, 'a> VerifyLatest<'c, 'a> for TrustStore<'c, 'a> {
        fn verify_latest(
            &self,
            target: &'c Certificate<'a>,
            at: SystemTime,
        ) -> Result<Verification<'c, 'a>> {
            self.verify_at::<OpenSsl41, _>(target, at, &StopAtFirst)
        }

        fn verify_latest_with(
            &self,
            target: &'c Certificate<'a>,
            at: SystemTime,
            peer: &PeerIdentity,
        ) -> Result<Verification<'c, 'a>> {
            self.verify_at_with::<OpenSsl41, _>(target, at, peer, &StopAtFirst)
        }
    }
}

/// The operating system's cryptographic random generator, for generating
/// keys and serial numbers.
pub mod random {
    #[allow(
        clippy::disallowed_types,
        reason = "the library's caller is the edge that draws from the \
                  operating system, as the commands' world is"
    )]
    pub use baldssl_os::OsRandomness;
}

/// The errors of the libraries this crate re-exports, each a
/// [`std::error::Error`].
pub mod error {
    pub use baldssl_core::{Error as CoreError, der::TimeRangeError};
    pub use baldssl_math::bignum::WordOverflow;
    pub use baldssl_os::error::Error as OsError;
    pub use baldssl_x509::{Error as X509Error, ExtensionError, ValidityError};
}
