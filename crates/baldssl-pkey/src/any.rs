//! Keys of any type baldssl reads, as `openssl pkey` takes them: OpenSSL's
//! `EVP_PKEY`, the sum of the discrete-logarithm keys ([`AnyPrivateKey`],
//! [`PublicKey`], typed by their algorithm) and the RSA keys
//! ([`RsaPrivateKey`], [`RsaPublicKey`]).
//!
//! The two are kept apart rather than merged into one typed hierarchy: a
//! discrete-logarithm key is a secret of a fixed length on a named group,
//! which [`crate::KeyAlgorithm`] models, and an RSA key is not. What a key
//! is comes from its encoding, where OpenSSL's decoders look: the PEM
//! label, the algorithm of a PKCS#8 `PrivateKeyInfo` or a
//! `SubjectPublicKeyInfo`, or, for DER without either, the structure.

use baldssl_core::{
    Error, Result,
    encoding::{Decodable, Encodable},
    pem::{self, Pem, PemBlock},
    text::Text,
};
use baldssl_crypto::{secret::SecretBytes, signature::SignatureAlgorithm};

use crate::{
    AnyPrivateKey, KeyLayout, PrivateKeyDer, PublicKey, RsaPrivateKey,
    RsaPublicKey, SignatureCheck,
    asn1::{PrivateKeyRecord, RSA_ENCRYPTION, SubjectPublicKeyInfo},
    parse::PrivateKeyLabel,
    rsa::RsaPrivateKeyRecord,
};

/// A private key of any type baldssl reads.
#[derive(Debug)]
pub enum Pkey {
    /// An EC or Ed25519 key.
    Typed(AnyPrivateKey),
    /// An RSA key.
    Rsa(RsaPrivateKey),
}

/// A public key of any type baldssl reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkeyPublic {
    /// An EC or Ed25519 key.
    Typed(PublicKey),
    /// An RSA key.
    Rsa(RsaPublicKey),
}

/// A key's type, as OpenSSL names it (`EVP_PKEY_get0_type_name`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkeyType {
    /// An EC key, on any curve.
    Ec,
    /// An Ed25519 key.
    Ed25519,
    /// An RSA key.
    Rsa,
}

impl PkeyType {
    /// OpenSSL's name: `EC`, `ED25519` or `RSA` (the key managers' first
    /// names, `providers/implementations/include/prov/names.h`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            PkeyType::Ec => "EC",
            PkeyType::Ed25519 => "ED25519",
            PkeyType::Rsa => "RSA",
        }
    }
}

/// An algorithm that is not an RSA key's.
fn not_rsa() -> Error {
    Error::invalid("the signature algorithm does not match the key")
}

/// Whether a `PrivateKeyInfo` holds an RSA key.
fn is_rsa(record: &PrivateKeyRecord) -> bool {
    record.algorithm().0 == RSA_ENCRYPTION
}

impl Pkey {
    /// The first private key PEM block of `input`, read by its label.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] without such a block, and the errors of reading it.
    pub fn from_pem(input: &[u8]) -> Result<Self> {
        let labels = PrivateKeyLabel::ALL.map(PrivateKeyLabel::label);
        match pem::decode_first(input, &labels) {
            Ok(block) => Self::try_from(&block),
            // AnyPrivateKey reports encrypted PEM headers as OpenSSL does.
            Err(_) => Ok(Pkey::Typed(AnyPrivateKey::from_pem(input)?)),
        }
    }

    /// The public key.
    #[must_use]
    pub fn public(&self) -> PkeyPublic {
        match self {
            Pkey::Typed(k) => PkeyPublic::Typed(PublicKey::from(k)),
            Pkey::Rsa(k) => PkeyPublic::Rsa(RsaPublicKey::from(k)),
        }
    }

    /// Its type.
    #[must_use]
    pub fn key_type(&self) -> PkeyType {
        self.public().key_type()
    }

    /// The encoded signature of `message` with `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `algorithm` is not one the key signs with,
    /// or the key cannot sign (an RSA key too short for the hash: "digest
    /// too big for rsa key"); see [`AnyPrivateKey::sign`].
    pub fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Pkey::Typed(k) => k.sign(algorithm, message),
            Pkey::Rsa(k) => k
                .key_pair()
                .sign(algorithm, message)
                .map(|s| s.as_bytes().to_vec())
                .map_err(|e| Error::invalid(e.to_string())),
        }
    }

    /// The key in DER, in the given form ([`AnyPrivateKey::der`]); an RSA
    /// key's traditional form is PKCS#1's `RSAPrivateKey`.
    #[must_use]
    pub fn der(&self, form: PrivateKeyDer) -> SecretBytes {
        match (self, form) {
            (Pkey::Typed(k), form) => k.der(form),
            (Pkey::Rsa(k), PrivateKeyDer::Traditional) => k.traditional(),
            (Pkey::Rsa(k), PrivateKeyDer::Pkcs8) => k.pkcs8(),
        }
    }

    /// The key in PEM: PKCS#8, as `openssl pkey` writes it.
    #[must_use]
    pub fn to_pem(&self) -> String {
        match self {
            Pkey::Typed(k) => k.to_pem(),
            Pkey::Rsa(k) => k.to_pem(),
        }
    }
}

/// A private key PEM block, by its label: `RSA PRIVATE KEY` is RSA's
/// traditional form; `PRIVATE KEY` is RSA's when its algorithm is
/// `rsaEncryption`, the typed keys' otherwise; the other labels are the
/// typed keys'.
///
/// # Errors
///
/// The errors of reading the key the block holds.
impl TryFrom<&PemBlock> for Pkey {
    type Error = Error;

    fn try_from(block: &PemBlock) -> Result<Self> {
        match PrivateKeyLabel::from_label_opt(&block.label) {
            Some(PrivateKeyLabel::Rsa) => {
                Ok(Pkey::Rsa(RsaPrivateKey::try_from(block)?))
            }
            Some(PrivateKeyLabel::Pkcs8)
                if PrivateKeyRecord::decode(&block.contents)
                    .is_ok_and(|r| is_rsa(&r)) =>
            {
                Ok(Pkey::Rsa(RsaPrivateKey::try_from(block)?))
            }
            Some(
                PrivateKeyLabel::Pkcs8
                | PrivateKeyLabel::Sec1
                | PrivateKeyLabel::Encrypted,
            )
            | None => Ok(Pkey::Typed(AnyPrivateKey::try_from(block)?)),
        }
    }
}

/// A DER private key, by its structure as OpenSSL's decoders tell them: a
/// PKCS#8 `PrivateKeyInfo` of `rsaEncryption` or a PKCS#1 `RSAPrivateKey`
/// is RSA; anything else is read as a typed key.
///
/// # Errors
///
/// The typed keys' errors, for what is not an RSA key.
impl Decodable for Pkey {
    type Error = Error;

    fn decode(der: &[u8]) -> Result<Self> {
        if let Ok(record) = PrivateKeyRecord::decode(der)
            && is_rsa(&record)
        {
            return Ok(Pkey::Rsa(RsaPrivateKey::try_from(&record)?));
        }
        if let Ok(record) = RsaPrivateKeyRecord::decode(der) {
            return Ok(Pkey::Rsa(RsaPrivateKey::try_from(&record)?));
        }
        Ok(Pkey::Typed(AnyPrivateKey::decode(der)?))
    }
}

/// `openssl pkey -text`.
///
/// # Errors
///
/// As the key's `Text`.
impl Text for Pkey {
    type Layout = KeyLayout;

    fn to_text(&self, layout: KeyLayout) -> Result<Vec<u8>> {
        match self {
            Pkey::Typed(k) => k.to_text(layout),
            Pkey::Rsa(k) => k.to_text(layout),
        }
    }
}

impl PkeyPublic {
    /// The first `PUBLIC KEY` PEM block of `input`.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] without such a block, and the errors of reading it.
    pub fn from_pem(input: &[u8]) -> Result<Self> {
        let block = pem::decode_first(input, &[PublicKey::LABEL])?;
        Self::decode(&block.contents)
    }

    /// The key in PEM.
    #[must_use]
    pub fn to_pem(&self) -> String {
        match self {
            PkeyPublic::Typed(k) => k.to_pem(),
            PkeyPublic::Rsa(k) => k.to_pem(),
        }
    }

    /// Its type.
    #[must_use]
    pub fn key_type(&self) -> PkeyType {
        match self {
            PkeyPublic::Typed(
                PublicKey::P256(_) | PublicKey::P384(_) | PublicKey::P521(_),
            ) => PkeyType::Ec,
            PkeyPublic::Typed(PublicKey::Ed25519(_)) => PkeyType::Ed25519,
            PkeyPublic::Rsa(_) => PkeyType::Rsa,
        }
    }

    /// The length of the longest signature under this key: the typed key's
    /// ([`PublicKey::max_signature_len`]), or the modulus's bytes.
    #[must_use]
    pub fn max_signature_len(&self) -> usize {
        match self {
            PkeyPublic::Typed(k) => k.max_signature_len(),
            PkeyPublic::Rsa(k) => k.key().n().byte_len(),
        }
    }

    /// What the encoded `signature` of `message` is under this key with
    /// `algorithm` ([`PublicKey::check_signature`]). Any bytes are an RSA
    /// signature, which verifies or not: OpenSSL reports a signature of
    /// the wrong length as one that fails.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the algorithm is not one of the key's.
    pub fn check_signature(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<SignatureCheck> {
        match (self, algorithm) {
            (PkeyPublic::Typed(k), algorithm) => {
                k.check_signature(algorithm, message, signature)
            }
            (
                PkeyPublic::Rsa(k),
                SignatureAlgorithm::RsaPkcs1v15(_)
                | SignatureAlgorithm::RsaPss(_),
            ) => Ok(if k.key().verify(algorithm, message, signature) {
                SignatureCheck::Verified
            } else {
                SignatureCheck::Failed
            }),
            (
                PkeyPublic::Rsa(_),
                SignatureAlgorithm::Ecdsa(_) | SignatureAlgorithm::Ed25519,
            ) => Err(not_rsa()),
        }
    }

    /// Whether the encoded `signature` of `message` verifies under this key
    /// with `algorithm`: false when the algorithm is not one of the key's.
    #[must_use]
    pub fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        match self {
            PkeyPublic::Typed(k) => k.verify(algorithm, message, signature),
            PkeyPublic::Rsa(k) => k.key().verify(algorithm, message, signature),
        }
    }
}

/// The `SubjectPublicKeyInfo`.
impl Encodable for PkeyPublic {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        match self {
            PkeyPublic::Typed(k) => k.encode(),
            PkeyPublic::Rsa(k) => k.encode(),
        }
    }
}

/// A `SubjectPublicKeyInfo`, by its algorithm.
///
/// # Errors
///
/// [`Error::Der`] for malformed DER, and the errors of the key it holds.
impl Decodable for PkeyPublic {
    type Error = Error;

    fn decode(der: &[u8]) -> Result<Self> {
        let spki = SubjectPublicKeyInfo::decode(der)?;
        if spki.algorithm.0 == RSA_ENCRYPTION {
            return Ok(PkeyPublic::Rsa(RsaPublicKey::try_from(&spki)?));
        }
        Ok(PkeyPublic::Typed(PublicKey::decode(der)?))
    }
}

/// `openssl pkey -text_pub`.
///
/// # Errors
///
/// As the key's `Text`.
impl Text for PkeyPublic {
    type Layout = KeyLayout;

    fn to_text(&self, layout: KeyLayout) -> Result<Vec<u8>> {
        match self {
            PkeyPublic::Typed(k) => k.to_text(layout),
            PkeyPublic::Rsa(k) => k.to_text(layout),
        }
    }
}

#[cfg(test)]
mod tests;
