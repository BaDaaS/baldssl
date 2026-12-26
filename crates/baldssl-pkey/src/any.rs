//! Keys of any type baldssl reads, as `openssl pkey` takes them: OpenSSL's
//! `EVP_PKEY`, the sum of the discrete-logarithm keys ([`AnyPrivateKey`],
//! [`PublicKey`], typed by their algorithm) and the RSA keys
//! ([`RsaPrivateKey`], [`RsaPublicKey`], and [`RsaPssPublicKey`], an RSA
//! key restricted to RSASSA-PSS).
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
use baldssl_crypto::signature::SignatureAlgorithm;
use baldssl_math::{numeral::BigEndianBytes, secret::SecretBytes};

use crate::{
    Algorithm, AnyPrivateKey, KeyLayout, Pkcs1PublicKey, PrivateKeyDer,
    PublicKey, RsaPrivateKey, RsaPssPublicKey, RsaPublicKey, SignatureCheck,
    asn1::{
        ID_RSASSA_PSS, PrivateKeyRecord, RSA_ENCRYPTION, SubjectPublicKeyInfo,
    },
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
    /// An RSA-PSS key.
    RsaPss(RsaPssPublicKey),
}

/// A key's type, as OpenSSL names it (`EVP_PKEY_get0_type_name`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkeyType {
    /// An EC key, on any curve.
    Ec,
    /// An Ed25519 key.
    Ed25519,
    /// An Ed448 key.
    Ed448,
    /// An RSA key.
    Rsa,
    /// An RSA-PSS key.
    RsaPss,
    /// An X25519 key.
    X25519,
    /// An X448 key.
    X448,
}

impl PkeyType {
    /// OpenSSL's name: `EC`, `ED25519`, `ED448`, `RSA`, `X25519` or `X448` (the key
    /// managers' first names,
    /// `providers/implementations/include/prov/names.h`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            PkeyType::Ec => "EC",
            PkeyType::Ed25519 => "ED25519",
            PkeyType::Ed448 => "ED448",
            PkeyType::Rsa => "RSA",
            PkeyType::RsaPss => "RSA-PSS",
            PkeyType::X25519 => "X25519",
            PkeyType::X448 => "X448",
        }
    }
}

/// The type of a typed key's algorithm: every curve is OpenSSL's `EC`.
impl From<Algorithm> for PkeyType {
    fn from(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::P256
            | Algorithm::P384
            | Algorithm::P521
            | Algorithm::Secp256k1 => PkeyType::Ec,
            Algorithm::Ed25519 => PkeyType::Ed25519,
            Algorithm::Ed448 => PkeyType::Ed448,
            Algorithm::X25519 => PkeyType::X25519,
            Algorithm::X448 => PkeyType::X448,
        }
    }
}

/// The PEM label OpenSSL's encoder gives an RSA-PSS key's `RSAPublicKey`:
/// the key type's PEM name before `PUBLIC KEY` (`rsapss_pem_type` in
/// `DO_PUBLIC_KEY`,
/// `providers/implementations/encode_decode/encode_key2any.c`), for which
/// `include/openssl/pem.h` has no name.
pub const RSA_PSS_PUBLIC_KEY_LABEL: &str = "RSA-PSS PUBLIC KEY";

/// What a private key of `id-RSASSA-PSS` is refused with: baldssl reads
/// the public keys of RSA-PSS, not its private keys.
const RSA_PSS_PRIVATE_KEYS: &str = "RSA-PSS private keys";

/// The record of `der`, when it is a `PrivateKeyInfo` of `rsaEncryption`.
/// `None` is every other input, which the typed keys' reader reads or
/// refuses with its reason.
///
/// # Errors
///
/// [`Error::Unsupported`] for a `PrivateKeyInfo` of `id-RSASSA-PSS`.
fn rsa_pkcs8(der: &[u8]) -> Result<Option<PrivateKeyRecord>> {
    let Ok(record) = PrivateKeyRecord::decode(der) else {
        return Ok(None);
    };
    let oid = &record.algorithm().0;
    if *oid == ID_RSASSA_PSS {
        return Err(Error::unsupported(RSA_PSS_PRIVATE_KEYS));
    }
    Ok((*oid == RSA_ENCRYPTION).then_some(record))
}

impl Pkey {
    /// The first private key PEM block of `input`, read by its label.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] without such a block, [`Error::Unsupported`] for an
    /// encrypted key, and the errors of reading the block.
    pub fn from_pem(input: &[u8]) -> Result<Self> {
        let block = PrivateKeyLabel::first_block(input)?;
        Self::try_from(&block)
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
        match self {
            Pkey::Typed(k) => PkeyType::from(k.algorithm()),
            Pkey::Rsa(_) => PkeyType::Rsa,
        }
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
            Pkey::Rsa(k) => {
                let signed = k.key_pair().sign(algorithm, message);
                let signature =
                    signed.map_err(|e| Error::invalid(e.to_string()))?;
                Ok(signature.encode())
            }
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

    /// The key in its algorithm's own form, DER, as OpenSSL's
    /// `type-specific` encoders write it (`openssl ec`): SEC 1's
    /// `ECPrivateKey` for EC, PKCS#1's `RSAPrivateKey` for RSA; `None` for
    /// a key that has no such form (Ed25519, Ed448, X25519, X448), for
    /// which OpenSSL has no encoder.
    #[must_use]
    pub fn traditional_opt(&self) -> Option<SecretBytes> {
        match self {
            Pkey::Typed(k) => k.traditional_opt(),
            Pkey::Rsa(k) => Some(k.traditional()),
        }
    }

    /// [`Pkey::traditional_opt`] in PEM, under its label: `EC PRIVATE KEY`
    /// ([RFC 5915, section 4][rfc5915-4]) or `RSA PRIVATE KEY`.
    ///
    /// [rfc5915-4]: https://www.rfc-editor.org/rfc/rfc5915#section-4
    #[must_use]
    pub fn to_traditional_pem_opt(&self) -> Option<String> {
        let label = match self {
            Pkey::Typed(_) => PrivateKeyLabel::Sec1,
            Pkey::Rsa(_) => PrivateKeyLabel::Rsa,
        };
        self.traditional_opt()
            .map(|der| pem::encode(label.label(), der.expose()))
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
            Some(PrivateKeyLabel::Pkcs8) => match rsa_pkcs8(&block.contents)? {
                Some(record) => {
                    Ok(Pkey::Rsa(RsaPrivateKey::try_from(&record)?))
                }
                None => Ok(Pkey::Typed(AnyPrivateKey::try_from(block)?)),
            },
            Some(PrivateKeyLabel::Sec1 | PrivateKeyLabel::Encrypted) | None => {
                Ok(Pkey::Typed(AnyPrivateKey::try_from(block)?))
            }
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
        if let Some(record) = rsa_pkcs8(der)? {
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
    type Error = baldssl_core::Error;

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
        let block = pem::decode_first(input, &[Self::LABEL])?;
        Self::decode(&block.contents)
    }

    /// The first public key PEM block of `input`, as OpenSSL's decoders
    /// read a public key file: a `PUBLIC KEY` (a SubjectPublicKeyInfo) or an
    /// `RSA PUBLIC KEY` (PKCS#1's `RSAPublicKey`, [`Pkcs1PublicKey`]), which
    /// is an RSA key.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] without such a block, and the errors of reading it.
    pub fn read_pem(input: &[u8]) -> Result<Self> {
        let block =
            pem::decode_first(input, &[Self::LABEL, Pkcs1PublicKey::LABEL])?;
        match block.label.as_str() {
            Pkcs1PublicKey::LABEL => Self::from_pkcs1(&block.contents),
            _ => Self::decode(&block.contents),
        }
    }

    /// The public key `der` holds, as OpenSSL's decoders read a DER public
    /// key file: a SubjectPublicKeyInfo, or else PKCS#1's `RSAPublicKey`,
    /// which is an RSA key.
    ///
    /// # Errors
    ///
    /// The SubjectPublicKeyInfo's error, for DER that is neither.
    pub fn read_der(der: &[u8]) -> Result<Self> {
        Self::decode(der).or_else(|e| Self::from_pkcs1(der).map_err(|_| e))
    }

    /// The RSA key PKCS#1's `RSAPublicKey` `der` holds.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] for anything else.
    pub fn from_pkcs1(der: &[u8]) -> Result<Self> {
        Ok(PkeyPublic::Rsa(Pkcs1PublicKey::decode(der)?.into()))
    }

    /// Whether `algorithm` is one of this key's: ECDSA for an EC key,
    /// EdDSA for an EdDSA key, both RSA schemes for an RSA key, and
    /// RSASSA-PSS for an RSA-PSS key, whatever its restrictions, as
    /// OpenSSL's `check_sig_alg_match` compares types only.
    #[must_use]
    pub fn signs_with(&self, algorithm: SignatureAlgorithm) -> bool {
        match (self, algorithm) {
            (PkeyPublic::Typed(k), algorithm) => k.signs_with(algorithm),
            (
                PkeyPublic::Rsa(_),
                SignatureAlgorithm::RsaPkcs1v15(_)
                | SignatureAlgorithm::RsaPss(_),
            )
            | (PkeyPublic::RsaPss(_), SignatureAlgorithm::RsaPss(_)) => true,
            (
                PkeyPublic::Rsa(_),
                SignatureAlgorithm::Ecdsa(_)
                | SignatureAlgorithm::Ed25519
                | SignatureAlgorithm::Ed448,
            )
            | (
                PkeyPublic::RsaPss(_),
                SignatureAlgorithm::RsaPkcs1v15(_)
                | SignatureAlgorithm::Ecdsa(_)
                | SignatureAlgorithm::Ed25519
                | SignatureAlgorithm::Ed448,
            ) => false,
        }
    }

    /// Its type.
    #[must_use]
    pub fn key_type(&self) -> PkeyType {
        match self {
            PkeyPublic::Typed(k) => PkeyType::from(k.algorithm()),
            PkeyPublic::Rsa(_) => PkeyType::Rsa,
            PkeyPublic::RsaPss(_) => PkeyType::RsaPss,
        }
    }

    /// The length of the longest signature under this key: the typed key's
    /// ([`PublicKey::max_signature_len`]), or the modulus's bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that does not verify (X25519, X448).
    pub fn max_signature_len(&self) -> Result<usize> {
        match self {
            PkeyPublic::Typed(k) => k.max_signature_len(),
            PkeyPublic::Rsa(k) => Ok(k.key().n().byte_len()),
            PkeyPublic::RsaPss(k) => Ok(k.key().n().byte_len()),
        }
    }

    /// What the encoded `signature` of `message` is under this key with
    /// `algorithm` ([`PublicKey::check_signature`]). Any bytes are an RSA
    /// signature, which verifies or not: OpenSSL reports a signature of
    /// the wrong length as one that fails.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the algorithm is not one of the key's, or
    /// is RSASSA-PSS with parameters an RSA-PSS key's restrictions refuse.
    pub fn check_signature(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<SignatureCheck> {
        match self {
            PkeyPublic::Typed(k) => {
                k.check_signature(algorithm, message, signature)
            }
            PkeyPublic::Rsa(k) => {
                if !self.signs_with(algorithm) {
                    return Err(Error::invalid(
                        "the signature algorithm does not match the key",
                    ));
                }
                let verified = k.key().verify(algorithm, message, signature);
                Ok(if verified {
                    SignatureCheck::Verified
                } else {
                    SignatureCheck::Failed
                })
            }
            PkeyPublic::RsaPss(k) => {
                if !self.allows(algorithm) {
                    return Err(Error::invalid(
                        "the signature algorithm does not match the key",
                    ));
                }
                let verified = k.key().verify(algorithm, message, signature);
                Ok(if verified {
                    SignatureCheck::Verified
                } else {
                    SignatureCheck::Failed
                })
            }
        }
    }

    /// Whether the key takes `algorithm`: one of its
    /// ([`PkeyPublic::signs_with`]), with parameters its restrictions take
    /// ([`RsaPssPublicKey::allows`]) for an RSA-PSS key.
    fn allows(&self, algorithm: SignatureAlgorithm) -> bool {
        match (self, algorithm) {
            (PkeyPublic::RsaPss(k), SignatureAlgorithm::RsaPss(parameters)) => {
                k.allows(&parameters)
            }
            (
                PkeyPublic::RsaPss(_),
                SignatureAlgorithm::RsaPkcs1v15(_)
                | SignatureAlgorithm::Ecdsa(_)
                | SignatureAlgorithm::Ed25519
                | SignatureAlgorithm::Ed448,
            ) => false,
            (PkeyPublic::Typed(_) | PkeyPublic::Rsa(_), algorithm) => {
                self.signs_with(algorithm)
            }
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
            PkeyPublic::RsaPss(k) => {
                self.allows(algorithm)
                    && k.key().verify(algorithm, message, signature)
            }
        }
    }
}

/// `PUBLIC KEY`, whatever the algorithm.
impl Pem for PkeyPublic {
    const LABEL: &'static str = PublicKey::LABEL;
}

/// The `SubjectPublicKeyInfo`.
impl Encodable for PkeyPublic {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        match self {
            PkeyPublic::Typed(k) => k.encode(),
            PkeyPublic::Rsa(k) => k.encode(),
            PkeyPublic::RsaPss(k) => k.encode(),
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
        if spki.algorithm.0 == ID_RSASSA_PSS {
            return Ok(PkeyPublic::RsaPss(RsaPssPublicKey::try_from(&spki)?));
        }
        Ok(PkeyPublic::Typed(PublicKey::try_from(spki)?))
    }
}

/// `openssl pkey -text_pub`.
///
/// # Errors
///
/// As the key's `Text`.
impl Text for PkeyPublic {
    type Layout = KeyLayout;
    type Error = baldssl_core::Error;

    fn to_text(&self, layout: KeyLayout) -> Result<Vec<u8>> {
        match self {
            PkeyPublic::Typed(k) => k.to_text(layout),
            PkeyPublic::Rsa(k) => k.to_text(layout),
            PkeyPublic::RsaPss(k) => k.to_text(layout),
        }
    }
}

#[cfg(test)]
mod tests;
