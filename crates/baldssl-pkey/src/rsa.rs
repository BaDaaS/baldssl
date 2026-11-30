//! RSA private keys of two primes, in the forms OpenSSL writes them: the
//! traditional `RSAPrivateKey` of PKCS#1 ([RFC 8017] appendix A.1.2, what
//! `openssl pkey -outform DER` and `-traditional` write), and PKCS#8 around
//! it (`PrivateKeyInfo` with `rsaEncryption` and NULL parameters, [RFC
//! 8017] appendix C, what `openssl genpkey` writes in PEM).
//!
//! Each form has its record, the syntax value of its DER
//! ([`RsaPrivateKeyRecord`], [`PrivateKeyRecord`]), which is where bytes
//! become values ([`Decodable`]) and values bytes (`to_der`). A key is
//! made from a record by `TryFrom`, which checks it, and gives its record
//! by `From`. Both readers are the inverses of their writers on what the
//! writers write: every INTEGER minimal and non-negative, the versions 0,
//! the parameters NULL, no trailing bytes.
//!
//! A key read is checked as [`RsaKeyPair::from_parts`] checks it, which is
//! stricter than OpenSSL's reader (OpenSSL reads parts that disagree, and
//! refuses them only in `pkey -check`). Not supported: keys of more than
//! two primes (version `multi(1)`), and the `RSASSA-PSS` key type.
//!
//! [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.2

#![allow(
    clippy::many_single_char_names,
    reason = "n, e, d, p and q are RFC 8017's names of the parts"
)]

use baldssl_core::{
    Error, Result,
    der::syntax::{Natural, Null, RawTlv, decode, encode},
    encoding::{Decodable, Encodable},
    pem::{Pem, PemBlock},
};
use baldssl_crypto::{
    bignum::{BigUint, prime::fips186::RsaPrimesError},
    keys::{
        KeyPair,
        rsa::{
            RsaKeyCheck, RsaKeyError, RsaKeyPair, RsaKeyParameters, RsaParts,
        },
    },
    os_rng::{self, RngError},
    secret::SecretBytes,
};

use crate::{
    asn1::{
        AlgorithmIdentifierValue, PRIVATE_KEY_INFO_VERSION, PrivateKeyRecord,
        RSA_ENCRYPTION, RSA_PRIVATE_KEY, RSA_PRIVATE_KEY_VERSION,
        RSA_PUBLIC_KEY, RsaPrivateKeyValue, SubjectPublicKeyInfo,
    },
    parse::PrivateKeyLabel,
};

/// An RSA private key of two primes; see the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPrivateKey {
    /// The key pair, whose parts agree.
    pair: RsaKeyPair,
}

/// A generation's error: the randomness's as baldssl's, the others, which
/// are about the key, as invalid input with OpenSSL's reason string.
fn generate_error(e: RsaKeyError<RngError>) -> Error {
    match e {
        RsaKeyError::Primes(RsaPrimesError::Random(e)) => e.into(),
        other @ (RsaKeyError::Primes(
            RsaPrimesError::KeySizeTooSmall
            | RsaPrimesError::PubExponentOutOfRange
            | RsaPrimesError::NoInverse
            | RsaPrimesError::NoPrimeCandidate
            | RsaPrimesError::TooManyIterations
            | RsaPrimesError::SeedFailed,
        )
        | RsaKeyError::NoInverse
        | RsaKeyError::PairwiseTestFailure) => {
            Error::invalid(other.to_string())
        }
    }
}

/// A key whose parts disagree, as invalid input with OpenSSL's reason
/// string.
fn check_error(e: RsaKeyCheck) -> Error {
    Error::invalid(format!("RSA key: {e}"))
}

impl RsaPrivateKey {
    /// A new key, as `openssl genpkey -algorithm RSA` generates it for at
    /// least 2048 bits and `e` above `2^16` (the
    /// [`KeyPair::generate_vartime`] of [`RsaKeyPair`]), from the operating
    /// system's randomness. Variable time, as OpenSSL's.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] with OpenSSL's reason (`key size too small`,
    /// `pub exponent out of range`, ...), and the randomness's error.
    pub fn generate_vartime(parameters: &RsaKeyParameters) -> Result<Self> {
        let pair = RsaKeyPair::generate_vartime(parameters, os_rng::fill)
            .map_err(generate_error)?;
        Ok(RsaPrivateKey { pair })
    }

    /// The key pair.
    #[must_use]
    pub fn key_pair(&self) -> &RsaKeyPair {
        &self.pair
    }

    /// The traditional encoding, PKCS#1's `RSAPrivateKey`, in memory that
    /// is wiped.
    #[must_use]
    pub fn traditional(&self) -> SecretBytes {
        RsaPrivateKeyRecord::from(self).to_der()
    }

    /// The PKCS#8 encoding, in memory that is wiped.
    #[must_use]
    pub fn pkcs8(&self) -> SecretBytes {
        PrivateKeyRecord::from(self).to_der()
    }
}

/// The INTEGERs of an `RSAPrivateKey` of two primes: `modulus` to
/// `coefficient`.
const RSA_PARTS: usize = 8;

/// An `RSAPrivateKey` as the DER holds it, before any check of the key (the
/// record of the `RSA_PRIVATE_KEY` description): its version and its eight
/// INTEGERs, as [`BigUint`]s, which are wiped on drop.
pub struct RsaPrivateKeyRecord {
    /// `version`, 0 for two primes.
    version: u64,
    /// The INTEGERs, in RFC 8017's order.
    parts: [BigUint; RSA_PARTS],
}

impl RsaPrivateKeyRecord {
    /// The DER, in memory that is wiped (best effort: the description's
    /// writer, and the [`Natural`]s it writes from, keep copies of their
    /// own, which are not wiped).
    #[must_use]
    pub fn to_der(&self) -> SecretBytes {
        let [n, e, d, p, q, dp, dq, qinv] = &self.parts;
        let nat = Natural::from;
        let record: RsaPrivateKeyValue = (
            self.version,
            (
                nat(n),
                (
                    nat(e),
                    (
                        nat(d),
                        (
                            nat(p),
                            (nat(q), (nat(dp), (nat(dq), (nat(qinv), ())))),
                        ),
                    ),
                ),
            ),
        );
        SecretBytes::new(encode(&RSA_PRIVATE_KEY, &record))
    }
}

/// The version and the size of the modulus; the other parts are not shown.
impl core::fmt::Debug for RsaPrivateKeyRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [n, ..] = &self.parts;
        f.debug_struct("RsaPrivateKeyRecord")
            .field("version", &self.version)
            .field("modulus", n)
            .finish_non_exhaustive()
    }
}

/// Read with the `RSA_PRIVATE_KEY` description, the inverse of
/// [`RsaPrivateKeyRecord::to_der`].
impl Decodable for RsaPrivateKeyRecord {
    type Error = Error;

    fn decode(der: &[u8]) -> Result<Self> {
        let (version, (n, (e, (d, (p, (q, (dp, (dq, (qinv, ()))))))))) =
            decode(&RSA_PRIVATE_KEY, der)?;
        Ok(RsaPrivateKeyRecord {
            version,
            parts: [n, e, d, p, q, dp, dq, qinv].map(|v| BigUint::from(&v)),
        })
    }
}

/// The record a key is written as: version 0 and its parts.
impl From<&RsaPrivateKey> for RsaPrivateKeyRecord {
    fn from(key: &RsaPrivateKey) -> Self {
        let k = &key.pair;
        RsaPrivateKeyRecord {
            version: RSA_PRIVATE_KEY_VERSION,
            parts: [
                k.n(),
                k.e(),
                k.d(),
                k.p(),
                k.q(),
                k.dp(),
                k.dq(),
                k.qinv(),
            ]
            .map(Clone::clone),
        }
    }
}

/// The key a record holds, once checked.
///
/// # Errors
///
/// [`Error::Unsupported`] for a version other than 0; [`Error::Invalid`]
/// for parts that disagree, with OpenSSL's reason.
impl TryFrom<&RsaPrivateKeyRecord> for RsaPrivateKey {
    type Error = Error;

    fn try_from(record: &RsaPrivateKeyRecord) -> Result<Self> {
        if record.version != RSA_PRIVATE_KEY_VERSION {
            return Err(Error::unsupported("RSA keys of more than two primes"));
        }
        let [n, e, d, p, q, dp, dq, qinv] = record.parts.clone();
        let parts = RsaParts {
            n,
            e,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
        };
        let pair = RsaKeyPair::from_parts(parts).map_err(check_error)?;
        Ok(RsaPrivateKey { pair })
    }
}

/// The AlgorithmIdentifier of an RSA key, as OpenSSL writes it:
/// `rsaEncryption` with NULL parameters.
pub(crate) fn rsa_encryption() -> AlgorithmIdentifierValue {
    (RSA_ENCRYPTION, (Some(RawTlv::encode(&Null, &())), ()))
}

/// The PKCS#8 record a key is written as: `rsaEncryption` with NULL
/// parameters around its traditional encoding.
impl From<&RsaPrivateKey> for PrivateKeyRecord {
    fn from(key: &RsaPrivateKey) -> Self {
        PrivateKeyRecord::new(rsa_encryption(), key.traditional())
    }
}

/// The RSA key a PKCS#8 record holds: version 0, `rsaEncryption` with NULL
/// parameters, and a traditional key, read and checked.
///
/// # Errors
///
/// [`Error::Invalid`] for another version, algorithm or parameters; the
/// errors of reading an [`RsaPrivateKeyRecord`] and of
/// `TryFrom<&RsaPrivateKeyRecord>`.
impl TryFrom<&PrivateKeyRecord> for RsaPrivateKey {
    type Error = Error;

    fn try_from(record: &PrivateKeyRecord) -> Result<Self> {
        if record.version() != PRIVATE_KEY_INFO_VERSION {
            return Err(Error::invalid("PrivateKeyInfo version"));
        }
        if *record.algorithm() != rsa_encryption() {
            return Err(Error::invalid(
                "not an rsaEncryption key with NULL parameters",
            ));
        }
        let inner = RsaPrivateKeyRecord::decode(record.private_key().expose())?;
        RsaPrivateKey::try_from(&inner)
    }
}

/// PKCS#8, as a plain `Vec<u8>`, as [`crate::AnyPrivateKey`]'s: the
/// encoding trait's bytes are not wiped, so prefer
/// [`RsaPrivateKey::pkcs8`].
impl Encodable for RsaPrivateKey {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.pkcs8().expose().to_vec()
    }
}

/// PKCS#8: the record, then the key it holds.
impl Decodable for RsaPrivateKey {
    type Error = Error;

    fn decode(der: &[u8]) -> Result<Self> {
        RsaPrivateKey::try_from(&PrivateKeyRecord::decode(der)?)
    }
}

/// A private key PEM block, read as its label says: `PRIVATE KEY` as
/// PKCS#8, `RSA PRIVATE KEY` as the traditional form.
///
/// # Errors
///
/// [`Error::Invalid`] for another label, and the errors of reading the
/// form.
impl TryFrom<&PemBlock> for RsaPrivateKey {
    type Error = Error;

    fn try_from(block: &PemBlock) -> Result<Self> {
        match PrivateKeyLabel::from_label_opt(&block.label) {
            Some(PrivateKeyLabel::Pkcs8) => Self::decode(&block.contents),
            Some(PrivateKeyLabel::Rsa) => {
                Self::try_from(&RsaPrivateKeyRecord::decode(&block.contents)?)
            }
            Some(PrivateKeyLabel::Sec1 | PrivateKeyLabel::Encrypted) | None => {
                Err(Error::invalid(format!(
                    "PEM: {} where an RSA private key was expected",
                    block.label
                )))
            }
        }
    }
}

/// PKCS#8 in PEM, as `openssl genpkey` writes it.
impl Pem for RsaPrivateKey {
    const LABEL: &'static str = PrivateKeyLabel::Pkcs8.label();
}

/// An RSA public key, as a `SubjectPublicKeyInfo` holds it: `rsaEncryption`
/// with NULL parameters around an `RSAPublicKey` (RFC 8017 appendix A.1.1),
/// what `openssl pkey -pubout` writes of an RSA key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    /// The modulus and the exponent.
    key: baldssl_crypto::signature::rsa::PublicKey,
}

impl RsaPublicKey {
    /// The key.
    #[must_use]
    pub fn key(&self) -> &baldssl_crypto::signature::rsa::PublicKey {
        &self.key
    }
}

/// The public half of a private key.
impl From<&RsaPrivateKey> for RsaPublicKey {
    fn from(key: &RsaPrivateKey) -> Self {
        RsaPublicKey {
            key: baldssl_crypto::signature::rsa::PublicKey::from(
                key.key_pair(),
            ),
        }
    }
}

/// The `SubjectPublicKeyInfo`.
impl Encodable for RsaPublicKey {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        let k = &self.key;
        let rsa = encode(
            &RSA_PUBLIC_KEY,
            &(Natural::from(k.n()), (Natural::from(k.e()), ())),
        );
        SubjectPublicKeyInfo {
            algorithm: rsa_encryption(),
            key: rsa,
        }
        .encode()
    }
}

/// The key of a `SubjectPublicKeyInfo` of `rsaEncryption` with NULL
/// parameters; the inverse of the encoding.
///
/// # Errors
///
/// [`Error::Der`] for malformed DER, and [`Error::Invalid`] for another
/// algorithm or parameters.
impl Decodable for RsaPublicKey {
    type Error = Error;

    fn decode(der: &[u8]) -> Result<Self> {
        let spki = SubjectPublicKeyInfo::decode(der)?;
        RsaPublicKey::try_from(&spki)
    }
}

/// The key a `SubjectPublicKeyInfo` holds, when it is `rsaEncryption`.
///
/// # Errors
///
/// As for [`RsaPublicKey`]'s `Decodable`.
impl TryFrom<&SubjectPublicKeyInfo> for RsaPublicKey {
    type Error = Error;

    fn try_from(spki: &SubjectPublicKeyInfo) -> Result<Self> {
        if spki.algorithm != rsa_encryption() {
            return Err(Error::invalid(
                "not an rsaEncryption key with NULL parameters",
            ));
        }
        let (n, (e, ())) = decode(&RSA_PUBLIC_KEY, &spki.key)?;
        Ok(RsaPublicKey {
            key: baldssl_crypto::signature::rsa::PublicKey::new(
                BigUint::from(&n),
                BigUint::from(&e),
            ),
        })
    }
}

/// `PUBLIC KEY`, as OpenSSL writes it.
impl Pem for RsaPublicKey {
    const LABEL: &'static str = "PUBLIC KEY";
}

#[cfg(test)]
mod tests;

/// The key of the tests, for the other modules' tests.
#[cfg(test)]
pub(crate) mod tests_support {
    /// The 512-bit key OpenSSL generated, of `rsa`'s tests.
    pub(crate) fn key() -> super::RsaPrivateKey {
        super::tests::key()
    }
}
