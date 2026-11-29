//! RSASSA-PKCS1-v1_5, the RSA signature scheme of [RFC 8017, section
//! 8.2][rfc8017-8.2], with the hash as a type: verification.
//!
//! # The structure
//!
//! RSA is a trapdoor permutation of `Z/n`, `x -> x^e`, whose inverse is
//! `x -> x^d` for `e d = 1 mod lambda(n)`. A signature is the preimage of
//! an encoding of the message, `s = EM^d mod n`, and verifying is the
//! permutation's forward direction, `s^e = EM`. The encoding is
//! EMSA-PKCS1-v1_5 ([section 9.2][rfc8017-9.2]), of `k` bytes for a
//! modulus of `k` bytes, big-endian:
//!
//! `EM = 0x00 || 0x01 || PS || 0x00 || T`
//!
//! where `T` is the DER `DigestInfo` of the message's hash (the hash's
//! object identifier with NULL parameters, then the digest), and `PS` is at
//! least 8 bytes of `0xFF`.
//!
//! # Verification recomputes, never parses
//!
//! Verification computes `EM` from `s` and compares it with the encoding
//! of the message it recomputes, byte for byte ([section 8.2.2][rfc8017-8.2.2],
//! step 3). Nothing of `EM` is parsed, so the forgeries that parse it
//! leniently are refused: Bleichenbacher's for `e = 3`, which hides garbage
//! after a `DigestInfo` a parser stops reading (Finney, CRYPTO 2006 rump
//! session; [CVE-2006-4339]), and BERserk, which uses length encodings a
//! lenient DER parser accepts ([CVE-2014-1568]). OpenSSL does the same
//! (`ossl_rsa_verify`, `crypto/rsa/rsa_sign.c`, compares the recomputed
//! encoding), so the two accept the same signatures.
//!
//! As OpenSSL's `rsa_ossl_public_decrypt` (`crypto/rsa/rsa_ossl.c`),
//! verification refuses a modulus above 16384 bits, `e >= n`, `e` above 64
//! bits with a modulus above 3072 bits, an even modulus, a signature of
//! another length than the modulus, and a signature representative at
//! least `n`.
//!
//! Verification takes public inputs only, and runs in variable time.
//!
//! [rfc8017-8.2]: https://www.rfc-editor.org/rfc/rfc8017#section-8.2
//! [rfc8017-8.2.2]: https://www.rfc-editor.org/rfc/rfc8017#section-8.2.2
//! [rfc8017-9.2]: https://www.rfc-editor.org/rfc/rfc8017#section-9.2
//! [CVE-2006-4339]: https://nvd.nist.gov/vuln/detail/CVE-2006-4339
//! [CVE-2014-1568]: https://nvd.nist.gov/vuln/detail/CVE-2014-1568

use core::marker::PhantomData;

use baldssl_core::der::syntax::{
    Null, ObjectIdentifier, OctetString, Sequence, encode,
};

use super::{SignatureScheme, Verifier};
use crate::{
    algebra::natural::NaturalVartime,
    bignum::{
        BigUint,
        modular::{Modulus, ModulusVartime, ResidueVartime},
    },
    hash::HashOid,
    keys::rsa::RsaKeyPair,
    numeral::BigEndianBytes,
};

/// The largest modulus OpenSSL verifies with, in bits
/// (`OPENSSL_RSA_MAX_MODULUS_BITS`, `include/openssl/rsa.h`).
pub const MAX_MODULUS_BITS: usize = 16_384;
/// The modulus size above which the public exponent is bounded
/// (`OPENSSL_RSA_SMALL_MODULUS_BITS`).
const SMALL_MODULUS_BITS: usize = 3072;
/// The bound on the public exponent above that size
/// (`OPENSSL_RSA_MAX_PUBEXP_BITS`).
const MAX_PUBEXP_BITS: usize = 64;
/// The shortest padding string `PS` (RFC 8017 section 9.2, step 3: "at
/// least 8 octets").
const MIN_PADDING: usize = 8;
/// EMSA-PKCS1-v1_5's block type for signatures, the second byte of `EM`.
const BLOCK_TYPE_SIGNATURE: u8 = 0x01;
/// The padding byte.
const PADDING_BYTE: u8 = 0xFF;

/// An RSA public key `(n, e)`, as a certificate's `RSAPublicKey` holds it
/// ([RFC 8017 appendix A.1.1][rfc8017-a.1.1]). Any two numbers are one, as
/// OpenSSL reads them; verification checks what it needs.
///
/// [rfc8017-a.1.1]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// The modulus.
    n: BigUint,
    /// The public exponent.
    e: BigUint,
}

impl PublicKey {
    /// The key of modulus `n` and exponent `e`.
    #[must_use]
    pub fn new(n: BigUint, e: BigUint) -> Self {
        PublicKey { n, e }
    }

    /// The modulus `n`.
    #[must_use]
    pub fn n(&self) -> &BigUint {
        &self.n
    }

    /// The public exponent `e`.
    #[must_use]
    pub fn e(&self) -> &BigUint {
        &self.e
    }

    /// Whether OpenSSL verifies with the key (`rsa_ossl_public_decrypt`):
    /// a modulus of at most 16384 bits, `e < n`, and `e` of at most 64 bits
    /// when the modulus has more than 3072. An even modulus fails later, in
    /// the exponentiation.
    fn verifies(&self) -> bool {
        let bits = self.n.bits();
        bits <= MAX_MODULUS_BITS
            && self.e < self.n
            && (bits <= SMALL_MODULUS_BITS || self.e.bits() <= MAX_PUBEXP_BITS)
    }

    /// `x^e mod n` on a signature, as `rsa_ossl_public_decrypt` computes
    /// it: `None` where OpenSSL refuses the key or the signature (see the
    /// module documentation), the representative's `k` bytes otherwise.
    fn encryption_opt(&self, signature: &[u8]) -> Option<Vec<u8>> {
        let k = self.n.byte_len();
        if !self.verifies() || signature.len() != k {
            return None;
        }
        let s = BigUint::from_be_bytes(signature);
        if s >= self.n {
            return None;
        }
        let modulus = Modulus::new(&self.n).ok()?;
        let m = modulus.residue_vartime(&s).pow_vartime(&self.e);
        m.to_biguint_vartime().to_be_bytes_padded_opt(k)
    }
}

/// The public half of a key pair.
impl From<&RsaKeyPair> for PublicKey {
    fn from(key: &RsaKeyPair) -> Self {
        PublicKey::new(key.n().clone(), key.e().clone())
    }
}

/// An RSA signature: the `k` bytes of the representative, big-endian, as a
/// certificate's `signatureValue` holds them. Any bytes are one;
/// verification checks the length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// The signature of these bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Signature(bytes)
    }

    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The bytes, as they are.
impl crate::algebra::encoding::Encodable for Signature {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// Any bytes, kept as they are: an RSA signature has no structure to check
/// before the key's length.
impl crate::algebra::encoding::Decodable for Signature {
    type Error = core::convert::Infallible;

    fn decode(bytes: &[u8]) -> Result<Self, core::convert::Infallible> {
        Ok(Signature(bytes.to_vec()))
    }
}

/// RSASSA-PKCS1-v1_5 with the hash `H`; see the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPkcs1v15<H>(PhantomData<H>);

impl<H> crate::sealed::Sealed for RsaPkcs1v15<H> {}

/// The `DigestInfo` syntax: `SEQUENCE { digestAlgorithm
/// AlgorithmIdentifier, digest OCTET STRING }`, the AlgorithmIdentifier
/// with NULL parameters ([RFC 8017 section 9.2][rfc8017-9.2], step 2, and
/// note 1).
///
/// [rfc8017-9.2]: https://www.rfc-editor.org/rfc/rfc8017#section-9.2
type DigestInfo =
    Sequence<(Sequence<(ObjectIdentifier, (Null, ()))>, (OctetString, ()))>;

/// The `DigestInfo` description.
const DIGEST_INFO: DigestInfo =
    Sequence((Sequence((ObjectIdentifier, (Null, ()))), (OctetString, ())));

impl<H> RsaPkcs1v15<H>
where
    H: HashOid,
{
    /// EMSA-PKCS1-v1_5-ENCODE of `message` to `em_len` bytes ([RFC 8017
    /// section 9.2][rfc8017-9.2]), `None` when `em_len` is too short for the
    /// `DigestInfo` and 8 bytes of padding ("intended encoded message
    /// length too short").
    ///
    /// [rfc8017-9.2]: https://www.rfc-editor.org/rfc/rfc8017#section-9.2
    #[must_use]
    pub fn encode_opt(message: &[u8], em_len: usize) -> Option<Vec<u8>> {
        let t = encode(
            &DIGEST_INFO,
            &((H::DIGEST_INFO_OID, ((), ())), (H::digest(message), ())),
        );
        let padding = em_len.checked_sub(t.len())?.checked_sub(3)?;
        if padding < MIN_PADDING {
            return None;
        }
        let mut em = Vec::with_capacity(em_len);
        em.push(0);
        em.push(BLOCK_TYPE_SIGNATURE);
        em.resize(padding.saturating_add(2), PADDING_BYTE);
        em.push(0);
        em.extend_from_slice(&t);
        Some(em)
    }
}

impl<H> SignatureScheme for RsaPkcs1v15<H>
where
    H: HashOid,
{
    type SigningKey = RsaKeyPair;
    type VerifyingKey = PublicKey;
    type Signature = Signature;
}

/// RSASSA-PKCS1-V1_5-VERIFY ([RFC 8017 section 8.2.2][rfc8017-8.2.2]):
/// `s^e mod n` compared with the recomputed encoding, after OpenSSL's
/// checks of the key and the signature.
///
/// [rfc8017-8.2.2]: https://www.rfc-editor.org/rfc/rfc8017#section-8.2.2
impl<H> Verifier for RsaPkcs1v15<H>
where
    H: HashOid,
{
    fn verify(key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
        let Some(em) = key.encryption_opt(signature.as_bytes()) else {
            return false;
        };
        Self::encode_opt(message, em.len())
            .is_some_and(|expected| expected == em)
    }
}

pub mod pss;

#[cfg(test)]
mod tests;
