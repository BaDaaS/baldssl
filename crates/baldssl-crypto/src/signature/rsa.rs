//! RSASSA-PKCS1-v1_5, the RSA signature scheme of [RFC 8017, section
//! 8.2][rfc8017-8.2], with the hash as a type: signing and verification.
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
//! # Signing
//!
//! Signing is RSASP1 on the encoding ([section 8.2.1][rfc8017-8.2.1]),
//! computed as OpenSSL's `rsa_ossl_private_encrypt` does
//! (`crypto/rsa/rsa_ossl.c`):
//!
//! 1. **Blinding:** `c' = c r^e mod n` for a secret `r` in `[2, n - 1]`.
//!    A PKCS#1 v1.5 signature is deterministic, so blinding changes nothing
//!    of the output; it hides `c` from the exponentiation. [`Signer::sign`]
//!    takes no randomness, so `r` is drawn from HMAC_DRBG with SHA-256
//!    seeded by `d` and the encoding, in the spirit of RFC 6979: secret,
//!    and deterministic. OpenSSL draws it at random.
//! 2. **CRT:** `m1 = c'^dP mod p` and `m2 = c'^dQ mod q` with the
//!    constant-time Montgomery ladder over the bits of `p` and `q`, then
//!    `h = qInv (m1 - m2) mod p` and `s' = m2 + h q` (Garner's
//!    recombination, section 5.1.2, step 2.b); for each further prime
//!    `r_i`, with `R` the product of the primes before it, `m_i = c'^d_i
//!    mod r_i`, `h = (m_i - s') t_i mod r_i` and `s' = s' + R h` (step
//!    2.b.iv).
//! 3. **Fault check:** `s'^e = c' mod n`, or `s'` is computed again as
//!    `c'^d mod n` without the CRT, as OpenSSL does when the check fails (a
//!    fault in the CRT reveals a factor of `n`: Boneh, DeMillo and Lipton,
//!    [*On the importance of checking cryptographic protocols for
//!    faults*][bdl], EUROCRYPT 1997).
//! 4. **Unblinding:** `s = s' r^-1 mod n`, the inverse computed as `r^(phi(n)
//!    - 1)` with the constant-time ladder, not by Euclid, `phi(n)` the
//!    product of every `r_i - 1`.
//!
//! The exponentiations with secret exponents and the arithmetic modulo `p`
//! and `q` are constant time. The reductions of `c'` modulo `p` and `q` are
//! divisions, variable time, on a blinded value.
//!
//! [rfc8017-8.2.1]: https://www.rfc-editor.org/rfc/rfc8017#section-8.2.1
//! [bdl]: https://link.springer.com/chapter/10.1007/3-540-69053-0_4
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
use baldssl_math::{
    algebra::{
        encoding::Encodable,
        natural::{NaturalVartime, SemiringVartime},
        neutral::One,
    },
    bignum::{
        BigUint,
        modular::{
            Modulus, ModulusMismatch, ModulusVartime, Residue, ResidueCt,
            ResidueVartime,
        },
    },
    ct::{ChoiceVartime, CtEq},
    numeral::BigEndianBytes,
    secret::SecretBytes,
};

use super::{SignatureAlgorithm, SignatureScheme, Signer, Verifier};
use crate::{
    drbg::{
        AdditionalInput, Drbg, DrbgHash, Entropy, HmacDrbg, Nonce,
        Personalization,
    },
    hash::{Algorithm, Digest, HashOid, Sha256, WithHash, WithHashOid},
    keys::rsa::RsaKeyPair,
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

impl PublicKey {
    /// Whether `signature` of `message` verifies under the key with a
    /// run-time RSA `algorithm`: false for the other algorithms. The one
    /// place a run-time RSA algorithm becomes its scheme's type.
    #[must_use]
    pub fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let signature = Signature::new(signature.to_vec());
        match algorithm {
            // A hash without an object identifier has no DigestInfo, so
            // nothing is a signature with it, as in OpenSSL.
            SignatureAlgorithm::RsaPkcs1v15(hash) => {
                let verification = Pkcs1Verify {
                    key: self,
                    message,
                    signature: &signature,
                };
                hash.with_oid_opt(verification).unwrap_or(false)
            }
            SignatureAlgorithm::RsaPss(parameters) => {
                let key = {
                    let public = self.clone();
                    let salt_length = parameters.salt_length;
                    pss::PssKey {
                        public,
                        salt_length,
                    }
                };
                parameters.hash.with(PssVerify {
                    key,
                    mgf1: parameters.mgf1,
                    message,
                    signature: &signature,
                })
            }
            SignatureAlgorithm::Ecdsa(_)
            | SignatureAlgorithm::Ed25519
            | SignatureAlgorithm::Ed448 => false,
        }
    }
}

impl RsaKeyPair {
    /// The signature of `message` under the key with a run-time
    /// `algorithm`. The one place a run-time RSA algorithm to sign with
    /// becomes its scheme's type.
    ///
    /// # Errors
    ///
    /// [`SigningError::Algorithm`] for an algorithm the key does not sign
    /// with, and the scheme's [`SigningError`]s.
    pub fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Signature, SigningError> {
        match algorithm {
            SignatureAlgorithm::RsaPkcs1v15(hash) => {
                let signing = Pkcs1Sign { key: self, message };
                hash.with_oid_opt(signing).ok_or(SigningError::Algorithm)?
            }
            SignatureAlgorithm::RsaPss(_)
            | SignatureAlgorithm::Ecdsa(_)
            | SignatureAlgorithm::Ed25519
            | SignatureAlgorithm::Ed448 => Err(SigningError::Algorithm),
        }
    }
}

/// RSASSA-PKCS1-v1_5 signing with a run-time hash.
struct Pkcs1Sign<'a> {
    /// The key.
    key: &'a RsaKeyPair,
    /// The message.
    message: &'a [u8],
}

impl WithHashOid for Pkcs1Sign<'_> {
    type Output = Result<Signature, SigningError>;

    fn run<H>(self) -> Result<Signature, SigningError>
    where
        H: HashOid,
    {
        RsaPkcs1v15::<H>::sign(self.key, self.message)
    }
}

/// RSASSA-PKCS1-v1_5 verification with a run-time hash.
struct Pkcs1Verify<'a> {
    /// The public key.
    key: &'a PublicKey,
    /// The message.
    message: &'a [u8],
    /// Its signature.
    signature: &'a Signature,
}

impl WithHashOid for Pkcs1Verify<'_> {
    type Output = bool;

    fn run<H>(self) -> bool
    where
        H: HashOid,
    {
        RsaPkcs1v15::<H>::verify(self.key, self.message, self.signature)
    }
}

/// RSASSA-PSS verification with a run-time message hash: the outer of two
/// eliminators, which runs [`PssVerifyWith`] on the MGF1 hash.
struct PssVerify<'a> {
    /// The public key and the salt length.
    key: pss::PssKey,
    /// MGF1's hash.
    mgf1: Algorithm,
    /// The message.
    message: &'a [u8],
    /// Its signature.
    signature: &'a Signature,
}

impl WithHash for PssVerify<'_> {
    type Output = bool;

    fn run<H>(self) -> bool
    where
        H: DrbgHash,
    {
        self.mgf1.with(PssVerifyWith::<H> {
            key: self.key,
            message: self.message,
            signature: self.signature,
            hash: PhantomData,
        })
    }
}

/// The inner eliminator: RSASSA-PSS with the message hash `H` and the MGF1
/// hash it runs on.
struct PssVerifyWith<'a, H> {
    /// The public key and the salt length.
    key: pss::PssKey,
    /// The message.
    message: &'a [u8],
    /// Its signature.
    signature: &'a Signature,
    /// The message hash.
    hash: PhantomData<H>,
}

impl<H> WithHash for PssVerifyWith<'_, H>
where
    H: Digest,
{
    type Output = bool;

    fn run<M>(self) -> bool
    where
        M: DrbgHash,
    {
        pss::RsaPss::<H, M>::verify(&self.key, self.message, self.signature)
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
impl baldssl_math::algebra::encoding::Encodable for Signature {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// Any bytes, kept as they are: an RSA signature has no structure to check
/// before the key's length.
impl baldssl_math::algebra::encoding::Decodable for Signature {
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

/// Why a key cannot sign a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningError {
    /// The modulus is too short for the `DigestInfo` and 8 bytes of
    /// padding (`RSA_R_DIGEST_TOO_BIG_FOR_RSA_KEY`, "digest too big for
    /// rsa key").
    DigestTooBigForRsaKey,
    /// A part of the key cannot be used: a modulus OpenSSL refuses, or a
    /// prime the Montgomery arithmetic cannot take. A key generated or read
    /// here has none.
    InvalidKey,
    /// An algorithm the key does not sign with: another type of key's,
    /// RSASSA-PKCS1-v1_5 with a hash that has no `DigestInfo`, or
    /// RSASSA-PSS, which the key verifies only.
    Algorithm,
}

/// A residue of one of the key's moduli combined with one of another: the
/// key's parts do not belong together. `sign` combines only residues of the
/// modulus they were made for, so it never happens there.
impl From<ModulusMismatch> for SigningError {
    fn from(_: ModulusMismatch) -> Self {
        SigningError::InvalidKey
    }
}

impl core::fmt::Display for SigningError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SigningError::DigestTooBigForRsaKey => "digest too big for rsa key",
            SigningError::InvalidKey => "invalid RSA key",
            SigningError::Algorithm => "not an algorithm the key signs with",
        })
    }
}

impl core::error::Error for SigningError {}

/// The blinding factor `r` in `[2, n - 1]` for `key` and the encoding `em`,
/// and its inverse modulo `n`, `r^(phi(n) - 1)`: drawn from HMAC_DRBG with
/// SHA-256, seeded with `d` (the entropy input) and `em` (the nonce), until
/// `r rinv = 1` (`r` coprime to `n`).
fn blinding_opt<'m>(
    key: &RsaKeyPair,
    modulus: &'m Modulus,
    em: &[u8],
) -> Option<(Residue<'m>, Residue<'m>)> {
    let d = SecretBytes::new(key.d().encode());
    let mut drbg = HmacDrbg::<Sha256>::new(
        Entropy(d.expose()),
        Nonce(em),
        Personalization(&[]),
    )
    .ok()?;
    let n = key.n();
    let one = BigUint::one();
    let primes = [key.p(), key.q()]
        .into_iter()
        .chain(key.others().iter().map(|other| &other.r));
    let phi_minus_1 = primes
        .map(|r| r.sub_vartime_opt(&one))
        .try_fold(one.clone(), |phi, r1| Some(phi.mul_vartime(&r1?)))?
        .sub_vartime_opt(&one)?;
    let mut block = SecretBytes::filled(0, n.byte_len());
    loop {
        drbg.generate(block.expose_mut(), AdditionalInput::NONE)
            .ok()?;
        let r = BigUint::from_be_bytes(block.expose());
        if r <= one || r >= *n {
            continue;
        }
        let r = modulus.residue_vartime(&r);
        let rinv = r.pow_ct(&phi_minus_1, n.bits());
        // Whether to draw again is public: it reveals only that `r` was not
        // coprime to `n`.
        if r.mul_ct(&rinv).ok()?.ct_eq(&r.one()).to_bool_vartime() {
            return Some((r, rinv));
        }
    }
}

/// RSASSA-PKCS1-V1_5-SIGN ([RFC 8017 section 8.2.1][rfc8017-8.2.1]): the
/// encoding, then RSASP1 blinded and with the CRT, checked, as the module
/// documentation describes.
///
/// [rfc8017-8.2.1]: https://www.rfc-editor.org/rfc/rfc8017#section-8.2.1
impl<H> Signer for RsaPkcs1v15<H>
where
    H: HashOid,
{
    type Error = SigningError;

    #[allow(
        clippy::many_single_char_names,
        reason = "k, n, p, q, c, h, r and s are RFC 8017's names"
    )]
    fn sign(
        key: &RsaKeyPair,
        message: &[u8],
    ) -> Result<Signature, SigningError> {
        let public = PublicKey::from(key);
        if !public.verifies() {
            return Err(SigningError::InvalidKey);
        }
        let k = key.n().byte_len();
        let em = Self::encode_opt(message, k)
            .ok_or(SigningError::DigestTooBigForRsaKey)?;
        let n = Modulus::new(key.n()).map_err(|_| SigningError::InvalidKey)?;
        let p = Modulus::new(key.p()).map_err(|_| SigningError::InvalidKey)?;
        let q = Modulus::new(key.q()).map_err(|_| SigningError::InvalidKey)?;
        let (r, rinv) =
            blinding_opt(key, &n, &em).ok_or(SigningError::InvalidKey)?;
        // c' = c r^e mod n. The blinding factor r is secret, so r^e takes
        // the constant-time exponentiation, over e's bit length (public).
        let c = n
            .residue_vartime(&BigUint::from_be_bytes(&em))
            .mul_ct(&r.pow_ct(key.e(), key.e().bits()))?;
        let c_value = c.to_biguint_vartime();
        // m1 = c'^dP mod p, m2 = c'^dQ mod q, constant time.
        let m1 = p.residue_vartime(&c_value).pow_ct(key.dp(), key.p().bits());
        let m2 = q.residue_vartime(&c_value).pow_ct(key.dq(), key.q().bits());
        let m2_value = m2.to_biguint_vartime();
        // h = qInv (m1 - m2) mod p; s' = m2 + h q.
        let h = p
            .residue_vartime(key.qinv())
            .mul_ct(&m1.sub_ct(&p.residue_vartime(&m2_value))?)?;
        let mut crt = h
            .to_biguint_vartime()
            .mul_vartime(key.q())
            .add_vartime(&m2_value);
        // The further primes, R the product of those before.
        let mut before = key.p().mul_vartime(key.q());
        for other in key.others() {
            let r =
                Modulus::new(&other.r).map_err(|_| SigningError::InvalidKey)?;
            let m =
                r.residue_vartime(&c_value).pow_ct(&other.d, other.r.bits());
            let h = r
                .residue_vartime(&other.t)
                .mul_ct(&m.sub_ct(&r.residue_vartime(&crt))?)?;
            crt = crt.add_vartime(&before.mul_vartime(&h.to_biguint_vartime()));
            before = before.mul_vartime(&other.r);
        }
        let mut s = n.residue_vartime(&crt);
        // The fault check, and OpenSSL's fallback without the CRT; whether
        // it falls back is public, as in OpenSSL. The blinded signature is
        // secret, so its e-th power takes the constant-time exponentiation.
        if !s
            .pow_ct(key.e(), key.e().bits())
            .ct_eq(&c)
            .to_bool_vartime()
        {
            s = c.pow_ct(key.d(), key.n().bits());
        }
        let signature = s.mul_ct(&rinv)?.to_biguint_vartime();
        signature
            .to_be_bytes_padded_opt(k)
            .map(Signature::new)
            .ok_or(SigningError::InvalidKey)
    }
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
