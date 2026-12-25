//! Signing with a key, and verifying under one.
//!
//! A run-time [`SignatureAlgorithm`] and a run-time key type do not form a
//! product: the pairs that sign are a dependent sum, a key type with the
//! choice it leaves open (an ECDSA hash for an EC key, nothing for
//! Ed25519). [`Signing`] states that sum at the type level: `Choice` is
//! the fibre over each key type, [`Signing::algorithm`] embeds it in
//! [`SignatureAlgorithm`], and [`Signing::choice_opt`] is its left inverse,
//! the only place a key and an algorithm can fail to match. Typed keys
//! ([`PrivateKey::sign`]) take a choice, so a mismatch does not type-check;
//! the run-time keys ([`AnyPrivateKey::sign`], [`PublicKey::verify`]) go
//! through `choice_opt` once.
//!
//! Signing is deterministic: ECDSA nonces follow [RFC 6979] section 3.2,
//! and Ed25519 ([RFC 8032] section 5.1.6) has no nonce to draw.
//!
//! [RFC 6979]: https://www.rfc-editor.org/rfc/rfc6979#section-3.2
//! [RFC 8032]: https://www.rfc-editor.org/rfc/rfc8032#section-5.1.6

use baldssl_core::{
    Error, Result,
    num::{BITS_PER_BYTE, u32_to_usize},
};
use baldssl_crypto::{
    hash::Algorithm as Hash,
    signature::{
        SignEncoded, SignatureAlgorithm, VerifyEncoded,
        ecdsa::{SigValue, sign_with_hash, verify_with_hash},
        eddsa::{Ed448, Ed25519, EdDSA, PublicKey as EddsaPublicKey},
    },
};
use baldssl_math::{
    algebra::{
        curve::Curve,
        encoding::{Decodable, Encodable},
        field::PrimeField as _,
    },
    instances::{P256, P384, P521, Secp256k1},
};

use crate::{
    Algorithm, AnyPrivateKey, Compressed, Ec, EcPublicKey, EdwardsKeys,
    EdwardsPublicKey, KeyAlgorithm, NamedCurve, PointForm, PrivateKey,
    PublicKey, Uncompressed,
};

/// How keys of an algorithm sign: the choice a key leaves open, and the
/// signature algorithms it signs with.
///
/// Sealed, as [`KeyAlgorithm`] is, which it refines.
///
/// Laws, tested for every implementation: `choice_opt(algorithm(c)) ==
/// Some(c)` (so `algorithm` is injective), and what `sign` gives verifies
/// under the same choice and no other.
pub trait Signing: KeyAlgorithm {
    /// What is left to choose once the key is known: the hash of ECDSA, or
    /// nothing for Ed25519.
    type Choice: Copy + Eq + core::fmt::Debug;

    /// What OpenSSL signs with when told nothing: SHA-256 on every EC
    /// curve.
    const DEFAULT: Self::Choice;

    /// The length of the longest encoded signature, which every signature
    /// of [`Signing::sign`] fits (`EVP_PKEY_get_size`, the most OpenSSL
    /// reads of a signature file).
    const MAX_SIGNATURE_LEN: usize;

    /// The signature algorithm a choice gives.
    fn algorithm(choice: Self::Choice) -> SignatureAlgorithm;

    /// The choice an algorithm is, when it is one for this key type.
    fn choice_opt(algorithm: SignatureAlgorithm) -> Option<Self::Choice>;

    /// The encoded signature of `message`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when ECDSA finds no nonce, which RFC 6979 makes
    /// a probability-zero event.
    fn sign(
        pair: &Self::KeyPair,
        choice: Self::Choice,
        message: &[u8],
    ) -> Result<Vec<u8>>;

    /// Whether `signature` is a signature as the scheme encodes one,
    /// whatever its values: the syntax that verifying checks first. What
    /// [`Signing::verify`] accepts is a signature.
    fn is_signature(signature: &[u8]) -> bool;

    /// Whether the encoded `signature` of `message` verifies under `key`,
    /// as a SubjectPublicKeyInfo holds it.
    fn verify(
        key: &Self::SubjectPublicKey,
        choice: Self::Choice,
        message: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// ECDSA with any hash, on every named curve, whatever the form of the
/// key's point.
impl<C, F> Signing for Ec<C, F>
where
    C: NamedCurve,
    F: PointForm,
    EcPublicKey<C, F>: Encodable<Bytes = Vec<u8>> + Decodable<Error = Error>,
{
    type Choice = Hash;

    const DEFAULT: Hash = Hash::Sha256;

    const MAX_SIGNATURE_LEN: usize = ecdsa_max_len(<C as Curve>::Scalar::BITS);

    fn algorithm(hash: Hash) -> SignatureAlgorithm {
        SignatureAlgorithm::Ecdsa(hash)
    }

    fn choice_opt(algorithm: SignatureAlgorithm) -> Option<Hash> {
        match algorithm {
            SignatureAlgorithm::Ecdsa(hash) => Some(hash),
            SignatureAlgorithm::Ed25519
            | SignatureAlgorithm::Ed448
            | SignatureAlgorithm::RsaPkcs1v15(_)
            | SignatureAlgorithm::RsaPss(_) => None,
        }
    }

    fn sign(
        pair: &Self::KeyPair,
        hash: Hash,
        message: &[u8],
    ) -> Result<Vec<u8>> {
        sign_with_hash(hash, pair, message)
            .map_err(|_| Error::invalid("ECDSA: no nonce"))
    }

    fn is_signature(signature: &[u8]) -> bool {
        SigValue::decode_opt(signature).is_some()
    }

    fn verify(
        key: &Self::SubjectPublicKey,
        hash: Hash,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        verify_with_hash(hash, key.key(), message, signature)
    }
}

/// EdDSA, which leaves nothing to choose.
impl<P> Signing for EdDSA<P>
where
    P: EdwardsKeys,
{
    type Choice = ();

    const DEFAULT: () = ();

    /// The $2b$ bits of RFC 8032 sections 5.1.6 and 5.2.6, step 6: 64
    /// bytes for Ed25519, 114 for Ed448.
    const MAX_SIGNATURE_LEN: usize = 2 * P::KEY_LEN;

    fn algorithm((): ()) -> SignatureAlgorithm {
        P::SIGNATURE
    }

    fn choice_opt(algorithm: SignatureAlgorithm) -> Option<()> {
        match algorithm {
            // The EdDSA algorithm of this parameter set, and no other.
            SignatureAlgorithm::Ed25519 | SignatureAlgorithm::Ed448 => {
                (algorithm == P::SIGNATURE).then_some(())
            }
            SignatureAlgorithm::Ecdsa(_)
            | SignatureAlgorithm::RsaPkcs1v15(_)
            | SignatureAlgorithm::RsaPss(_) => None,
        }
    }

    fn sign(pair: &Self::KeyPair, (): (), message: &[u8]) -> Result<Vec<u8>> {
        match EdDSA::<P>::sign_encoded(pair, message) {
            Ok(signature) => Ok(signature),
            Err(never) => match never {},
        }
    }

    /// Any bytes: a signature of another length does not verify, and is
    /// not malformed.
    fn is_signature(_signature: &[u8]) -> bool {
        true
    }

    fn verify(
        key: &EdwardsPublicKey<P>,
        (): (),
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        EddsaPublicKey::<P>::decode(key.as_bytes()).is_ok_and(|key| {
            EdDSA::<P>::verify_encoded(&key, message, signature)
        })
    }
}

impl<A> PrivateKey<A>
where
    A: Signing,
{
    /// The encoded signature of `message`, with what `choice` leaves open.
    ///
    /// # Errors
    ///
    /// See [`Signing::sign`].
    pub fn sign(&self, choice: A::Choice, message: &[u8]) -> Result<Vec<u8>> {
        A::sign(self.key_pair(), choice, message)
    }

    /// The signature of a run-time algorithm, when it is one of this key.
    fn sign_as(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>> {
        self.sign(A::choice_opt(algorithm).ok_or_else(mismatch)?, message)
    }
}

/// The length of the longest DER `ECDSA-Sig-Value` for a group order of
/// `bits` bits: a SEQUENCE of two INTEGERs below the order, each at most
/// `bits / 8 + 1` bytes (an integer of `bits` bits, with a leading zero
/// byte when its top bit fills a byte), as X.690 section 8.3 encodes them,
/// with the lengths of section 8.1.3. For P-256, P-384 and P-521: 72, 104
/// and 139 bytes.
const fn ecdsa_max_len(bits: u32) -> usize {
    /// The length of a TLV with `content` bytes of content: the identifier
    /// octet, the length octets, the content.
    const fn tlv(content: usize) -> usize {
        let length_octets = if content < SHORT_FORM_LIMIT {
            SHORT_FORM_OCTETS
        } else if content <= ONE_OCTET_LONG_FORM_MAX {
            LONG_FORM_OCTETS_ONE
        } else {
            LONG_FORM_OCTETS_TWO
        };
        content
            .saturating_add(length_octets)
            .saturating_add(IDENTIFIER_OCTETS)
    }
    let integer =
        (u32_to_usize(bits) / BITS_PER_BYTE).saturating_add(SIGN_OCTET);
    tlv(tlv(integer).saturating_mul(2))
}

/// The leading zero octet a non-negative INTEGER takes when its top bit is
/// set (X.690 section 8.3.2).
const SIGN_OCTET: usize = 1;
/// The identifier octets of a universal tag below 31 (X.690 section 8.1.2).
const IDENTIFIER_OCTETS: usize = 1;
/// Content lengths below this are written in the short form, one length
/// octet (X.690 section 8.1.3.4).
const SHORT_FORM_LIMIT: usize = 0x80;
/// The length octets of the short form.
const SHORT_FORM_OCTETS: usize = 1;
/// The largest content length the long form writes with one subsequent
/// octet (X.690 section 8.1.3.5).
const ONE_OCTET_LONG_FORM_MAX: usize = 0xff;
/// The length octets of the long form with one subsequent octet.
const LONG_FORM_OCTETS_ONE: usize = 2;
/// The length octets of the long form with two subsequent octets, enough
/// for every ECDSA signature baldssl writes.
const LONG_FORM_OCTETS_TWO: usize = 3;

/// A key and an algorithm that do not go together.
fn mismatch() -> Error {
    Error::invalid("the signature algorithm does not match the key")
}

/// A computation on a typed private key that signs: the signing half of
/// [`AnyPrivateKey`]'s eliminators, beside the one every key algorithm
/// takes ([`crate::WithPrivateKey`]).
pub(crate) trait WithSigningKey {
    /// What the computation gives.
    type Output;

    /// The computation on a typed key that signs.
    fn run<A>(self, key: &PrivateKey<A>) -> Self::Output
    where
        A: Signing;
}

/// A computation on a typed public key that verifies: the verifying half
/// of [`PublicKey`]'s eliminators, beside the one every key algorithm takes
/// ([`crate::parse::WithPublicKey`]).
pub(crate) trait WithVerifyingKey {
    /// What the computation gives.
    type Output;

    /// The computation on a typed key that verifies.
    fn run<A>(self, key: &A::SubjectPublicKey) -> Self::Output
    where
        A: Signing;
}

/// The refusal of a key algorithm that agrees keys and does not sign, as
/// OpenSSL refuses to sign or verify with one ("operation not supported
/// for this keytype", `do_sigver_init` in `crypto/evp/m_sigver.c`).
fn does_not_sign(algorithm: Algorithm) -> Error {
    Error::invalid(format!("{algorithm:?} keys do not sign"))
}

impl AnyPrivateKey {
    /// Runs `computation` on the typed key this value holds, as a key that
    /// signs: the only place a run-time key becomes a typed signing key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an X25519 or X448 key, which does not sign.
    pub(crate) fn with_signing<W>(&self, computation: W) -> Result<W::Output>
    where
        W: WithSigningKey,
    {
        match self {
            AnyPrivateKey::P256(k) => Ok(computation.run(k)),
            AnyPrivateKey::P256Compressed(k) => Ok(computation.run(k)),
            AnyPrivateKey::P384(k) => Ok(computation.run(k)),
            AnyPrivateKey::P384Compressed(k) => Ok(computation.run(k)),
            AnyPrivateKey::P521(k) => Ok(computation.run(k)),
            AnyPrivateKey::P521Compressed(k) => Ok(computation.run(k)),
            AnyPrivateKey::Secp256k1(k) => Ok(computation.run(k)),
            AnyPrivateKey::Secp256k1Compressed(k) => Ok(computation.run(k)),
            AnyPrivateKey::Ed25519(k) => Ok(computation.run(k)),
            AnyPrivateKey::Ed448(k) => Ok(computation.run(k)),
            AnyPrivateKey::X25519(_) => Err(does_not_sign(Algorithm::X25519)),
            AnyPrivateKey::X448(_) => Err(does_not_sign(Algorithm::X448)),
        }
    }
}

impl PublicKey {
    /// Runs `computation` on the typed public key this value holds, as a
    /// key that verifies: the only place a run-time public key becomes a
    /// typed verifying key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an X25519 or X448 key, which does not verify.
    pub(crate) fn with_signing<W>(&self, computation: W) -> Result<W::Output>
    where
        W: WithVerifyingKey,
    {
        match self {
            PublicKey::P256(q) => {
                Ok(computation.run::<Ec<P256, Uncompressed>>(q))
            }
            PublicKey::P256Compressed(q) => {
                Ok(computation.run::<Ec<P256, Compressed>>(q))
            }
            PublicKey::P384(q) => {
                Ok(computation.run::<Ec<P384, Uncompressed>>(q))
            }
            PublicKey::P384Compressed(q) => {
                Ok(computation.run::<Ec<P384, Compressed>>(q))
            }
            PublicKey::P521(q) => {
                Ok(computation.run::<Ec<P521, Uncompressed>>(q))
            }
            PublicKey::P521Compressed(q) => {
                Ok(computation.run::<Ec<P521, Compressed>>(q))
            }
            PublicKey::Secp256k1(q) => {
                Ok(computation.run::<Ec<Secp256k1, Uncompressed>>(q))
            }
            PublicKey::Secp256k1Compressed(q) => {
                Ok(computation.run::<Ec<Secp256k1, Compressed>>(q))
            }
            PublicKey::Ed25519(key) => Ok(computation.run::<Ed25519>(key)),
            PublicKey::Ed448(key) => Ok(computation.run::<Ed448>(key)),
            PublicKey::X25519(_) => Err(does_not_sign(Algorithm::X25519)),
            PublicKey::X448(_) => Err(does_not_sign(Algorithm::X448)),
        }
    }
}

/// Whether `signature` verifies under a typed key and a run-time
/// algorithm: false when the algorithm is not one of the key's.
struct Verify<'a> {
    /// The algorithm named at run time.
    algorithm: SignatureAlgorithm,
    /// The message signed.
    message: &'a [u8],
    /// The encoded signature, as [`Signing::sign`] writes it.
    signature: &'a [u8],
}

impl WithVerifyingKey for Verify<'_> {
    type Output = bool;

    fn run<A>(self, key: &A::SubjectPublicKey) -> bool
    where
        A: Signing,
    {
        A::choice_opt(self.algorithm).is_some_and(|choice| {
            A::verify(key, choice, self.message, self.signature)
        })
    }
}

/// Whether a run-time algorithm is one of a typed key's.
struct SignsWith(SignatureAlgorithm);

impl WithVerifyingKey for SignsWith {
    type Output = bool;

    fn run<A>(self, _key: &A::SubjectPublicKey) -> bool
    where
        A: Signing,
    {
        A::choice_opt(self.0).is_some()
    }
}

/// [`Signing::DEFAULT`], as a signature algorithm.
struct DefaultAlgorithm;

impl WithSigningKey for DefaultAlgorithm {
    type Output = SignatureAlgorithm;

    fn run<A>(self, _key: &PrivateKey<A>) -> SignatureAlgorithm
    where
        A: Signing,
    {
        A::algorithm(A::DEFAULT)
    }
}

/// The signature of a run-time algorithm, when it is one of the key's.
struct Sign<'a> {
    /// The algorithm named at run time.
    algorithm: SignatureAlgorithm,
    /// The message to sign.
    message: &'a [u8],
}

impl WithSigningKey for Sign<'_> {
    type Output = Result<Vec<u8>>;

    fn run<A>(self, key: &PrivateKey<A>) -> Result<Vec<u8>>
    where
        A: Signing,
    {
        key.sign_as(self.algorithm, self.message)
    }
}

impl AnyPrivateKey {
    /// What OpenSSL signs with by default: ECDSA with SHA-256 on every
    /// curve, Ed25519 for an Ed25519 key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that does not sign (X25519, X448).
    pub fn default_signature_algorithm(&self) -> Result<SignatureAlgorithm> {
        self.with_signing(DefaultAlgorithm)
    }

    /// The encoded signature of `message` with `algorithm`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `algorithm` is not one of the key's (ECDSA
    /// for an Ed25519 key, or Ed25519 for an EC key), and see
    /// [`Signing::sign`].
    pub fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>> {
        self.with_signing(Sign { algorithm, message })?
    }
}

/// What checking bytes against a key says, as OpenSSL tells the three
/// apart: "Verified OK", "Verification failure", and an error for bytes
/// that are not a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureCheck {
    /// A signature, and it verifies.
    Verified,
    /// A signature, and it does not verify.
    Failed,
    /// Not a signature of the scheme at all ([`Signing::is_signature`]).
    Malformed,
}

/// What checking `signature` under a typed key and a run-time algorithm
/// says: an error when the algorithm is not one of the key's.
struct CheckSignature<'a> {
    /// The algorithm named at run time.
    algorithm: SignatureAlgorithm,
    /// The message signed.
    message: &'a [u8],
    /// The encoded signature, as [`Signing::sign`] writes it.
    signature: &'a [u8],
}

impl WithVerifyingKey for CheckSignature<'_> {
    type Output = Result<SignatureCheck>;

    fn run<A>(self, key: &A::SubjectPublicKey) -> Result<SignatureCheck>
    where
        A: Signing,
    {
        let choice = A::choice_opt(self.algorithm).ok_or_else(mismatch)?;
        Ok(if !A::is_signature(self.signature) {
            SignatureCheck::Malformed
        } else if A::verify(key, choice, self.message, self.signature) {
            SignatureCheck::Verified
        } else {
            SignatureCheck::Failed
        })
    }
}

/// [`Signing::MAX_SIGNATURE_LEN`] of a typed key.
struct MaxSignatureLen;

impl WithVerifyingKey for MaxSignatureLen {
    type Output = usize;

    fn run<A>(self, _key: &A::SubjectPublicKey) -> usize
    where
        A: Signing,
    {
        A::MAX_SIGNATURE_LEN
    }
}

impl PublicKey {
    /// The length of the longest signature under this key
    /// ([`Signing::MAX_SIGNATURE_LEN`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that does not verify (X25519, X448).
    pub fn max_signature_len(&self) -> Result<usize> {
        self.with_signing(MaxSignatureLen)
    }

    /// What the encoded `signature` of `message` is under this key with
    /// `algorithm`: one that verifies, one that does not, or bytes that are
    /// not a signature at all, which OpenSSL tells apart.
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
        self.with_signing(CheckSignature {
            algorithm,
            message,
            signature,
        })?
    }

    /// Whether `algorithm` is one of this key's ([`Signing::choice_opt`]).
    #[must_use]
    pub fn signs_with(&self, algorithm: SignatureAlgorithm) -> bool {
        // A key that does not sign (X25519, X448) signs with nothing.
        self.with_signing(SignsWith(algorithm)).unwrap_or(false)
    }

    /// Whether the encoded `signature` of `message` verifies under this key
    /// with `algorithm`: false when the algorithm is not one of the key's,
    /// or the key does not verify at all (X25519, X448).
    #[must_use]
    pub fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.with_signing(Verify {
            algorithm,
            message,
            signature,
        })
        // A key that does not verify verifies nothing.
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests;
