//! Key agreement: the secret a private key and a peer's public key share.
//!
//! The keys that agree are X25519 and X448 ([RFC 7748] section 6).
//! [`Agreeing`] states it at the type level. The run-time form refuses as
//! OpenSSL does, in its order, in two steps: [`AnyPrivateKey::agreeing`]
//! refuses a key that does not agree ([`NotAgreeing`]), before a peer key
//! is read; then
//! [`AgreeingKey::agree`] refuses a peer of another algorithm, and a shared
//! secret of all zeros.
//!
//! [RFC 7748]: https://www.rfc-editor.org/rfc/rfc7748#section-6

use baldssl_crypto::agreement::{MontgomeryPublicKey, X448, X25519};
use baldssl_math::secret::SecretBytes;

use crate::{Algorithm, AnyPrivateKey, KeyAlgorithm, PrivateKey, PublicKey};

/// How keys of an algorithm agree on a secret with a peer's key.
///
/// Sealed, as [`KeyAlgorithm`] is, which it refines.
///
/// Laws, tested for every implementation: `public_opt` is a left inverse
/// of the embedding of the typed public keys in [`PublicKey`] (it gives the
/// key back from the variant of the algorithm, and `None` from every other
/// variant); and agreement is symmetric, `agree_opt(a, B) == agree_opt(b,
/// A)` for key pairs `a` and `b` with public keys `A` and `B`.
pub trait Agreeing: KeyAlgorithm {
    /// The typed public key a run-time one holds, when it is a key of this
    /// algorithm.
    fn public_opt(peer: &PublicKey) -> Option<&Self::PublicKey>;

    /// The secret `pair` shares with `peer`: `None` when it is all zeros,
    /// as a peer key of small order gives ([RFC 7748 section 6.1][s61]).
    ///
    /// [s61]: https://www.rfc-editor.org/rfc/rfc7748#section-6.1
    fn agree_opt(
        pair: &Self::KeyPair,
        peer: &Self::PublicKey,
    ) -> Option<SecretBytes>;
}

impl Agreeing for X25519 {
    fn public_opt(peer: &PublicKey) -> Option<&MontgomeryPublicKey<X25519>> {
        match peer {
            PublicKey::X25519(key) => Some(key),
            PublicKey::P256(_)
            | PublicKey::P256Compressed(_)
            | PublicKey::P384(_)
            | PublicKey::P384Compressed(_)
            | PublicKey::P521(_)
            | PublicKey::P521Compressed(_)
            | PublicKey::Secp256k1(_)
            | PublicKey::Secp256k1Compressed(_)
            | PublicKey::Ed25519(_)
            | PublicKey::Ed448(_)
            | PublicKey::X448(_) => None,
        }
    }

    fn agree_opt(
        pair: &Self::KeyPair,
        peer: &MontgomeryPublicKey<X25519>,
    ) -> Option<SecretBytes> {
        pair.agree_opt(peer)
    }
}

impl Agreeing for X448 {
    fn public_opt(peer: &PublicKey) -> Option<&MontgomeryPublicKey<X448>> {
        match peer {
            PublicKey::X448(key) => Some(key),
            PublicKey::P256(_)
            | PublicKey::P256Compressed(_)
            | PublicKey::P384(_)
            | PublicKey::P384Compressed(_)
            | PublicKey::P521(_)
            | PublicKey::P521Compressed(_)
            | PublicKey::Secp256k1(_)
            | PublicKey::Secp256k1Compressed(_)
            | PublicKey::Ed25519(_)
            | PublicKey::Ed448(_)
            | PublicKey::X25519(_) => None,
        }
    }

    fn agree_opt(
        pair: &Self::KeyPair,
        peer: &MontgomeryPublicKey<X448>,
    ) -> Option<SecretBytes> {
        pair.agree_opt(peer)
    }
}

/// Why a private key is not one that agrees ([`AnyPrivateKey::agreeing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum NotAgreeing {
    /// The key's algorithm signs and does not agree keys (Ed25519):
    /// "operation not supported for this keytype", from
    /// `EVP_PKEY_derive_init_ex` (`crypto/evp/exchange.c`).
    Signing(Algorithm),
    /// The key is an EC key, whose agreement (ECDH) baldssl does not
    /// implement.
    Unsupported(Algorithm),
}

/// Why a key that agrees and a peer's key give no secret
/// ([`AgreeingKey::agree`]), in the order OpenSSL checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum AgreementError {
    /// The peer's key is of another algorithm than the private key's.
    PeerMismatch {
        /// The private key's algorithm.
        own: Algorithm,
        /// The peer's.
        peer: Algorithm,
    },
    /// The shared secret is all zeros: a peer key of small order.
    SmallOrder,
}

impl core::fmt::Display for AgreementError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AgreementError::PeerMismatch { own, peer } => {
                write!(f, "the peer's key is {peer:?}, the private key {own:?}")
            }
            AgreementError::SmallOrder => {
                write!(f, "the shared secret is all zeros")
            }
        }
    }
}

impl core::error::Error for AgreementError {}

/// A computation on a typed private key that agrees keys: the agreeing
/// half of [`AnyPrivateKey`]'s eliminators, beside the signing one.
pub(crate) trait WithAgreeingKey {
    /// What the computation gives.
    type Output;

    /// The computation on a typed key that agrees.
    fn run<A>(self, key: &PrivateKey<A>) -> Self::Output
    where
        A: Agreeing;
}

/// A private key that agrees keys: proof, from [`AnyPrivateKey::agreeing`],
/// that the key is one OpenSSL derives with and baldssl implements.
#[derive(Debug, Clone, Copy)]
pub struct AgreeingKey<'a>(Typed<'a>);

/// The typed keys an [`AgreeingKey`] holds.
#[derive(Debug, Clone, Copy)]
enum Typed<'a> {
    /// An X25519 key.
    X25519(&'a PrivateKey<X25519>),
    /// An X448 key.
    X448(&'a PrivateKey<X448>),
}

impl AnyPrivateKey {
    /// The key as one that agrees, as OpenSSL checks it before it reads a
    /// peer key (`EVP_PKEY_derive_init`).
    ///
    /// # Errors
    ///
    /// [`NotAgreeing::Signing`] for an Ed25519 or Ed448 key, and
    /// [`NotAgreeing::Unsupported`] for an EC key.
    pub fn agreeing(&self) -> Result<AgreeingKey<'_>, NotAgreeing> {
        match self {
            AnyPrivateKey::X25519(k) => Ok(AgreeingKey(Typed::X25519(k))),
            AnyPrivateKey::X448(k) => Ok(AgreeingKey(Typed::X448(k))),
            AnyPrivateKey::Ed25519(_) | AnyPrivateKey::Ed448(_) => {
                Err(NotAgreeing::Signing(self.algorithm()))
            }
            AnyPrivateKey::P256(_)
            | AnyPrivateKey::P256Compressed(_)
            | AnyPrivateKey::P384(_)
            | AnyPrivateKey::P384Compressed(_)
            | AnyPrivateKey::P521(_)
            | AnyPrivateKey::P521Compressed(_)
            | AnyPrivateKey::Secp256k1(_)
            | AnyPrivateKey::Secp256k1Compressed(_) => {
                Err(NotAgreeing::Unsupported(self.algorithm()))
            }
        }
    }
}

impl AgreeingKey<'_> {
    /// Runs `computation` on the typed key this value holds: the only place
    /// a run-time agreeing key becomes a typed one.
    fn with<W>(self, computation: W) -> W::Output
    where
        W: WithAgreeingKey,
    {
        match self.0 {
            Typed::X25519(k) => computation.run(k),
            Typed::X448(k) => computation.run(k),
        }
    }

    /// The secret this key shares with `peer`'s public key.
    ///
    /// # Errors
    ///
    /// [`AgreementError::PeerMismatch`] for a peer of another algorithm,
    /// and [`AgreementError::SmallOrder`] for a shared secret of all zeros.
    pub fn agree(
        self,
        peer: &PublicKey,
    ) -> Result<SecretBytes, AgreementError> {
        self.with(Agree { peer })
    }
}

/// The secret a typed key shares with a run-time peer key.
struct Agree<'a> {
    /// The peer's public key.
    peer: &'a PublicKey,
}

impl WithAgreeingKey for Agree<'_> {
    type Output = Result<SecretBytes, AgreementError>;

    fn run<A>(self, key: &PrivateKey<A>) -> Result<SecretBytes, AgreementError>
    where
        A: Agreeing,
    {
        let peer =
            A::public_opt(self.peer).ok_or(AgreementError::PeerMismatch {
                own: A::ALGORITHM,
                peer: self.peer.algorithm(),
            })?;
        A::agree_opt(key.key_pair(), peer).ok_or(AgreementError::SmallOrder)
    }
}

#[cfg(test)]
mod tests;
