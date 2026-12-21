//! Key pairs, as typed values whose invariants hold by construction.
//!
//! # The structure
//!
//! For a curve with generator $G$ of prime order $\ell$, an EC key pair is
//! an element of the graph of the exponential map
//! $\mathbb{F}_\ell^* \to E, \; d \mapsto d G$:
//!
//! $$\{ (d, Q) : d \in \mathbb{F}_\ell^*, \; Q = d G \}.$$
//!
//! [`EcKeyPair`] is that set, not the product $\mathbb{F}_\ell \times E$: its
//! only constructors take $d$ and compute $Q$, so a pair with $Q \neq d G$,
//! or with $d = 0$, cannot be built. Formats that store both $d$ and $Q$
//! (PKCS#8, SEC 1) are redundant on purpose; reading one is where the graph
//! condition is checked again.
//!
//! An EdDSA key pair ([`EdDsaKeyPair`]) is a seed and the public key it
//! determines, through the key expansion of [`DigitalSignature`]; its only
//! constructors take the seed.
//!
//! Generation draws the secret uniformly: $d$ by
//! [`PrimeField::random_nonzero`], the seed as random bytes.
//!
//! # Secrets
//!
//! The secret is never printed (`Debug` shows the public part only) and is
//! overwritten when the pair is dropped: the EC scalar is a [`SecretScalar`],
//! the EdDSA seed is overwritten by the pair's `Drop`. That is best effort:
//! without `unsafe` (volatile writes) the compiler may elide the writes, and
//! copies made earlier (by moves, or in registers) are not reached.

use crate::{
    algebra::{
        curve::{Curve, ShortWeierstrass},
        field::PrimeField,
        model::{CurveModel, ProjectiveModel},
        neutral::Zero,
    },
    ct::ChoiceVartime,
    models::edwards::{affine::Affine as EdwardsAffine, extended::Extended},
    secret::{SecretScalar, Wipe},
    signature::{
        DigitalSignature,
        ecdsa::PublicKey as EcdsaPublicKey,
        eddsa::{EdDSA, EddsaParameters, PublicKey as EddsaPublicKey},
    },
};

/// A key pair: a secret, and the public key it determines, built only by
/// generation or from the secret, so the two halves agree by construction.
///
/// The randomness is a parameter (`FnMut(&mut [u8]) -> Result<(), E>`): the
/// operating system's generator in use, a fixed stream in tests.
/// Generation draws the secret uniformly from what the key type allows.
///
/// `generate_vartime` may take variable time: an RSA key's search for its
/// primes branches on its candidates, as OpenSSL's does. A pair whose
/// generation is constant time in its secret (the EC and EdDSA pairs,
/// whose draws are rejected or kept as a whole and whose public key is a
/// constant-time multiplication) meets that bound too, and says so.
pub trait KeyPair: crate::sealed::Sealed + Sized {
    /// What a generation takes besides randomness: nothing for a curve's
    /// key, the size and the public exponent for RSA
    /// ([`rsa::RsaKeyParameters`]).
    type Parameters;

    /// Why generation fails, given the randomness's error `E`.
    type Error<E>;

    /// A new pair, drawn with `fill`. Variable time.
    ///
    /// # Errors
    ///
    /// The key type's [`KeyPair::Error`], which includes the error of
    /// `fill`.
    fn generate_vartime<F, E>(
        parameters: &Self::Parameters,
        fill: F,
    ) -> Result<Self, Self::Error<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;
}

/// An EC key pair on the curve `C`: a nonzero secret scalar $d$ and its
/// public point $Q = d G$.
pub struct EcKeyPair<C>
where
    C: ShortWeierstrass,
{
    /// The secret scalar $d$, in $[1, n - 1]$: never zero, which the
    /// constructors ensure.
    secret: SecretScalar<C::Scalar>,
    /// The public key $Q = d G$, derived from `secret`.
    public: EcdsaPublicKey<C>,
}

impl<C> EcKeyPair<C>
where
    C: ShortWeierstrass,
{
    /// The pair of the secret scalar `d`, or `None` when `d` is zero.
    #[must_use]
    pub fn from_secret_opt(d: C::Scalar) -> Option<Self> {
        (!d.is_zero().to_bool_vartime()).then(|| Self::of_nonzero(d))
    }

    /// The pair of a nonzero `d`: $Q = d G$.
    fn of_nonzero(d: C::Scalar) -> Self {
        Self::of_nonzero_secret(SecretScalar::new(d))
    }

    /// The pair of a nonzero secret `d`: $Q = d G$.
    fn of_nonzero_secret(d: SecretScalar<C::Scalar>) -> Self {
        let public = EcdsaPublicKey::of_nonzero(&d);
        EcKeyPair { secret: d, public }
    }

    /// A pair with a uniformly random secret, drawn from `fill`.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    pub fn generate<F, E>(fill: F) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        Ok(Self::of_nonzero_secret(C::Scalar::random_nonzero(fill)?))
    }

    /// The secret scalar $d$.
    #[must_use]
    pub fn secret(&self) -> &SecretScalar<C::Scalar> {
        &self.secret
    }

    /// The public key $Q = d G$.
    #[must_use]
    pub fn public(&self) -> &EcdsaPublicKey<C> {
        &self.public
    }
}

/// Shows the curve and the public point, never the secret.
impl<C> core::fmt::Debug for EcKeyPair<C>
where
    C: ShortWeierstrass,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcKeyPair")
            .field("curve", &C::NAME)
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// An EdDSA key pair for the parameters `P`: a seed and its public key.
pub struct EdDsaKeyPair<P>
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]>,
{
    /// The seed, the RFC 8032 secret key: $b$ bits ($b / 8$ bytes), from
    /// which the secret scalar and the prefix are hashed.
    seed: P::Seed,
    /// The public key $A$ derived from `seed`, with its canonical encoding.
    public: EddsaPublicKey<P>,
}

impl<P> EdDsaKeyPair<P>
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]>,
{
    /// The pair of a seed. Every seed is a secret key.
    #[must_use]
    pub fn from_seed(seed: P::Seed) -> Self {
        let s = EdDSA::<P>::secret_scalar(&seed);
        let point: EdwardsAffine<P::Curve> =
            <P::Curve as Curve>::scalar_mul_bytes(
                &Extended::<P::Curve>::generator(),
                s.expose(),
            )
            .to_affine();
        EdDsaKeyPair {
            seed,
            public: EddsaPublicKey::from_point(&point),
        }
    }

    /// A pair with a uniformly random seed, drawn from `fill`.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    pub fn generate<F, E>(mut fill: F) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P::Seed: Default,
    {
        let mut seed = P::Seed::default();
        fill(seed.as_mut())?;
        Ok(Self::from_seed(seed))
    }

    /// The seed, the secret key.
    #[must_use]
    pub fn seed(&self) -> &P::Seed {
        &self.seed
    }

    /// The public key, encoded as RFC 8032 encodes it (little-endian).
    #[must_use]
    pub fn public(&self) -> &EddsaPublicKey<P> {
        &self.public
    }
}

/// Shows the public key, never the seed.
impl<P> core::fmt::Debug for EdDsaKeyPair<P>
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]>,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EdDsaKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Overwrites the seed (best effort; see the module documentation).
impl<P> Wipe for EdDsaKeyPair<P>
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]>,
{
    fn wipe(&mut self) {
        self.seed.as_mut().fill(0);
        core::hint::black_box(&self.seed);
    }
}

/// Wipes the value (`Wipe`).
impl<P> Drop for EdDsaKeyPair<P>
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]>,
{
    fn drop(&mut self) {
        self.wipe();
    }
}

impl<C> crate::sealed::Sealed for EcKeyPair<C> where C: ShortWeierstrass {}

/// [`EcKeyPair::generate`], which is constant time in the secret.
impl<C> KeyPair for EcKeyPair<C>
where
    C: ShortWeierstrass,
{
    type Parameters = ();
    type Error<E> = E;

    fn generate_vartime<F, E>(&(): &(), fill: F) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        Self::generate(fill)
    }
}

impl<P> crate::sealed::Sealed for EdDsaKeyPair<P>
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]>,
{
}

/// [`EdDsaKeyPair::generate`], which is constant time in the seed.
impl<P> KeyPair for EdDsaKeyPair<P>
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]> + Default,
{
    type Parameters = ();
    type Error<E> = E;

    fn generate_vartime<F, E>(&(): &(), fill: F) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        Self::generate(fill)
    }
}

pub mod rsa;

#[cfg(test)]
mod tests;
