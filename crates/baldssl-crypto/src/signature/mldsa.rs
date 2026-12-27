//! ML-DSA, the Module-Lattice-Based Digital Signature Algorithm of [FIPS
//! 204]: ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//!
//! A Fiat-Shamir with aborts signature over the module $R_q^{k \times \ell}$
//! of [`crate::lattice::mldsa`]'s ring: the public key is the high part
//! $\mathbf{t}_1$ of $\mathbf{t} = A \mathbf{s}_1 + \mathbf{s}_2$; signing
//! commits to $\mathbf{w} = A \mathbf{y}$ by its high bits, derives the
//! challenge $c$ of weight $\tau$ from them, and answers $\mathbf{z} =
//! \mathbf{y} + c \mathbf{s}_1$, aborting and starting over when
//! $\mathbf{z}$ or the low bits it would reveal are too large; the hints
//! $\mathbf{h}$ let the verifier recompute the high bits from $\mathbf{t}_1$
//! alone (Algorithms 6 to 8).
//!
//! - A parameter set is a type, [`MlDsaParams`], with $k$, $\ell$ and the
//!   bits of $\mathbf{w}_1$ as const parameters of [`MlDsa`]: [`MlDsa44`],
//!   [`MlDsa65`] and [`MlDsa87`] (Table 1).
//! - The 32-byte seed $\xi$ of a key pair is a [`Seed`]; the keys and the
//!   signature are types, each decoded once.
//! - The external interface (Algorithms 2 and 3) signs $M' = 0 \|
//!   \lvert \mathit{ctx} \rvert \| \mathit{ctx} \| M$ with a context of at
//!   most 255 bytes; a precomputed $\mu$ is signed and verified as is, as
//!   OpenSSL's "mu" parameter does. Signing is hedged with 32 random bytes,
//!   or deterministic with 32 zero bytes. There is no pre-hash ML-DSA
//!   (HashML-DSA, Algorithms 4 and 5): OpenSSL does not offer it.
//!
//! $H$ is SHAKE256 and $G$ SHAKE128 ([FIPS 202]). Every encoding is a byte
//! string in the standard's order; a polynomial packs its values least
//! significant bit first.
//!
//! # Constant time
//!
//! Signing runs in constant time in the secret key except for the number of
//! rejections, which FIPS 204 lets be seen (section 3.6.3): the norms are
//! computed without branches and only their comparison with the bounds
//! decides a rejection. The secret vectors are wiped when dropped.
//!
//! [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

#![allow(
    clippy::indexing_slicing,
    reason = "every range is within an encoding whose length the decoder \
              checked, or within the parameter set's own fixed sizes"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the operators on polynomials are those of a ring and cannot \
              overflow; the length arithmetic is on the parameter set's \
              small constants"
)]

use core::marker::PhantomData;

use baldssl_core::{
    der::syntax::ObjectId,
    encoding::{Decodable, Encodable},
    num::usize_to_u64,
};
use baldssl_math::{
    algebra::{field::PrimeField, neutral::Zero},
    ct::{Choice, ConstantTime, CtEq},
    lattice::{
        bounded::{Interval, SampleBoundedVartime, SignedRange},
        decompose::Decomposition,
        module::{Matrix, Vector},
        rounding::Compressed,
        sample::{
            BallWeight, SampleInBallVartime, SampleUniformVartime, Weight,
        },
    },
    secret::{SecretBytes, Wipe},
};

use super::{SignatureScheme, Signer, Verifier};
use crate::{
    hash::{Shake128, Shake256, Xof},
    lattice::{
        DEGREE, XofStream,
        mldsa::{
            FieldMlDsa, Gamma2Over32, Gamma2Over88, MlDsaModulus, NttMlDsa,
            PolyMlDsa, REJ_NTT_BITS, REJ_NTT_STRIDE,
        },
    },
    randomness::{Randomness, RandomnessError},
};

#[cfg(test)]
mod tests;

/// The bytes of a seed $\xi$, of $\rho$, of $K$ and of the randomness of
/// signing: 32 ([FIPS 204] Algorithms 1, 2 and 6).
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub const SEED_BYTES: usize = 32;

/// The bytes of $\mathit{tr}$, $\mu$ and $\rho'$: 64.
pub const MU_BYTES: usize = 64;

/// The longest context, 255 bytes: its length is one byte of $M'$ ([FIPS
/// 204] Algorithm 2).
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub const MAX_CONTEXT_BYTES: usize = 255;

/// $d = 13$, the bits Power2Round drops from $\mathbf{t}$ ([FIPS 204]
/// Table 1).
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
const D: u32 = 13;

/// The bits of $\mathbf{t}_1$, $\lceil \log_2 q \rceil - d = 10$.
const T1_BITS: u32 = 10;

/// The range of $\mathbf{t}_0$, $[-2^{d-1} + 1, 2^{d-1}]$.
type T0Range = Interval<4095, 4096>;

/// An ML-DSA parameter set's scalars ([FIPS 204] Table 1). Its $k$, $\ell$
/// and the bits of $\mathbf{w}_1$ size arrays, so they are const parameters
/// of [`MlDsa`].
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub trait MlDsaParams: crate::sealed::Sealed + 'static {
    /// $[-\eta, \eta]$, the range of the secrets $\mathbf{s}_1$ and
    /// $\mathbf{s}_2$.
    type Eta: SignedRange;
    /// $[-\gamma_1 + 1, \gamma_1]$, the range of the mask $\mathbf{y}$ and
    /// of $\mathbf{z}$.
    type Gamma1: SignedRange;
    /// $\gamma_2$, the decomposition of $\mathbf{w}$.
    type Gamma2: Decomposition<Modulus = MlDsaModulus>;
    /// $\tau$, the weight of the challenge.
    type Tau: BallWeight;
    /// $\lambda$, the collision strength of $\tilde{c}$, in bits:
    /// $\tilde{c}$ has $\lambda / 4$ bytes.
    const LAMBDA: usize;
    /// $\omega$, the most hints a signature has.
    const OMEGA: usize;
}

/// ML-DSA-44's scalars: $\eta = 2$, $\gamma_1 = 2^{17}$, $\gamma_2 = (q -
/// 1) / 88$, $\tau = 39$, $\lambda = 128$, $\omega = 80$.
#[derive(Debug, Clone, Copy)]
pub enum Params44 {}
impl crate::sealed::Sealed for Params44 {}
impl MlDsaParams for Params44 {
    type Eta = Interval<2, 2>;
    type Gamma1 = Interval<131_071, 131_072>;
    type Gamma2 = Gamma2Over88;
    type Tau = Weight<39>;
    const LAMBDA: usize = 128;
    const OMEGA: usize = 80;
}

/// ML-DSA-65's scalars: $\eta = 4$, $\gamma_1 = 2^{19}$, $\gamma_2 = (q -
/// 1) / 32$, $\tau = 49$, $\lambda = 192$, $\omega = 55$.
#[derive(Debug, Clone, Copy)]
pub enum Params65 {}
impl crate::sealed::Sealed for Params65 {}
impl MlDsaParams for Params65 {
    type Eta = Interval<4, 4>;
    type Gamma1 = Interval<524_287, 524_288>;
    type Gamma2 = Gamma2Over32;
    type Tau = Weight<49>;
    const LAMBDA: usize = 192;
    const OMEGA: usize = 55;
}

/// ML-DSA-87's scalars: $\eta = 2$, $\gamma_1 = 2^{19}$, $\gamma_2 = (q -
/// 1) / 32$, $\tau = 60$, $\lambda = 256$, $\omega = 75$.
#[derive(Debug, Clone, Copy)]
pub enum Params87 {}
impl crate::sealed::Sealed for Params87 {}
impl MlDsaParams for Params87 {
    type Eta = Interval<2, 2>;
    type Gamma1 = Interval<524_287, 524_288>;
    type Gamma2 = Gamma2Over32;
    type Tau = Weight<60>;
    const LAMBDA: usize = 256;
    const OMEGA: usize = 75;
}

/// ML-DSA with the scalars `P`, $k$ (`K`), $\ell$ (`L`) and the bits of
/// $\mathbf{w}_1$ (`W1`, checked against $\gamma_2$ at compile time). Never
/// built: a parameter set, whose functions make keys.
#[derive(Debug, Clone, Copy)]
pub struct MlDsa<P, const K: usize, const L: usize, const W1: u32>(
    PhantomData<P>,
);

/// ML-DSA-44 ([FIPS 204] Table 1): $k = 4$, $\ell = 4$.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub type MlDsa44 = MlDsa<Params44, 4, 4, 6>;

/// ML-DSA-65 ([FIPS 204] Table 1): $k = 6$, $\ell = 5$.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub type MlDsa65 = MlDsa<Params65, 6, 5, 4>;

/// ML-DSA-87 ([FIPS 204] Table 1): $k = 8$, $\ell = 7$.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub type MlDsa87 = MlDsa<Params87, 8, 7, 4>;

/// Why bytes are not an ML-DSA seed, key or signature, or why signing could
/// not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlDsaError {
    /// The bytes do not have the parameter set's length.
    Length {
        /// The bytes expected.
        expected: usize,
        /// The bytes given.
        actual: usize,
    },
    /// A coefficient of $\mathbf{s}_1$ or $\mathbf{s}_2$ in a private key is
    /// outside $[-\eta, \eta]$.
    SecretRange,
    /// The hints of a signature are not an encoding FIPS 204's encoder
    /// writes ([FIPS 204] Algorithm 21).
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    Hints,
    /// The context is longer than [`MAX_CONTEXT_BYTES`].
    Context,
    /// The source of randomness failed.
    Randomness(RandomnessError),
}

impl core::fmt::Display for MlDsaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MlDsaError::Length { expected, actual } => {
                write!(f, "{actual} bytes where {expected} are expected")
            }
            MlDsaError::SecretRange => {
                f.write_str("a secret coefficient is outside [-eta, eta]")
            }
            MlDsaError::Hints => f.write_str("malformed hints"),
            MlDsaError::Context => f.write_str("context longer than 255 bytes"),
            MlDsaError::Randomness(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for MlDsaError {}

impl From<RandomnessError> for MlDsaError {
    fn from(e: RandomnessError) -> Self {
        MlDsaError::Randomness(e)
    }
}

/// `id-ml-dsa-44`, 2.16.840.1.101.3.4.3.17, in NIST's [Computer Security
/// Objects Register][csor] (the signatures arc, 2.16.840.1.101.3.4.3).
///
/// [csor]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
pub const ID_ML_DSA_44: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
]);

/// `id-ml-dsa-65`, 2.16.840.1.101.3.4.3.18, in NIST's [Computer Security
/// Objects Register][csor].
///
/// [csor]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
pub const ID_ML_DSA_65: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
]);

/// `id-ml-dsa-87`, 2.16.840.1.101.3.4.3.19, in NIST's [Computer Security
/// Objects Register][csor].
///
/// [csor]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
pub const ID_ML_DSA_87: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
]);

/// One of ML-DSA's parameter sets, chosen at run time: the run-time
/// representation of [`MlDsa44`], [`MlDsa65`] and [`MlDsa87`], whose
/// eliminator is [`ParameterSet::with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// ML-DSA-44.
    MlDsa44,
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
}

/// A computation over an ML-DSA parameter set, which
/// [`ParameterSet::with`] runs on the set a run-time value names: the
/// polymorphic function of the eliminator.
pub trait WithMlDsa {
    /// What the computation gives.
    type Output;

    /// Runs on [`MlDsa`]`<P, K, L, W1>`.
    fn run<P, const K: usize, const L: usize, const W1: u32>(
        self,
    ) -> Self::Output
    where
        P: MlDsaParams;
}

impl ParameterSet {
    /// Every parameter set, in the order of [FIPS 204] Table 1.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    pub const ALL: [ParameterSet; 3] = [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ];

    /// Every name OpenSSL's default provider gives this parameter set, in
    /// its order: `PROV_NAMES_ML_DSA_*` in
    /// `providers/implementations/include/prov/names.h`, the same in 3.5.0,
    /// 4.0.0 and on master.
    #[must_use]
    pub fn names(self) -> &'static [&'static str] {
        match self {
            ParameterSet::MlDsa44 => &[
                "ML-DSA-44",
                "MLDSA44",
                "2.16.840.1.101.3.4.3.17",
                "id-ml-dsa-44",
            ],
            ParameterSet::MlDsa65 => &[
                "ML-DSA-65",
                "MLDSA65",
                "2.16.840.1.101.3.4.3.18",
                "id-ml-dsa-65",
            ],
            ParameterSet::MlDsa87 => &[
                "ML-DSA-87",
                "MLDSA87",
                "2.16.840.1.101.3.4.3.19",
                "id-ml-dsa-87",
            ],
        }
    }

    /// The name OpenSSL prints: the first of [`ParameterSet::names`].
    #[must_use]
    pub fn name(self) -> &'static str {
        // Every list above has a first name.
        self.names().first().copied().unwrap_or_default()
    }

    /// Looks a parameter set up by any of its OpenSSL names, ignoring ASCII
    /// case.
    #[must_use]
    pub fn from_name_opt(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
    }

    /// The parameter set's object identifier.
    #[must_use]
    pub fn oid(self) -> ObjectId {
        match self {
            ParameterSet::MlDsa44 => ID_ML_DSA_44,
            ParameterSet::MlDsa65 => ID_ML_DSA_65,
            ParameterSet::MlDsa87 => ID_ML_DSA_87,
        }
    }

    /// The parameter set an object identifier names: the inverse of
    /// [`ParameterSet::oid`].
    #[must_use]
    pub fn from_oid_opt(oid: &ObjectId) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.oid() == *oid)
    }

    /// Runs `computation` on the parameter set this value names: the only
    /// place a run-time ML-DSA name becomes a type.
    pub fn with<W>(self, computation: W) -> W::Output
    where
        W: WithMlDsa,
    {
        match self {
            ParameterSet::MlDsa44 => computation.run::<Params44, 4, 4, 6>(),
            ParameterSet::MlDsa65 => computation.run::<Params65, 6, 5, 4>(),
            ParameterSet::MlDsa87 => computation.run::<Params87, 8, 7, 4>(),
        }
    }
}

/// The length check every decoder starts with.
fn check_length(bytes: &[u8], expected: usize) -> Result<(), MlDsaError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(MlDsaError::Length {
            expected,
            actual: bytes.len(),
        })
    }
}

/// $H(\mathit{parts}, \mathit{len})$, the first `len` bytes of SHAKE256 of
/// the concatenated parts.
fn h(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut x = Shake256::new();
    for part in parts {
        x.update(part);
    }
    x.finalize_xof(len)
}

/// An index below 255, as a byte of $\mathrm{IntegerToBytes}$.
fn index_byte(i: usize) -> u8 {
    // The callers' indices are k, l or an entry below them, at most 8: the
    // conversion never fails, so the 0 is never taken.
    u8::try_from(i).unwrap_or(0)
}

/// $\hat{A}$, the $k \times \ell$ matrix of $\rho$: entry $(r, s)$ is
/// $\mathrm{RejNTTPoly}(\rho \| s \| r)$ ([FIPS 204] Algorithm 32). Variable
/// time, on public data.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
fn expand_a<const K: usize, const L: usize>(
    rho: &[u8],
) -> Matrix<NttMlDsa, K, L> {
    Matrix::from(core::array::from_fn(|r| {
        core::array::from_fn(|s| {
            let mut input = rho.to_vec();
            input.push(index_byte(s));
            input.push(index_byte(r));
            let mut stream = XofStream::<Shake128>::new(input);
            NttMlDsa::sample_uniform_vartime::<REJ_NTT_BITS, REJ_NTT_STRIDE, _>(
                || stream.next_byte(),
            )
        })
    }))
}

/// $\mathrm{RejBoundedPoly}(\rho' \| \mathrm{IntegerToBytes}(r, 2))$
/// ([FIPS 204] Algorithms 31 and 33).
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
fn bounded<P>(rho_prime: &[u8], r: usize) -> PolyMlDsa
where
    P: MlDsaParams,
{
    let mut input = rho_prime.to_vec();
    input.push(index_byte(r));
    input.push(0);
    let mut stream = XofStream::<Shake256>::new(input);
    PolyMlDsa::sample_bounded_vartime::<P::Eta, _>(|| stream.next_byte())
}

/// $c$, the challenge of weight $\tau$ from $\tilde{c}$ ([FIPS 204]
/// Algorithm 29), in the transform's image.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
fn challenge<P>(c_tilde: &[u8]) -> NttMlDsa
where
    P: MlDsaParams,
{
    let mut stream = XofStream::<Shake256>::new(c_tilde.to_vec());
    let c =
        PolyMlDsa::sample_in_ball_vartime::<P::Tau, _>(|| stream.next_byte());
    NttMlDsa::from(c)
}

/// The product of a polynomial in the transform's image with each entry of
/// a vector, back from the transform.
fn scale<const K: usize>(
    c: &NttMlDsa,
    v: &Vector<NttMlDsa, K>,
) -> Vector<PolyMlDsa, K> {
    Vector::from(v.entries().map(|e| PolyMlDsa::from(*c * e)))
}

/// The infinity norm of a vector, the largest of its entries'.
fn norm<const K: usize>(v: &Vector<PolyMlDsa, K>) -> u64 {
    v.entries()
        .iter()
        .map(PolyMlDsa::infinity_norm)
        .max()
        .unwrap_or(0)
}

/// $\mathrm{w1Encode}$ ([FIPS 204] Algorithm 28): the high parts at `W1`
/// bits each.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
fn w1_encode<const K: usize, const W1: u32>(
    w1: &[Compressed<W1, DEGREE>; K],
) -> Vec<u8> {
    w1.iter().flat_map(Encodable::encode).collect()
}

/// The 32-byte seed $\xi$ of a key pair ([FIPS 204] Algorithm 1), the form
/// OpenSSL stores a private key in. Secret: shown as `Seed(..)`, compared in
/// constant time, wiped when dropped.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub struct Seed(SecretBytes);

impl Seed {
    /// The seed $\xi$.
    #[must_use]
    pub fn new(xi: &[u8; SEED_BYTES]) -> Self {
        Seed(SecretBytes::new(xi.to_vec()))
    }

    /// 32 bytes drawn from `randomness` ([FIPS 204] Algorithm 1).
    ///
    /// # Errors
    ///
    /// [`MlDsaError::Randomness`] when `randomness` fails.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    pub fn generate<R>(randomness: &mut R) -> Result<Self, MlDsaError>
    where
        R: Randomness,
    {
        let mut bytes = SecretBytes::new(vec![0; SEED_BYTES]);
        randomness.fill(bytes.expose_mut())?;
        Ok(Seed(bytes))
    }

    /// The 32 bytes, secret.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

/// 32 bytes.
impl TryFrom<&[u8]> for Seed {
    type Error = MlDsaError;

    fn try_from(bytes: &[u8]) -> Result<Self, MlDsaError> {
        check_length(bytes, SEED_BYTES)?;
        Ok(Seed(SecretBytes::new(bytes.to_vec())))
    }
}

impl baldssl_math::sealed::Sealed for Seed {}

impl ConstantTime for Seed {}

impl CtEq for Seed {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl core::fmt::Debug for Seed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Seed(..)")
    }
}

/// Overwrites the 32 bytes.
impl Wipe for Seed {
    fn wipe(&mut self) {
        self.0.wipe();
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// A secret vector in the transform's image ($\hat{\mathbf{s}}_1$,
/// $\hat{\mathbf{s}}_2$, $\hat{\mathbf{t}}_0$), decoded once. Wiped when
/// dropped.
struct SecretVector<const K: usize>(Vector<NttMlDsa, K>);

/// Overwrites every entry with zero.
impl<const K: usize> Wipe for SecretVector<K> {
    fn wipe(&mut self) {
        self.0 = Vector::from([NttMlDsa::zero(); K]);
        core::hint::black_box(&self.0);
    }
}

impl<const K: usize> Drop for SecretVector<K> {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// An ML-DSA public key: $\rho$ and $\mathbf{t}_1$, decoded once, its
/// encoding $\rho \| \mathbf{t}_1$ of $32 + 320 k$ bytes, and
/// $\mathit{tr} = H(\mathit{pk}, 64)$.
#[derive(Clone)]
pub struct VerifyingKey<P, const K: usize, const L: usize, const W1: u32> {
    /// $\mathbf{t}_1$, ten bits per coefficient.
    t1: Vector<Compressed<T1_BITS, DEGREE>, K>,
    /// The encoding; $\rho$ is its first 32 bytes.
    bytes: Vec<u8>,
    /// $\mathit{tr}$.
    tr: Vec<u8>,
    /// The parameter set.
    params: PhantomData<P>,
}

/// An ML-DSA private key: its encoding $\rho \| K \| \mathit{tr} \|
/// \mathbf{s}_1 \| \mathbf{s}_2 \| \mathbf{t}_0$ ([FIPS 204] Algorithm 24),
/// and its secret vectors, decoded once. Shown as `SigningKey(..)`, wiped
/// when dropped.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub struct SigningKey<P, const K: usize, const L: usize, const W1: u32> {
    /// The encoding.
    bytes: SecretBytes,
    /// $\hat{\mathbf{s}}_1$.
    s1_hat: SecretVector<L>,
    /// $\hat{\mathbf{s}}_2$.
    s2_hat: SecretVector<K>,
    /// $\hat{\mathbf{t}}_0$.
    t0_hat: SecretVector<K>,
    /// The parameter set.
    params: PhantomData<P>,
}

/// An ML-DSA signature: its encoding $\tilde{c} \| \mathbf{z} \|
/// \mathbf{h}$ ([FIPS 204] Algorithm 26), and its parts, decoded once.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
#[derive(Clone)]
pub struct Signature<P, const K: usize, const L: usize, const W1: u32> {
    /// $\mathbf{z}$.
    z: Vector<PolyMlDsa, L>,
    /// $\mathbf{h}$.
    hints: Vector<Compressed<1, DEGREE>, K>,
    /// The encoding; $\tilde{c}$ is its first $\lambda / 4$ bytes.
    bytes: Vec<u8>,
    /// The parameter set.
    params: PhantomData<P>,
}

impl<P, const K: usize, const L: usize, const W1: u32> MlDsa<P, K, L, W1>
where
    P: MlDsaParams,
{
    /// The bytes of $\tilde{c}$, $\lambda / 4$.
    const C_TILDE_BYTES: usize = P::LAMBDA / 4;

    /// The bytes of a public key, $32 + 320 k$.
    pub const PUBLIC_KEY_BYTES: usize =
        SEED_BYTES + K * Compressed::<T1_BITS, DEGREE>::BYTES;

    /// The bytes of a private key, $128 + 32 ((k + \ell) b_\eta + 13 k)$
    /// with $b_\eta$ the bits of $2 \eta$.
    pub const PRIVATE_KEY_BYTES: usize = 2 * SEED_BYTES
        + MU_BYTES
        + (K + L) * PolyMlDsa::packed_len::<P::Eta>()
        + K * PolyMlDsa::packed_len::<T0Range>();

    /// The bytes of a signature, $\lambda / 4 + 32 \ell (1 + b_{\gamma_1})
    /// + \omega + k$ with $b_{\gamma_1}$ the bits of $\gamma_1 - 1$.
    pub const SIGNATURE_BYTES: usize = Self::C_TILDE_BYTES
        + L * PolyMlDsa::packed_len::<P::Gamma1>()
        + P::OMEGA
        + K;

    /// $\beta = \tau \eta$, the bound on $c \mathbf{s}_1$ and
    /// $c \mathbf{s}_2$.
    const BETA: u64 = { usize_to_u64(P::Tau::TAU) * P::Eta::HIGH };

    /// $\mathrm{ML\text{-}DSA.KeyGen\_internal}(\xi)$ ([FIPS 204]
    /// Algorithm 6): the key pair of a seed, deterministically.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    #[must_use]
    pub fn key_pair(
        seed: &Seed,
    ) -> (VerifyingKey<P, K, L, W1>, SigningKey<P, K, L, W1>) {
        let expanded = SecretBytes::new(h(
            &[seed.expose(), &[index_byte(K), index_byte(L)]],
            2 * SEED_BYTES + MU_BYTES,
        ));
        let (rho, rest) = expanded.expose().split_at(SEED_BYTES);
        let (rho_prime, key) = rest.split_at(MU_BYTES);
        let a_hat = expand_a::<K, L>(rho);
        let s1: Vector<PolyMlDsa, L> =
            Vector::from(core::array::from_fn(|r| bounded::<P>(rho_prime, r)));
        let s2: Vector<PolyMlDsa, K> =
            Vector::from(core::array::from_fn(|r| {
                bounded::<P>(rho_prime, r + L)
            }));
        let s1_hat = SecretVector(Vector::<NttMlDsa, L>::from(s1));
        let t = Vector::<PolyMlDsa, K>::from(a_hat * s1_hat.0) + s2;
        let parts = t.entries().map(|e| e.power2round::<D, T1_BITS>());
        let t1 = Vector::from(parts.map(|(high, _)| high));
        let t0 = Vector::from(parts.map(|(_, low)| low));
        let mut pk = rho.to_vec();
        for e in t1.entries() {
            pk.extend_from_slice(&e.encode());
        }
        let tr = h(&[&pk], MU_BYTES);
        let mut sk = Vec::with_capacity(Self::PRIVATE_KEY_BYTES);
        sk.extend_from_slice(rho);
        sk.extend_from_slice(key);
        sk.extend_from_slice(&tr);
        for e in s1.entries() {
            sk.extend_from_slice(&e.pack_signed::<P::Eta>());
        }
        for e in s2.entries() {
            sk.extend_from_slice(&e.pack_signed::<P::Eta>());
        }
        for e in t0.entries() {
            sk.extend_from_slice(&e.pack_signed::<T0Range>());
        }
        let vk = VerifyingKey {
            t1,
            bytes: pk,
            tr,
            params: PhantomData,
        };
        let sk = SigningKey {
            bytes: SecretBytes::new(sk),
            s1_hat,
            s2_hat: SecretVector(Vector::<NttMlDsa, K>::from(s2)),
            t0_hat: SecretVector(Vector::<NttMlDsa, K>::from(t0)),
            params: PhantomData,
        };
        (vk, sk)
    }

    /// $\mathrm{ML\text{-}DSA.KeyGen}$ ([FIPS 204] Algorithm 1): a seed drawn
    /// from `randomness` and its key pair.
    ///
    /// # Errors
    ///
    /// [`MlDsaError::Randomness`] when `randomness` fails.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    #[allow(
        clippy::type_complexity,
        reason = "the three values of key generation, each its own type"
    )]
    pub fn generate<R>(
        randomness: &mut R,
    ) -> Result<
        (Seed, VerifyingKey<P, K, L, W1>, SigningKey<P, K, L, W1>),
        MlDsaError,
    >
    where
        R: Randomness,
    {
        let seed = Seed::generate(randomness)?;
        let (vk, sk) = Self::key_pair(&seed);
        Ok((seed, vk, sk))
    }

    /// $M' = 0 \| \lvert \mathit{ctx} \rvert \| \mathit{ctx} \| M$
    /// ([FIPS 204] Algorithms 2 and 3).
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    fn formatted(
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, MlDsaError> {
        let length =
            u8::try_from(context.len()).map_err(|_| MlDsaError::Context)?;
        let mut m = Vec::with_capacity(2 + context.len() + message.len());
        m.push(0);
        m.push(length);
        m.extend_from_slice(context);
        m.extend_from_slice(message);
        Ok(m)
    }
}

impl<P, const K: usize, const L: usize, const W1: u32> SigningKey<P, K, L, W1>
where
    P: MlDsaParams,
{
    /// The encoding, secret, exactly as decoded or made.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.bytes.expose()
    }

    /// $\rho$, $K$ and $\mathit{tr}$, the first 128 bytes.
    fn rho_key_tr(&self) -> (&[u8], &[u8], &[u8]) {
        let bytes = self.bytes.expose();
        (
            &bytes[..SEED_BYTES],
            &bytes[SEED_BYTES..2 * SEED_BYTES],
            &bytes[2 * SEED_BYTES..2 * SEED_BYTES + MU_BYTES],
        )
    }

    /// $\mathrm{ML\text{-}DSA.Sign\_internal}$ from $\mu$ on ([FIPS 204]
    /// Algorithm 7, lines 7 to 33): the signature of the message
    /// representative `mu`, 64 bytes, with the randomness `rnd`, 32 bytes.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    fn sign_representative(
        &self,
        mu: &[u8],
        rnd: &[u8],
    ) -> Signature<P, K, L, W1> {
        let (rho, key, _) = self.rho_key_tr();
        let a_hat = expand_a::<K, L>(rho);
        let rho_2 = SecretBytes::new(h(&[key, rnd, mu], MU_BYTES));
        let gamma1 = P::Gamma1::HIGH;
        let gamma2 = P::Gamma2::GAMMA2;
        let beta = MlDsa::<P, K, L, W1>::BETA;
        let mask_bytes = PolyMlDsa::packed_len::<P::Gamma1>();
        let mut kappa: u16 = 0;
        loop {
            let y: Vector<PolyMlDsa, L> =
                Vector::from(core::array::from_fn(|r| {
                    let counter = kappa.wrapping_add(u16::from(index_byte(r)));
                    let v = h(
                        &[rho_2.expose(), &counter.to_le_bytes()],
                        mask_bytes,
                    );
                    // v has the packing's length, which every string of
                    // satisfies (2 gamma1 is a power of two): the zero is never
                    // taken.
                    PolyMlDsa::unpack_signed::<P::Gamma1>(&v)
                        .unwrap_or_else(|_| PolyMlDsa::zero())
                }));
            // At most L more each round; kappa wraps as IntegerToBytes(_, 2)
            // takes it modulo 2^16, after 2^16 / L rounds no signing reaches.
            kappa = kappa.wrapping_add(u16::from(index_byte(L)));
            let w = Vector::<PolyMlDsa, K>::from(
                a_hat * Vector::<NttMlDsa, L>::from(y),
            );
            let w1 = w.entries().map(|e| e.high_bits::<P::Gamma2, W1>());
            let c_tilde = h(
                &[mu, &w1_encode::<K, W1>(&w1)],
                MlDsa::<P, K, L, W1>::C_TILDE_BYTES,
            );
            let c_hat = challenge::<P>(&c_tilde);
            let cs1 = scale(&c_hat, &self.s1_hat.0);
            let cs2 = scale(&c_hat, &self.s2_hat.0);
            let z = y + cs1;
            let w_cs2 = w - cs2;
            let r0 = Vector::from(
                w_cs2.entries().map(|e| e.low_bits::<P::Gamma2, W1>()),
            );
            if norm(&z) >= gamma1 - beta || norm(&r0) >= gamma2 - beta {
                continue;
            }
            let ct0 = scale(&c_hat, &self.t0_hat.0);
            let hints: Vector<Compressed<1, DEGREE>, K> =
                Vector::from(core::array::from_fn(|i| {
                    PolyMlDsa::make_hint::<P::Gamma2, W1>(
                        &-ct0.entries()[i],
                        &(w_cs2.entries()[i] + ct0.entries()[i]),
                    )
                }));
            if norm(&ct0) >= gamma2 || hints.hint_count() > P::OMEGA {
                continue;
            }
            let mut bytes = c_tilde;
            for e in z.entries() {
                bytes.extend_from_slice(&e.pack_signed::<P::Gamma1>());
            }
            // The count is at most omega, checked above: packing cannot
            // fail, and the empty encoding is never taken.
            bytes.extend_from_slice(
                &hints.pack_hints(P::OMEGA).unwrap_or_default(),
            );
            return Signature {
                z,
                hints,
                bytes,
                params: PhantomData,
            };
        }
    }

    /// $\mathrm{ML\text{-}DSA.Sign\_internal}$ ([FIPS 204] Algorithm 7) of a
    /// formatted message $M'$, with $\mu = H(\mathit{tr} \| M', 64)$.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    fn sign_internal(
        &self,
        m_prime: &[u8],
        rnd: &[u8],
    ) -> Signature<P, K, L, W1> {
        let (_, _, tr) = self.rho_key_tr();
        let mu = h(&[tr, m_prime], MU_BYTES);
        self.sign_representative(&mu, rnd)
    }

    /// $\mathrm{ML\text{-}DSA.Sign}$ ([FIPS 204] Algorithm 2) with the
    /// randomness `rnd`: hedged with 32 random bytes, deterministic with 32
    /// zero bytes.
    ///
    /// # Errors
    ///
    /// [`MlDsaError::Context`] when `context` is longer than 255 bytes.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    pub fn sign_with(
        &self,
        message: &[u8],
        context: &[u8],
        rnd: &[u8; SEED_BYTES],
    ) -> Result<Signature<P, K, L, W1>, MlDsaError> {
        let m_prime = MlDsa::<P, K, L, W1>::formatted(message, context)?;
        Ok(self.sign_internal(&m_prime, rnd))
    }

    /// $\mathrm{ML\text{-}DSA.Sign}$, deterministic: the randomness is 32
    /// zero bytes.
    ///
    /// # Errors
    ///
    /// [`MlDsaError::Context`] when `context` is longer than 255 bytes.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<P, K, L, W1>, MlDsaError> {
        self.sign_with(message, context, &[0; SEED_BYTES])
    }

    /// $\mathrm{ML\text{-}DSA.Sign}$, hedged: the randomness is 32 bytes
    /// drawn from `randomness`, as OpenSSL signs by default.
    ///
    /// # Errors
    ///
    /// [`MlDsaError::Context`] when `context` is longer than 255 bytes,
    /// [`MlDsaError::Randomness`] when `randomness` fails.
    pub fn sign_hedged<R>(
        &self,
        message: &[u8],
        context: &[u8],
        randomness: &mut R,
    ) -> Result<Signature<P, K, L, W1>, MlDsaError>
    where
        R: Randomness,
    {
        let m_prime = MlDsa::<P, K, L, W1>::formatted(message, context)?;
        let mut rnd = SecretBytes::new(vec![0; SEED_BYTES]);
        randomness.fill(rnd.expose_mut())?;
        Ok(self.sign_internal(&m_prime, rnd.expose()))
    }

    /// The signature of a precomputed message representative $\mu$, 64
    /// bytes, with the randomness `rnd`, as OpenSSL's "mu" parameter signs.
    #[must_use]
    pub fn sign_mu_with(
        &self,
        mu: &[u8; MU_BYTES],
        rnd: &[u8; SEED_BYTES],
    ) -> Signature<P, K, L, W1> {
        self.sign_representative(mu, rnd)
    }

    /// The public key of this private key: $\mathbf{t}_1$ of
    /// $\mathbf{t} = A \mathbf{s}_1 + \mathbf{s}_2$, recomputed.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey<P, K, L, W1> {
        let (rho, _, _) = self.rho_key_tr();
        let a_hat = expand_a::<K, L>(rho);
        let t = Vector::<PolyMlDsa, K>::from(a_hat * self.s1_hat.0)
            + Vector::<PolyMlDsa, K>::from(self.s2_hat.0);
        let t1 =
            Vector::from(t.entries().map(|e| e.power2round::<D, T1_BITS>().0));
        let mut pk = rho.to_vec();
        for e in t1.entries() {
            pk.extend_from_slice(&e.encode());
        }
        let tr = h(&[&pk], MU_BYTES);
        VerifyingKey {
            t1,
            bytes: pk,
            tr,
            params: PhantomData,
        }
    }
}

/// The input checks of a private key ([FIPS 204] Algorithm 25): the length,
/// and every coefficient of $\mathbf{s}_1$ and $\mathbf{s}_2$ in $[-\eta,
/// \eta]$, which the canonical packing of the range makes. $\mathbf{t}_0$'s
/// range fills its 13 bits, so every value is one. The inverse of the
/// encoder on its image.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
impl<P, const K: usize, const L: usize, const W1: u32> Decodable
    for SigningKey<P, K, L, W1>
where
    P: MlDsaParams,
{
    type Error = MlDsaError;

    fn decode(bytes: &[u8]) -> Result<Self, MlDsaError> {
        check_length(bytes, MlDsa::<P, K, L, W1>::PRIVATE_KEY_BYTES)?;
        let eta_bytes = PolyMlDsa::packed_len::<P::Eta>();
        let t0_bytes = PolyMlDsa::packed_len::<T0Range>();
        let (s1_bytes, rest) =
            bytes[2 * SEED_BYTES + MU_BYTES..].split_at(L * eta_bytes);
        let (s2_bytes, t0_part) = rest.split_at(K * eta_bytes);
        let range = |_| MlDsaError::SecretRange;
        let mut s1 = [NttMlDsa::zero(); L];
        for (e, chunk) in s1.iter_mut().zip(s1_bytes.chunks_exact(eta_bytes)) {
            *e = NttMlDsa::from(
                PolyMlDsa::unpack_signed::<P::Eta>(chunk).map_err(range)?,
            );
        }
        let mut s2 = [NttMlDsa::zero(); K];
        for (e, chunk) in s2.iter_mut().zip(s2_bytes.chunks_exact(eta_bytes)) {
            *e = NttMlDsa::from(
                PolyMlDsa::unpack_signed::<P::Eta>(chunk).map_err(range)?,
            );
        }
        let mut t0 = [NttMlDsa::zero(); K];
        for (e, chunk) in t0.iter_mut().zip(t0_part.chunks_exact(t0_bytes)) {
            *e = NttMlDsa::from(
                PolyMlDsa::unpack_signed::<T0Range>(chunk).map_err(range)?,
            );
        }
        let key = SigningKey {
            bytes: SecretBytes::new(bytes.to_vec()),
            s1_hat: SecretVector(Vector::from(s1)),
            s2_hat: SecretVector(Vector::from(s2)),
            t0_hat: SecretVector(Vector::from(t0)),
            params: PhantomData,
        };
        s1 = [NttMlDsa::zero(); L];
        s2 = [NttMlDsa::zero(); K];
        t0 = [NttMlDsa::zero(); K];
        core::hint::black_box((&s1, &s2, &t0));
        Ok(key)
    }
}

impl<P, const K: usize, const L: usize, const W1: u32> core::fmt::Debug
    for SigningKey<P, K, L, W1>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

/// Overwrites the encoding and the secret vectors.
impl<P, const K: usize, const L: usize, const W1: u32> Wipe
    for SigningKey<P, K, L, W1>
{
    fn wipe(&mut self) {
        self.bytes.wipe();
        self.s1_hat.wipe();
        self.s2_hat.wipe();
        self.t0_hat.wipe();
    }
}

impl<P, const K: usize, const L: usize, const W1: u32> Drop
    for SigningKey<P, K, L, W1>
{
    fn drop(&mut self) {
        self.wipe();
    }
}

impl<P, const K: usize, const L: usize, const W1: u32> VerifyingKey<P, K, L, W1>
where
    P: MlDsaParams,
{
    /// $\mathrm{ML\text{-}DSA.Verify\_internal}$ from $\mu$ on ([FIPS 204]
    /// Algorithm 8, lines 5 to 13): whether `signature` signs the message
    /// representative `mu`. Variable time: its inputs are public.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    fn verify_representative(
        &self,
        mu: &[u8],
        signature: &Signature<P, K, L, W1>,
    ) -> bool {
        let beta = MlDsa::<P, K, L, W1>::BETA;
        if norm(&signature.z) >= P::Gamma1::HIGH - beta {
            return false;
        }
        let c_tilde = &signature.bytes[..MlDsa::<P, K, L, W1>::C_TILDE_BYTES];
        let a_hat = expand_a::<K, L>(&self.bytes[..SEED_BYTES]);
        let c_hat = challenge::<P>(c_tilde);
        let az = a_hat * Vector::<NttMlDsa, L>::from(signature.z);
        let w_approx: [PolyMlDsa; K] = core::array::from_fn(|i| {
            let t1 = PolyMlDsa::from(
                self.t1.entries()[i]
                    .values()
                    .map(|v| FieldMlDsa::from_u64(u64::from(v) << D)),
            );
            PolyMlDsa::from(az.entries()[i] - c_hat * NttMlDsa::from(t1))
        });
        let w1: [Compressed<W1, DEGREE>; K] = core::array::from_fn(|i| {
            PolyMlDsa::use_hint::<P::Gamma2, W1>(
                &signature.hints.entries()[i],
                &w_approx[i],
            )
        });
        let expected = h(
            &[mu, &w1_encode::<K, W1>(&w1)],
            MlDsa::<P, K, L, W1>::C_TILDE_BYTES,
        );
        expected == c_tilde
    }

    /// $\mathrm{ML\text{-}DSA.Verify}$ ([FIPS 204] Algorithm 3): whether
    /// `signature` signs `message` under `context`. A context longer than
    /// 255 bytes verifies nothing.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    #[must_use]
    pub fn verify_with_context(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature<P, K, L, W1>,
    ) -> bool {
        MlDsa::<P, K, L, W1>::formatted(message, context)
            .is_ok_and(|m_prime| self.verify_internal(&m_prime, signature))
    }

    /// $\mathrm{ML\text{-}DSA.Verify\_internal}$ ([FIPS 204] Algorithm 8) of
    /// a formatted message $M'$.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    fn verify_internal(
        &self,
        m_prime: &[u8],
        signature: &Signature<P, K, L, W1>,
    ) -> bool {
        let mu = h(&[&self.tr, m_prime], MU_BYTES);
        self.verify_representative(&mu, signature)
    }

    /// Whether `signature` signs the precomputed message representative
    /// $\mu$, as OpenSSL's "mu" parameter verifies.
    #[must_use]
    pub fn verify_mu(
        &self,
        mu: &[u8; MU_BYTES],
        signature: &Signature<P, K, L, W1>,
    ) -> bool {
        self.verify_representative(mu, signature)
    }

    /// $\mu = H(\mathit{tr} \| M', 64)$ for `message` under `context`, the
    /// representative [`SigningKey::sign_mu_with`] signs.
    ///
    /// # Errors
    ///
    /// [`MlDsaError::Context`] when `context` is longer than 255 bytes.
    pub fn mu(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; MU_BYTES], MlDsaError> {
        let m_prime = MlDsa::<P, K, L, W1>::formatted(message, context)?;
        let mut mu = [0; MU_BYTES];
        mu.copy_from_slice(&h(&[&self.tr, &m_prime], MU_BYTES));
        Ok(mu)
    }
}

/// $\rho \| \mathbf{t}_1$, $32 + 320 k$ bytes.
impl<P, const K: usize, const L: usize, const W1: u32> Encodable
    for VerifyingKey<P, K, L, W1>
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// The length check of a public key: every string of $32 + 320 k$ bytes is
/// one ([FIPS 204] Algorithm 23), so the decoder and the encoder are inverse
/// bijections.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
impl<P, const K: usize, const L: usize, const W1: u32> Decodable
    for VerifyingKey<P, K, L, W1>
where
    P: MlDsaParams,
{
    type Error = MlDsaError;

    fn decode(bytes: &[u8]) -> Result<Self, MlDsaError> {
        let expected = MlDsa::<P, K, L, W1>::PUBLIC_KEY_BYTES;
        check_length(bytes, expected)?;
        let t1_bytes = Compressed::<T1_BITS, DEGREE>::BYTES;
        let mut t1 = [Compressed::<T1_BITS, DEGREE>::decode(
            &bytes[SEED_BYTES..SEED_BYTES + t1_bytes],
        )
        .map_err(|_| MlDsaError::Length {
            expected,
            actual: bytes.len(),
        })?; K];
        for (e, chunk) in t1
            .iter_mut()
            .zip(bytes[SEED_BYTES..].chunks_exact(t1_bytes))
        {
            *e = Compressed::decode(chunk).map_err(|_| MlDsaError::Length {
                expected,
                actual: bytes.len(),
            })?;
        }
        Ok(VerifyingKey {
            t1: Vector::from(t1),
            bytes: bytes.to_vec(),
            tr: h(&[bytes], MU_BYTES),
            params: PhantomData,
        })
    }
}

/// $\tilde{c} \| \mathbf{z} \| \mathbf{h}$.
impl<P, const K: usize, const L: usize, const W1: u32> Encodable
    for Signature<P, K, L, W1>
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// The input checks of a signature ([FIPS 204] Algorithm 27): the length,
/// and hints that are an encoding the encoder writes. $\mathbf{z}$'s range
/// fills its bits, so every value is one; its norm is checked when
/// verifying. The inverse of the encoder on its image, so a signature has
/// one encoding.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
impl<P, const K: usize, const L: usize, const W1: u32> Decodable
    for Signature<P, K, L, W1>
where
    P: MlDsaParams,
{
    type Error = MlDsaError;

    fn decode(bytes: &[u8]) -> Result<Self, MlDsaError> {
        let expected = MlDsa::<P, K, L, W1>::SIGNATURE_BYTES;
        check_length(bytes, expected)?;
        let z_bytes = PolyMlDsa::packed_len::<P::Gamma1>();
        let (z_part, hint_part) =
            bytes[MlDsa::<P, K, L, W1>::C_TILDE_BYTES..].split_at(L * z_bytes);
        let mut z = [PolyMlDsa::zero(); L];
        for (e, chunk) in z.iter_mut().zip(z_part.chunks_exact(z_bytes)) {
            *e =
                PolyMlDsa::unpack_signed::<P::Gamma1>(chunk).map_err(|_| {
                    MlDsaError::Length {
                        expected,
                        actual: bytes.len(),
                    }
                })?;
        }
        let hints = Vector::unpack_hints(hint_part, P::OMEGA)
            .map_err(|_| MlDsaError::Hints)?;
        Ok(Signature {
            z: Vector::from(z),
            hints,
            bytes: bytes.to_vec(),
            params: PhantomData,
        })
    }
}

/// Equal when the encodings are: each value has one encoding, as the
/// decoder is canonical.
impl<P, const K: usize, const L: usize, const W1: u32> PartialEq
    for VerifyingKey<P, K, L, W1>
{
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<P, const K: usize, const L: usize, const W1: u32> Eq
    for VerifyingKey<P, K, L, W1>
{
}

/// The encoding, in hexadecimal: the value is public.
impl<P, const K: usize, const L: usize, const W1: u32> core::fmt::Debug
    for VerifyingKey<P, K, L, W1>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifyingKey(")?;
        for b in &self.bytes {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// Equal when the encodings are: each value has one encoding, as the
/// decoder is canonical.
impl<P, const K: usize, const L: usize, const W1: u32> PartialEq
    for Signature<P, K, L, W1>
{
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<P, const K: usize, const L: usize, const W1: u32> Eq
    for Signature<P, K, L, W1>
{
}

/// The encoding, in hexadecimal: the value is public.
impl<P, const K: usize, const L: usize, const W1: u32> core::fmt::Debug
    for Signature<P, K, L, W1>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Signature(")?;
        for b in &self.bytes {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl<P, const K: usize, const L: usize, const W1: u32> crate::sealed::Sealed
    for MlDsa<P, K, L, W1>
{
}

/// The types of ML-DSA.
impl<P, const K: usize, const L: usize, const W1: u32> SignatureScheme
    for MlDsa<P, K, L, W1>
where
    P: MlDsaParams,
{
    type SigningKey = SigningKey<P, K, L, W1>;
    type VerifyingKey = VerifyingKey<P, K, L, W1>;
    type Signature = Signature<P, K, L, W1>;
}

/// Deterministic signing with the empty context:
/// [`SigningKey::sign_deterministic`]. Hedged signing, which OpenSSL does by
/// default, takes randomness: [`SigningKey::sign_hedged`].
impl<P, const K: usize, const L: usize, const W1: u32> Signer
    for MlDsa<P, K, L, W1>
where
    P: MlDsaParams,
{
    type Error = MlDsaError;

    fn sign(
        key: &SigningKey<P, K, L, W1>,
        message: &[u8],
    ) -> Result<Signature<P, K, L, W1>, MlDsaError> {
        key.sign_deterministic(message, &[])
    }
}

/// Verification with the empty context:
/// [`VerifyingKey::verify_with_context`].
impl<P, const K: usize, const L: usize, const W1: u32> Verifier
    for MlDsa<P, K, L, W1>
where
    P: MlDsaParams,
{
    fn verify(
        key: &VerifyingKey<P, K, L, W1>,
        message: &[u8],
        signature: &Signature<P, K, L, W1>,
    ) -> bool {
        key.verify_with_context(message, &[], signature)
    }
}
