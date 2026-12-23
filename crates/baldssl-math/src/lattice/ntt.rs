//! The number-theoretic transform: the ring isomorphism of the Chinese
//! remainder theorem
//! $$\mathbb{Z}_q\[X\]/(X^N + 1) \cong \prod_{i < 2^L}
//! \mathbb{Z}_q\[X\]/(X^d - \gamma_i), \quad \gamma_i = \zeta^{2
//! \mathrm{BitRev}_L(i) + 1}, \quad d = N / 2^L,$$
//! for a degree $N$ that is a power of two and a primitive $2^{L+1}$-th root
//! of unity $\zeta$ of $\mathbb{Z}_q$ ([`NttParams`]).
//!
//! # Why the factors have the degree they have
//!
//! $X^N + 1$ is the $2N$-th cyclotomic polynomial, and over $\mathbb{Z}_q$
//! (for $q$ odd) it splits into irreducible factors of degree the order of
//! $q$ modulo $2N$ (Lidl and Niederreiter, *Finite Fields*, Theorem 2.47).
//! The transform goes as deep as $\mathbb{Z}_q$ has roots of unity: $L$
//! layers need $\zeta$ of order $2^{L+1}$, which exists when $2^{L+1}$
//! divides $q - 1$. ML-DSA ($q = 8380417 \equiv 1 \bmod 512$) splits
//! $X^{256} + 1$ into linear factors; ML-KEM ($q = 3329$, whose order modulo
//! 512 is 2) stops at quadratic ones.
//!
//! # The algorithms
//!
//! A polynomial in the image is an [`NttPoly`], a different type from a
//! [`Poly`], so the two representations cannot be mixed: the conversions
//! between them are `From`, both ways, and [`NttPoly`]'s multiplication is
//! the product ring's, factor by factor. The forward transform is $L$
//! layers of Cooley-Tukey butterflies with the twiddle factors
//! $\zeta^{\mathrm{BitRev}_L(k)}$ for $k = 1, 2, \dots$ ([FIPS 203]
//! Algorithm 9 and [FIPS 204] Algorithm 41 are its two instances); the
//! inverse, Gentleman-Sande butterflies with the twiddle factors in reverse
//! order, then the multiplication by $2^{-L}$ (Algorithms 10 and 42).
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

#![allow(
    clippy::indexing_slicing,
    reason = "every index is a loop counter below N or a twiddle index \
              below 2^L <= N, bounded by the loops' own ranges"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the operators on coefficients are those of a prime field, \
              which cannot overflow; the index arithmetic stays below N"
)]

use core::ops::{Add, Mul, Neg, Sub};

use baldssl_core::num::usize_to_u64;

use super::poly::Poly;
use crate::{
    algebra::{
        field::{Field, PrimeField},
        fp::{Fp, Modulus},
        neutral::Zero,
    },
    ct::{Choice, ChoiceVartime, ConstantTime, CtEq, Vartime},
};

/// The parameters of a transform of $\mathbb{Z}_q\[X\]/(X^N + 1)$: the
/// modulus $q$ (a prime of one limb), the root of unity $\zeta$ and the
/// number of layers $L$. The transform splits $X^N + 1$ into $2^L$ factors
/// of degree $N / 2^L$.
///
/// The parameters are checked when a transform is built for them: $N$ a
/// power of two, $1 \le L$ and $2^L \le N$, and $q^2 < 2^{64}$ for the
/// tables computed at compile time. That $\zeta$ has order $2^{L+1}$ is a
/// law each instance tests.
pub trait NttParams<const N: usize>: crate::sealed::Sealed + 'static {
    /// The modulus $q$ of the coefficients' field.
    type Modulus: Modulus<1>;

    /// $\zeta$, a primitive $2^{L + 1}$-th root of unity of $\mathbb{Z}_q$.
    const ZETA: u64;

    /// $L$, the number of layers of butterflies.
    const LAYERS: u32;

    /// $\zeta^{\mathrm{BitRev}_L(k)} \bmod q$ for $k < 2^L$, the twiddle
    /// factors ([FIPS 203] Appendix A and [FIPS 204] Appendix B for theirs).
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    const ZETAS: [u64; N] = powers::<N>(
        Fp::<Self::Modulus, 1>::MODULUS[0],
        Self::ZETA,
        Self::LAYERS,
        0,
    );

    /// $\gamma_i = \zeta^{2 \mathrm{BitRev}_L(i) + 1} \bmod q$ for
    /// $i < 2^L$, the constants of the factors $X^d - \gamma_i$ ([FIPS 203]
    /// Appendix A, the table of Algorithm 11, for ML-KEM's).
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    const GAMMAS: [u64; N] = powers::<N>(
        Fp::<Self::Modulus, 1>::MODULUS[0],
        Self::ZETA,
        Self::LAYERS,
        1,
    );
}

/// The largest modulus the tables are computed for: products of residues
/// below $q$ must fit a word, $q^2 < 2^{64}$.
const MAX_TABLE_MODULUS: u64 = 1 << 32;

/// $\mathrm{BitRev}_L(k)$: the $L$ low bits of $k$, reversed.
const fn bit_rev(k: usize, bits: u32) -> usize {
    k.reverse_bits() >> (usize::BITS - bits)
}

/// For $k < 2^L$: $\zeta^{\mathrm{BitRev}_L(k)}$, the twiddle factors,
/// when `odd` is 0; $\zeta^{2 \mathrm{BitRev}_L(k) + 1}$, the factors'
/// constants, when it is 1. The entries from $2^L$ on are zero. Computed
/// at compile time from public constants, by square and multiply on
/// integers below $q^2 < 2^{64}$; the parameters are checked first.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "compile-time arithmetic on the public modulus, checked below \
              2^32 so that products of residues stay below 2^64; q is not \
              zero, as a modulus is odd"
)]
const fn powers<const N: usize>(
    q: u64,
    zeta: u64,
    layers: u32,
    odd: u64,
) -> [u64; N] {
    assert!(N.is_power_of_two(), "the degree must be a power of two");
    assert!(layers >= 1 && (1 << layers) <= N, "1 <= L and 2^L <= N");
    assert!(q < MAX_TABLE_MODULUS, "q^2 must fit a word");
    let mut out = [0u64; N];
    let mut k = 0;
    while k < (1 << layers) {
        let rev = usize_to_u64(bit_rev(k, layers));
        let mut exponent = if odd == 1 { 2 * rev + 1 } else { rev };
        let mut base = zeta % q;
        let mut acc = 1 % q;
        while exponent > 0 {
            if exponent & 1 == 1 {
                acc = acc * base % q;
            }
            base = base * base % q;
            exponent >>= 1;
        }
        out[k] = acc;
        k += 1;
    }
    out
}

/// An element of the product ring $\prod_i \mathbb{Z}_q\[X\]/(X^d -
/// \gamma_i)$, the image of the transform with the parameters `P`: for each
/// factor, the $d$ coefficients of the residue modulo it, factor $i$ at
/// positions $d i, \dots, d i + d - 1$.
pub struct NttPoly<P, const N: usize>([Fp<P::Modulus, 1>; N])
where
    P: NttParams<N>;

/// The element of the product ring with these residues, factor $i$ at
/// positions $d i$ to $d i + d - 1$. Total: every array is an element.
impl<P, const N: usize> From<[Fp<P::Modulus, 1>; N]> for NttPoly<P, N>
where
    P: NttParams<N>,
{
    fn from(residues: [Fp<P::Modulus, 1>; N]) -> Self {
        NttPoly(residues)
    }
}

impl<P, const N: usize> NttPoly<P, N>
where
    P: NttParams<N>,
{
    /// The degree of the factors, $d = N / 2^L$.
    const FACTOR_DEGREE: usize = N >> P::LAYERS;

    /// The residues, factor $i$ at positions $d i$ to $d i + d - 1$.
    #[must_use]
    pub fn coefficients(&self) -> &[Fp<P::Modulus, 1>; N] {
        &self.0
    }
}

/// The transform, $L$ layers of Cooley-Tukey butterflies: [FIPS 203]
/// Algorithm 9 and [FIPS 204] Algorithm 41 are its instances.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
impl<P, const N: usize> From<Poly<Fp<P::Modulus, 1>, N>> for NttPoly<P, N>
where
    P: NttParams<N>,
{
    fn from(f: Poly<Fp<P::Modulus, 1>, N>) -> Self {
        let zetas = const { P::ZETAS };
        let mut a = *f.coefficients();
        let mut k = 1;
        let mut len = N / 2;
        while len >= NttPoly::<P, N>::FACTOR_DEGREE {
            for start in (0..N).step_by(2 * len) {
                let zeta = Fp::<P::Modulus, 1>::from_u64(zetas[k]);
                k += 1;
                for j in start..start + len {
                    let t = zeta * a[j + len];
                    a[j + len] = a[j] - t;
                    a[j] = a[j] + t;
                }
            }
            len /= 2;
        }
        NttPoly(a)
    }
}

/// The inverse transform, $L$ layers of Gentleman-Sande butterflies and the
/// multiplication by $2^{-L}$: [FIPS 203] Algorithm 10 and [FIPS 204]
/// Algorithm 42 are its instances.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
impl<P, const N: usize> From<NttPoly<P, N>> for Poly<Fp<P::Modulus, 1>, N>
where
    P: NttParams<N>,
{
    fn from(f: NttPoly<P, N>) -> Self {
        let zetas = const { P::ZETAS };
        let mut a = f.0;
        let mut k = (1 << P::LAYERS) - 1;
        let mut len = NttPoly::<P, N>::FACTOR_DEGREE;
        while len <= N / 2 {
            for start in (0..N).step_by(2 * len) {
                let zeta = Fp::<P::Modulus, 1>::from_u64(zetas[k]);
                k -= 1;
                for j in start..start + len {
                    let t = a[j];
                    a[j] = t + a[j + len];
                    a[j + len] = zeta * (a[j + len] - t);
                }
            }
            len *= 2;
        }
        let scale = Fp::<P::Modulus, 1>::from_u64(1 << P::LAYERS).invert();
        Poly::from(a.map(|c| c * scale))
    }
}

/// The product ring's multiplication, factor by factor: for each factor,
/// the product of the two residues of degree below $d$ modulo
/// $X^d - \gamma_i$, that is $c_k = \sum_{i + j = k} a_i b_j + \gamma_i
/// \sum_{i + j = k + d} a_i b_j$. For $d = 2$ this is `BaseCaseMultiply`
/// ([FIPS 203] Algorithm 12); for $d = 1$, the pointwise product ([FIPS
/// 204] Algorithm 45).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
impl<P, const N: usize> Mul for NttPoly<P, N>
where
    P: NttParams<N>,
{
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        let gammas = const { P::GAMMAS };
        let d = Self::FACTOR_DEGREE;
        let mut out = [Fp::<P::Modulus, 1>::ZERO; N];
        for (factor, &g) in gammas.iter().enumerate().take(N / d) {
            let gamma = Fp::<P::Modulus, 1>::from_u64(g);
            let base = factor * d;
            for i in 0..d {
                for j in 0..d {
                    let product = self.0[base + i] * rhs.0[base + j];
                    let k = i + j;
                    if k < d {
                        out[base + k] = out[base + k] + product;
                    } else {
                        out[base + k - d] = out[base + k - d] + gamma * product;
                    }
                }
            }
        }
        NttPoly(out)
    }
}

/// Coefficient-wise: the transform is additive.
impl<P, const N: usize> Add for NttPoly<P, N>
where
    P: NttParams<N>,
{
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        NttPoly(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
}

/// Coefficient-wise.
impl<P, const N: usize> Sub for NttPoly<P, N>
where
    P: NttParams<N>,
{
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        NttPoly(core::array::from_fn(|i| self.0[i] - rhs.0[i]))
    }
}

/// Coefficient-wise.
impl<P, const N: usize> Neg for NttPoly<P, N>
where
    P: NttParams<N>,
{
    type Output = Self;

    fn neg(self) -> Self {
        NttPoly(self.0.map(Neg::neg))
    }
}

impl<P, const N: usize> Clone for NttPoly<P, N>
where
    P: NttParams<N>,
{
    fn clone(&self) -> Self {
        *self
    }
}

impl<P, const N: usize> Copy for NttPoly<P, N> where P: NttParams<N> {}

impl<P, const N: usize> crate::sealed::Sealed for NttPoly<P, N> where
    P: NttParams<N>
{
}

impl<P, const N: usize> ConstantTime for NttPoly<P, N> where P: NttParams<N> {}

impl<P, const N: usize> Vartime for NttPoly<P, N> where P: NttParams<N> {}

/// The zero of the product ring, the image of the zero polynomial.
impl<P, const N: usize> Zero for NttPoly<P, N>
where
    P: NttParams<N>,
{
    fn zero() -> Self {
        NttPoly([Fp::<P::Modulus, 1>::ZERO; N])
    }

    fn is_zero(&self) -> Choice {
        self.0.iter().fold(Choice::TRUE, |acc, c| acc & c.is_zero())
    }
}

/// Equal residues, compared without a branch on them.
impl<P, const N: usize> CtEq for NttPoly<P, N>
where
    P: NttParams<N>,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0
            .iter()
            .zip(&other.0)
            .fold(Choice::TRUE, |acc, (a, b)| acc & a.ct_eq(b))
    }
}

/// Equality for tests and public values; secret comparisons use
/// [`CtEq`].
impl<P, const N: usize> PartialEq for NttPoly<P, N>
where
    P: NttParams<N>,
{
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).to_bool_vartime()
    }
}

impl<P, const N: usize> Eq for NttPoly<P, N> where P: NttParams<N> {}

/// The residues, as the field prints them. A polynomial may be secret; do
/// not format secret values outside tests.
impl<P, const N: usize> core::fmt::Debug for NttPoly<P, N>
where
    P: NttParams<N>,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("NttPoly").field(&self.0).finish()
    }
}

#[cfg(test)]
mod tests;
