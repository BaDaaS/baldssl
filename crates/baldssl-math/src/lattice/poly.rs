//! $F\[X\]/(X^N + 1)$ for a field $F$ and a degree $N$, as the $N$
//! coefficients of a polynomial's representative of degree below $N$.
//!
//! The ring is negacyclic: $X^N = -1$, so multiplying by $X$ shifts the
//! coefficients up and negates the one that wraps around. Addition,
//! subtraction and negation are coefficient-wise. Multiplication goes
//! through the number-theoretic transform ([`super::ntt`]); the schoolbook
//! product, quadratic, is the reference the transform is tested against.
//!
//! The degree is a parameter of the type: ML-KEM and ML-DSA use $N = 256$
//! ([FIPS 203] section 2.4.4, [FIPS 204] section 2.4), FN-DSA $512$ and
//! $1024$.
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

#![allow(
    clippy::indexing_slicing,
    reason = "every index is a loop counter below N, or below N once N is \
              subtracted, bounded by the loops' own ranges"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the operators on coefficients are those of a field, which \
              cannot overflow; the index arithmetic stays below 2N"
)]

use core::ops::{Add, Neg, Sub};

use crate::{
    algebra::{field::Field, neutral::Zero},
    ct::{Choice, ChoiceVartime, ConstantTime, CtEq},
};

/// An element of $F\[X\]/(X^N + 1)$: the coefficients $f_0, \dots,
/// f_{N-1}$ of $f_0 + f_1 X + \dots + f_{N-1} X^{N-1}$, in that order.
#[derive(Clone, Copy)]
pub struct Poly<F, const N: usize>([F; N]);

/// The polynomial with these coefficients, $f_i$ of $X^i$. Total: every
/// array of $N$ field elements is a polynomial of the ring.
impl<F, const N: usize> From<[F; N]> for Poly<F, N> {
    fn from(coefficients: [F; N]) -> Self {
        Poly(coefficients)
    }
}

impl<F, const N: usize> Poly<F, N>
where
    F: Field,
{
    /// The coefficients, $f_i$ of $X^i$.
    #[must_use]
    pub fn coefficients(&self) -> &[F; N] {
        &self.0
    }

    /// The schoolbook product in the negacyclic ring: $X^i X^j = X^{i + j}$
    /// below degree $N$, and $-X^{i + j - N}$ from it. Quadratic, so it is
    /// the reference of the tests; products go through the transform.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn mul_schoolbook(&self, other: &Self) -> Self {
        let mut out = [F::ZERO; N];
        for (i, &a) in self.0.iter().enumerate() {
            for (j, &b) in other.0.iter().enumerate() {
                let k = i + j;
                if k < N {
                    out[k] = out[k] + a * b;
                } else {
                    out[k - N] = out[k - N] - a * b;
                }
            }
        }
        Poly(out)
    }
}

/// Coefficient-wise.
impl<F, const N: usize> Add for Poly<F, N>
where
    F: Field,
{
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Poly(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
}

/// Coefficient-wise.
impl<F, const N: usize> Sub for Poly<F, N>
where
    F: Field,
{
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Poly(core::array::from_fn(|i| self.0[i] - rhs.0[i]))
    }
}

/// Coefficient-wise.
impl<F, const N: usize> Neg for Poly<F, N>
where
    F: Field,
{
    type Output = Self;

    fn neg(self) -> Self {
        Poly(self.0.map(Neg::neg))
    }
}

impl<F, const N: usize> crate::sealed::Sealed for Poly<F, N> where F: Field {}

impl<F, const N: usize> ConstantTime for Poly<F, N> where F: Field {}

/// Its samplers by rejection run in variable time
/// ([`super::bounded::SampleBoundedVartime`],
/// [`super::sample::SampleInBallVartime`]).
impl<F, const N: usize> crate::ct::Vartime for Poly<F, N> where F: Field {}

/// The zero polynomial.
impl<F, const N: usize> Zero for Poly<F, N>
where
    F: Field,
{
    fn zero() -> Self {
        Poly([F::ZERO; N])
    }

    fn is_zero(&self) -> Choice {
        self.0.iter().fold(Choice::TRUE, |acc, c| acc & c.is_zero())
    }
}

/// Equal coefficients, compared without a branch on them.
impl<F, const N: usize> CtEq for Poly<F, N>
where
    F: Field,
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
impl<F, const N: usize> PartialEq for Poly<F, N>
where
    F: Field,
{
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).to_bool_vartime()
    }
}

impl<F, const N: usize> Eq for Poly<F, N> where F: Field {}

/// The coefficients, as the field prints them. A polynomial may be secret;
/// do not format secret values outside tests.
impl<F, const N: usize> core::fmt::Debug for Poly<F, N>
where
    F: Field,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Poly").field(&self.0).finish()
    }
}
