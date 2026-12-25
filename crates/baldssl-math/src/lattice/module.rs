//! Vectors and matrices over a ring, of ranks fixed by their types: the
//! free module $R^K$ and the matrices $R^{K \times L}$, for $R$ a
//! polynomial ring in either representation.
//!
//! The ranks are parameters, so the security levels of a scheme are types:
//! ML-KEM's $k = 2, 3, 4$ ([FIPS 203] section 8) and ML-DSA's
//! $(k, \ell) = (4, 4), (6, 5), (8, 7)$ ([FIPS 204] section 4). Addition is
//! defined for any ring element with addition; products only where the
//! element has a product, which for polynomials means the transform's
//! image ([`super::ntt::NttPoly`]): a matrix of coefficient polynomials
//! does not multiply, by construction.
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

#![allow(
    clippy::arithmetic_side_effects,
    reason = "the operators are those of the ring of the entries (a field's \
              or a polynomial ring's), which cannot overflow"
)]
#![allow(
    clippy::indexing_slicing,
    reason = "every index is a loop counter below the rank it indexes, \
              bounded by the arrays' own lengths"
)]

use core::ops::{Add, Mul, Neg, Sub};

use super::{
    ntt::{NttParams, NttPoly},
    poly::Poly,
};
use crate::algebra::{fp::Fp, neutral::Zero};

/// A vector of $R^K$: $K$ elements of a ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vector<E, const K: usize>([E; K]);

/// The vector with these entries. Total.
impl<E, const K: usize> From<[E; K]> for Vector<E, K> {
    fn from(entries: [E; K]) -> Self {
        Vector(entries)
    }
}

impl<E, const K: usize> Vector<E, K> {
    /// The entries.
    #[must_use]
    pub fn entries(&self) -> &[E; K] {
        &self.0
    }
}

impl<E, const K: usize> Vector<E, K>
where
    E: Copy + Add<Output = E> + Mul<Output = E> + Zero,
{
    /// The inner product $\sum_i a_i b_i$, as ML-KEM's
    /// $\hat{\mathbf{t}}^\top \hat{\mathbf{y}}$ is.
    #[must_use]
    pub fn dot(&self, other: &Self) -> E {
        self.0
            .iter()
            .zip(&other.0)
            .fold(E::zero(), |acc, (&a, &b)| acc + a * b)
    }
}

/// Entry-wise.
impl<E, const K: usize> Add for Vector<E, K>
where
    E: Copy + Add<Output = E>,
{
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Vector(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
}

/// Entry-wise.
impl<E, const K: usize> Sub for Vector<E, K>
where
    E: Copy + Sub<Output = E>,
{
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Vector(core::array::from_fn(|i| self.0[i] - rhs.0[i]))
    }
}

/// Entry-wise.
impl<E, const K: usize> Neg for Vector<E, K>
where
    E: Neg<Output = E>,
{
    type Output = Self;

    fn neg(self) -> Self {
        Vector(self.0.map(Neg::neg))
    }
}

/// The transform, entry by entry.
impl<P, const N: usize, const K: usize>
    From<Vector<Poly<Fp<P::Modulus, 1>, N>, K>> for Vector<NttPoly<P, N>, K>
where
    P: NttParams<N>,
{
    fn from(v: Vector<Poly<Fp<P::Modulus, 1>, N>, K>) -> Self {
        Vector(v.0.map(NttPoly::from))
    }
}

/// The inverse transform, entry by entry.
impl<P, const N: usize, const K: usize> From<Vector<NttPoly<P, N>, K>>
    for Vector<Poly<Fp<P::Modulus, 1>, N>, K>
where
    P: NttParams<N>,
{
    fn from(v: Vector<NttPoly<P, N>, K>) -> Self {
        Vector(v.0.map(Poly::from))
    }
}

/// A matrix of $R^{K \times L}$: $K$ rows of $L$ elements of a ring, entry
/// $(i, j)$ in row $i$, column $j$.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Matrix<E, const K: usize, const L: usize>([[E; L]; K]);

/// The matrix with these rows. Total.
impl<E, const K: usize, const L: usize> From<[[E; L]; K]> for Matrix<E, K, L> {
    fn from(rows: [[E; L]; K]) -> Self {
        Matrix(rows)
    }
}

impl<E, const K: usize, const L: usize> Matrix<E, K, L>
where
    E: Copy,
{
    /// The rows.
    #[must_use]
    pub fn rows(&self) -> &[[E; L]; K] {
        &self.0
    }

    /// The transpose, of $R^{L \times K}$: entry $(j, i)$ is this one's
    /// $(i, j)$. An involution.
    #[must_use]
    pub fn transpose(&self) -> Matrix<E, L, K> {
        Matrix(core::array::from_fn(|j| {
            core::array::from_fn(|i| self.0[i][j])
        }))
    }
}

/// The product $A \mathbf{x}$ of a $K \times L$ matrix and a vector of
/// $R^L$: entry $i$ is $\sum_j A_{i j} x_j$. Defined where the ring has a
/// product, so on the transform's image for polynomials.
impl<E, const K: usize, const L: usize> Mul<Vector<E, L>> for Matrix<E, K, L>
where
    E: Copy + Add<Output = E> + Mul<Output = E> + Zero,
{
    type Output = Vector<E, K>;

    fn mul(self, x: Vector<E, L>) -> Vector<E, K> {
        Vector(self.0.map(|row| Vector(row).dot(&x)))
    }
}

#[cfg(test)]
mod tests;
