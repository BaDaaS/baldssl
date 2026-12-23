//! Compression of $\mathbb{Z}_q$ to $d$ bits and back, for any prime $q$ of
//! one limb and any $1 \le d < \lceil \log_2 q \rceil$:
//! $\mathrm{Compress}_d(x) = \lceil (2^d / q) \cdot x \rfloor \bmod 2^d$ and
//! $\mathrm{Decompress}_d(y) = \lceil (q / 2^d) \cdot y \rfloor$, rounding
//! halves up ([FIPS 203] equations 4.7 and 4.8 are their instance at
//! $q = 3329$). Decompression is a section of compression:
//! $\mathrm{Compress}_d(\mathrm{Decompress}_d(y)) = y$ for every $y < 2^d$.
//!
//! # Constant time
//!
//! KyberSlash ([kyberslash.cr.yp.to]) recovered secret keys from
//! implementations whose compression divided a secret-dependent value by $q$
//! with a division instruction, whose time depends on its operands. Nothing
//! here divides at run time. With $B$ the bits of $q$ and
//! $n = 2^{d+1} x + q < 2^{d + 1 + B}$, compression computes
//! $\lfloor n / 2q \rfloor$ as $(n \cdot M) \gg S$, with
//! $S = d + 2B + 2$ and $M = \lceil 2^S / 2q \rceil$, both derived at
//! compile time from $q$ and $d$. It is exact: the error of $M$,
//! $e = M \cdot 2q - 2^S$, is below $2q \le 2^{B+1}$, so
//! $n M / 2^S = n / 2q + n e / (2q \cdot 2^S)$ with
//! $n e < 2^{d + 2B + 2} = 2^S$: the excess is below $1 / 2q$, the least
//! distance from $n / 2q$ to the next integer, and the floor is unchanged.
//! The product stays below $2^{S + d + 2}$, which is checked to fit 128
//! bits. Decompression divides by $2^{d+1}$, a shift.
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
//! [kyberslash.cr.yp.to]: https://kyberslash.cr.yp.to/

#![allow(
    clippy::arithmetic_side_effects,
    reason = "the products stay below 2^128 (checked at compile time), the \
              shifts are by fewer than 128 bits, and the constants are \
              compile-time arithmetic on a nonzero modulus"
)]

use core::marker::PhantomData;

use baldssl_core::num::u64_to_u128;

use super::poly::Poly;
use crate::algebra::{
    field::PrimeField,
    fp::{Fp, Modulus},
};

/// The constants of compression to $D$ bits modulo the $q$ of `M`, derived
/// at compile time (see the module documentation for the proof).
struct Rounding<M, const D: u32>(PhantomData<M>);

impl<M, const D: u32> Rounding<M, D>
where
    M: Modulus<1>,
{
    /// $q$.
    const Q: u128 = u64_to_u128(Fp::<M, 1>::MODULUS[0]);

    /// $B$, the bits of $q$.
    const B: u32 = Fp::<M, 1>::MODULUS[0].bit_width();

    /// $S = D + 2B + 2$, the shift, with the parameters checked: $1 \le D <
    /// B$, $D \le 16$ (a compressed value is a `u16`), and the product below
    /// $2^{S + D + 2} \le 2^{128}$.
    const S: u32 = {
        assert!(D >= 1 && D < Self::B, "1 <= d < the bits of q");
        assert!(D <= u16::BITS, "a compressed value fits 16 bits");
        let s = D + 2 * Self::B + 2;
        assert!(s + D + 2 <= u128::BITS, "the product fits 128 bits");
        s
    };

    /// $M = \lceil 2^S / 2q \rceil$.
    const MULTIPLIER: u128 = (1u128 << Self::S).div_ceil(2 * Self::Q);

    /// The mask of $D$ bits.
    const MASK: u128 = (1 << D) - 1;
}

/// A polynomial of degree $N$ compressed to $D$ bits per coefficient: $N$
/// integers below $2^D$, the output of compression and the input of
/// decompression.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Compressed<const D: u32, const N: usize>(pub(super) [u16; N]);

impl<const D: u32, const N: usize> Compressed<D, N> {
    /// The compressed coefficients, each below $2^D$.
    #[must_use]
    pub fn values(&self) -> &[u16; N] {
        &self.0
    }

    /// $\mathrm{Decompress}_D$, coefficient by coefficient, modulo the $q$
    /// of `M`: $\lceil (q / 2^D) \cdot y \rfloor = \lfloor (2 q y + 2^D) /
    /// 2^{D + 1} \rfloor$, a shift.
    #[must_use]
    pub fn decompress<M>(&self) -> Poly<Fp<M, 1>, N>
    where
        M: Modulus<1>,
    {
        // Evaluates the checks of the parameters.
        let _checked = const { Rounding::<M, D>::S };
        Poly::from(self.0.map(|y| {
            let numerator = 2 * Rounding::<M, D>::Q * u128::from(y) + (1 << D);
            Fp::<M, 1>::from_u64(low_u64(numerator >> (D + 1)))
        }))
    }
}

impl<M, const N: usize> Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    /// $\mathrm{Compress}_D$, coefficient by coefficient:
    /// $\lceil (2^D / q) \cdot x \rfloor \bmod 2^D = \lfloor (2^{D + 1} x + q)
    /// / 2q \rfloor \bmod 2^D$, the division done by a multiplication and a
    /// shift derived at compile time and exact for every input (see the
    /// module documentation), never by a division instruction.
    #[must_use]
    pub fn compress<const D: u32>(&self) -> Compressed<D, N> {
        Compressed(self.coefficients().map(|c| {
            let n =
                (u128::from(u64::from(&c)) << (D + 1)) + Rounding::<M, D>::Q;
            let rounded =
                (n * Rounding::<M, D>::MULTIPLIER) >> Rounding::<M, D>::S;
            low_u16(rounded & Rounding::<M, D>::MASK)
        }))
    }
}

/// The low 64 bits, without a branch: callers' values fit.
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "a branch-free truncation of a value below q, as constant-time \
              code on secrets needs"
)]
const fn low_u64(value: u128) -> u64 {
    value as u64
}

/// The low 16 bits, without a branch: callers mask to at most 16 bits
/// first.
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "a branch-free truncation of a value the caller masked, as \
              constant-time code on secrets needs"
)]
pub(super) const fn low_u16(value: u128) -> u16 {
    value as u16
}

#[cfg(test)]
mod tests;
