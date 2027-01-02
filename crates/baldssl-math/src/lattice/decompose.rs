//! The decompositions of $\mathbb{Z}_q$ that lattice signatures use to
//! split a coefficient into a high part, which is published or hashed, and
//! a low part, which is dropped or bounded ([FIPS 204] section 7.4 are their
//! instances at $q = 8380417$).
//!
//! - $\mathrm{Power2Round}_d(r) = (r_1, r_0)$ with $r^+ = r \bmod q$, $r_0
//!   = r^+ \bmod^{\pm} 2^d$ and $r_1 = (r^+ - r_0) / 2^d$ (Algorithm 35):
//!   $r = r_1 2^d + r_0$ with $-2^{d-1} < r_0 \le 2^{d-1}$.
//! - $\mathrm{Decompose}_{\gamma_2}(r) = (r_1, r_0)$ for $\alpha = 2
//!   \gamma_2$ dividing $q - 1$ (Algorithm 36): $r_0 = r^+ \bmod^{\pm}
//!   \alpha$ and $r_1 = (r^+ - r_0) / \alpha$, except that the value $r^+ -
//!   r_0 = q - 1$ gives $r_1 = 0$ and $r_0 - 1$, so that $r_1$ lies in
//!   $[0, m)$ with $m = (q - 1) / \alpha$ and $r \equiv r_1 \alpha + r_0$.
//! - The hints of Algorithms 39 and 40: $\mathrm{MakeHint}(z, r)$ says
//!   whether adding $z$ changes the high part of $r$, and
//!   $\mathrm{UseHint}(h, r)$ recovers the high part of $r + z$ from $r$ and
//!   the hint, when $\lVert z \rVert_\infty \le \gamma_2$.
//!
//! The high parts are [`Compressed`] values: integers below $2^D$, which
//! encode at $D$ bits (Algorithm 28, $\mathrm{w1Encode}$, is that
//! encoding), and a hint is a [`Compressed`] of one bit per coefficient.
//!
//! # Constant time
//!
//! The decompositions run on secret coefficients when signing. Nothing
//! branches on a coefficient, and nothing divides at run time: $\lfloor n /
//! \alpha \rfloor$ for $n < 2^B$, with $B$ the bits of $q$, is $(n \cdot M)
//! \gg S$ with $S = B + b$, $b$ the bits of $\alpha$, and $M = \lceil 2^S /
//! \alpha \rceil$, derived at compile time. It is exact: the error $e = M
//! \alpha - 2^S$ is below $\alpha < 2^b$, so $n e < 2^S$ and the floor of
//! $n M / 2^S = n / \alpha + n e / (\alpha 2^S)$ is that of $n / \alpha$,
//! whose distance to the next integer is at least $1 / \alpha$. The product
//! is below $2^{2B + 1}$, checked to fit 64 bits.
//!
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

#![allow(
    clippy::indexing_slicing,
    reason = "every index is a coefficient's below N, from array::from_fn \
              over arrays of N entries"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the values are below q < 2^32 and the products below 2^64 \
              (checked at compile time); a difference that may go below \
              zero is computed with wrapping_sub, and masks select it"
)]

use super::{
    poly::Poly,
    rounding::{Compressed, low_u16},
};
use crate::algebra::{
    field::PrimeField,
    fp::{Fp, Modulus},
};

/// The modulus and the $\gamma_2$ of a decomposition, $\alpha = 2 \gamma_2$
/// dividing $q - 1$ (checked at compile time). A scheme names its own:
/// ML-DSA-44's $\gamma_2 = (q - 1) / 88$ and ML-DSA-65's and ML-DSA-87's
/// $(q - 1) / 32$.
pub trait Decomposition: crate::sealed::Sealed + 'static {
    /// The modulus $q$.
    type Modulus: Modulus<1>;
    /// $\gamma_2$.
    const GAMMA2: u64;
}

/// The constants of a decomposition, derived at compile time.
struct Consts<G>(core::marker::PhantomData<G>);

impl<G> Consts<G>
where
    G: Decomposition,
{
    /// $q$.
    const Q: u64 = Fp::<G::Modulus, 1>::MODULUS[0];
    /// $\alpha = 2 \gamma_2$, checked to divide $q - 1$ and to be even.
    const ALPHA: u64 = {
        let alpha = 2 * G::GAMMA2;
        assert!(G::GAMMA2 >= 1, "gamma2 >= 1");
        assert!((Self::Q - 1).is_multiple_of(alpha), "2 gamma2 | q - 1");
        alpha
    };
    /// $m = (q - 1) / \alpha$, the number of high parts.
    const M: u64 = (Self::Q - 1) / Self::ALPHA;
    /// The bits of $q$.
    const B: u32 = Self::Q.bit_width();
    /// $S = B + b$, with the product checked to fit 64 bits.
    const S: u32 = {
        let s = Self::B + Self::ALPHA.bit_width();
        assert!(2 * Self::B < u64::BITS, "n M < 2^(2B + 1) fits 64 bits");
        s
    };
    /// $\lceil 2^S / \alpha \rceil$.
    const MULTIPLIER: u64 = (1u64 << Self::S).div_ceil(Self::ALPHA);
}

/// All ones when `a == b`, else zero, without a branch.
pub(super) fn eq_mask(a: u64, b: u64) -> u64 {
    let x = a ^ b;
    // (x | -x) has its top bit set exactly when x != 0.
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// All ones when `a > b`, else zero, for `a` and `b` below $2^{63}$,
/// without a branch.
pub(super) fn gt_mask(a: u64, b: u64) -> u64 {
    // b - a borrows, setting the top bit, exactly when a > b.
    (b.wrapping_sub(a) >> 63).wrapping_neg()
}

/// $r^+ \bmod^{\pm} 2^D$ as a residue, and $(r^+ - r_0) / 2^D$, of a
/// value below $q$: the remainder in $(-2^{D-1}, 2^{D-1}]$.
fn power2round_value<const D: u32>(r: u64, q: u64) -> (u64, u64) {
    let low = r & ((1 << D) - 1);
    let wraps = gt_mask(low, 1 << (D - 1));
    // r0 = low - 2^D where it wraps: as a residue, q + low - 2^D.
    let r0 = low.wrapping_add(wraps & q.wrapping_sub(1 << D));
    let r1 = (r >> D) + (wraps & 1);
    (r1, r0)
}

/// $\mathrm{Decompose}$ of a value below $q$: $r_1 \in [0, m)$, and $r_0$
/// as a residue.
fn decompose_value<G>(r: u64) -> (u64, u64)
where
    G: Decomposition,
{
    let q = Consts::<G>::Q;
    let alpha = Consts::<G>::ALPHA;
    let mut r1 = (r * Consts::<G>::MULTIPLIER) >> Consts::<G>::S;
    // The remainder, in [0, alpha); above gamma2 it is centred below zero.
    let rem = r - r1 * alpha;
    let wraps = gt_mask(rem, G::GAMMA2);
    r1 += wraps & 1;
    // r0 = rem - alpha where it wraps, as a residue.
    let mut r0 = rem.wrapping_add(wraps & q.wrapping_sub(alpha));
    // r1 = m: r - r0 = q - 1, so r1 = 0 and r0 - 1, which wraps from the
    // residue 0 to q - 1.
    let top = eq_mask(r1, Consts::<G>::M);
    r1 &= !top;
    let zero = eq_mask(r0, 0);
    let less = (zero & (q - 1)) | (!zero & r0.wrapping_sub(1));
    r0 = (top & less) | (!top & r0);
    (r1, r0)
}

impl<M, const N: usize> Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    /// $\mathrm{Power2Round}_D$ coefficient by coefficient ([FIPS 204]
    /// Algorithm 35): the high parts, below $2^{\mathrm{HIGH}}$ (checked at
    /// compile time: $(q - 1) / 2^D < 2^{\mathrm{HIGH}}$), and the low parts
    /// $r_0 \in (-2^{D-1}, 2^{D-1}]$. Constant time.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    #[must_use]
    pub fn power2round<const D: u32, const HIGH: u32>(
        &self,
    ) -> (Compressed<HIGH, N>, Self) {
        let q = Fp::<M, 1>::MODULUS[0];
        let () = const {
            assert!(D >= 1 && D < 32, "1 <= d < 32");
            assert!(HIGH <= u16::BITS, "the high parts fit 16 bits");
            let q = Fp::<M, 1>::MODULUS[0];
            assert!((q - 1) >> D < 1 << HIGH, "(q - 1) / 2^d < 2^HIGH");
        };
        let parts = self
            .coefficients()
            .map(|c| power2round_value::<D>(u64::from(&c), q));
        (
            Compressed(parts.map(|(r1, _)| low_u16(u128::from(r1)))),
            Poly::from(parts.map(|(_, r0)| Fp::<M, 1>::from_u64(r0))),
        )
    }

    /// $\mathrm{Decompose}_{\gamma_2}$ coefficient by coefficient ([FIPS
    /// 204] Algorithm 36): the high parts $r_1 \in [0, m)$, at `HIGH` bits,
    /// the bits of $m - 1$ (checked at compile time), and the low parts.
    /// Constant time.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    #[must_use]
    pub fn decompose<G, const HIGH: u32>(&self) -> (Compressed<HIGH, N>, Self)
    where
        G: Decomposition<Modulus = M>,
    {
        let () = const {
            assert!(HIGH <= u16::BITS, "the high parts fit 16 bits");
            assert!(
                (Consts::<G>::M - 1).bit_width() == HIGH,
                "HIGH is the bits of m - 1"
            );
        };
        let parts = self
            .coefficients()
            .map(|c| decompose_value::<G>(u64::from(&c)));
        (
            Compressed(parts.map(|(r1, _)| low_u16(u128::from(r1)))),
            Poly::from(parts.map(|(_, r0)| Fp::<M, 1>::from_u64(r0))),
        )
    }

    /// $\mathrm{HighBits}$, the high parts of [`Poly::decompose`].
    #[must_use]
    pub fn high_bits<G, const HIGH: u32>(&self) -> Compressed<HIGH, N>
    where
        G: Decomposition<Modulus = M>,
    {
        self.decompose::<G, HIGH>().0
    }

    /// $\mathrm{LowBits}$, the low parts of [`Poly::decompose`].
    #[must_use]
    pub fn low_bits<G, const HIGH: u32>(&self) -> Self
    where
        G: Decomposition<Modulus = M>,
    {
        self.decompose::<G, HIGH>().1
    }

    /// $\mathrm{MakeHint}(z, r)$ coefficient by coefficient ([FIPS 204]
    /// Algorithm 39): 1 where the high part of $r + z$ is not that of $r$.
    /// Constant time.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    #[must_use]
    pub fn make_hint<G, const HIGH: u32>(z: &Self, r: &Self) -> Compressed<1, N>
    where
        G: Decomposition<Modulus = M>,
    {
        let before = r.high_bits::<G, HIGH>();
        let after = (*r + *z).high_bits::<G, HIGH>();
        Compressed(core::array::from_fn(|i| {
            let same = eq_mask(
                u64::from(before.values()[i]),
                u64::from(after.values()[i]),
            );
            low_u16(u128::from(!same & 1))
        }))
    }

    /// $\mathrm{UseHint}(h, r)$ coefficient by coefficient ([FIPS 204]
    /// Algorithm 40): the high part of $r$, moved by one towards the sign of
    /// its low part, modulo $m$, where the hint is 1. Verification's: its
    /// inputs are public, but it does not branch either.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    #[must_use]
    pub fn use_hint<G, const HIGH: u32>(
        h: &Compressed<1, N>,
        r: &Self,
    ) -> Compressed<HIGH, N>
    where
        G: Decomposition<Modulus = M>,
    {
        let m = Consts::<G>::M;
        let q = Consts::<G>::Q;
        let (high, low) = r.decompose::<G, HIGH>();
        Compressed(core::array::from_fn(|i| {
            let r1 = u64::from(high.values()[i]);
            let r0 = u64::from(&low.coefficients()[i]);
            let hint = u64::from(h.values()[i] & 1).wrapping_neg();
            // r0 > 0 as a centred value: 0 < r0 <= (q - 1) / 2.
            let positive = !eq_mask(r0, 0) & !gt_mask(r0, (q - 1) / 2);
            // r1 + 1 and r1 - 1 modulo m, by selection.
            let up = !eq_mask(r1 + 1, m) & (r1 + 1);
            let at_zero = eq_mask(r1, 0);
            let down = (at_zero & (m - 1)) | (!at_zero & r1.wrapping_sub(1));
            let moved = (positive & up) | (!positive & down);
            low_u16(u128::from((hint & moved) | (!hint & r1)))
        }))
    }
}

#[cfg(test)]
mod tests;
