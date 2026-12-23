//! Polynomials whose coefficients lie in a signed range $[-a, b]$ of
//! $\mathbb{Z}_q$, read as centred integers: their infinity norm, their
//! packing, and the rejection sampler of the small secrets.
//!
//! - $\lVert f \rVert_\infty$ is the largest $\lvert f_i \rvert$, each
//!   coefficient taken in $(-q/2, q/2]$ ([FIPS 204] section 2.3).
//! - The packing of a range $[-a, b]$ writes $b - f_i$, which lies in $[0,
//!   a + b]$, at the bits of $a + b$, least significant bit first ([FIPS
//!   204] Algorithms 17 and 19, $\mathrm{BitPack}$ and $\mathrm{BitUnpack}$,
//!   are its instance at $N = 256$). Its decoder is canonical: a value above
//!   $a + b$ is refused, so that it is the inverse of the encoder on its
//!   image. Where $a + b + 1$ is a power of two every string decodes.
//! - The bounded sampler reads half-bytes $z$, with $m = 2 \eta + 1$, and
//!   keeps those below $m \lfloor 16 / m \rfloor$, each the coefficient
//!   $\eta - (z \bmod m)$, until there are $N$ ([FIPS 204] Algorithm 31,
//!   $\mathrm{RejBoundedPoly}$, with its $\mathrm{CoeffFromHalfByte}$,
//!   Algorithm 15, is its instance for $\eta \in \{2, 4\}$).
//!
//! A range is a type, [`SignedRange`], so that a scheme names its ranges
//! as associated types; [`Interval`] is the range of two constants.
//!
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

#![allow(
    clippy::indexing_slicing,
    reason = "every index is a coefficient's below N, bounded by the loops' \
              own ranges"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the values are below q < 2^32 or below 16, their products \
              below 2^64, and the lengths products of small parameters"
)]

use super::{
    decompose::gt_mask,
    encoding::{EncodingError, MAX_PACKED_BITS, encoded_len, pack, unpack},
    poly::Poly,
};
use crate::{
    algebra::{
        field::PrimeField,
        fp::{Fp, Modulus},
    },
    ct::Vartime,
};

/// A signed range $[-a, b]$ of centred integers, $a$ = [`SignedRange::LOW`]
/// and $b$ = [`SignedRange::HIGH`].
pub trait SignedRange: crate::sealed::Sealed + 'static {
    /// $a$: the range starts at $-a$.
    const LOW: u64;
    /// $b$: the range ends at $b$.
    const HIGH: u64;
}

/// The range $[-\mathrm{LOW}, \mathrm{HIGH}]$.
#[derive(Debug, Clone, Copy)]
pub enum Interval<const LOW: u64, const HIGH: u64> {}

impl<const LOW: u64, const HIGH: u64> crate::sealed::Sealed
    for Interval<LOW, HIGH>
{
}

impl<const LOW: u64, const HIGH: u64> SignedRange for Interval<LOW, HIGH> {
    const LOW: u64 = LOW;
    const HIGH: u64 = HIGH;
}

/// The bits of a range's packing, those of $a + b$, checked to fit the
/// packing and to stay below $q$.
const fn range_bits<R, M>() -> u32
where
    R: SignedRange,
    M: Modulus<1>,
{
    let span = R::LOW + R::HIGH;
    assert!(span >= 1, "a + b >= 1");
    assert!(span < Fp::<M, 1>::MODULUS[0], "a + b < q");
    let bits = span.bit_width();
    assert!(bits <= MAX_PACKED_BITS, "a + b fits the packing");
    bits
}

impl<M, const N: usize> Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    /// $\lVert f \rVert_\infty$, the largest absolute value of a
    /// coefficient taken in $(-q/2, q/2]$. Constant time: the signing loop
    /// compares it with its bounds, and only the comparison's result may
    /// be seen.
    #[must_use]
    pub fn infinity_norm(&self) -> u64 {
        let q = Fp::<M, 1>::MODULUS[0];
        self.coefficients().iter().fold(0, |max, c| {
            let x = u64::from(c);
            let negative = gt_mask(x, (q - 1) / 2);
            let abs = (negative & (q - x)) | (!negative & x);
            let larger = gt_mask(abs, max);
            (larger & abs) | (!larger & max)
        })
    }

    /// The bytes of the packing of the range `R`: $N$ times the bits of
    /// $a + b$, over 8.
    #[must_use]
    pub const fn packed_len<R>() -> usize
    where
        R: SignedRange,
    {
        encoded_len(N, range_bits::<R, M>())
    }

    /// The packing of the coefficients as values of the range `R` ([FIPS
    /// 204] Algorithm 17): $b - f_i$ at the bits of $a + b$. The caller's
    /// coefficients lie in the range; one outside it packs to another
    /// value's bits. Constant time.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    #[must_use]
    pub fn pack_signed<R>(&self) -> Vec<u8>
    where
        R: SignedRange,
    {
        let high = Fp::<M, 1>::from_u64(R::HIGH);
        pack(
            self.coefficients().iter().map(|&c| u64::from(&(high - c))),
            range_bits::<R, M>(),
            Self::packed_len::<R>(),
        )
    }

    /// The coefficients of a packing of the range `R` ([FIPS 204]
    /// Algorithm 19), canonically: the inverse of
    /// [`Poly::pack_signed`] on its image.
    ///
    /// # Errors
    ///
    /// [`EncodingError::Length`] when `bytes` is not
    /// [`Poly::packed_len`] long, [`EncodingError::OutOfRange`] when a
    /// value is above $a + b$. The check takes the same time whatever the
    /// values.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    pub fn unpack_signed<R>(bytes: &[u8]) -> Result<Self, EncodingError>
    where
        R: SignedRange,
    {
        let expected = Self::packed_len::<R>();
        if bytes.len() != expected {
            return Err(EncodingError::Length {
                expected,
                actual: bytes.len(),
            });
        }
        let span = R::LOW + R::HIGH;
        let values = unpack::<N>(bytes, range_bits::<R, M>());
        let above = values.iter().fold(0, |any, &v| any | gt_mask(v, span));
        if above != 0 {
            return Err(EncodingError::OutOfRange);
        }
        let high = Fp::<M, 1>::from_u64(R::HIGH);
        Ok(Poly::from(values.map(|v| high - Fp::<M, 1>::from_u64(v))))
    }
}

/// The bounded sampler of a symmetric range, by rejection; its running time
/// depends on how many half-bytes it rejects, which FIPS 204 lets be seen.
pub trait SampleBoundedVartime: Vartime + Sized {
    /// The bounded sampler of the range $[-\eta, \eta]$, `R` with $a = b
    /// = \eta$ and $2 \eta + 1 \le 16$ (checked at compile time): $N$
    /// half-bytes of `next_byte`'s stream, low half first, kept when below
    /// $(2 \eta + 1) \lfloor 16 / (2 \eta + 1) \rfloor$, each the
    /// coefficient $\eta - (z \bmod (2 \eta + 1))$.
    fn sample_bounded_vartime<R, S>(next_byte: S) -> Self
    where
        R: SignedRange,
        S: FnMut() -> u8;
}

impl<M, const N: usize> SampleBoundedVartime for Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    fn sample_bounded_vartime<R, S>(mut next_byte: S) -> Self
    where
        R: SignedRange,
        S: FnMut() -> u8,
    {
        let () = const {
            assert!(R::LOW == R::HIGH, "a symmetric range");
            assert!(R::HIGH >= 1 && 2 * R::HIGH < 16, "1 <= 2 eta + 1 <= 15");
        };
        let modulus = 2 * R::HIGH + 1;
        let limit = modulus * (16 / modulus);
        // z mod m for z < 16 as z - m floor(z K / 2^8), K = ceil(2^8 / m):
        // exact, as z (K m - 2^8) < 16 m <= 2^8.
        let k = 256u64.div_ceil(modulus);
        let eta = Fp::<M, 1>::from_u64(R::HIGH);
        let mut out = [eta; N];
        let mut j = 0;
        while j < N {
            let byte = u64::from(next_byte());
            for z in [byte & 0x0f, byte >> 4] {
                if z < limit && j < N {
                    let r = z - modulus * ((z * k) >> 8);
                    out[j] = eta - Fp::<M, 1>::from_u64(r);
                    j += 1;
                }
            }
        }
        Poly::from(out)
    }
}

#[cfg(test)]
mod tests;
