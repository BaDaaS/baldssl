//! The canonical encodings of polynomials as bytes: $N$ integers of $w$
//! bits, each written least significant bit first, the bits packed into
//! bytes least significant bit first, $N w / 8$ bytes ([FIPS 203]
//! Algorithms 5 and 6, $\mathrm{ByteEncode}_d$ and $\mathrm{ByteDecode}_d$,
//! are its instances at $N = 256$).
//!
//! - A [`Compressed`] polynomial encodes at its $D$ bits: every string of
//!   $N D / 8$ bytes decodes, so the encoding is a bijection.
//! - A polynomial of $\mathbb{Z}_q$ encodes at $B$ bits, the bits of $q$,
//!   its coefficients' canonical values. It is canonical: a coefficient of
//!   $q$ or more is refused (ML-KEM's modulus check on an encapsulation key,
//!   [FIPS 203] section 7.2, is this refusal).
//!
//! Both shift and mask, without a branch on the coefficients.
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final

#![allow(
    clippy::indexing_slicing,
    reason = "every index is a value's below N or a byte's below N w / 8, \
              bounded by the loops' own ranges and the checked lengths"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the shifts are by fewer than 64 bits, and the lengths are \
              products of the type's small parameters"
)]

use baldssl_core::{
    encoding::{Decodable, Encodable},
    num::u32_to_usize,
};

use super::{
    ntt::{NttParams, NttPoly},
    poly::Poly,
    rounding::{Compressed, low_u16},
};
use crate::algebra::{
    field::PrimeField,
    fp::{Fp, Modulus},
};

/// The bits of a byte.
const BYTE_BITS: usize = 8;

/// The widest value the packing takes: a value and a partial byte must fit
/// a word.
pub(super) const MAX_PACKED_BITS: u32 = 32;

/// The bytes of $N$ values of `bits` bits, $N \cdot \mathrm{bits} / 8$,
/// checked to be whole.
pub(super) const fn encoded_len(n: usize, bits: u32) -> usize {
    let total = n * u32_to_usize(bits);
    assert!(
        total.is_multiple_of(BYTE_BITS),
        "N w must be a multiple of 8"
    );
    total / BYTE_BITS
}

/// The values, each below $2^{\mathrm{bits}}$ and `bits` at most 32, least
/// significant bit first, packed into bytes least significant bit first.
pub(super) fn pack(
    values: impl Iterator<Item = u64>,
    bits: u32,
    len: usize,
) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut acc: u64 = 0;
    let mut held: u32 = 0;
    let mut at = 0;
    for v in values {
        acc |= v << held;
        held += bits;
        while held >= 8 {
            out[at] = acc.to_le_bytes()[0];
            at += 1;
            acc >>= 8;
            held -= 8;
        }
    }
    out
}

/// The $N$ values of `bits` bits of `bytes`, which holds exactly
/// $N \cdot \mathrm{bits} / 8$.
pub(super) fn unpack<const N: usize>(bytes: &[u8], bits: u32) -> [u64; N] {
    let mask = (1u64 << bits) - 1;
    let mut out = [0u64; N];
    let mut acc: u64 = 0;
    let mut held: u32 = 0;
    let mut bytes = bytes.iter();
    for value in &mut out {
        while held < bits {
            // The callers pass exactly N bits / 8 bytes, which hold the N
            // values: the iterator never runs out, and the 0 is never read.
            let byte = bytes.next().copied().unwrap_or(0);
            acc |= u64::from(byte) << held;
            held += 8;
        }
        *value = acc & mask;
        acc >>= bits;
        held -= bits;
    }
    out
}

/// Why bytes are not the encoding of a polynomial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingError {
    /// The bytes are not $N w / 8$ long.
    Length {
        /// The bytes the encoding takes.
        expected: usize,
        /// The bytes given.
        actual: usize,
    },
    /// A value is outside its range ($q$ or more for a coefficient, above
    /// $a + b$ for a signed range): its encoding is not canonical.
    OutOfRange,
    /// The structure of the encoding is not one its encoder writes: hints
    /// out of order, a count above its bound, or padding that is not zero.
    Malformed,
}

impl core::fmt::Display for EncodingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EncodingError::Length { expected, actual } => {
                write!(f, "{actual} bytes where {expected} are expected")
            }
            EncodingError::OutOfRange => f.write_str("value out of range"),
            EncodingError::Malformed => f.write_str("malformed encoding"),
        }
    }
}

impl core::error::Error for EncodingError {}

impl<const D: u32, const N: usize> Compressed<D, N> {
    /// The bytes of its encoding, $N D / 8$.
    pub const BYTES: usize = encoded_len(N, D);
}

/// The compressed values at $D$ bits each, $N D / 8$ bytes.
impl<const D: u32, const N: usize> Encodable for Compressed<D, N> {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        pack(self.0.iter().map(|&v| u64::from(v)), D, Self::BYTES)
    }
}

/// Every string of $N D / 8$ bytes is the encoding of one compressed
/// polynomial: the inverse of the encoder on all of its codomain.
impl<const D: u32, const N: usize> Decodable for Compressed<D, N> {
    type Error = EncodingError;

    fn decode(bytes: &[u8]) -> Result<Self, EncodingError> {
        if bytes.len() != Self::BYTES {
            return Err(EncodingError::Length {
                expected: Self::BYTES,
                actual: bytes.len(),
            });
        }
        let values = unpack::<N>(bytes, D);
        Ok(Compressed(values.map(|v| low_u16(u128::from(v)))))
    }
}

impl<M, const N: usize> Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    /// $B$, the bits of $q$: the width of the canonical encoding, checked
    /// to be at most 32 (the packing holds a value and a byte in a word, and
    /// the decoder's range check reads the borrow of a word).
    const COEFFICIENT_BITS: u32 = {
        let bits = Fp::<M, 1>::MODULUS[0].bit_width();
        assert!(bits <= MAX_PACKED_BITS, "q must fit 32 bits");
        bits
    };

    /// The bytes of the canonical encoding, $N B / 8$.
    pub const BYTES: usize = encoded_len(N, Self::COEFFICIENT_BITS);
}

/// The coefficients' canonical values at $B$ bits each, the bits of $q$,
/// $N B / 8$ bytes.
impl<M, const N: usize> Encodable for Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        pack(
            self.coefficients().iter().map(u64::from),
            Self::COEFFICIENT_BITS,
            Self::BYTES,
        )
    }
}

/// Canonical: a coefficient of $q$ or more is refused. The inverse of the
/// encoder on its image. The range check takes the same time whatever the
/// coefficients: only whether all are in range decides the result.
impl<M, const N: usize> Decodable for Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    type Error = EncodingError;

    fn decode(bytes: &[u8]) -> Result<Self, EncodingError> {
        if bytes.len() != Self::BYTES {
            return Err(EncodingError::Length {
                expected: Self::BYTES,
                actual: bytes.len(),
            });
        }
        let q = Fp::<M, 1>::MODULUS[0];
        let values = unpack::<N>(bytes, Self::COEFFICIENT_BITS);
        // The borrow of v - q, bit 63 of the difference as v and q are below
        // 2^32 (COEFFICIENT_BITS), is 1 exactly when v < q.
        let below = values
            .iter()
            .fold(1u64, |all, &v| all & (v.wrapping_sub(q) >> 63));
        if below == 0 {
            return Err(EncodingError::OutOfRange);
        }
        Ok(Poly::from(values.map(Fp::<M, 1>::from_u64)))
    }
}

impl<M, const N: usize> Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    /// The lenient reader of the encoding: each $B$-bit value taken modulo
    /// $q$, where [`Decodable::decode`] refuses a value of $q$ or more. Only
    /// the length is checked. It is $\mathrm{ByteDecode}_{12}$ of [FIPS 203]
    /// (Algorithm 6, which reduces modulo $q$), which ML-KEM applies to the
    /// secret part of a decapsulation key: section 7.3 checks that key's
    /// hash and length, not its coefficients. On the canonical encodings the
    /// two readers agree.
    ///
    /// # Errors
    ///
    /// [`EncodingError::Length`] when `bytes` is not [`Poly::BYTES`] long.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    pub fn decode_reduced(bytes: &[u8]) -> Result<Self, EncodingError> {
        if bytes.len() != Self::BYTES {
            return Err(EncodingError::Length {
                expected: Self::BYTES,
                actual: bytes.len(),
            });
        }
        let values = unpack::<N>(bytes, Self::COEFFICIENT_BITS);
        Ok(Poly::from(values.map(Fp::<M, 1>::from_u64)))
    }
}

impl<P, const N: usize> NttPoly<P, N>
where
    P: NttParams<N>,
{
    /// The lenient reader of the encoding, as [`Poly::decode_reduced`]: each
    /// value modulo $q$, only the length checked.
    ///
    /// # Errors
    ///
    /// [`EncodingError::Length`] when `bytes` has the wrong length.
    pub fn decode_reduced(bytes: &[u8]) -> Result<Self, EncodingError> {
        let poly = Poly::<Fp<P::Modulus, 1>, N>::decode_reduced(bytes)?;
        Ok(NttPoly::from(*poly.coefficients()))
    }
}

/// The residues' canonical values at $B$ bits each, as a polynomial's
/// coefficients are encoded: ML-KEM's keys encode $\hat{\mathbf{t}}$ and
/// $\hat{\mathbf{s}}$ in the transform's image ([FIPS 203] Algorithms 13
/// and 16).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
impl<P, const N: usize> Encodable for NttPoly<P, N>
where
    P: NttParams<N>,
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        Poly::from(*self.coefficients()).encode()
    }
}

/// Canonical, as for a polynomial: a residue of $q$ or more is refused.
impl<P, const N: usize> Decodable for NttPoly<P, N>
where
    P: NttParams<N>,
{
    type Error = EncodingError;

    fn decode(bytes: &[u8]) -> Result<Self, EncodingError> {
        let poly = Poly::<Fp<P::Modulus, 1>, N>::decode(bytes)?;
        Ok(NttPoly::from(*poly.coefficients()))
    }
}

#[cfg(test)]
mod tests;
