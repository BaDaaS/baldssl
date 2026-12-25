//! The encoding of a vector of hints, $K$ polynomials of one bit per
//! coefficient with at most $\omega$ ones in all: $\omega + K$ bytes, the
//! positions of the ones in order, polynomial after polynomial, padded with
//! zeros to $\omega$ bytes, then for each polynomial the running count of
//! ones up to its end ([FIPS 204] Algorithms 20 and 21,
//! $\mathrm{HintBitPack}$ and $\mathrm{HintBitUnpack}$, are its instance at
//! $N = 256$).
//!
//! The decoder is canonical, the inverse of the encoder on its image: it
//! refuses a count that decreases or exceeds $\omega$, positions that do not
//! strictly increase within a polynomial, and padding that is not zero, as
//! FIPS 204 requires, so that a signature has one encoding (strong
//! unforgeability rests on it).
//!
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

#![allow(
    clippy::indexing_slicing,
    reason = "every index is a position below N, a hint's below omega, or \
              omega plus a polynomial's below K, within the checked length"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the counts are at most omega and the indices at most \
              omega + K"
)]

use super::{encoding::EncodingError, module::Vector, rounding::Compressed};

impl<const N: usize, const K: usize> Vector<Compressed<1, N>, K> {
    /// The number of ones, in all polynomials.
    #[must_use]
    pub fn hint_count(&self) -> usize {
        self.entries()
            .iter()
            .map(|h| h.values().iter().filter(|&&v| v != 0).count())
            .sum()
    }

    /// The encoding of the hints in $\omega + K$ bytes ([FIPS 204]
    /// Algorithm 20). Variable time: the hints are part of a signature.
    ///
    /// # Errors
    ///
    /// [`EncodingError::Malformed`] when there are more than `omega` ones.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    pub fn pack_hints(&self, omega: usize) -> Result<Vec<u8>, EncodingError> {
        let () = const { assert!(N <= 256, "positions are bytes") };
        if self.hint_count() > omega {
            return Err(EncodingError::Malformed);
        }
        let mut out = vec![0u8; omega + K];
        let mut index = 0;
        for (i, h) in self.entries().iter().enumerate() {
            for (j, &v) in h.values().iter().enumerate() {
                if v != 0 {
                    // j < N <= 256: the conversion never fails.
                    out[index] = u8::try_from(j).unwrap_or(0);
                    index += 1;
                }
            }
            // index <= omega, which the caller's bytes hold as a count: an
            // omega above 255 is not a hint encoding, and the 0 is never
            // written for the parameter sets that use this.
            out[omega + i] = u8::try_from(index).unwrap_or(0);
        }
        Ok(out)
    }

    /// The hints of an encoding of $\omega + K$ bytes ([FIPS 204]
    /// Algorithm 21), canonically.
    ///
    /// # Errors
    ///
    /// [`EncodingError::Length`] when `bytes` is not $\omega + K$ long;
    /// [`EncodingError::Malformed`] when a count decreases or exceeds
    /// `omega`, positions do not strictly increase within a polynomial, or
    /// the padding is not zero.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    pub fn unpack_hints(
        bytes: &[u8],
        omega: usize,
    ) -> Result<Self, EncodingError> {
        let () = const { assert!(N <= 256, "positions are bytes") };
        if bytes.len() != omega + K {
            return Err(EncodingError::Length {
                expected: omega + K,
                actual: bytes.len(),
            });
        }
        let mut hints = [Compressed::<1, N>([0; N]); K];
        let mut index = 0;
        for (i, h) in hints.iter_mut().enumerate() {
            let end = usize::from(bytes[omega + i]);
            if end < index || end > omega {
                return Err(EncodingError::Malformed);
            }
            let first = index;
            while index < end {
                let position = usize::from(bytes[index]);
                if (index > first && bytes[index - 1] >= bytes[index])
                    || position >= N
                {
                    return Err(EncodingError::Malformed);
                }
                h.0[position] = 1;
                index += 1;
            }
        }
        if bytes[index..omega].iter().any(|&b| b != 0) {
            return Err(EncodingError::Malformed);
        }
        Ok(Vector::from(hints))
    }
}

#[cfg(test)]
mod tests;
