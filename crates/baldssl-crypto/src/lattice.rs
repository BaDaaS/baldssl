//! The lattices of the module-lattice schemes, as instances of
//! `baldssl-math`'s generic rings: ML-KEM's ([FIPS 203]) and ML-DSA's
//! ([FIPS 204]) moduli, their number-theoretic transforms on
//! $\mathbb{Z}_q\[X\]/(X^{256} + 1)$, and the widths their samplers read.
//! The mathematics (the rings, the transform, the modules, rounding,
//! encodings and samplers) is generic and lives in
//! [`baldssl_math::lattice`]; this module chooses the standards'
//! parameters, and its tests check them against the standards.
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

pub mod mldsa;
pub mod mlkem;

use core::marker::PhantomData;

use crate::hash::Xof;

/// The degree of the rings of ML-KEM and ML-DSA, $N = 256$ ([FIPS 203]
/// section 2.4.4, [FIPS 204] section 2.4).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub const DEGREE: usize = 256;

/// The stream of an extendable-output function on an input, read a byte at
/// a time, as the samplers of the lattice schemes read their XOF. An output
/// is a prefix of every longer output on the same input ([FIPS 202]
/// section 6.2), so when the bytes squeezed run out the stream squeezes
/// twice as many from the start and reads on; the first squeeze is three
/// blocks of the rate, which almost always suffice for a polynomial.
///
/// [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
pub(crate) struct XofStream<X> {
    /// The input.
    input: Vec<u8>,
    /// The bytes squeezed.
    squeezed: Vec<u8>,
    /// The next byte to read.
    at: usize,
    /// The function.
    xof: PhantomData<X>,
}

impl<X> XofStream<X>
where
    X: Xof,
{
    /// The stream of `X` on `input`.
    pub(crate) fn new(input: Vec<u8>) -> Self {
        XofStream {
            input,
            squeezed: Vec::new(),
            at: 0,
            xof: PhantomData,
        }
    }

    /// The next byte of the stream.
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "at < squeezed.len() after the squeeze, and the lengths \
                  double from three blocks, far below usize::MAX"
    )]
    pub(crate) fn next_byte(&mut self) -> u8 {
        if self.at == self.squeezed.len() {
            let len = (2 * self.squeezed.len()).max(3 * X::RATE);
            self.squeezed = X::digest_xof(&self.input, len);
        }
        let b = self.squeezed[self.at];
        self.at += 1;
        b
    }
}
