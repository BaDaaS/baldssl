//! ML-KEM's ring ([FIPS 203]): $\mathbb{Z}_q\[X\]/(X^{256} + 1)$ with
//! $q = 3329 = 13 \cdot 2^8 + 1$ (section 2.4.4), whose transform uses
//! $\zeta = 17$, a primitive 256th root of unity, in 7 layers down to
//! quadratic factors (section 4.3): $q$ has order 2 modulo 512, so
//! $X^{256} + 1$ splits no further over $\mathbb{Z}_q$.
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final

use baldssl_math::{
    algebra::fp::{Fp, Modulus, kernel::Portable},
    lattice::{
        ntt::{NttParams, NttPoly},
        poly::Poly,
    },
};

use super::DEGREE;

/// ML-KEM's modulus, $q = 3329$.
#[derive(Debug, Clone, Copy)]
pub enum MlKemModulus {}
impl baldssl_math::sealed::Sealed for MlKemModulus {}
impl Modulus<1> for MlKemModulus {
    const HEX: &'static str = "d01";
    const NAME: &'static str = "ML-KEM q";
    type Kernel = Portable;
}

/// An element of $\mathbb{Z}_q$, $q = 3329$.
pub type FieldMlKem = Fp<MlKemModulus, 1>;

/// ML-KEM's transform: $\zeta = 17$, 7 layers, quadratic factors ([FIPS
/// 203] section 4.3, Algorithms 9 to 12).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
#[derive(Debug, Clone, Copy)]
pub enum MlKem {}
impl baldssl_math::sealed::Sealed for MlKem {}
impl NttParams<DEGREE> for MlKem {
    type Modulus = MlKemModulus;
    const ZETA: u64 = 17;
    const LAYERS: u32 = 7;
}

/// A polynomial of ML-KEM's ring, as coefficients.
pub type PolyMlKem = Poly<FieldMlKem, DEGREE>;

/// A polynomial of ML-KEM's ring, in the transform's image.
pub type NttMlKem = NttPoly<MlKem, DEGREE>;

/// The bits of a candidate of $\mathrm{SampleNTT}$ ([FIPS 203] Algorithm 7):
/// two candidates of 12 bits from every three bytes.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
pub const SAMPLE_NTT_BITS: u32 = 12;

/// The bits $\mathrm{SampleNTT}$ reads for each candidate: 12, with no gap.
pub const SAMPLE_NTT_STRIDE: u32 = 12;

#[cfg(test)]
mod tests;
