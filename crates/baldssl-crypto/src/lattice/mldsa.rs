//! ML-DSA's ring ([FIPS 204]): $\mathbb{Z}_q\[X\]/(X^{256} + 1)$ with
//! $q = 8380417 = 2^{23} - 2^{13} + 1$ (section 2.4), whose transform uses
//! $\zeta = 1753$, a primitive 512th root of unity, in 8 layers down to
//! linear factors (section 7.5): $q \equiv 1 \bmod 512$.
//!
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

use baldssl_math::{
    algebra::fp::{Fp, Modulus, kernel::Portable},
    lattice::{
        decompose::Decomposition,
        ntt::{NttParams, NttPoly},
        poly::Poly,
    },
};

use super::DEGREE;

/// ML-DSA's modulus, $q = 8380417$.
#[derive(Debug, Clone, Copy)]
pub enum MlDsaModulus {}
impl baldssl_math::sealed::Sealed for MlDsaModulus {}
impl Modulus<1> for MlDsaModulus {
    const HEX: &'static str = "7fe001";
    const NAME: &'static str = "ML-DSA q";
    type Kernel = Portable;
}

/// An element of $\mathbb{Z}_q$, $q = 8380417$.
pub type FieldMlDsa = Fp<MlDsaModulus, 1>;

/// ML-DSA's transform: $\zeta = 1753$, 8 layers, linear factors ([FIPS 204]
/// section 7.5, Algorithms 41, 42 and 45).
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
#[derive(Debug, Clone, Copy)]
pub enum MlDsa {}
impl baldssl_math::sealed::Sealed for MlDsa {}
impl NttParams<DEGREE> for MlDsa {
    type Modulus = MlDsaModulus;
    const ZETA: u64 = 1753;
    const LAYERS: u32 = 8;
}

/// A polynomial of ML-DSA's ring, as coefficients.
pub type PolyMlDsa = Poly<FieldMlDsa, DEGREE>;

/// A polynomial of ML-DSA's ring, in the transform's image.
pub type NttMlDsa = NttPoly<MlDsa, DEGREE>;

/// The bits of a candidate of $\mathrm{RejNTTPoly}$ ([FIPS 204] Algorithm
/// 30, with $\mathrm{CoeffFromThreeBytes}$, Algorithm 14): the 23 low bits
/// of three bytes, the top bit of the third cleared.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub const REJ_NTT_BITS: u32 = 23;

/// The bits $\mathrm{RejNTTPoly}$ reads for each candidate: three bytes.
pub const REJ_NTT_STRIDE: u32 = 24;

/// $\gamma_2 = (q - 1) / 88 = 95232$, ML-DSA-44's ([FIPS 204] Table 1):
/// $2 \gamma_2$ divides $q - 1$ into 44 high parts.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
#[derive(Debug, Clone, Copy)]
pub enum Gamma2Over88 {}
impl baldssl_math::sealed::Sealed for Gamma2Over88 {}
impl Decomposition for Gamma2Over88 {
    type Modulus = MlDsaModulus;
    const GAMMA2: u64 = 95_232;
}

/// $\gamma_2 = (q - 1) / 32 = 261888$, ML-DSA-65's and ML-DSA-87's ([FIPS
/// 204] Table 1): 16 high parts.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
#[derive(Debug, Clone, Copy)]
pub enum Gamma2Over32 {}
impl baldssl_math::sealed::Sealed for Gamma2Over32 {}
impl Decomposition for Gamma2Over32 {
    type Modulus = MlDsaModulus;
    const GAMMA2: u64 = 261_888;
}

#[cfg(test)]
mod tests;
