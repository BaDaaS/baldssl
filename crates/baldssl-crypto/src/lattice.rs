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

/// The degree of the rings of ML-KEM and ML-DSA, $N = 256$ ([FIPS 203]
/// section 2.4.4, [FIPS 204] section 2.4).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
pub const DEGREE: usize = 256;
