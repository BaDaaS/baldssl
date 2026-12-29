//! Parameter sets for the tests of the generic lattice code: toy rings
//! small enough to check by hand, at every depth of the transform, and the
//! ring of FN-DSA, whose degree differs from ML-KEM's and ML-DSA's. The
//! standards' own instances are tested in `baldssl-crypto`.

use super::ntt::NttParams;
use crate::algebra::fp::{Modulus, kernel::Portable};

/// $q = 17$: $q - 1 = 2^4$, so $\mathbb{Z}_{17}$ has roots of unity of
/// order 16.
pub(crate) enum Q17 {}
impl crate::sealed::Sealed for Q17 {}
impl Modulus<1> for Q17 {
    const HEX: &'static str = "11";
    const NAME: &'static str = "17";
    type Kernel = Portable;
}

/// $q = 12289 = 3 \cdot 2^{12} + 1$, FN-DSA's modulus.
pub(crate) enum Q12289 {}
impl crate::sealed::Sealed for Q12289 {}
impl Modulus<1> for Q12289 {
    const HEX: &'static str = "3001";
    const NAME: &'static str = "12289";
    type Kernel = Portable;
}

/// $\mathbb{Z}_{17}\[X\]/(X^8 + 1)$ split into 8 linear factors: $\zeta = 3$,
/// of order 16, and 3 layers.
pub(crate) enum Linear17 {}
impl crate::sealed::Sealed for Linear17 {}
impl NttParams<8> for Linear17 {
    type Modulus = Q17;
    const ZETA: u64 = 3;
    const LAYERS: u32 = 3;
}

/// $\mathbb{Z}_{17}\[X\]/(X^8 + 1)$ split into 4 quadratic factors, as
/// ML-KEM's: $\zeta = 9$, of order 8, and 2 layers.
pub(crate) enum Quadratic17 {}
impl crate::sealed::Sealed for Quadratic17 {}
impl NttParams<8> for Quadratic17 {
    type Modulus = Q17;
    const ZETA: u64 = 9;
    const LAYERS: u32 = 2;
}

/// $\mathbb{Z}_{17}\[X\]/(X^8 + 1)$ split into 2 quartic factors:
/// $\zeta = 13$, of order 4, and 1 layer.
pub(crate) enum Quartic17 {}
impl crate::sealed::Sealed for Quartic17 {}
impl NttParams<8> for Quartic17 {
    type Modulus = Q17;
    const ZETA: u64 = 13;
    const LAYERS: u32 = 1;
}

/// FN-DSA's ring for $N = 512$, split into linear factors: $\zeta = 10302$,
/// of order 1024, and 9 layers.
pub(crate) enum FnDsa512 {}
impl crate::sealed::Sealed for FnDsa512 {}
impl NttParams<512> for FnDsa512 {
    type Modulus = Q12289;
    const ZETA: u64 = 10302;
    const LAYERS: u32 = 9;
}

/// FN-DSA's ring for $N = 1024$, split into linear factors: $\zeta = 1945$,
/// of order 2048, and 10 layers.
pub(crate) enum FnDsa1024 {}
impl crate::sealed::Sealed for FnDsa1024 {}
impl NttParams<1024> for FnDsa1024 {
    type Modulus = Q12289;
    const ZETA: u64 = 1945;
    const LAYERS: u32 = 10;
}
