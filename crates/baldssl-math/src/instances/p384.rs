//! NIST P-384 (`secp384r1`): its base field, its scalar field (the group
//! order $n$), and its parameters, as a [`ShortWeierstrass`] curve.
//!
//! The values are those of `openssl ecparam -name secp384r1 -param_enc explicit
//! -noout -text` (OpenSSL 3.5.9), the source the output of baldssl is compared
//! against; they are those of [NIST SP 800-186] (Recommendations for Discrete
//! Logarithm-based Cryptography: Elliptic Curve Domain Parameters), section
//! 3.2.1.4, and of [SEC 2] (Standards for Efficient Cryptography 2, Recommended
//! Elliptic Curve Domain Parameters), section 2.5.1, `secp384r1`. The tests
//! recompute each modulus from its defining formula, and check that the
//! generator is on the curve and has order $n$.
//!
//! [NIST SP 800-186]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf
//! [SEC 2]: https://www.secg.org/sec2-v2.pdf

use crate::{
    algebra::{
        curve::{Curve, ShortWeierstrass},
        field::Sqrt,
        fp::{Fp, Modulus, kernel::Portable},
        model::ProjectiveModel,
    },
    ct::{Choice, CtOption},
    models::weierstrass::coefficient::AMinus3,
};

/// The base field of P-384, $p = 2^{384} - 2^{128} - 2^{96} + 2^{32} - 1$.
pub enum P384Base {}
impl crate::sealed::Sealed for P384Base {}
impl Modulus<6> for P384Base {
    const HEX: &'static str = "fffffffffffffffffffffffffffffffffffffffffffff\
        ffffffffffffffffffeffffffff0000000000000000ffffffff";
    const NAME: &'static str = "P-384 base";
    type Kernel = Portable;
}
/// An element of the P-384 base field.
pub type FieldP384 = Fp<P384Base, 6>;

/// The scalar field of P-384.
pub enum P384Scalar {}
impl crate::sealed::Sealed for P384Scalar {}
impl Modulus<6> for P384Scalar {
    const HEX: &'static str = "fffffffffffffffffffffffffffffffffffffffffffff\
        fffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    const NAME: &'static str = "P-384 scalar";
    type Kernel = Portable;
}
/// A P-384 scalar.
pub type ScalarP384 = Fp<P384Scalar, 6>;

/// NIST P-384 (`secp384r1`).
pub enum P384 {}
impl crate::sealed::Sealed for P384 {}

/// Its group of points has prime order: the cofactor is 1 ([SEC 2],
/// section 2.5.1).
///
/// [SEC 2]: https://www.secg.org/sec2-v2.pdf
impl Curve for P384 {
    type Base = FieldP384;
    type Scalar = ScalarP384;
    const NAME: &'static str = "secp384r1";
    const COFACTOR: u64 = 1;
    const GX: &'static str = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98\
        59f741e082542a385502f25dbf55296c3a545e3872760ab7";
    const GY: &'static str = "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c\
        e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";

    /// The cofactor is 1: by Lagrange every point on the curve has an order
    /// dividing the prime $n$, so being on the curve is being in $G$.
    fn is_in_prime_subgroup<P>(point: &P) -> Choice
    where
        P: ProjectiveModel<Curve = Self>,
    {
        point.is_on_curve()
    }
}

impl ShortWeierstrass for P384 {
    type A = AMinus3;
    const B: &'static str = "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112\
        0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef";
}

/// $p \equiv 3 \pmod 4$: the root is $a^{(p + 1)/4}$.
impl Sqrt for FieldP384 {
    fn sqrt(&self) -> CtOption<Self> {
        self.sqrt_3_mod_4()
    }
}
