//! secp256k1, the Koblitz curve of [SEC 2] (Standards for Efficient
//! Cryptography 2, Recommended Elliptic Curve Domain Parameters), section
//! 2.4.1: its base field, its scalar field (the group order $n$), and its
//! parameters, as a [`ShortWeierstrass`] curve with $a = 0$, the curve
//! $y^2 = x^3 + 7$.
//!
//! The values are those of `openssl ecparam -name secp256k1 -param_enc
//! explicit -noout -text` (OpenSSL 3.5.9), the source the output of baldssl is
//! compared against, and SEC 2's. The tests recompute the field modulus from
//! its defining formula, and check that the generator is on the curve and has
//! order $n$.
//!
//! [SEC 2]: https://www.secg.org/sec2-v2.pdf

use crate::{
    algebra::{
        curve::{Curve, ShortWeierstrass},
        field::Sqrt,
        fp::{Fp, Modulus, kernel::Portable},
        model::ProjectiveModel,
    },
    ct::{Choice, CtOption},
    models::weierstrass::coefficient::AZero,
};

/// The base field of secp256k1, $p = 2^{256} - 2^{32} - 977$.
pub enum Secp256k1Base {}
impl crate::sealed::Sealed for Secp256k1Base {}
impl Modulus<4> for Secp256k1Base {
    const HEX: &'static str =
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
    const NAME: &'static str = "secp256k1 base";
    type Kernel = Portable;
}
/// An element of the secp256k1 base field.
pub type FieldSecp256k1 = Fp<Secp256k1Base, 4>;

/// The scalar field of secp256k1, its group order $n$.
pub enum Secp256k1Scalar {}
impl crate::sealed::Sealed for Secp256k1Scalar {}
impl Modulus<4> for Secp256k1Scalar {
    const HEX: &'static str =
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    const NAME: &'static str = "secp256k1 scalar";
    type Kernel = Portable;
}
/// A secp256k1 scalar.
pub type ScalarSecp256k1 = Fp<Secp256k1Scalar, 4>;

/// secp256k1.
pub enum Secp256k1 {}
impl crate::sealed::Sealed for Secp256k1 {}

/// Its group of points has prime order: the cofactor is 1 ([SEC 2],
/// section 2.4.1).
///
/// [SEC 2]: https://www.secg.org/sec2-v2.pdf
impl Curve for Secp256k1 {
    type Base = FieldSecp256k1;
    type Scalar = ScalarSecp256k1;
    const NAME: &'static str = "secp256k1";
    const COFACTOR: u64 = 1;
    const GX: &'static str =
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const GY: &'static str =
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

    /// The cofactor is 1: by Lagrange every point on the curve has an order
    /// dividing the prime $n$, so being on the curve is being in $G$.
    fn is_in_prime_subgroup<P>(point: &P) -> Choice
    where
        P: ProjectiveModel<Curve = Self>,
    {
        point.is_on_curve()
    }
}

impl ShortWeierstrass for Secp256k1 {
    type A = AZero;
    const B: &'static str = "07";
}

/// $p \equiv 3 \pmod 4$: the root is $a^{(p + 1)/4}$.
impl Sqrt for FieldSecp256k1 {
    fn sqrt(&self) -> CtOption<Self> {
        self.sqrt_3_mod_4()
    }
}
