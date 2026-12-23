//! Curve448's base field, $p = 2^{448} - 2^{224} - 1$ ([RFC 7748, section
//! 4.2][rfc7748-4.2]), the field of X448's u-coordinates, and edwards448,
//! the Edwards curve of Ed448 ([RFC 8032, section 5.2][rfc8032-5.2]):
//! $x^2 + y^2 = 1 + d x^2 y^2$ (an untwisted Edwards curve, $a = 1$), $d =
//! -39081$, of order $4 L$: the cofactor is 4, and the base point
//! generates the subgroup of prime order $L$.
//!
//! The tests recompute the modulus, $d$ and $L$ from their definitions,
//! and check that the base point is on the curve and has order $L$.
//!
//! [rfc7748-4.2]: https://www.rfc-editor.org/rfc/rfc7748#section-4.2
//! [rfc8032-5.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2

use crate::{
    algebra::{
        curve::{Curve, TwistedEdwards},
        field::{PrimeField, Sqrt},
        fp::{Fp, Modulus, kernel::Portable},
        model::ProjectiveModel,
    },
    ct::{Choice, CtOption},
    models::edwards::coefficient::AOne,
};

/// The base field of Curve448 and Ed448, $p = 2^{448} - 2^{224} - 1$, the
/// "Goldilocks" prime.
pub enum Curve448Base {}
impl crate::sealed::Sealed for Curve448Base {}
impl Modulus<7> for Curve448Base {
    const HEX: &'static str = concat!(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    const NAME: &'static str = "Curve448 base";
    type Kernel = Portable;
}
/// An element of the Curve448 base field.
pub type Field448 = Fp<Curve448Base, 7>;

/// The scalar field of Ed448, the order $L = 2^{446} -
/// 13818066809895115352007386748515426880336692474882178609894547503885$ of
/// its prime subgroup ([RFC 8032, section 5.2][rfc8032-5.2]).
///
/// [rfc8032-5.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
pub enum Ed448Scalar {}
impl crate::sealed::Sealed for Ed448Scalar {}
impl Modulus<7> for Ed448Scalar {
    const HEX: &'static str = concat!(
        "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
    );
    const NAME: &'static str = "Ed448 scalar";
    type Kernel = Portable;
}
/// An Ed448 scalar.
pub type ScalarEd448 = Fp<Ed448Scalar, 7>;

/// $p \equiv 3 \pmod 4$: the root is $a^{(p + 1)/4}$ ([RFC 8032, section
/// 5.2.1][rfc8032-5.2.1]).
///
/// [rfc8032-5.2.1]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.1
impl Sqrt for Field448 {
    fn sqrt(&self) -> CtOption<Self> {
        self.sqrt_3_mod_4()
    }
}

/// edwards448.
pub enum Edwards448 {}
impl crate::sealed::Sealed for Edwards448 {}

impl Curve for Edwards448 {
    type Base = Field448;
    type Scalar = ScalarEd448;
    const NAME: &'static str = "edwards448";
    const COFACTOR: u64 = 4;
    /// The base point's $x$ ([RFC 8032, section 5.2][rfc8032-5.2]).
    ///
    /// [rfc8032-5.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    const GX: &'static str = concat!(
        "4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324",
        "a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e",
    );
    /// The base point's $y$.
    const GY: &'static str = concat!(
        "693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e",
        "05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14",
    );

    /// On the curve, and $\[L\] P = O$: the cofactor is 4, so
    /// $E(\mathbb{F}_p) = G \oplus T$ with $T$ of order 4, and the points
    /// with a component in $T$ satisfy the equation without being in $G$.
    fn is_in_prime_subgroup<P>(point: &P) -> Choice
    where
        P: ProjectiveModel<Curve = Self>,
    {
        let order = ScalarEd448::modulus_be();
        point.is_on_curve() & Self::scalar_mul_bytes(point, &order).is_zero()
    }
}

impl TwistedEdwards for Edwards448 {
    type A = AOne;
    /// $d = -39081$ ([RFC 8032, section 5.2][rfc8032-5.2]; the tests
    /// recompute it).
    ///
    /// [rfc8032-5.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    const D: &'static str = concat!(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffff6756",
    );
}
