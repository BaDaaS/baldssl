//! Curve448's base field, $p = 2^{448} - 2^{224} - 1$ ([RFC 7748, section
//! 4.2][rfc7748-4.2]), the field of X448's u-coordinates. The tests
//! recompute the modulus from its defining formula.
//!
//! [rfc7748-4.2]: https://www.rfc-editor.org/rfc/rfc7748#section-4.2

use crate::algebra::fp::{Fp, Modulus};

/// The base field of Curve448, $p = 2^{448} - 2^{224} - 1$, the
/// "Goldilocks" prime.
pub enum Curve448Base {}
impl crate::sealed::Sealed for Curve448Base {}
impl Modulus<7> for Curve448Base {
    const HEX: &'static str = concat!(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    const NAME: &'static str = "Curve448 base";
}
/// An element of the Curve448 base field.
pub type Field448 = Fp<Curve448Base, 7>;
