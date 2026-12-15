//! The coefficient $a$ of $a x^2 + y^2 = 1 + d x^2 y^2$, as a type:
//! [`AMinusOne`], as edwards25519 has, or [`AOne`], as edwards448 has (an
//! untwisted Edwards curve). What depends on $a$ is here, so that the
//! models are generic over it:
//!
//! - $a x$, in each model's equation, in decoding, and in the doubling
//!   (`dbl-2008-hwcd`'s $D = a A$);
//! - the addition: [`add-2008-hwcd-3`][hwcd-3] for $a = -1$, which saves a
//!   multiplication, and [`add-2008-hwcd`][hwcd] for $a = 1$, both from the
//!   Explicit-Formulas Database (Hisil, Wong, Carter and Dawson, *Twisted
//!   Edwards curves revisited*, ASIACRYPT 2008, section 3.1).
//!
//! Both additions compute the Edwards addition law, which is complete when
//! $a$ is a square and $d$ is not (Bernstein and Lange, *Faster addition and
//! doubling on elliptic curves*, ASIACRYPT 2007): $-1$ is a square modulo
//! $2^{255} - 19$ and $1$ is one everywhere, and neither curve's $d$ is.
//! The tests check the curves' $d$.
//!
//! [hwcd-3]: https://hyperelliptic.org/EFD/g1p/auto-twisted-extended-1.html#addition-add-2008-hwcd-3
//! [hwcd]: https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd

// Arithmetic here is on field elements, whose operators are modular and
// cannot overflow; the one-letter names are the formulas' notation.
#![allow(clippy::arithmetic_side_effects, clippy::many_single_char_names)]

use super::{d, extended::Extended};
use crate::algebra::{curve::TwistedEdwards, field::Field};

/// The coefficient $a$, and the addition that depends on it. Sealed: the
/// formulas are proved for these values only.
pub trait EdwardsA: crate::sealed::Sealed + 'static {
    /// $a$, for messages and tests.
    const VALUE: i64;

    /// $a x$.
    #[must_use]
    fn times<F>(x: F) -> F
    where
        F: Field;

    /// $P + Q$, complete.
    #[must_use]
    fn add<C>(p: &Extended<C>, q: &Extended<C>) -> Extended<C>
    where
        C: TwistedEdwards<A = Self>;
}

/// $a = -1$: edwards25519.
pub enum AMinusOne {}
/// $a = 1$: edwards448.
pub enum AOne {}

impl crate::sealed::Sealed for AMinusOne {}
impl crate::sealed::Sealed for AOne {}

impl EdwardsA for AMinusOne {
    const VALUE: i64 = -1;

    fn times<F>(x: F) -> F
    where
        F: Field,
    {
        -x
    }

    /// [`add-2008-hwcd-3`][hwcd-3] ($k = 2d$): $A = (Y_1 - X_1)(Y_2 - X_2)$,
    /// $B = (Y_1 + X_1)(Y_2 + X_2)$, $C = k T_1 T_2$, $D = 2 Z_1 Z_2$,
    /// $E = B - A$, $F = D - C$, $G = D + C$, $H = B + A$,
    /// $X_3 = E F$, $Y_3 = G H$, $T_3 = E H$, $Z_3 = F G$.
    ///
    /// [hwcd-3]: https://hyperelliptic.org/EFD/g1p/auto-twisted-extended-1.html#addition-add-2008-hwcd-3
    fn add<C>(p: &Extended<C>, q: &Extended<C>) -> Extended<C>
    where
        C: TwistedEdwards<A = Self>,
    {
        let k = d::<C>().double();
        let a = (p.y - p.x) * (q.y - q.x);
        let b = (p.y + p.x) * (q.y + q.x);
        let c = k * p.t * q.t;
        let dd = (p.z * q.z).double();
        let e = b - a;
        let f = dd - c;
        let g = dd + c;
        let h = b + a;
        Extended::new(e * f, g * h, f * g, e * h)
    }
}

impl EdwardsA for AOne {
    const VALUE: i64 = 1;

    fn times<F>(x: F) -> F
    where
        F: Field,
    {
        x
    }

    /// [`add-2008-hwcd`][hwcd] with $a = 1$: $A = X_1 X_2$, $B = Y_1 Y_2$,
    /// $C = d T_1 T_2$, $D = Z_1 Z_2$, $E = (X_1 + Y_1)(X_2 + Y_2) - A - B$,
    /// $F = D - C$, $G = D + C$, $H = B - a A$,
    /// $X_3 = E F$, $Y_3 = G H$, $T_3 = E H$, $Z_3 = F G$.
    ///
    /// [hwcd]: https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
    fn add<C>(p: &Extended<C>, q: &Extended<C>) -> Extended<C>
    where
        C: TwistedEdwards<A = Self>,
    {
        let a = p.x * q.x;
        let b = p.y * q.y;
        let c = d::<C>() * p.t * q.t;
        let dd = p.z * q.z;
        let e = (p.x + p.y) * (q.x + q.y) - a - b;
        let f = dd - c;
        let g = dd + c;
        let h = b - Self::times(a);
        Extended::new(e * f, g * h, f * g, e * h)
    }
}
