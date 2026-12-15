//! The neutral elements, as traits: [`Zero`] for the additive monoid
//! $(A, +, 0)$, [`One`] for the multiplicative monoid $(A, \cdot, 1)$.
//!
//! A semiring carries both monoids, so it implements both: the natural
//! numbers ([`crate::bignum::BigUint`]) and every field
//! ([`crate::algebra::field::Field`] has them as supertraits). An abelian
//! group written additively has [`Zero`] alone, its neutral element $O$
//! ([`crate::algebra::group::Group`], [`crate::algebra::group::GroupVartime`]
//! and [`crate::algebra::model::AffineModel`] have it as a supertrait). Each
//! is the
//! constant of its monoid's signature, a map from the one-point set, so a
//! function that only needs the constant asks for it alone
//! (`where N: Zero`), not for the whole structure.
//!
//! Laws, tested as properties for each implementation: `x + zero() == x`,
//! `x * one() == x`, `zero() * x == zero()` in a semiring, and
//! `is_zero(x)` exactly when `x == zero()`.
//!
//! The predicate is constant time ([`Choice`]): the value may be secret.
//!
//! A residue modulo a number known only at run time
//! ([`crate::bignum::modular::Residue`]) has no `One`: its ring is a value,
//! not a type, so its one is a method of that value
//! ([`crate::bignum::modular::ResidueCt::one`]).

use crate::ct::Choice;

/// The neutral element of addition.
pub trait Zero: crate::sealed::Sealed + Sized {
    /// $0$.
    #[must_use]
    fn zero() -> Self;

    /// Whether this is $0$, constant time.
    fn is_zero(&self) -> Choice;
}

/// The neutral element of multiplication.
pub trait One: crate::sealed::Sealed + Sized {
    /// $1$.
    #[must_use]
    fn one() -> Self;
}
