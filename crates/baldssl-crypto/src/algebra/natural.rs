//! The natural numbers, as signatures: what RSA, DSA and finite-field
//! Diffie-Hellman may assume of the numbers they compute with, independent
//! of their representation.
//!
//! [`SemiringVartime`] is the signature of a commutative semiring (a
//! commutative *rig*, [nLab][rig]) $(S, 0, 1, +, \times)$ with variable-time
//! operations. Its laws:
//!
//! - $(S, +, 0)$ and $(S, \times, 1)$ are commutative monoids: $+$ and
//!   $\times$ are associative and commutative, with neutral elements $0$ and
//!   $1$;
//! - $\times$ distributes over $+$, $a (b + c) = a b + a c$;
//! - $0$ annihilates, $a \cdot 0 = 0$;
//! - [`SemiringVartime::is_zero`] holds exactly of $0$.
//!
//! [`NaturalVartime`] refines it for $\mathbb{N}$, the initial commutative
//! semiring (the unique semiring map $\mathbb{N} \to S$ sends $n$ to
//! $1 + \dots + 1$). What $\mathbb{N}$ has beyond a semiring, and what the
//! trait adds:
//!
//! - It is *naturally ordered*: $a \le b$ exactly when $b = a + c$ for some
//!   $c$, and that $c$ is unique (addition cancels). The order is the
//!   [`Ord`] supertrait, and $c$ is [`NaturalVartime::sub_vartime_opt`],
//!   absent when $b < a$: the truncated subtraction (the *monus*) would
//!   return $0$ there, which hides the error, so it is refused instead. The
//!   laws: `(a + b) - b = a`, and `a - b` is present exactly when $b \le a$,
//!   with `(a - b) + b = a`.
//! - Euclidean division ([`NaturalVartime::div_rem_vartime`]): for $b \ne 0$
//!   there are unique $q, r$ with $a = q b + r$ and $r < b$; for $b = 0$ there
//!   is no such pair, which is the error. What follows from it is written
//!   once, as provided methods, from the division alone: the remainder
//!   ([`NaturalVartime::rem_vartime_opt`]); the greatest common divisor
//!   ([`NaturalVartime::gcd_vartime`]), which divides both operands, is
//!   symmetric, has `gcd(a, 0) = a`, and leaves coprime cofactors
//!   $a / g$ and $b / g$; and the inverse modulo $m$
//!   ([`NaturalVartime::inverse_mod_vartime_opt`]), present exactly when
//!   $m \ne 0$ and $\gcd(a, m) = 1$ (or $m = 1$), and then the $x < m$ with
//!   $a x \equiv 1 \pmod m$.
//! - The binary representation: [`NaturalVartime::bits`] is the least $k$
//!   with $a < 2^k$, so that $2^{k - 1} \le a$ when $a \ne 0$;
//!   [`NaturalVartime::bit_vartime`] is bit $i$, the remainder of
//!   $\lfloor a / 2^i \rfloor$ by 2; the shifts are multiplication by $2^s$
//!   and floor division by $2^s$, with $2^s$ the left shift of $1$.
//!
//! The constructors from machine integers and the encodings are not in the
//! signature: they depend on the representation (limbs, byte order), and
//! the arithmetic does not.
//!
//! Every operation here takes a time that depends on the operands (their
//! length at least), hence `Vartime` in the names: secret values go through
//! the modular types of [`crate::bignum::modular`], which fix the width.
//!
//! [rig]: https://ncatlab.org/nlab/show/rig

/// A commutative semiring with variable-time operations. See the module
/// documentation for the laws.
pub trait SemiringVartime: crate::sealed::Sealed + Clone + Eq {
    /// The additive neutral element $0$.
    #[must_use]
    fn zero() -> Self;

    /// The multiplicative neutral element $1$.
    #[must_use]
    fn one() -> Self;

    /// Whether this is $0$.
    #[must_use]
    fn is_zero(&self) -> bool;

    /// $a + b$, variable time.
    #[must_use]
    fn add_vartime(&self, rhs: &Self) -> Self;

    /// $a b$, variable time.
    #[must_use]
    fn mul_vartime(&self, rhs: &Self) -> Self;
}

/// The natural numbers: a commutative semiring, naturally ordered, with
/// Euclidean division and a binary representation. See the module
/// documentation for the laws.
pub trait NaturalVartime: SemiringVartime + Ord {
    /// $a - b$, or `None` when $b > a$: a natural number has no negative,
    /// and clamping at zero would hide the error.
    #[must_use]
    fn sub_vartime_opt(&self, rhs: &Self) -> Option<Self>;

    /// $(q, r)$ with $a = q b + r$ and $r < b$, unique for $b \ne 0$.
    ///
    /// # Errors
    ///
    /// [`DivisionByZero`] when $b = 0$.
    fn div_rem_vartime(
        &self,
        rhs: &Self,
    ) -> Result<(Self, Self), DivisionByZero>;

    /// The number of bits of the binary representation: 0 for zero,
    /// otherwise one more than the index of the highest set bit.
    #[must_use]
    fn bits(&self) -> usize;

    /// Whether bit `i` (from the least significant, 0) is set.
    #[must_use]
    fn bit_vartime(&self, i: usize) -> bool;

    /// $a \cdot 2^s$.
    #[must_use]
    fn shl_vartime(&self, s: usize) -> Self;

    /// $\lfloor a / 2^s \rfloor$.
    #[must_use]
    fn shr_vartime(&self, s: usize) -> Self;

    /// $a \bmod m$, or `None` when $m = 0$.
    #[must_use]
    fn rem_vartime_opt(&self, m: &Self) -> Option<Self> {
        self.div_rem_vartime(m).ok().map(|(_, r)| r)
    }

    /// The greatest common divisor, by Euclid's algorithm ([TAOCP vol. 2,
    /// section 4.5.2][knuth], Algorithm A). `gcd(a, 0) = a`, so
    /// `gcd(0, 0) = 0`.
    ///
    /// [knuth]: https://www-cs-faculty.stanford.edu/~knuth/taocp.html
    #[must_use]
    fn gcd_vartime(&self, other: &Self) -> Self {
        let (mut a, mut b) = (self.clone(), other.clone());
        // Each step replaces (a, b) by (b, a mod b) with b nonzero.
        while let Some(r) = a.rem_vartime_opt(&b) {
            a = core::mem::replace(&mut b, r);
        }
        a
    }

    /// The inverse of $a$ modulo $m$: the $x < m$ with $a x \equiv 1
    /// \pmod m$, by the extended Euclidean algorithm (HAC [Algorithm
    /// 2.142][hac2]), keeping the coefficient reduced modulo $m$ so it stays
    /// a natural number. `None` when $\gcd(a, m) \ne 1$ or $m = 0$; modulo
    /// 1, the inverse is 0, as `BN_mod_inverse` gives it.
    ///
    /// [hac2]: https://cacr.uwaterloo.ca/hac/about/chap2.pdf
    #[must_use]
    fn inverse_mod_vartime_opt(&self, m: &Self) -> Option<Self> {
        let one = Self::one();
        let mut r0 = m.clone();
        let mut r1 = self.rem_vartime_opt(m)?;
        let (mut t0, mut t1) = (Self::zero(), one.rem_vartime_opt(m)?);
        // Invariant: t0 a = r0 and t1 a = r1, modulo m.
        while !r1.is_zero() {
            let (q, r) = r0.div_rem_vartime(&r1).ok()?;
            r0 = core::mem::replace(&mut r1, r);
            // t0 - q t1 mod m, as t0 + (m - (q t1 mod m)) mod m.
            let qt = q.mul_vartime(&t1).rem_vartime_opt(m)?;
            let next = t0
                .add_vartime(&m.sub_vartime_opt(&qt)?)
                .rem_vartime_opt(m)?;
            t0 = core::mem::replace(&mut t1, next);
        }
        (r0 == one || *m == one).then_some(t0)
    }
}

/// A division by zero, which [`NaturalVartime::div_rem_vartime`] refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DivisionByZero;

impl core::fmt::Display for DivisionByZero {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("division by zero")
    }
}

/// An invalid input, with this error's message.
impl From<DivisionByZero> for baldssl_core::Error {
    fn from(e: DivisionByZero) -> Self {
        baldssl_core::Error::invalid(e.to_string())
    }
}
