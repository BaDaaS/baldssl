//! Natural numbers of a fixed width, for the arithmetic on secrets that
//! [`BigUint`] cannot do in constant time: a `BigUint` drops its high zero
//! limbs, so its length is its value's, and its division branches on the
//! values.
//!
//! A [`Fixed`] is `w` little-endian 64-bit limbs, the width a public bound
//! (the modulus's limbs and one more). Every operation reads and writes
//! every limb, and every choice that depends on a value is a [`Choice`]
//! mask, never a branch or an index. On it:
//!
//! - [`Fixed::inverse_ct`]: `a^-1 mod n` by the binary extended Euclidean
//!   algorithm in a fixed number of steps, `bits(a) + bits(n)`, each a
//!   masked subtraction and a masked halving (Stein's algorithm, HAC
//!   [chapter 14][hac14] Algorithm 14.61, made constant time as BoringSSL's
//!   `bn_mod_inverse_consttime` is). Two even numbers have no inverse;
//! - [`Fixed::gcd_ct`]: `gcd(a, b)`, the common power of two removed first
//!   and restored after, as BoringSSL's `bn_gcd_consttime`;
//! - [`Fixed::rem_ct`]: `a mod m`, one bit of `a` at a time with a masked
//!   subtraction;
//! - [`Fixed::div_exact_ct`]: `a / b` when `b` divides `a`, as `a` times
//!   the inverse of `b`'s odd part modulo `2^(64 w)` (Hensel's lemma, by
//!   Newton's iteration), shifted by `b`'s power of two (Jebelean, *An
//!   algorithm for exact division*, J. Symbolic Comput. 15 (1993)).
//!
//! The loops run a number of times fixed by the width or by public bounds,
//! so the time depends on the widths only. Whether a result exists (an
//! inverse) is returned as a [`Choice`] and turned into a value only by the
//! caller, at a public decision.
//!
//! [hac14]: https://cacr.uwaterloo.ca/hac/about/chap14.pdf

#![allow(
    clippy::indexing_slicing,
    reason = "every index is below the width, which all operands share"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "a, b, n, u, v, x, y and w are HAC's names and the width"
)]

use baldssl_core::num::{low_u64, u64_to_u128};

use super::{BigUint, LIMB_BITS};
use crate::{
    ct::{Choice, select},
    secret::{Wipe, wipe},
};

/// Newton's steps for an inverse modulo `2^64`: the one correct bit of `1`
/// doubles each step, so six give 64 (as `inverse_mod_word` of `modular`).
const NEWTON_STEPS_WORD: usize = 6;

/// A natural number of `w` limbs; see the module documentation.
#[derive(Clone)]
pub struct Fixed {
    /// Little-endian limbs, exactly the width.
    limbs: Vec<u64>,
}

/// The limbs are a secret: overwritten (best effort, as [`crate::secret`]
/// explains).
impl Wipe for Fixed {
    fn wipe(&mut self) {
        wipe(&mut self.limbs);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Fixed {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Only the width: the value may be a secret.
impl core::fmt::Debug for Fixed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Fixed({} limbs)", self.limbs.len())
    }
}

impl Fixed {
    /// `x` on `width` limbs, or `None` when it does not fit. The limbs are
    /// allocated once, at the width: growing a copy of `x` would free its
    /// first allocation without wiping it.
    #[must_use]
    pub fn from_biguint_opt(x: &BigUint, width: usize) -> Option<Self> {
        if x.limbs.len() > width {
            return None;
        }
        let mut limbs = Vec::with_capacity(width);
        limbs.extend_from_slice(&x.limbs);
        limbs.resize(width, 0);
        Some(Fixed { limbs })
    }

    /// The number, as a `BigUint` (whose length then shows its size).
    #[must_use]
    pub fn to_biguint(&self) -> BigUint {
        BigUint::from_limbs(self.limbs.clone())
    }

    /// The word `value` on `width >= 1` limbs (`0`, `1` and `2` are the
    /// constants the algorithms start from).
    fn word(width: usize, value: u64) -> Self {
        let mut limbs = vec![0; width];
        if let Some(low) = limbs.first_mut() {
            *low = value;
        }
        Fixed { limbs }
    }

    /// The width in limbs.
    fn width(&self) -> usize {
        self.limbs.len()
    }

    /// Whether the number is odd.
    fn is_odd(&self) -> Choice {
        Choice::from_bit(self.limbs[0] & 1)
    }

    /// Whether the number is zero.
    fn is_zero(&self) -> Choice {
        let any = self.limbs.iter().fold(0, |acc, &l| acc | l);
        crate::ct::is_zero(any)
    }

    /// `self` if `choice` is false, `other` if it is true.
    fn select(&self, other: &Self, choice: Choice) -> Self {
        Fixed {
            limbs: self
                .limbs
                .iter()
                .zip(&other.limbs)
                .map(|(&a, &b)| select(a, b, choice))
                .collect(),
        }
    }

    /// `self + other` modulo `2^(64 w)`, and the carry out.
    fn add(&self, other: &Self) -> (Self, Choice) {
        let mut carry = 0u64;
        let limbs = self
            .limbs
            .iter()
            .zip(&other.limbs)
            .map(|(&a, &b)| {
                let t = u64_to_u128(a)
                    .wrapping_add(u64_to_u128(b))
                    .wrapping_add(u64_to_u128(carry));
                carry = low_u64(t >> LIMB_BITS);
                low_u64(t)
            })
            .collect();
        (Fixed { limbs }, Choice::from_bit(carry))
    }

    /// `self - other` modulo `2^(64 w)`, and the borrow out (`self <
    /// other`).
    fn sub(&self, other: &Self) -> (Self, Choice) {
        let mut borrow = 0u64;
        let limbs = self
            .limbs
            .iter()
            .zip(&other.limbs)
            .map(|(&a, &b)| {
                let t = u64_to_u128(a)
                    .wrapping_sub(u64_to_u128(b))
                    .wrapping_sub(u64_to_u128(borrow));
                borrow = low_u64(t >> LIMB_BITS) & 1;
                low_u64(t)
            })
            .collect();
        (Fixed { limbs }, Choice::from_bit(borrow))
    }

    /// `self + other mod m` for `self, other < m`: the sum, less `m` when
    /// it reaches it, chosen by a mask. The width has a limb more than `m`
    /// needs, so the sum does not carry out.
    fn add_mod(&self, other: &Self, m: &Self) -> Self {
        let (sum, _) = self.add(other);
        let (reduced, below) = sum.sub(m);
        reduced.select(&sum, below)
    }

    /// `self / 2`, with `top` shifted into the highest bit.
    fn shr1(&self, top: Choice) -> Self {
        let w = self.width();
        let limbs = (0..w)
            .map(|i| {
                let next = if i + 1 < w {
                    self.limbs[i + 1]
                } else {
                    top.mask() & 1
                };
                (self.limbs[i] >> 1) | (next << (LIMB_BITS - 1))
            })
            .collect();
        Fixed { limbs }
    }

    /// `2 self` modulo `2^(64 w)`.
    fn shl1(&self) -> Self {
        let limbs = (0..self.width())
            .map(|i| {
                let below = if i == 0 { 0 } else { self.limbs[i - 1] };
                (self.limbs[i] << 1) | (below >> (LIMB_BITS - 1))
            })
            .collect();
        Fixed { limbs }
    }

    /// Bit `i`, as a choice (the index is public).
    fn bit(&self, i: usize) -> Choice {
        Choice::from_bit((self.limbs[i / LIMB_BITS] >> (i % LIMB_BITS)) & 1)
    }

    /// The low `64 w` bits of `self * other` (schoolbook, every limb pair).
    fn mul_low(&self, other: &Self) -> Self {
        let w = self.width();
        let mut out = vec![0u64; w];
        for i in 0..w {
            let mut carry = 0u64;
            for j in 0..w - i {
                let t = u64_to_u128(self.limbs[i])
                    .wrapping_mul(u64_to_u128(other.limbs[j]))
                    .wrapping_add(u64_to_u128(out[i + j]))
                    .wrapping_add(u64_to_u128(carry));
                out[i + j] = low_u64(t);
                carry = low_u64(t >> LIMB_BITS);
            }
        }
        Fixed { limbs: out }
    }

    /// `self mod m`, for `m > 0`: Horner's rule on the bits of `self`, the
    /// remainder doubled and the bit added, then `m` subtracted when it is
    /// reached, by a mask (`r < m` before, so `2 r + 1 < 2 m` after, which
    /// the spare limb holds).
    #[must_use]
    pub fn rem_ct(&self, m: &Self) -> Self {
        let bits = self.width() * LIMB_BITS;
        let mut r = Fixed::word(self.width(), 0);
        for i in (0..bits).rev() {
            let doubled = r.shl1();
            let mut with_bit = doubled.clone();
            with_bit.limbs[0] |= self.bit(i).mask() & 1;
            let (reduced, below) = with_bit.sub(m);
            r = reduced.select(&with_bit, below);
        }
        r
    }

    /// `a^-1 mod n` and whether it exists (`gcd(a, n) = 1`), for `0 < a <
    /// n`: see the module documentation. The steps need `a` or `n` odd; when
    /// both are even they share the factor 2, and the inverse is reported
    /// not to exist whatever the steps give. Invariants, with
    /// `u, v` the remainders: `A a - B n = u` and `D n - C a = v`, with `A, C
    /// < n` and `B, D < a`.
    pub fn inverse_ct(a: &Self, n: &Self) -> (Self, Choice) {
        let w = a.width();
        let one = Fixed::word(w, 1);
        let either_odd = a.is_odd() | n.is_odd();
        let (mut u, mut v) = (a.clone(), n.clone());
        let (mut big_a, mut big_b) = (one.clone(), Fixed::word(w, 0));
        let (mut big_c, mut big_d) = (Fixed::word(w, 0), one.clone());
        let iterations = 2 * w * LIMB_BITS;
        for _ in 0..iterations {
            // Both odd: subtract the smaller from the larger.
            let both_odd = u.is_odd() & v.is_odd();
            let (u_minus_v, v_greater) = u.sub(&v);
            let (v_minus_u, _) = v.sub(&u);
            let u_step = both_odd & !v_greater & !u_minus_v.is_zero();
            let v_step = both_odd & !u_step;
            u = u.select(&u_minus_v, u_step);
            big_a = big_a.select(&big_a.add_mod(&big_c, n), u_step);
            big_b = big_b.select(&big_b.add_mod(&big_d, a), u_step);
            v = v.select(&v_minus_u, v_step);
            big_c = big_c.select(&big_c.add_mod(&big_a, n), v_step);
            big_d = big_d.select(&big_d.add_mod(&big_b, a), v_step);
            // Now one of u and v is even: halve it, and its coefficients,
            // after adding (n, a) when they are odd.
            let u_even = !u.is_odd();
            let halve = |x: &Fixed, y: &Fixed| {
                let odd = x.is_odd() | y.is_odd();
                let (xn, xc) = x.add(n);
                let (ya, yc) = y.add(a);
                let x2 = x.select(&xn, odd).shr1(xc & odd);
                let y2 = y.select(&ya, odd).shr1(yc & odd);
                (x2, y2)
            };
            let (a2, b2) = halve(&big_a, &big_b);
            let (c2, d2) = halve(&big_c, &big_d);
            u = u.select(&u.shr1(Choice::from_bit(0)), u_even);
            big_a = big_a.select(&a2, u_even);
            big_b = big_b.select(&b2, u_even);
            v = v.select(&v.shr1(Choice::from_bit(0)), !u_even);
            big_c = big_c.select(&c2, !u_even);
            big_d = big_d.select(&d2, !u_even);
        }
        // With a or n odd, v is 0 and u = gcd(a, n): A a = 1 mod n exactly
        // when u = 1.
        let (u_minus_one, _) = u.sub(&one);
        (big_a, either_odd & u_minus_one.is_zero())
    }

    /// `gcd(a, b)` for `a, b > 0`: the common power of two counted and
    /// removed with masks, the odd part's gcd by [`Fixed::inverse_ct`]'s
    /// steps, and the power of two restored.
    #[must_use]
    pub fn gcd_ct(a: &Self, b: &Self) -> Self {
        let bits = a.width() * LIMB_BITS;
        let (mut x, mut y) = (a.clone(), b.clone());
        let mut shift_done = Choice::from_bit(0);
        let mut shift = Fixed::word(a.width(), 0);
        let one = Fixed::word(a.width(), 1);
        // Remove 2 while both are even, counting the halvings in unary.
        for _ in 0..bits {
            let both_even = !x.is_odd() & !y.is_odd() & !shift_done;
            shift_done = !both_even;
            x = x.select(&x.shr1(Choice::from_bit(0)), both_even);
            y = y.select(&y.shr1(Choice::from_bit(0)), both_even);
            let (inc, _) = shift.add(&one);
            shift = shift.select(&inc, both_even);
        }
        // Stein's algorithm on (x, y), one of them odd: the subtractions
        // and halvings of inverse_ct, without the coefficients.
        for _ in 0..2 * bits {
            let both_odd = x.is_odd() & y.is_odd();
            let (x_minus_y, y_greater) = x.sub(&y);
            let (y_minus_x, _) = y.sub(&x);
            let x_step = both_odd & !y_greater & !x_minus_y.is_zero();
            let y_step = both_odd & !x_step;
            x = x.select(&x_minus_y, x_step);
            y = y.select(&y_minus_x, y_step);
            let x_even = !x.is_odd() & !x.is_zero();
            x = x.select(&x.shr1(Choice::from_bit(0)), x_even);
            let y_even = !y.is_odd() & !y.is_zero() & !x_even;
            y = y.select(&y.shr1(Choice::from_bit(0)), y_even);
        }
        // One is zero, the other the odd gcd; restore 2^shift, counting the
        // shift down with masks.
        let (mut g, _) = x.add(&y);
        for _ in 0..bits {
            let restore = !shift.is_zero();
            g = g.select(&g.shl1(), restore);
            let (dec, _) = shift.sub(&one);
            shift = shift.select(&dec, restore);
        }
        g
    }

    /// `self / b` when `b` divides `self`, `b > 0`: `b = 2^s b'`, `self`
    /// shifted right by `s` (masked, bit by bit), then multiplied by `b'^-1
    /// mod 2^(64 w)`, which Newton's iteration `x -> x (2 - b' x)` gives,
    /// doubling the correct bits each step from the one bit of `x = 1`.
    #[must_use]
    pub fn div_exact_ct(&self, b: &Self) -> Self {
        let bits = self.width() * LIMB_BITS;
        let (mut x, mut y) = (self.clone(), b.clone());
        let mut done = Choice::from_bit(0);
        for _ in 0..bits {
            let even = !y.is_odd() & !done;
            done = !even;
            x = x.select(&x.shr1(Choice::from_bit(0)), even);
            y = y.select(&y.shr1(Choice::from_bit(0)), even);
        }
        let two = Fixed::word(self.width(), 2);
        let mut inv = Fixed::word(self.width(), 1);
        // The correct bits double from 1 each step, until they cover the
        // width: a count of the width alone.
        let mut steps = NEWTON_STEPS_WORD;
        let mut covered = 1usize << NEWTON_STEPS_WORD;
        while covered < bits {
            covered = covered.saturating_mul(2);
            steps += 1;
        }
        for _ in 0..steps {
            let (t, _) = two.sub(&y.mul_low(&inv));
            inv = inv.mul_low(&t);
        }
        x.mul_low(&inv)
    }
}

#[cfg(test)]
mod tests;
