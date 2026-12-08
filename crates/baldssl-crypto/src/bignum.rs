//! Natural numbers of any size, for RSA, DSA and finite-field
//! Diffie-Hellman, whose moduli have thousands of bits and a size known
//! only at run time.
//!
//! [`BigUint`] is the commutative semiring $(\mathbb{N}, +, \times, 0, 1)$
//! with truncated subtraction refused rather than clamped
//! ([`BigUint::sub_vartime_opt`]), the total order, and shifts. It is
//! stored as **little-endian** 64-bit limbs in canonical form: no zero
//! high limb, so zero is the empty vector, and two equal numbers have
//! equal limbs. Its encoding is **big-endian** bytes, minimal
//! ([`BigUint::to_be_bytes`]) or padded to a length
//! ([`BigUint::to_be_bytes_padded_opt`]), as DER INTEGERs and RSA keys
//! write it.
//!
//! The operations are schoolbook (Handbook of Applied Cryptography,
//! [chapter 14][hac14], Algorithms 14.7, 14.9 and 14.12), and division is
//! Knuth's Algorithm D (HAC Algorithm 14.20). Their running
//! time depends on the operands' lengths in limbs, never on the limbs'
//! values beyond that, hence the `_vartime` in their names: the length
//! of a secret is revealed. Secret values go through the modular types
//! built on this one, which fix the width.
//!
//! A value may be a secret (an RSA private exponent), so `Debug` shows
//! only its length in bits, and the limbs are overwritten on drop.
//!
//! [hac14]: https://cacr.uwaterloo.ca/hac/about/chap14.pdf

// Indices and lengths here are bounded by the operands' limb counts, and
// limb arithmetic goes through u128 or wrapping operations.
#![allow(
    clippy::arithmetic_side_effects,
    reason = "indices and lengths are bounded by the operands' limb counts"
)]
#![allow(
    clippy::indexing_slicing,
    reason = "every index is below a length the same function allocated"
)]

use core::cmp::Ordering;

use baldssl_core::{
    der::{Integer, syntax::Natural},
    num::{low_u64, u32_to_usize, u64_to_u128},
};

use crate::secret::{Wipe, wipe};

/// Bits in a limb.
const LIMB_BITS: usize = 64;
/// Bytes in a limb.
const LIMB_BYTES: usize = 8;

/// A natural number; see the module documentation.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct BigUint {
    /// Little-endian limbs, with no zero high limb.
    limbs: Vec<u64>,
}

/// `a + b + carry`: the low limb and the carry (0 or 1).
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = u64_to_u128(a)
        .wrapping_add(u64_to_u128(b))
        .wrapping_add(u64_to_u128(carry));
    (low_u64(t), low_u64(t >> LIMB_BITS))
}

/// `a - b - borrow`: the low limb and the borrow (0 or 1).
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = u64_to_u128(a)
        .wrapping_sub(u64_to_u128(b))
        .wrapping_sub(u64_to_u128(borrow));
    (low_u64(t), low_u64(t >> LIMB_BITS) & 1)
}

/// `acc + a b + carry`: the low limb and the high one, which never
/// overflows (`(2^64 - 1)^2 + 2 (2^64 - 1) < 2^128`).
fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = u64_to_u128(a)
        .wrapping_mul(u64_to_u128(b))
        .wrapping_add(u64_to_u128(acc))
        .wrapping_add(u64_to_u128(carry));
    (low_u64(t), low_u64(t >> LIMB_BITS))
}

/// The radix of a hexadecimal digit.
const HEX_RADIX: u32 = 16;
/// The bits one hexadecimal digit writes.
const HEX_DIGIT_BITS: u32 = 4;
/// The hexadecimal digits of one limb: 64 bits of 4 each.
const HEX_DIGITS: usize =
    LIMB_BITS / baldssl_core::num::u32_to_usize(HEX_DIGIT_BITS);

impl BigUint {
    /// Zero.
    #[must_use]
    pub const fn zero() -> Self {
        BigUint { limbs: Vec::new() }
    }

    /// The number `v`.
    #[must_use]
    pub fn from_u64(v: u64) -> Self {
        Self::from_limbs(vec![v])
    }

    /// The number of these little-endian limbs, made canonical.
    fn from_limbs(mut limbs: Vec<u64>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        BigUint { limbs }
    }

    /// The number these big-endian bytes encode; leading zeros are
    /// allowed (a DER INTEGER's sign byte, a padded field).
    #[must_use]
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let limbs = bytes
            .rchunks(LIMB_BYTES)
            .map(|chunk| {
                chunk.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
            })
            .collect();
        Self::from_limbs(limbs)
    }

    /// The number these hexadecimal digits write, most significant first,
    /// in either case and with no prefix: `"ff"` is 255. `None` when there
    /// is no digit or a character is not a hexadecimal digit.
    #[must_use]
    pub fn from_hex_opt(hex: &str) -> Option<Self> {
        if hex.is_empty() {
            return None;
        }
        let mut limbs = Vec::with_capacity(hex.len().div_ceil(HEX_DIGITS));
        for chunk in hex.as_bytes().rchunks(HEX_DIGITS) {
            let mut limb = 0u64;
            for &c in chunk {
                let digit = char::from(c).to_digit(HEX_RADIX)?;
                limb = (limb << HEX_DIGIT_BITS) | u64::from(digit);
            }
            limbs.push(limb);
        }
        Some(Self::from_limbs(limbs))
    }

    /// The minimal big-endian encoding: no leading zero byte, and none at
    /// all for zero.
    #[must_use]
    pub fn to_be_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self
            .limbs
            .iter()
            .rev()
            .flat_map(|l| l.to_be_bytes())
            .collect();
        let first = out.iter().position(|&b| b != 0).unwrap_or(out.len());
        out.drain(..first);
        out
    }

    /// The big-endian encoding on exactly `len` bytes, left-padded with
    /// zeros; `None` when the number needs more.
    #[must_use]
    pub fn to_be_bytes_padded_opt(&self, len: usize) -> Option<Vec<u8>> {
        let minimal = self.to_be_bytes();
        let pad = len.checked_sub(minimal.len())?;
        let mut out = vec![0u8; pad];
        out.extend_from_slice(&minimal);
        Some(out)
    }

    /// Whether it is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// The number of bits of its binary representation: 0 for zero,
    /// otherwise one more than the index of its highest set bit.
    #[must_use]
    pub fn bits(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => {
                let below = (self.limbs.len() - 1) * LIMB_BITS;
                below + (LIMB_BITS - u32_to_usize(top.leading_zeros()))
            }
        }
    }

    /// Whether bit `i` (from the least significant, 0) is set.
    #[must_use]
    pub fn bit_vartime(&self, i: usize) -> bool {
        self.limbs
            .get(i / LIMB_BITS)
            .is_some_and(|l| (l >> (i % LIMB_BITS)) & 1 == 1)
    }

    /// `self + other`.
    #[must_use]
    pub fn add_vartime(&self, other: &Self) -> Self {
        let (long, short) = if self.limbs.len() >= other.limbs.len() {
            (&self.limbs, &other.limbs)
        } else {
            (&other.limbs, &self.limbs)
        };
        let mut out = Vec::with_capacity(long.len() + 1);
        let mut carry = 0;
        for (i, &a) in long.iter().enumerate() {
            let b = short.get(i).copied().unwrap_or(0);
            let (sum, c) = adc(a, b, carry);
            out.push(sum);
            carry = c;
        }
        out.push(carry);
        Self::from_limbs(out)
    }

    /// `self - other`, or `None` when `other` is larger: a natural number
    /// has no negative, and clamping at zero would hide the error.
    #[must_use]
    pub fn sub_vartime_opt(&self, other: &Self) -> Option<Self> {
        if other.limbs.len() > self.limbs.len() {
            return None;
        }
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0;
        for (i, &a) in self.limbs.iter().enumerate() {
            let b = other.limbs.get(i).copied().unwrap_or(0);
            let (diff, br) = sbb(a, b, borrow);
            out.push(diff);
            borrow = br;
        }
        (borrow == 0).then(|| Self::from_limbs(out))
    }

    /// `self * other`, the schoolbook product (HAC Algorithm 14.12).
    #[must_use]
    pub fn mul_vartime(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u64; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0;
            for (j, &b) in other.limbs.iter().enumerate() {
                let slot = &mut out[i + j];
                let (lo, hi) = mac(*slot, a, b, carry);
                *slot = lo;
                carry = hi;
            }
            out[i + other.limbs.len()] = carry;
        }
        Self::from_limbs(out)
    }

    /// `self * 2^bits`.
    #[must_use]
    pub fn shl_vartime(&self, bits: usize) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        let (limbs, shift) = (bits / LIMB_BITS, bits % LIMB_BITS);
        let mut out = vec![0u64; limbs];
        out.reserve(self.limbs.len() + 1);
        let mut high = 0u64;
        for &l in &self.limbs {
            if shift == 0 {
                out.push(l);
            } else {
                out.push((l << shift) | high);
                high = l >> (LIMB_BITS - shift);
            }
        }
        out.push(high);
        Self::from_limbs(out)
    }

    /// `self / 2^bits`, rounded down.
    #[must_use]
    pub fn shr_vartime(&self, bits: usize) -> Self {
        let (limbs, shift) = (bits / LIMB_BITS, bits % LIMB_BITS);
        let Some(kept) = self.limbs.get(limbs..) else {
            return Self::zero();
        };
        let out = kept
            .iter()
            .enumerate()
            .map(|(i, &l)| {
                if shift == 0 {
                    l
                } else {
                    let next = kept.get(i + 1).copied().unwrap_or(0);
                    (l >> shift) | (next << (LIMB_BITS - shift))
                }
            })
            .collect();
        Self::from_limbs(out)
    }

    /// `(q, r)` with `self = q other + r` and `r < other`: Knuth's
    /// Algorithm D ([TAOCP vol. 2, section 4.3.1][knuth]; HAC Algorithm
    /// 14.20), on 64-bit limbs, with a direct path for a divisor of one
    /// limb.
    ///
    /// # Errors
    ///
    /// [`DivisionByZero`] when `other` is zero.
    ///
    /// [knuth]: https://www-cs-faculty.stanford.edu/~knuth/taocp.html
    pub fn div_rem_vartime(
        &self,
        other: &Self,
    ) -> Result<(Self, Self), DivisionByZero> {
        match other.limbs.as_slice() {
            [] => Err(DivisionByZero),
            [d] => Ok(self.div_rem_limb(*d)),
            _ if self < other => Ok((Self::zero(), self.clone())),
            _ => Ok(self.div_rem_long(other)),
        }
    }

    /// `self mod other`: the remainder of [`BigUint::div_rem_vartime`].
    ///
    /// # Errors
    ///
    /// [`DivisionByZero`] when `other` is zero.
    pub fn rem_vartime(&self, other: &Self) -> Result<Self, DivisionByZero> {
        self.div_rem_vartime(other).map(|(_, r)| r)
    }

    /// Division by one nonzero limb: each step divides the remainder so far,
    /// below `d`, followed by the next limb, below `2^128`.
    fn div_rem_limb(&self, d: u64) -> (Self, Self) {
        let d = u64_to_u128(d);
        let mut q = vec![0u64; self.limbs.len()];
        let mut r = 0u128;
        for (i, &l) in self.limbs.iter().enumerate().rev() {
            let num = (r << LIMB_BITS) | u64_to_u128(l);
            // `r < d`, so the quotient fits a limb.
            q[i] = low_u64(num / d);
            r = num % d;
        }
        (Self::from_limbs(q), Self::from_limbs(vec![low_u64(r)]))
    }

    /// Algorithm D for a divisor of two limbs or more, no larger than
    /// `self`.
    #[allow(
        clippy::many_single_char_names,
        reason = "Knuth's names, kept so that the steps read against D1 to D8"
    )]
    fn div_rem_long(&self, other: &Self) -> (Self, Self) {
        let n = other.limbs.len();
        let m = self.limbs.len() - n;
        // D1: normalise, so that the divisor's top limb has its top bit set.
        let s = u32_to_usize(other.limbs[n - 1].leading_zeros());
        let v = other.shl_vartime(s).limbs.clone();
        let mut u = self.shl_vartime(s).limbs.clone();
        u.resize(m + n + 1, 0);
        let mut q = vec![0u64; m + 1];
        let base = 1u128 << LIMB_BITS;
        let (v1, v2) = (u64_to_u128(v[n - 1]), u64_to_u128(v[n - 2]));
        // D2 to D7: one quotient limb at a time, from the top.
        for j in (0..=m).rev() {
            // D3: estimate the quotient limb from the top two limbs, then
            // correct it with the divisor's second limb; it is then at most
            // one too large (Knuth, Theorem B).
            let num = (u64_to_u128(u[j + n]) << LIMB_BITS)
                | u64_to_u128(u[j + n - 1]);
            let mut qhat = num / v1;
            let mut rhat = num % v1;
            while qhat >= base
                || qhat * v2 > ((rhat << LIMB_BITS) | u64_to_u128(u[j + n - 2]))
            {
                qhat -= 1;
                rhat += v1;
                if rhat >= base {
                    break;
                }
            }
            // `qhat < 2^64` once the loop is done.
            let mut qhat = low_u64(qhat);
            // D4: multiply and subtract.
            let (mut carry, mut borrow) = (0u64, 0u64);
            for i in 0..n {
                let (lo, hi) = mac(0, qhat, v[i], carry);
                carry = hi;
                let (d, br) = sbb(u[i + j], lo, borrow);
                u[i + j] = d;
                borrow = br;
            }
            let (top, negative) = sbb(u[j + n], carry, borrow);
            u[j + n] = top;
            // D5 and D6: the estimate was one too large; add the divisor back.
            if negative == 1 {
                qhat -= 1;
                let mut c = 0;
                for i in 0..n {
                    let (sum, cc) = adc(u[i + j], v[i], c);
                    u[i + j] = sum;
                    c = cc;
                }
                u[j + n] = u[j + n].wrapping_add(c);
            }
            q[j] = qhat;
        }
        // D8: the remainder is the low n limbs, unnormalised.
        u.truncate(n);
        let r = Self::from_limbs(u).shr_vartime(s);
        (Self::from_limbs(q), r)
    }

    /// The number as a `u128`, when it fits; for tests and small values.
    #[must_use]
    pub fn to_u128_opt(&self) -> Option<u128> {
        match self.limbs.as_slice() {
            [] => Some(0),
            [lo] => Some(u64_to_u128(*lo)),
            [lo, hi] => Some(u64_to_u128(*lo) | (u64_to_u128(*hi) << 64)),
            _ => None,
        }
    }

    /// Its length in bytes, the length of [`BigUint::to_be_bytes`].
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.bits().div_ceil(8)
    }

    /// `self mod m`, or `None` when `m` is zero.
    #[must_use]
    pub fn rem_vartime_opt(&self, m: &Self) -> Option<Self> {
        self.div_rem_vartime(m).ok().map(|(_, r)| r)
    }

    /// The greatest common divisor, by Euclid's algorithm ([TAOCP vol. 2,
    /// section 4.5.2][knuth], Algorithm A). `gcd(a, 0) = a`, so
    /// `gcd(0, 0) = 0`.
    ///
    /// [knuth]: https://www-cs-faculty.stanford.edu/~knuth/taocp.html
    #[must_use]
    pub fn gcd_vartime(&self, other: &Self) -> Self {
        let (mut a, mut b) = (self.clone(), other.clone());
        // Each step replaces (a, b) by (b, a mod b) with b nonzero.
        while let Some(r) = a.rem_vartime_opt(&b) {
            a = core::mem::replace(&mut b, r);
        }
        a
    }

    /// The inverse of `self` modulo `m`: the `x < m` with `self x = 1 mod
    /// m`, by the extended Euclidean algorithm (HAC [Algorithm
    /// 2.142][hac2]), keeping the coefficient reduced modulo `m` so it stays
    /// a natural number. `None` when `gcd(self, m) != 1` or `m` is zero;
    /// modulo 1, the inverse is 0, as `BN_mod_inverse` gives it.
    ///
    /// [hac2]: https://cacr.uwaterloo.ca/hac/about/chap2.pdf
    #[must_use]
    pub fn inverse_mod_vartime_opt(&self, m: &Self) -> Option<Self> {
        let mut r0 = m.clone();
        let mut r1 = self.rem_vartime_opt(m)?;
        let (mut t0, mut t1) =
            (Self::zero(), Self::from_u64(1).rem_vartime_opt(m)?);
        // Invariant: t0 self = r0 and t1 self = r1, modulo m.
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
        (r0 == Self::from_u64(1) || *m == Self::from_u64(1)).then_some(t0)
    }
}

/// A division by zero, which [`BigUint::div_rem_vartime`] refuses.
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

/// The number of a DER natural (an `INTEGER` read as unsigned): both are
/// canonical, so equal numbers give equal values.
impl From<&Natural> for BigUint {
    fn from(n: &Natural) -> Self {
        BigUint::from_be_bytes(n.as_be_bytes())
    }
}

/// The DER natural of a number, for encoding (`Unsigned`).
impl From<&BigUint> for Natural {
    fn from(n: &BigUint) -> Self {
        Natural::from_be_bytes(&n.to_be_bytes())
    }
}

/// The non-negative DER `INTEGER` of a number: what the key and parameter
/// printers take (`ASN1_bn_print` in `baldssl-pkey`), so that a number is
/// printed by the one printer OpenSSL's `-text` is reproduced with.
impl From<&BigUint> for Integer {
    fn from(n: &BigUint) -> Self {
        Integer::from_sign_magnitude(false, &n.to_be_bytes())
    }
}

/// A DER `INTEGER` that is negative, which no natural number is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegativeInteger;

impl core::fmt::Display for NegativeInteger {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("negative integer")
    }
}

/// An invalid input, with this error's message.
impl From<NegativeInteger> for baldssl_core::Error {
    fn from(e: NegativeInteger) -> Self {
        baldssl_core::Error::invalid(e.to_string())
    }
}

/// The number of a non-negative DER `INTEGER`.
///
/// # Errors
///
/// [`NegativeInteger`] when it is negative.
impl TryFrom<&Integer> for BigUint {
    type Error = NegativeInteger;

    fn try_from(n: &Integer) -> Result<Self, NegativeInteger> {
        if n.is_negative() {
            return Err(NegativeInteger);
        }
        Ok(BigUint::from_be_bytes(n.magnitude()))
    }
}

/// From a `u128`, for tests and small values.
impl From<u128> for BigUint {
    fn from(v: u128) -> Self {
        Self::from_limbs(vec![low_u64(v), low_u64(v >> LIMB_BITS)])
    }
}

/// The order of the naturals: by length in limbs, then from the most
/// significant limb down. Variable time.
impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        self.limbs
            .len()
            .cmp(&other.limbs.len())
            .then_with(|| self.limbs.iter().rev().cmp(other.limbs.iter().rev()))
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Only the length: the value may be a secret.
impl core::fmt::Debug for BigUint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BigUint({} bits)", self.bits())
    }
}

/// Overwrites the limbs (best effort, as [`crate::secret`] explains).
impl Wipe for BigUint {
    fn wipe(&mut self) {
        wipe(&mut self.limbs);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for BigUint {
    fn drop(&mut self) {
        self.wipe();
    }
}

pub mod modular;
pub mod prime;

#[cfg(test)]
mod tests;
