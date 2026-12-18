//! Natural numbers of any size, for RSA, DSA and finite-field
//! Diffie-Hellman, whose moduli have thousands of bits and a size known
//! only at run time.
//!
//! [`BigUint`] is a natural number, stored as **little-endian** 64-bit
//! limbs in canonical form: no zero high limb, so zero is the empty vector,
//! and two equal numbers have equal limbs. Its structure is in traits, so
//! that code can ask for the part it uses:
//!
//! - its representations, each a pair of a canonical writer and a reader
//!   (see [`crate::numeral`] for their laws): the minimal **big-endian**
//!   bytes ([`Encodable`], [`Decodable`]), as DER INTEGERs and RSA keys
//!   write it, the lenient and padded bytes ([`BigEndianBytes`]),
//!   hexadecimal ([`ToHex`], [`FromHex`]) and decimal ([`ToDecimal`],
//!   [`FromDecimal`]) numerals, and the machine words (`From<u8>` to
//!   `From<u128>`, `TryFrom<&BigUint>` back), and the DER `INTEGER`s
//!   (`From`, `TryFrom`);
//! - its neutral elements ([`Zero`], [`One`]);
//! - its arithmetic ([`BigUintVartime`]): the commutative semiring
//!   $(\mathbb{N}, +, \times, 0, 1)$ with truncated subtraction refused
//!   rather than clamped ([`BigUintVartime::sub_vartime_opt`]), shifts, and
//!   division; with `Ord`, the total order.
//!
//! The operations are schoolbook (Handbook of Applied Cryptography,
//! [chapter 14][hac14], Algorithms 14.7, 14.9 and 14.12), and division is
//! Knuth's Algorithm D (HAC Algorithm 14.20). Their running time depends
//! on the operands, hence the `_vartime` in their names. Secret values go
//! through the modular types built on this one, which fix the width.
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

use crate::ct::ChoiceVartime;
use core::cmp::Ordering;

use baldssl_core::{
    der::{Integer, syntax::Natural},
    encoding::{Decodable, Encodable, InvalidEncoding},
    num::{low_u64, u32_to_usize, u64_to_u128},
};

use crate::{
    algebra::neutral::{One, Zero},
    ct::{Choice, Vartime},
    numeral::{
        BigEndianBytes, FromDecimal, FromHex, InvalidNumeral, ToDecimal, ToHex,
    },
    secret::{Wipe, wipe},
};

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
/// The radix of a decimal digit.
const DECIMAL_RADIX: u32 = 10;
/// $10^{19}$, the largest power of ten below $2^{64}$: a limb's worth of
/// decimal digits.
const DECIMAL_CHUNK: u64 = 10_000_000_000_000_000_000;
/// The decimal digits of [`DECIMAL_CHUNK`] minus one, nineteen.
const DECIMAL_CHUNK_DIGITS: usize = 19;
/// The hexadecimal digits of one limb: 64 bits of 4 each.
const HEX_DIGITS: usize =
    LIMB_BITS / baldssl_core::num::u32_to_usize(HEX_DIGIT_BITS);

impl BigUint {
    /// The number of these little-endian limbs, made canonical.
    fn from_limbs(mut limbs: Vec<u64>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        BigUint { limbs }
    }

    /// `self m + a`, one pass over the limbs: the step of Horner's rule.
    fn mul_add_limb(&self, m: u64, a: u64) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = a;
        for &l in &self.limbs {
            let (lo, hi) = mac(0, l, m, carry);
            out.push(lo);
            carry = hi;
        }
        out.push(carry);
        Self::from_limbs(out)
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
}

impl crate::sealed::Sealed for BigUint {}

/// Zero is the empty limb vector. The predicate reads only the number of
/// limbs, which a `BigUint` does not hide.
impl Zero for BigUint {
    fn zero() -> Self {
        BigUint { limbs: Vec::new() }
    }

    fn is_zero(&self) -> Choice {
        Choice::from_bit(u64::from(self.limbs.is_empty()))
    }
}

impl One for BigUint {
    fn one() -> Self {
        Self::from_limbs(vec![1])
    }
}

impl Vartime for BigUint {}

/// The minimal big-endian bytes, the canonical base-256 numeral: no leading
/// zero byte, and none at all for zero, as DER INTEGERs and RSA keys write
/// a natural.
impl Encodable for BigUint {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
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
}

/// The inverse of [`Encodable::encode`]: canonical, so a leading zero byte
/// is refused. [`BigEndianBytes::from_be_bytes`] is the lenient reader,
/// which accepts it; the two differ exactly there.
impl Decodable for BigUint {
    type Error = InvalidEncoding;

    fn decode(bytes: &[u8]) -> Result<Self, InvalidEncoding> {
        match bytes.first() {
            Some(0) => Err(InvalidEncoding),
            _ => Ok(Self::from_be_bytes(bytes)),
        }
    }
}

impl BigEndianBytes for BigUint {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let limbs = bytes
            .rchunks(LIMB_BYTES)
            .map(|chunk| {
                chunk.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
            })
            .collect();
        Self::from_limbs(limbs)
    }

    fn to_be_bytes_padded_opt(&self, len: usize) -> Option<Vec<u8>> {
        let minimal = self.encode();
        let pad = len.checked_sub(minimal.len())?;
        let mut out = vec![0u8; pad];
        out.extend_from_slice(&minimal);
        Some(out)
    }

    fn byte_len(&self) -> usize {
        self.bits().div_ceil(8)
    }
}

/// Sixteen digits a limb, read a limb at a time from the least significant
/// end.
impl FromHex for BigUint {
    fn from_hex(hex: &str) -> Result<Self, InvalidNumeral> {
        if hex.is_empty() {
            return Err(InvalidNumeral);
        }
        let mut limbs = Vec::with_capacity(hex.len().div_ceil(HEX_DIGITS));
        for chunk in hex.as_bytes().rchunks(HEX_DIGITS) {
            let mut limb = 0u64;
            for &c in chunk {
                let digit =
                    char::from(c).to_digit(HEX_RADIX).ok_or(InvalidNumeral)?;
                limb = (limb << HEX_DIGIT_BITS) | u64::from(digit);
            }
            limbs.push(limb);
        }
        Ok(Self::from_limbs(limbs))
    }
}

/// The top limb without leading zeros, then every other limb on its sixteen
/// digits.
impl ToHex for BigUint {
    fn to_hex(&self) -> String {
        let mut limbs = self.limbs.iter().rev();
        let Some(top) = limbs.next() else {
            return String::from("0");
        };
        core::iter::once(format!("{top:x}"))
            .chain(limbs.map(|l| format!("{l:0HEX_DIGITS$x}")))
            .collect()
    }
}

/// Horner's rule, a digit at a time: `acc = 10 acc + d`.
impl FromDecimal for BigUint {
    fn from_decimal(decimal: &str) -> Result<Self, InvalidNumeral> {
        if decimal.is_empty() {
            return Err(InvalidNumeral);
        }
        decimal.chars().try_fold(Self::zero(), |acc, c| {
            let digit = c.to_digit(DECIMAL_RADIX).ok_or(InvalidNumeral)?;
            Ok(acc.mul_add_limb(u64::from(DECIMAL_RADIX), u64::from(digit)))
        })
    }
}

/// Division by $10^{19}$, the largest power of ten in a limb: each
/// remainder is nineteen digits, the last quotient's without leading zeros.
impl ToDecimal for BigUint {
    fn to_decimal(&self) -> String {
        let mut chunks = Vec::new();
        let mut rest = self.clone();
        while !rest.is_zero().to_bool_vartime() {
            let (q, r) = rest.div_rem_limb(DECIMAL_CHUNK);
            // A zero remainder is the empty limb vector: its value is 0.
            chunks.push(r.limbs.first().copied().unwrap_or(0));
            rest = q;
        }
        let mut chunks = chunks.iter().rev();
        let Some(top) = chunks.next() else {
            return String::from("0");
        };
        core::iter::once(format!("{top}"))
            .chain(chunks.map(|c| format!("{c:0DECIMAL_CHUNK_DIGITS$}")))
            .collect()
    }
}

/// The arithmetic of the natural numbers: the commutative semiring
/// $(\mathbb{N}, +, \times, 0, 1)$, subtraction where the result is a
/// natural, shifts, and Euclidean division.
///
/// Laws: those of a commutative semiring; `sub_vartime_opt(a + b, b) ==
/// Some(a)`, and `None` when the subtrahend is larger; `shl_vartime(a, k) ==
/// a 2^k` and `shr_vartime(a, k) == floor(a / 2^k)`; `div_rem_vartime(a,
/// b) == (q, r)` with `a == q b + r` and `r < b`, for `b > 0`.
///
/// Variable time: the running time depends on the operands' lengths in
/// limbs, and in division and comparison on their values, so these are for
/// public numbers. Secret values go through [`modular`]'s constant-time
/// residues.
pub trait BigUintVartime: crate::sealed::Sealed + Vartime + Sized {
    /// Whether bit `i` (from the least significant, 0) is set.
    #[must_use]
    fn bit_vartime(&self, i: usize) -> bool;

    /// `self + other`.
    #[must_use]
    fn add_vartime(&self, other: &Self) -> Self;

    /// `self - other`, or `None` when `other` is larger: a natural number
    /// has no negative, and clamping at zero would hide the error.
    #[must_use]
    fn sub_vartime_opt(&self, other: &Self) -> Option<Self>;

    /// `self * other`, the schoolbook product (HAC Algorithm 14.12).
    #[must_use]
    fn mul_vartime(&self, other: &Self) -> Self;

    /// `self * 2^bits`.
    #[must_use]
    fn shl_vartime(&self, bits: usize) -> Self;

    /// `self / 2^bits`, rounded down.
    #[must_use]
    fn shr_vartime(&self, bits: usize) -> Self;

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
    fn div_rem_vartime(
        &self,
        other: &Self,
    ) -> Result<(Self, Self), DivisionByZero>;

    /// `self mod other`: the remainder of [`BigUint::div_rem_vartime`].
    ///
    /// # Errors
    ///
    /// [`DivisionByZero`] when `other` is zero.
    fn rem_vartime(&self, other: &Self) -> Result<Self, DivisionByZero>;

    /// The greatest common divisor, by Euclid's algorithm ([TAOCP vol. 2,
    /// section 4.5.2][knuth], Algorithm A). `gcd(a, 0) = a`, so
    /// `gcd(0, 0) = 0`.
    ///
    /// [knuth]: https://www-cs-faculty.stanford.edu/~knuth/taocp.html
    #[must_use]
    fn gcd_vartime(&self, other: &Self) -> Self;

    /// The inverse of `self` modulo `m`: the `x < m` with `self x = 1 mod
    /// m`, by the extended Euclidean algorithm ([HAC][hac2] Algorithm
    /// 2.142), keeping the coefficient reduced modulo `m` so that it stays
    /// a natural number. `None` when `gcd(self, m) != 1` or `m` is zero;
    /// modulo 1, the inverse is 0, as `BN_mod_inverse` gives it.
    ///
    /// [hac2]: https://cacr.uwaterloo.ca/hac/about/chap2.pdf
    #[must_use]
    fn inverse_mod_vartime_opt(&self, m: &Self) -> Option<Self>;
}

impl BigUintVartime for BigUint {
    fn bit_vartime(&self, i: usize) -> bool {
        self.limbs
            .get(i / LIMB_BITS)
            .is_some_and(|l| (l >> (i % LIMB_BITS)) & 1 == 1)
    }

    fn add_vartime(&self, other: &Self) -> Self {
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

    fn sub_vartime_opt(&self, other: &Self) -> Option<Self> {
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

    fn mul_vartime(&self, other: &Self) -> Self {
        if (self.is_zero() | other.is_zero()).to_bool_vartime() {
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

    fn shl_vartime(&self, bits: usize) -> Self {
        if self.is_zero().to_bool_vartime() {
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

    fn shr_vartime(&self, bits: usize) -> Self {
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

    fn div_rem_vartime(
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

    fn rem_vartime(&self, other: &Self) -> Result<Self, DivisionByZero> {
        self.div_rem_vartime(other).map(|(_, r)| r)
    }

    fn gcd_vartime(&self, other: &Self) -> Self {
        let mut a = self.clone();
        let mut b = other.clone();
        // (a, b) becomes (b, a mod b) while b is nonzero: the division by
        // zero ends the loop.
        while let Ok(r) = a.rem_vartime(&b) {
            a = core::mem::replace(&mut b, r);
        }
        a
    }

    fn inverse_mod_vartime_opt(&self, m: &Self) -> Option<Self> {
        let one = Self::one();
        // Both remainders fail only on a zero m, which has no inverse.
        let mut r0 = m.clone();
        let mut r1 = self.rem_vartime(m).ok()?;
        let mut t0 = Self::zero();
        let mut t1 = one.rem_vartime(m).ok()?;
        // Invariant: t0 self = r0 and t1 self = r1, modulo m.
        while !r1.is_zero().to_bool_vartime() {
            // r1 is nonzero here, and m is nonzero, so no division fails;
            // qt is below m, so m - qt exists.
            let (q, r) = r0.div_rem_vartime(&r1).ok()?;
            r0 = core::mem::replace(&mut r1, r);
            // t0 - q t1 mod m, as t0 + (m - (q t1 mod m)) mod m.
            let next = {
                let qt = q.mul_vartime(&t1).rem_vartime(m).ok()?;
                let minus_qt = m.sub_vartime_opt(&qt)?;
                t0.add_vartime(&minus_qt).rem_vartime(m).ok()?
            };
            t0 = core::mem::replace(&mut t1, next);
        }
        let invertible = r0 == one || *m == one;
        invertible.then_some(t0)
    }
}

/// A division by zero, which [`BigUintVartime::div_rem_vartime`] refuses.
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
        Natural::from_be_bytes(&n.encode())
    }
}

/// The non-negative DER `INTEGER` of a number: what the key and parameter
/// printers take (`ASN1_bn_print` in `baldssl-pkey`), so that a number is
/// printed by the one printer OpenSSL's `-text` is reproduced with.
impl From<&BigUint> for Integer {
    fn from(n: &BigUint) -> Self {
        Integer::from_sign_magnitude(false, &n.encode())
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

/// A number too large for the machine word it was converted to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WordOverflow;

impl core::fmt::Display for WordOverflow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("number too large for the machine word")
    }
}

/// An invalid input, with this error's message.
impl From<WordOverflow> for baldssl_core::Error {
    fn from(e: WordOverflow) -> Self {
        baldssl_core::Error::invalid(e.to_string())
    }
}

// The machine words. `From<uW>` is the inclusion of $[0, 2^W)$ in
// $\mathbb{N}$: injective, monotone, and additive where the word sum does not
// overflow. `TryFrom<&BigUint> for uW` is its retraction: `Ok` exactly on
// the image (below $2^W$), where it inverts the inclusion, and
// `WordOverflow` elsewhere. The inclusions commute with the widenings of the
// words (`u8` into `u64` into `BigUint` is `u8` into `BigUint`), which is how
// the narrow ones are written.

/// The number `v`.
impl From<u8> for BigUint {
    fn from(v: u8) -> Self {
        Self::from(u64::from(v))
    }
}

/// The number `v`.
impl From<u16> for BigUint {
    fn from(v: u16) -> Self {
        Self::from(u64::from(v))
    }
}

/// The number `v`.
impl From<u32> for BigUint {
    fn from(v: u32) -> Self {
        Self::from(u64::from(v))
    }
}

/// The number `v`, one limb.
impl From<u64> for BigUint {
    fn from(v: u64) -> Self {
        Self::from_limbs(vec![v])
    }
}

/// The number `v`, two limbs.
impl From<u128> for BigUint {
    fn from(v: u128) -> Self {
        Self::from_limbs(vec![low_u64(v), low_u64(v >> LIMB_BITS)])
    }
}

/// The number as a `u8`, when it is below $2^8$.
impl TryFrom<&BigUint> for u8 {
    type Error = WordOverflow;

    fn try_from(n: &BigUint) -> Result<Self, WordOverflow> {
        u64::try_from(n).and_then(|v| u8::try_from(v).map_err(|_| WordOverflow))
    }
}

/// The number as a `u16`, when it is below $2^{16}$.
impl TryFrom<&BigUint> for u16 {
    type Error = WordOverflow;

    fn try_from(n: &BigUint) -> Result<Self, WordOverflow> {
        u64::try_from(n)
            .and_then(|v| u16::try_from(v).map_err(|_| WordOverflow))
    }
}

/// The number as a `u32`, when it is below $2^{32}$.
impl TryFrom<&BigUint> for u32 {
    type Error = WordOverflow;

    fn try_from(n: &BigUint) -> Result<Self, WordOverflow> {
        u64::try_from(n)
            .and_then(|v| u32::try_from(v).map_err(|_| WordOverflow))
    }
}

/// The number as a `u64`, when it is at most one limb.
impl TryFrom<&BigUint> for u64 {
    type Error = WordOverflow;

    fn try_from(n: &BigUint) -> Result<Self, WordOverflow> {
        match n.limbs.as_slice() {
            [] => Ok(0),
            [lo] => Ok(*lo),
            _ => Err(WordOverflow),
        }
    }
}

/// The number as a `u128`, when it is at most two limbs.
impl TryFrom<&BigUint> for u128 {
    type Error = WordOverflow;

    fn try_from(n: &BigUint) -> Result<Self, WordOverflow> {
        match n.limbs.as_slice() {
            [] => Ok(0),
            [lo] => Ok(u64_to_u128(*lo)),
            [lo, hi] => Ok(u64_to_u128(*lo) | (u64_to_u128(*hi) << LIMB_BITS)),
            _ => Err(WordOverflow),
        }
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
