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
//! [chapter 14][hac14], Algorithms 14.7, 14.9 and 14.12). Their running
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

use baldssl_core::num::{low_u64, u32_to_usize, u64_to_u128};

use crate::secret::wipe;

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
impl Drop for BigUint {
    fn drop(&mut self) {
        wipe(&mut self.limbs);
    }
}

#[cfg(test)]
mod tests;
