//! Arithmetic modulo an odd number known at run time, in Montgomery form
//! (Montgomery, [*Modular multiplication without trial division*][mont],
//! Mathematics of Computation 44 (1985)).
//!
//! A [`Modulus`] `n` of `k` limbs fixes $R = 2^{64 k}$, and a [`Residue`]
//! holds $a R \bmod n$ on exactly `k` limbs. Multiplication is then
//! $\mathrm{REDC}(a R \cdot b R) = a b R$, which divides by $R$ (a shift)
//! instead of by $n$; it needs $n$ odd, so that $n$ is invertible modulo
//! $2^{64}$. The map $a \mapsto a R \bmod n$ is a ring isomorphism from
//! $\mathbb{Z}/n$ onto the residues with these operations, which the tests
//! check against the schoolbook reduction.
//!
//! Multiplication is CIOS (coarsely integrated operand scanning, HAC
//! [chapter 14][hac14], Algorithm 14.36), and it, addition, subtraction and
//! [`Modulus::pow_ct`] are **constant time** in the residues' values: their
//! loops run over `k` limbs whatever the values, and the final conditional
//! subtraction is a constant-time selection, not a branch.
//! [`Modulus::pow_vartime`] is for public exponents (RSA's `e`).
//!
//! A residue may be a secret, so `Debug` shows nothing of it, and its limbs
//! are overwritten on drop.
//!
//! [mont]: https://doi.org/10.1090/S0025-5718-1985-0777282-X
//! [hac14]: https://cacr.uwaterloo.ca/hac/about/chap14.pdf

// Indices are below the modulus' limb count, and limb arithmetic goes
// through u128 or wrapping operations.
#![allow(
    clippy::arithmetic_side_effects,
    reason = "indices are below the modulus' limb count"
)]
#![allow(
    clippy::indexing_slicing,
    reason = "every index is below a length the same function allocated"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "HAC's names (n, k, t, m), kept so the code reads against it"
)]

use baldssl_core::num::{low_u64, u64_to_u128};

use super::{BigUint, LIMB_BITS};
use crate::{
    algebra::natural::{NaturalVartime, SemiringVartime},
    ct::{Choice, select},
    secret::wipe,
};

/// Why a number cannot be a Montgomery modulus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModulusError {
    /// It is even: Montgomery's reduction needs `n` invertible modulo 2.
    Even,
    /// It is below 3: there is no ring worth the name (`n = 1`).
    TooSmall,
}

impl core::fmt::Display for ModulusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ModulusError::Even => "even modulus",
            ModulusError::TooSmall => "modulus below 3",
        })
    }
}

/// An invalid input, with this error's message.
impl From<ModulusError> for baldssl_core::Error {
    fn from(e: ModulusError) -> Self {
        baldssl_core::Error::invalid(e.to_string())
    }
}

/// An odd modulus `n` of `k` limbs, with the constants of Montgomery's
/// reduction: $n' = -n^{-1} \bmod 2^{64}$ and $R^2 \bmod n$.
#[derive(Clone)]
pub struct Modulus {
    /// `n`, little-endian, `k` limbs, the top one nonzero.
    n: Vec<u64>,
    /// $-n^{-1} \bmod 2^{64}$.
    n_prime: u64,
    /// $R^2 \bmod n$, on `k` limbs.
    r2: Vec<u64>,
    /// `n` as a number, for reductions.
    value: BigUint,
}

/// $a R \bmod n$ for a [`Modulus`] `n`, on exactly its `k` limbs.
#[derive(Clone, PartialEq, Eq)]
pub struct Residue {
    limbs: Vec<u64>,
}

/// Nothing of the value, which may be a secret.
impl core::fmt::Debug for Residue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Residue({} limbs)", self.limbs.len())
    }
}

/// Overwrites the limbs (best effort, as [`crate::secret`] explains).
impl Drop for Residue {
    fn drop(&mut self) {
        wipe(&mut self.limbs);
    }
}

/// The steps of Newton's iteration $x \mapsto x (2 - n x)$, each of which
/// doubles the bits of $n^{-1} \bmod 2^{64}$ that $x$ has right, from the one
/// bit of $x = 1$ (which is $n^{-1} \bmod 2$, $n$ odd): $2^6 = 64$.
const NEWTON_STEPS: usize = 6;

/// `n^{-1} mod 2^64` for an odd `n`, by Newton's iteration (Hensel
/// lifting).
fn inverse_mod_word(n: u64) -> u64 {
    let mut x = 1u64;
    for _ in 0..NEWTON_STEPS {
        x = x.wrapping_mul(2u64.wrapping_sub(n.wrapping_mul(x)));
    }
    x
}

/// `t - n` on `t.len()` limbs, and whether it borrowed (`t < n`).
fn sub_limbs(t: &[u64], n: &[u64]) -> (Vec<u64>, Choice) {
    let mut out = Vec::with_capacity(t.len());
    let mut borrow = 0u64;
    for (i, &a) in t.iter().enumerate() {
        let b = n.get(i).copied().unwrap_or(0);
        let d = u64_to_u128(a)
            .wrapping_sub(u64_to_u128(b))
            .wrapping_sub(u64_to_u128(borrow));
        out.push(low_u64(d));
        borrow = low_u64(d >> LIMB_BITS) & 1;
    }
    (out, Choice::from_bit(borrow))
}

/// `t` if `t < n`, else `t - n`, on the first `k` limbs, without a branch;
/// `t < 2n` on `k + 1` limbs.
fn reduce_once(t: &[u64], n: &[u64]) -> Vec<u64> {
    let (d, below) = sub_limbs(t, n);
    let k = n.len();
    (0..k).map(|i| select(d[i], t[i], below)).collect()
}

impl Modulus {
    /// The modulus `n`, with its constants.
    ///
    /// # Errors
    ///
    /// [`ModulusError::Even`] for an even `n`, [`ModulusError::TooSmall`]
    /// for `n < 3`.
    pub fn new(n: &BigUint) -> Result<Self, ModulusError> {
        if *n < BigUint::from_u64(3) {
            return Err(ModulusError::TooSmall);
        }
        if !n.bit_vartime(0) {
            return Err(ModulusError::Even);
        }
        let limbs = n.limbs.clone();
        let k = limbs.len();
        let n_prime = inverse_mod_word(limbs[0]).wrapping_neg();
        // R^2 = 2^(128 k), reduced by division: the modulus is public, and
        // at least 3, so the zero of a division by zero is never reached.
        let r2 = BigUint::from_u64(1)
            .shl_vartime(2 * LIMB_BITS * k)
            .div_rem_vartime(n)
            .map_or_else(|_| BigUint::zero(), |(_, r)| r);
        let mut r2_limbs = r2.limbs.clone();
        r2_limbs.resize(k, 0);
        Ok(Modulus {
            n: limbs,
            n_prime,
            r2: r2_limbs,
            value: n.clone(),
        })
    }

    /// The modulus, as a number.
    #[must_use]
    pub fn value(&self) -> &BigUint {
        &self.value
    }

    /// $\mathrm{REDC}(a b) = a b R^{-1} \bmod n$, by CIOS (HAC Algorithm
    /// 14.36): one limb of `a` at a time, add its product with `b`, then a
    /// multiple of `n` that clears the low limb, and shift. The result is
    /// below `2n` before the final, branch-free subtraction.
    fn mont_mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let k = self.n.len();
        let mut t = vec![0u64; k + 2];
        for &ai in a {
            // t += ai b
            let mut carry = 0u64;
            for j in 0..k {
                let s = u64_to_u128(t[j])
                    + u64_to_u128(ai) * u64_to_u128(b[j])
                    + u64_to_u128(carry);
                t[j] = low_u64(s);
                carry = low_u64(s >> LIMB_BITS);
            }
            let s = u64_to_u128(t[k]) + u64_to_u128(carry);
            t[k] = low_u64(s);
            t[k + 1] = low_u64(s >> LIMB_BITS);
            // t += m n with m = t[0] n' mod 2^64, which makes t[0] zero.
            let m = t[0].wrapping_mul(self.n_prime);
            let s = u64_to_u128(t[0]) + u64_to_u128(m) * u64_to_u128(self.n[0]);
            let mut carry = low_u64(s >> LIMB_BITS);
            for j in 1..k {
                let s = u64_to_u128(t[j])
                    + u64_to_u128(m) * u64_to_u128(self.n[j])
                    + u64_to_u128(carry);
                t[j - 1] = low_u64(s);
                carry = low_u64(s >> LIMB_BITS);
            }
            let s = u64_to_u128(t[k]) + u64_to_u128(carry);
            t[k - 1] = low_u64(s);
            let s = u64_to_u128(t[k + 1]) + (s >> LIMB_BITS);
            t[k] = low_u64(s);
            t[k + 1] = 0;
        }
        let out = reduce_once(&t[..=k], &self.n);
        wipe(&mut t);
        out
    }

    /// $a R \bmod n$: `a` reduced modulo `n` (variable time in `a`'s
    /// length), then into Montgomery form by $\mathrm{REDC}(a \cdot R^2)$.
    #[must_use]
    pub fn residue(&self, a: &BigUint) -> Residue {
        // The modulus is at least 3, so the division cannot fail.
        let reduced = a
            .div_rem_vartime(&self.value)
            .map_or_else(|_| BigUint::zero(), |(_, r)| r);
        let mut limbs = reduced.limbs.clone();
        limbs.resize(self.n.len(), 0);
        let out = Residue {
            limbs: self.mont_mul(&limbs, &self.r2),
        };
        wipe(&mut limbs);
        out
    }

    /// The number a residue stands for: $\mathrm{REDC}(a R) = a$.
    #[must_use]
    pub fn value_of(&self, x: &Residue) -> BigUint {
        let mut one = vec![0u64; self.n.len()];
        one[0] = 1;
        BigUint::from_limbs(self.mont_mul(&x.limbs, &one))
    }

    /// The residue of 1, $R \bmod n$.
    #[must_use]
    pub fn one(&self) -> Residue {
        self.residue(&BigUint::from_u64(1))
    }

    /// $x y$, constant time.
    #[must_use]
    pub fn mul_ct(&self, x: &Residue, y: &Residue) -> Residue {
        Residue {
            limbs: self.mont_mul(&x.limbs, &y.limbs),
        }
    }

    /// $x + y$, constant time: the sum is below $2n$, so one branch-free
    /// subtraction reduces it.
    #[must_use]
    pub fn add_ct(&self, x: &Residue, y: &Residue) -> Residue {
        let k = self.n.len();
        let mut sum = Vec::with_capacity(k + 1);
        let mut carry = 0u64;
        for i in 0..k {
            let s = u64_to_u128(x.limbs[i])
                + u64_to_u128(y.limbs[i])
                + u64_to_u128(carry);
            sum.push(low_u64(s));
            carry = low_u64(s >> LIMB_BITS);
        }
        sum.push(carry);
        let out = reduce_once(&sum, &self.n);
        wipe(&mut sum);
        Residue { limbs: out }
    }

    /// $x - y$, constant time: subtract, then add `n` back under a mask
    /// when it borrowed.
    #[must_use]
    pub fn sub_ct(&self, x: &Residue, y: &Residue) -> Residue {
        let (mut d, borrowed) = sub_limbs(&x.limbs, &y.limbs);
        let mask = borrowed.mask();
        let mut carry = 0u64;
        for (i, limb) in d.iter_mut().enumerate() {
            let s = u64_to_u128(*limb)
                + u64_to_u128(self.n[i] & mask)
                + u64_to_u128(carry);
            *limb = low_u64(s);
            carry = low_u64(s >> LIMB_BITS);
        }
        Residue { limbs: d }
    }

    /// $x^e$ for a secret exponent, constant time in `e` and `x` over
    /// `bits` bits of `e` (pass the bit length of the group's order, a
    /// public bound): the Montgomery ladder, with `(r0, r1)` at $(x^m,
    /// x^{m+1})$ for the bits `m` read so far, swapped by constant-time
    /// selection. Bits of `e` above `bits` are ignored.
    #[must_use]
    pub fn pow_ct(&self, x: &Residue, e: &BigUint, bits: usize) -> Residue {
        let mut r0 = self.one();
        let mut r1 = x.clone();
        for i in (0..bits).rev() {
            // The position is public; the bit, read without a branch, is not.
            let limb = e.limbs.get(i / LIMB_BITS).copied().unwrap_or(0);
            let bit = Choice::from_bit((limb >> (i % LIMB_BITS)) & 1);
            cswap(&mut r0, &mut r1, bit);
            r1 = self.mul_ct(&r0, &r1);
            r0 = self.mul_ct(&r0, &r0);
            cswap(&mut r0, &mut r1, bit);
        }
        r0
    }

    /// $x^e$ for a public exponent, by left-to-right square-and-multiply:
    /// it branches on the bits of `e`.
    #[must_use]
    pub fn pow_vartime(&self, x: &Residue, e: &BigUint) -> Residue {
        let mut acc = self.one();
        for i in (0..e.bits()).rev() {
            acc = self.mul_ct(&acc, &acc);
            if e.bit_vartime(i) {
                acc = self.mul_ct(&acc, x);
            }
        }
        acc
    }
}

/// Swaps `a` and `b` when `choice` is set, without branching on it.
fn cswap(a: &mut Residue, b: &mut Residue, choice: Choice) {
    let mask = choice.mask();
    for (x, y) in a.limbs.iter_mut().zip(b.limbs.iter_mut()) {
        let t = (*x ^ *y) & mask;
        *x ^= t;
        *y ^= t;
    }
}

#[cfg(test)]
mod tests;
