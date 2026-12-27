//! Arithmetic modulo an odd number known at run time, in Montgomery form
//! (Montgomery, [*Modular multiplication without trial division*][mont],
//! Mathematics of Computation 44 (1985)).
//!
//! A [`Modulus`] `n` of `k` limbs fixes $R = 2^{64 k}$, and a [`Residue`]
//! holds $a R \bmod n$ on exactly `k` limbs, with the modulus it belongs
//! to. Multiplication is then $\mathrm{REDC}(a R \cdot b R) = a b R$, where
//! REDC (Montgomery reduction) divides by $R$ (a shift) instead of by $n$;
//! it needs $n$ odd, so that $n$ is invertible modulo $2^{64}$. The map
//! $a \mapsto a R \bmod n$ is a ring isomorphism from $\mathbb{Z}/n$ onto the
//! residues with these operations, which the tests check against the
//! schoolbook reduction.
//!
//! The ring's operations are two traits, as the group's are
//! ([`crate::algebra::group`]): [`ResidueCt`], constant time in the
//! residues' values, for secrets, and [`ResidueVartime`], for public values
//! only. A residue knows its modulus, so combining residues of two moduli is
//! a [`ModulusMismatch`], never a wrong value.
//!
//! Multiplication is CIOS (coarsely integrated operand scanning; HAC, the
//! Handbook of Applied Cryptography, [chapter 14][hac14], Algorithm 14.36).
//! It, addition, subtraction and the ladder of [`ResidueCt::pow_ct`] run
//! over `k` limbs whatever the values, and the final conditional
//! subtraction is a constant-time selection, not a branch.
//!
//! A residue may be a secret, so `Debug` shows nothing of it, it compares
//! only by [`CtEq`], and its limbs are wiped on drop.
//!
//! [mont]: https://doi.org/10.1090/S0025-5718-1985-0777282-X
//! [hac14]: https://cacr.uwaterloo.ca/hac/about/chap14.pdf

#![allow(
    clippy::arithmetic_side_effects,
    reason = "limb arithmetic in u128, where a product of two limbs plus two \
              limbs is at most 2^128 - 1, and index arithmetic below k + 2"
)]
#![allow(
    clippy::indexing_slicing,
    reason = "every residue of a modulus has exactly its k limbs (its \
              constructors make it so, and the operations check the \
              modulus), and buffers allocated here have k + 2"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "HAC's names (n, k, t, m), kept so the code reads against it"
)]

use baldssl_core::num::{low_u64, u64_to_u128};

use core::marker::PhantomData;

use super::{BigUint, LIMB_BITS};
use crate::{
    algebra::natural::NaturalVartime,
    ct::{Choice, ConstantTime, CtEq, CtSwap, Vartime, is_zero, select},
    secret::{Wipe, wipe},
};

pub mod kernel;

use kernel::{Portable, ResidueKernel};

/// The smallest modulus: below 3 there is no ring worth the name (`n = 1`
/// is the zero ring, and `n = 2` is even).
const MIN_MODULUS: u64 = 3;

/// Why a number cannot be a Montgomery modulus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModulusError {
    /// It is even: Montgomery's reduction needs `n` invertible modulo 2.
    Even,
    /// It is below 3 (`MIN_MODULUS`).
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

impl core::error::Error for ModulusError {}

/// An invalid input, with this error's message.
impl From<ModulusError> for baldssl_core::Error {
    fn from(e: ModulusError) -> Self {
        baldssl_core::Error::invalid(e.to_string())
    }
}

/// Two residues of different moduli, combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModulusMismatch;

impl core::fmt::Display for ModulusMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("residues of different moduli")
    }
}

/// An invalid input, with this error's message.
impl From<ModulusMismatch> for baldssl_core::Error {
    fn from(e: ModulusMismatch) -> Self {
        baldssl_core::Error::invalid(e.to_string())
    }
}

/// An odd modulus `n` of `k` limbs, with the constants of Montgomery's
/// reduction: $n' = -n^{-1} \bmod 2^{64}$ and $R^2 \bmod n$.
///
/// The modulus must be public. [`Modulus::new`] and
/// [`ModulusVartime::residue_vartime`] divide by `n`, and the time a division takes
/// depends on its divisor; two moduli compare limb by limb with an early
/// exit. So a secret modulus, such as one of the primes of an RSA key, leaks
/// through them. Only the operations of [`ResidueCt`] are constant time, and
/// in the residues' values, not in `n`.
///
/// `K` is the kernel of the residues' arithmetic, [`Portable`] by default:
/// [`Modulus::new`] makes one with it, [`Modulus::with_kernel`] with
/// another.
#[derive(Clone)]
pub struct Modulus<K = Portable> {
    /// `n`, little-endian, `k` limbs, the top one nonzero.
    n: Vec<u64>,
    /// $-n^{-1} \bmod 2^{64}$.
    n_prime: u64,
    /// $R^2 \bmod n$, little-endian, on `k` limbs.
    r2: Vec<u64>,
    /// `n` as a number, for reductions.
    value: BigUint,
    /// Marks the kernel `K`; holds no data.
    _kernel: PhantomData<K>,
}

/// $a R \bmod n$ for a [`Modulus`] `n`: exactly its `k` limbs,
/// little-endian, and the modulus they are a residue of.
pub struct Residue<'m, K = Portable> {
    /// The modulus $n$.
    modulus: &'m Modulus<K>,
    /// $a R \bmod n$, `k` limbs, little-endian, less than $n$.
    limbs: Vec<u64>,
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

/// `t - n` on `t.len()` limbs, and whether it borrowed (`t < n`). `n` may
/// be one limb shorter than `t` (the sum of two residues, or CIOS's `t`).
fn sub_limbs(t: &[u64], n: &[u64]) -> (Vec<u64>, Choice) {
    let mut out = Vec::with_capacity(t.len());
    let mut borrow = 0u64;
    for (i, &a) in t.iter().enumerate() {
        // The limbs of `n` past its end are zero: it is the same number.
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
    let (mut d, below) = sub_limbs(t, n);
    let out = (0..n.len()).map(|i| select(d[i], t[i], below)).collect();
    wipe(&mut d);
    out
}

impl Modulus {
    /// The modulus `n`, with its constants and the [`Portable`] kernel:
    /// variable time in `n`, which must be public (`R^2 mod n` is a
    /// division by `n`).
    ///
    /// # Errors
    ///
    /// [`ModulusError::Even`] for an even `n`, [`ModulusError::TooSmall`]
    /// for `n < 3`.
    #[must_use = "a modulus that is not checked may be an error"]
    pub fn new(n: &BigUint) -> Result<Self, ModulusError> {
        Self::with_kernel(n)
    }
}

impl<K> Modulus<K>
where
    K: ResidueKernel,
{
    /// The modulus `n`, with its constants and the kernel `K`: variable
    /// time in `n`, as [`Modulus::new`].
    ///
    /// # Errors
    ///
    /// [`ModulusError::Even`] for an even `n`, [`ModulusError::TooSmall`]
    /// for `n < 3`.
    #[must_use = "a modulus that is not checked may be an error"]
    pub fn with_kernel(n: &BigUint) -> Result<Self, ModulusError> {
        if *n < BigUint::from(MIN_MODULUS) {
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
        let r2 = BigUint::from(1u64)
            .shl_vartime(2 * LIMB_BITS * k)
            .rem_vartime(n)
            .unwrap_or_default();
        let mut r2_limbs = r2.limbs.clone();
        r2_limbs.resize(k, 0);
        Ok(Modulus {
            n: limbs,
            n_prime,
            r2: r2_limbs,
            value: n.clone(),
            _kernel: PhantomData,
        })
    }

    /// The modulus, as a number.
    #[must_use]
    pub fn value(&self) -> &BigUint {
        &self.value
    }

    /// The residue of these `k` limbs, already in Montgomery form.
    fn residue_of(&self, limbs: Vec<u64>) -> Residue<'_, K> {
        Residue {
            modulus: self,
            limbs,
        }
    }

    /// Whether `self` and `other` are the same modulus: the same value,
    /// which is public, so the comparison may take variable time.
    fn same_as(&self, other: &Self) -> bool {
        core::ptr::eq(self, other) || self.n == other.n
    }

    /// $\mathrm{REDC}(a b) = a b R^{-1} \bmod n$, by the kernel, for `a`
    /// and `b` of `k` limbs.
    fn mont_mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        K::mul(&self.n, self.n_prime, a, b)
    }
}

impl<'m, K> Residue<'m, K>
where
    K: ResidueKernel,
{
    /// The modulus this is a residue of.
    #[must_use]
    pub fn modulus(&self) -> &'m Modulus<K> {
        self.modulus
    }

    /// The Montgomery form's limbs, the modulus's limbs and
    /// $-n^{-1} \bmod 2^{64}$, for the checks of the kernels' laws.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn kernel_inputs(&self) -> (&[u64], &[u64], u64) {
        (&self.limbs, &self.modulus.n, self.modulus.n_prime)
    }

    /// The modulus of `self` and `other`, when they share one.
    fn common(&self, other: &Self) -> Result<&'m Modulus<K>, ModulusMismatch> {
        if self.modulus.same_as(other.modulus) {
            Ok(self.modulus)
        } else {
            Err(ModulusMismatch)
        }
    }

    /// $x y$ for two residues of this modulus, constant time.
    fn mul_same(&self, other: &Self) -> Self {
        self.modulus
            .residue_of(self.modulus.mont_mul(&self.limbs, &other.limbs))
    }
}

/// The ring $\mathbb{Z}/n$ on residues, constant time in their values: for
/// secrets. Its laws are the commutative ring axioms, and
/// [`ResidueCt::pow_ct`] is the monoid action of the exponents,
/// $x^{a + b} = x^a x^b$; the tests check them through the isomorphism with
/// $\mathbb{Z}/n$.
pub trait ResidueCt:
    crate::sealed::Sealed + ConstantTime + CtEq + Sized
{
    /// The residue of 1 modulo the same modulus, $R \bmod n$.
    #[must_use]
    fn one(&self) -> Self;

    /// $x + y$: the sum is below $2n$, so one branch-free subtraction
    /// reduces it.
    ///
    /// # Errors
    ///
    /// [`ModulusMismatch`] when `rhs` is a residue of another modulus.
    fn add_ct(&self, rhs: &Self) -> Result<Self, ModulusMismatch>;

    /// $x - y$: subtract, then add `n` back under a mask when it borrowed.
    ///
    /// # Errors
    ///
    /// [`ModulusMismatch`] when `rhs` is a residue of another modulus.
    fn sub_ct(&self, rhs: &Self) -> Result<Self, ModulusMismatch>;

    /// $x y$, by Montgomery multiplication.
    ///
    /// # Errors
    ///
    /// [`ModulusMismatch`] when `rhs` is a residue of another modulus.
    fn mul_ct(&self, rhs: &Self) -> Result<Self, ModulusMismatch>;

    /// $x^2$, which cannot mix moduli.
    #[must_use]
    fn square_ct(&self) -> Self;

    /// $x^e$ for a secret exponent, over `bits` bits of `e` (pass the bit
    /// length of the group's order, a public bound): the Montgomery ladder,
    /// with `(r0, r1)` at $(x^m, x^{m+1})$ for the bits `m` read so far,
    /// swapped by constant-time selection. Bits of `e` above `bits` are
    /// ignored. It is constant time in `x` and in the bits of `e`; the
    /// number of limbs `e` has, which a [`BigUint`] stores, is not hidden.
    #[must_use]
    fn pow_ct(&self, e: &BigUint, bits: usize) -> Self;
}

/// The operations of a [`Modulus`] that branch on their operands, for
/// public values only: the modulus itself is public (see [`Modulus`]).
pub trait ModulusVartime: crate::sealed::Sealed + Vartime {
    /// The kernel of the residues' arithmetic.
    type Kernel: ResidueKernel;

    /// $a R \bmod n$: `a` reduced modulo `n` by division, variable time in
    /// `a` and in `n`, then into Montgomery form by
    /// $\mathrm{REDC}(a \cdot R^2)$.
    #[must_use]
    fn residue_vartime(&self, a: &BigUint) -> Residue<'_, Self::Kernel>;
}

impl<K> crate::sealed::Sealed for Modulus<K> where K: ResidueKernel {}

impl<K> Vartime for Modulus<K> where K: ResidueKernel {}

impl<K> ModulusVartime for Modulus<K>
where
    K: ResidueKernel,
{
    type Kernel = K;

    fn residue_vartime(&self, a: &BigUint) -> Residue<'_, K> {
        // The modulus is at least 3, so the division cannot fail.
        let reduced = a.rem_vartime(&self.value).unwrap_or_default();
        let mut limbs = reduced.limbs.clone();
        limbs.resize(self.n.len(), 0);
        let out = self.residue_of(self.mont_mul(&limbs, &self.r2));
        wipe(&mut limbs);
        out
    }
}

/// The operations of [`ResidueCt`] that branch on their operands, for
/// public values only (RSA's public exponent).
pub trait ResidueVartime: crate::sealed::Sealed + Vartime + Sized {
    /// $x^e$ for a public exponent, by left-to-right square-and-multiply:
    /// it branches on the bits of `e`.
    #[must_use]
    fn pow_vartime(&self, e: &BigUint) -> Self;

    /// The number this residue stands for, $\mathrm{REDC}(a R) = a$:
    /// variable time, as a [`BigUint`] drops its leading zero limbs.
    #[must_use]
    fn to_biguint_vartime(&self) -> BigUint;
}

impl<K> crate::sealed::Sealed for Residue<'_, K> where K: ResidueKernel {}

impl<K> ConstantTime for Residue<'_, K> where K: ResidueKernel {}

impl<K> Vartime for Residue<'_, K> where K: ResidueKernel {}

impl<K> ResidueCt for Residue<'_, K>
where
    K: ResidueKernel,
{
    fn one(&self) -> Self {
        // REDC(1 R^2) = R, without a division.
        let mut one = vec![0u64; self.limbs.len()];
        one[0] = 1;
        let m = self.modulus;
        m.residue_of(m.mont_mul(&one, &m.r2))
    }

    fn add_ct(&self, rhs: &Self) -> Result<Self, ModulusMismatch> {
        let m = self.common(rhs)?;
        Ok(m.residue_of(K::add(&m.n, &self.limbs, &rhs.limbs)))
    }

    fn sub_ct(&self, rhs: &Self) -> Result<Self, ModulusMismatch> {
        let m = self.common(rhs)?;
        Ok(m.residue_of(K::sub(&m.n, &self.limbs, &rhs.limbs)))
    }

    fn mul_ct(&self, rhs: &Self) -> Result<Self, ModulusMismatch> {
        self.common(rhs)?;
        Ok(self.mul_same(rhs))
    }

    fn square_ct(&self) -> Self {
        self.mul_same(self)
    }

    fn pow_ct(&self, e: &BigUint, bits: usize) -> Self {
        let mut r0 = self.one();
        let mut r1 = self.mul_same(&r0);
        for i in (0..bits).rev() {
            // The position is public. A limb past `e`'s end is zero, as `e`
            // stores no leading zero limb; the bit itself, read without a
            // branch, is not revealed.
            let limb = e.limbs.get(i / LIMB_BITS).copied().unwrap_or(0);
            let bit = Choice::from_bit((limb >> (i % LIMB_BITS)) & 1);
            r0.swap_ct(&mut r1, bit);
            r1 = r0.mul_same(&r1);
            r0 = r0.square_ct();
            r0.swap_ct(&mut r1, bit);
        }
        r0
    }
}

impl<K> ResidueVartime for Residue<'_, K>
where
    K: ResidueKernel,
{
    fn pow_vartime(&self, e: &BigUint) -> Self {
        let mut acc = self.one();
        for i in (0..e.bits()).rev() {
            acc = acc.square_ct();
            if e.bit_vartime(i) {
                acc = acc.mul_same(self);
            }
        }
        acc
    }

    fn to_biguint_vartime(&self) -> BigUint {
        let mut one = vec![0u64; self.limbs.len()];
        one[0] = 1;
        BigUint::from_limbs(self.modulus.mont_mul(&self.limbs, &one))
    }
}

/// Exchanges the limbs under a mask, in place. Both residues must be of one
/// modulus, as the ladder's two are; the trait is internal to the crate.
impl<K> CtSwap for Residue<'_, K>
where
    K: ResidueKernel,
{
    fn swap_ct(&mut self, other: &mut Self, choice: Choice) {
        let mask = choice.mask();
        for (x, y) in self.limbs.iter_mut().zip(other.limbs.iter_mut()) {
            let t = (*x ^ *y) & mask;
            *x ^= t;
            *y ^= t;
        }
    }
}

/// Equal when of the same modulus and the same value; the limbs are
/// compared without a branch on them, the moduli (public) in variable
/// time.
impl<K> CtEq for Residue<'_, K>
where
    K: ResidueKernel,
{
    fn ct_eq(&self, other: &Self) -> Choice {
        if self.common(other).is_err() {
            return Choice::FALSE;
        }
        let diff = self
            .limbs
            .iter()
            .zip(&other.limbs)
            .fold(0u64, |acc, (x, y)| acc | (x ^ y));
        is_zero(core::hint::black_box(diff))
    }
}

/// A copy of the residue, of the same modulus.
impl<K> Clone for Residue<'_, K> {
    fn clone(&self) -> Self {
        Residue {
            modulus: self.modulus,
            limbs: self.limbs.clone(),
        }
    }
}

/// Nothing of the value, which may be a secret.
impl<K> core::fmt::Debug for Residue<'_, K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Residue({} limbs)", self.limbs.len())
    }
}

/// Overwrites the limbs (best effort, as [`crate::secret`] explains).
impl<K> Wipe for Residue<'_, K> {
    fn wipe(&mut self) {
        wipe(&mut self.limbs);
    }
}

/// Wipes the value (`Wipe`).
impl<K> Drop for Residue<'_, K> {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests;
