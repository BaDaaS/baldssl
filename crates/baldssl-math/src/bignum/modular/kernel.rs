//! The kernel of the residues' arithmetic: the operations on the limbs of
//! Montgomery forms that every operation of a [`Residue`](super::Residue)
//! is built from.
//!
//! [`Modulus<K>`](super::Modulus) and [`Residue<'_, K>`](super::Residue)
//! take their kernel as a type parameter whose default is [`Portable`], the
//! reference: safe Rust, for moduli of any number of limbs. Every other
//! kernel is tested equal to it by `algebra::laws::residue_kernel` (with the
//! `testing` feature).
//!
//! A kernel is a strategy, a type with no value: its operations are
//! associated functions, which take the modulus's limbs (and, for
//! multiplication, $n' = -n^{-1} \bmod 2^{64}$).

use baldssl_core::num::{low_u64, u64_to_u128};

use super::{LIMB_BITS, reduce_once, sub_limbs};
use crate::{ct::ConstantTime, secret::wipe};

/// The operations on Montgomery forms modulo an odd $n$ of `k` little-endian
/// 64-bit limbs.
///
/// Each operation takes values of `k` limbs below $n$ and returns one: with
/// $R = 2^{64 k}$, `mul` is $a b R^{-1} \bmod n$, `add` is $a + b \bmod n$
/// and `sub` is $a - b \bmod n$. A kernel is constant time: no branch and
/// no memory access depends on the values, only on `k`. Every
/// implementation gives the same results as [`Portable`] on that domain,
/// which `algebra::laws::residue_kernel` checks (with the `testing`
/// feature).
pub trait ResidueKernel:
    crate::sealed::Sealed + ConstantTime + 'static
{
    /// Montgomery multiplication, $a b R^{-1} \bmod n$, with
    /// $n' = -n^{-1} \bmod 2^{64}$.
    fn mul(n: &[u64], n_prime: u64, a: &[u64], b: &[u64]) -> Vec<u64>;

    /// Modular addition, $a + b \bmod n$.
    fn add(n: &[u64], a: &[u64], b: &[u64]) -> Vec<u64>;

    /// Modular subtraction, $a - b \bmod n$.
    fn sub(n: &[u64], a: &[u64], b: &[u64]) -> Vec<u64>;
}

/// The reference kernel, in safe Rust, for moduli of any number of limbs.
#[derive(Clone, Copy, Debug)]
pub struct Portable;

impl crate::sealed::Sealed for Portable {}

impl ConstantTime for Portable {}

impl ResidueKernel for Portable {
    /// $\mathrm{REDC}(a b)$ by CIOS (HAC Algorithm 14.36): one limb of `a`
    /// at a time, add its product with `b`, then a multiple of `n` that
    /// clears the low limb, and shift. The result is below `2n` before the
    /// final, branch-free subtraction.
    fn mul(n: &[u64], n_prime: u64, a: &[u64], b: &[u64]) -> Vec<u64> {
        let k = n.len();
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
            let m = t[0].wrapping_mul(n_prime);
            let s = u64_to_u128(t[0]) + u64_to_u128(m) * u64_to_u128(n[0]);
            let mut carry = low_u64(s >> LIMB_BITS);
            for j in 1..k {
                let s = u64_to_u128(t[j])
                    + u64_to_u128(m) * u64_to_u128(n[j])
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
        let out = reduce_once(&t[..=k], n);
        wipe(&mut t);
        out
    }

    /// The sum on `k + 1` limbs, and `n` subtracted once without a branch.
    fn add(n: &[u64], a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut sum = Vec::with_capacity(a.len() + 1);
        let mut carry = 0u64;
        for (&x, &y) in a.iter().zip(b) {
            let s = u64_to_u128(x) + u64_to_u128(y) + u64_to_u128(carry);
            sum.push(low_u64(s));
            carry = low_u64(s >> LIMB_BITS);
        }
        sum.push(carry);
        let out = reduce_once(&sum, n);
        wipe(&mut sum);
        out
    }

    /// `a - b`, and `n` added back under a mask when it borrowed.
    fn sub(n: &[u64], a: &[u64], b: &[u64]) -> Vec<u64> {
        let (mut d, borrowed) = sub_limbs(a, b);
        let mask = borrowed.mask();
        let mut carry = 0u64;
        for (limb, &n_i) in d.iter_mut().zip(n) {
            let s = u64_to_u128(*limb)
                + u64_to_u128(n_i & mask)
                + u64_to_u128(carry);
            *limb = low_u64(s);
            carry = low_u64(s >> LIMB_BITS);
        }
        d
    }
}
