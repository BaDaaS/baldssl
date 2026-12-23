//! The kernel of a prime field's arithmetic: the operations on the limbs of
//! Montgomery forms that every other operation of [`Fp`](super::Fp) is
//! built from.
//!
//! [`Fp<M, N>`](super::Fp) takes its kernel from its modulus
//! ([`Modulus::Kernel`]), so that a modulus can
//! choose another implementation of the same operations without any caller
//! changing. [`Portable`] is the reference: safe Rust on fixed-size arrays,
//! with loops bounded by `N`. Every other kernel is tested equal to it by
//! `algebra::laws::montgomery_kernel` (with the `testing` feature).
//!
//! A kernel is a strategy, a type with no value: its operations are
//! associated functions, which take the constants of the modulus as
//! [`MontgomeryParams`].

use super::{Consts, Modulus, adc, add_limbs, mac, sub_limbs};
use crate::ct::{self, Choice, ConstantTime};

/// The constants of Montgomery arithmetic modulo an odd $p$ of `N` limbs,
/// which a kernel needs: $p$ and $-p^{-1} \bmod 2^{64}$.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MontgomeryParams<const N: usize> {
    /// The modulus $p$: `N` little-endian 64-bit limbs.
    p: [u64; N],
    /// $-p^{-1} \bmod 2^{64}$, the factor of Montgomery reduction.
    inv: u64,
}

impl<const N: usize> MontgomeryParams<N> {
    /// The constants of the modulus `M`, derived at compile time from its
    /// value.
    #[must_use]
    pub const fn of<M>() -> Self
    where
        M: Modulus<N>,
    {
        MontgomeryParams {
            p: Consts::<M, N>::P,
            inv: Consts::<M, N>::INV,
        }
    }

    /// The modulus $p$, `N` little-endian 64-bit limbs.
    #[must_use]
    pub const fn p(&self) -> &[u64; N] {
        &self.p
    }

    /// $-p^{-1} \bmod 2^{64}$.
    #[must_use]
    pub const fn inv(&self) -> u64 {
        self.inv
    }
}

/// The operations on Montgomery forms modulo $p$, on `N` little-endian
/// 64-bit limbs.
///
/// Each operation takes values below $p$ and returns a value below $p$:
/// with $R = 2^{64 N}$, `mul` is $a b R^{-1} \bmod p$, `add` is
/// $a + b \bmod p$ and `sub` is $a - b \bmod p$. A kernel is constant time:
/// no branch and no memory access depends on the values, only on `N`.
/// Every implementation gives the same results as [`Portable`] on that
/// domain, which `algebra::laws::montgomery_kernel` checks (with the
/// `testing` feature).
pub trait MontgomeryKernel<const N: usize>:
    crate::sealed::Sealed + ConstantTime + 'static
{
    /// Montgomery multiplication, $a b R^{-1} \bmod p$.
    fn mul(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N];

    /// Modular addition, $a + b \bmod p$.
    fn add(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N];

    /// Modular subtraction, $a - b \bmod p$.
    fn sub(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N];
}

/// The reference kernel, in safe Rust, for every `N`.
#[derive(Clone, Copy, Debug)]
pub struct Portable;

impl crate::sealed::Sealed for Portable {}

impl ConstantTime for Portable {}

impl<const N: usize> MontgomeryKernel<N> for Portable {
    /// By coarsely integrated operand scanning (Koc, Acar and Kaliski,
    /// [*Analyzing and comparing Montgomery multiplication
    /// algorithms*][kak], IEEE Micro 16 (1996)). The running value stays
    /// below $2p < 2R$, so one conditional subtraction finishes.
    ///
    /// [kak]: https://doi.org/10.1109/40.502403
    fn mul(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N] {
        let p = &params.p;
        let mut t = [0u64; N];
        let mut t_n: u64 = 0;
        for &b_i in b {
            let mut carry = 0;
            for j in 0..N {
                let (lo, hi) = mac(t[j], a[j], b_i, carry);
                t[j] = lo;
                carry = hi;
            }
            let (s, t_n1) = adc(t_n, carry, 0);
            t_n = s;

            let m = t[0].wrapping_mul(params.inv);
            let (_, mut carry) = mac(t[0], m, p[0], 0);
            for j in 1..N {
                let (lo, hi) = mac(t[j], m, p[j], carry);
                t[j - 1] = lo;
                carry = hi;
            }
            let (s, c) = adc(t_n, carry, 0);
            t[N - 1] = s;
            t_n = t_n1 + c;
        }
        let (d, borrow) = sub_limbs(&t, p);
        // Keep t only when t < p, that is, a borrow and no extra word.
        let keep = Choice::from_bit(borrow & (t_n ^ 1));
        let mut out = [0u64; N];
        for i in 0..N {
            out[i] = ct::select(d[i], t[i], keep);
        }
        out
    }

    fn add(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N] {
        let (s, carry) = add_limbs(a, b);
        let (d, borrow) = sub_limbs(&s, &params.p);
        // s < p exactly when the subtraction borrows and the sum did not
        // carry; then keep s, otherwise s - p.
        let keep = Choice::from_bit(borrow & (carry ^ 1));
        let mut out = [0u64; N];
        for i in 0..N {
            out[i] = ct::select(d[i], s[i], keep);
        }
        out
    }

    /// `a - b`, and `p` added back under a mask when it borrowed.
    fn sub(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N] {
        let (d, borrow) = sub_limbs(a, b);
        let mask = Choice::from_bit(borrow).mask();
        let mut add_back = [0u64; N];
        for i in 0..N {
            add_back[i] = params.p[i] & mask;
        }
        add_limbs(&d, &add_back).0
    }
}
