//! The sponge construction, `SPONGE[f, pad, r]` ([FIPS 202] section 4,
//! Algorithm 8): a mode of operation that turns a function `f` on states
//! of a fixed width `b` into a function from strings of any length to
//! outputs of any length. It absorbs the padded input `r` bits at a time,
//! XORing each block into the first `r` bits of the state and applying `f`,
//! then squeezes the output `r` bits at a time, applying `f` between blocks.
//!
//! The construction is built on a function with codomain equal to its
//! domain, "a fixed-length transformation (i.e., with codomain equal to
//! domain) or permutation f instead of a compression function" ([Bertoni,
//! Daemen, Peeters and Van Assche, On the Indifferentiability of the
//! Sponge Construction, EUROCRYPT 2008][indiff], section 1), so it is not a
//! mode of a hash function: a compression function maps `b + n` bits to `n`
//! and is iterated by Merkle-Damgard instead. FIPS 202 does not require `f`
//! to be invertible; every `f` baldssl uses is a permutation.
//!
//! Its three parameters are three types here:
//!
//! - `f` is a [`Permutation`] of a state of [`Permutation::WIDTH`] bytes,
//!   `b = 8 WIDTH` bits. SHA-3 and SHAKE use Keccak-f\[1600\]
//!   ([`crate::hash::keccak`]); Ascon-Hash256 and Ascon-XOF128 use Ascon-p
//!   in the same mode, after an initialization of their own ([NIST SP
//!   800-232] section 5).
//! - `r` is a [`Rate`], a number of bytes with `0 < r < WIDTH`, checked
//!   when the rate is made; the capacity `c = b - r` is what the sponge
//!   never outputs, and sets its strength.
//! - `pad` is a [`Padding`] rule, which makes the input a whole number of
//!   blocks.
//!
//! The state is a string of `WIDTH` bytes, byte `i` holding bits `8i` to
//! `8i + 7` of the `b`-bit string, least significant bit first ([FIPS 202]
//! appendix B.1). The sponge sees only these bytes; how the permutation
//! stores them (Keccak's lanes, little-endian) is the permutation's.
//!
//! # Laws
//!
//! Tested as properties, on Keccak-f\[1600\] and on a toy permutation, at
//! every rate:
//!
//! - The incremental sponge is Algorithm 8: absorbing as the input arrives
//!   and padding at the end gives what Algorithm 8 gives on the whole
//!   input.
//! - Absorbing is an action of the monoid of byte strings under
//!   concatenation: absorbing `a` then `b` is absorbing `a || b`, and
//!   absorbing the empty string changes nothing.
//! - Squeezing is prefix-closed: the first `n` bytes of an output of `m >=
//!   n` bytes are the output of `n` bytes.
//! - The padding makes a whole number of blocks: `m + len(pad(r, m))` is a
//!   positive multiple of `r`.
//!
//! [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
//! [indiff]: https://keccak.team/files/SpongeIndifferentiability.pdf
//! [NIST SP 800-232]: https://csrc.nist.gov/pubs/sp/800/232/final

#![allow(
    clippy::arithmetic_side_effects,
    reason = "positions in a block are below the rate, which is below the \
              width of the state: none of the sums and differences can \
              overflow or go below zero"
)]

use core::marker::PhantomData;

/// The `f` of `SPONGE[f, pad, r]`: a permutation of a state of `WIDTH`
/// bytes, seen by the sponge as a byte string (FIPS 202 appendix B.1).
/// Crate-private: Keccak-f\[1600\] is the only instance outside the tests.
pub(crate) trait Permutation: Clone {
    /// The width `b / 8`, in bytes.
    const WIDTH: usize;

    /// The all-zero state, `0^b` (Algorithm 8, step 5).
    fn zero() -> Self;

    /// XORs `bytes` into the state from byte `at`. Total: bytes that would
    /// fall past the width are ignored.
    fn xor_at(&mut self, at: usize, bytes: &[u8]);

    /// Copies the state from byte `at` into `out`. Total: the bytes of
    /// `out` that would come from past the width are left as they are.
    fn read_at(&self, at: usize, out: &mut [u8]);

    /// Applies `f`.
    fn permute(&mut self);
}

/// The `r` of `SPONGE[f, pad, r]`, in bytes, for the permutation `F`: a
/// value is proof that `0 < r < WIDTH` (FIPS 202 section 4: "The rate r is
/// a positive integer that is strictly less than the width b").
pub(crate) struct Rate<F> {
    /// The rate in bytes.
    bytes: usize,
    /// The permutation whose width bounds it.
    f: PhantomData<F>,
}

impl<F> Clone for Rate<F> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<F> Copy for Rate<F> {}

impl<F> Rate<F>
where
    F: Permutation,
{
    /// The rate of `bytes` bytes.
    ///
    /// # Panics
    ///
    /// Unless `0 < bytes < F::WIDTH`: at compile time, as the rates are
    /// constants (`const { Rate::new(P::RATE) }`).
    pub(crate) const fn new(bytes: usize) -> Self {
        assert!(
            0 < bytes && bytes < F::WIDTH,
            "a sponge's rate is positive and below its width"
        );
        Rate {
            bytes,
            f: PhantomData,
        }
    }

    /// The rate in bytes.
    pub(crate) const fn bytes(self) -> usize {
        self.bytes
    }
}

/// The `pad` of `SPONGE[f, pad, r]`: a function of the rate and of the
/// input length only, whose output completes the input to a whole number
/// of blocks (FIPS 202 section 4). Byte-oriented: baldssl's inputs are
/// whole bytes. Crate-private: [`Pad10Star1`] is the only instance.
pub(crate) trait Padding {
    /// `pad(r, m)` in bytes, for an input of `m` bytes: a string of `1` to
    /// `r` bytes such that `m + len(pad(r, m))` is a multiple of `r`.
    fn pad<F>(rate: Rate<F>, len: usize) -> Vec<u8>
    where
        F: Permutation;
}

/// Bits a padding rule appends to the input before `pad10*1`: the domain
/// separation of FIPS 202 sections 6.1 and 6.2 (`M || 01` for SHA-3,
/// `M || 1111` for SHAKE).
pub(crate) trait Suffix {
    /// The bits, the first in the least significant position (appendix
    /// B.1): `01` is `0b10`.
    const BITS: u8;
    /// How many bits, at most 6, so that they and the two bits of
    /// `pad10*1` fit in the last byte of a block when only one byte is
    /// left.
    const LEN: u32;
}

/// The last bit of `pad10*1`, in the last byte of the block: bit 7, least
/// significant first (FIPS 202 appendix B.2).
const PAD_LAST: u8 = 0x80;

/// The suffix `S`, then `pad10*1` (FIPS 202 section 5.1, Algorithm 9): a
/// bit `1`, as many `0`s as needed, and a final `1`, so that the input and
/// the suffix make a whole number of blocks.
pub(crate) struct Pad10Star1<S>(PhantomData<S>);

impl<S> Pad10Star1<S>
where
    S: Suffix,
{
    /// The first byte after the input: the suffix, then the first bit of
    /// `pad10*1` ([FIPS 202] appendix B.2: `0x06` for SHA-3, `0x1F` for
    /// SHAKE).
    ///
    /// [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
    pub(crate) const FIRST: u8 = {
        assert!(S::LEN <= 6, "the suffix and pad10*1 fit in one byte");
        S::BITS | (1 << S::LEN)
    };
}

impl<S> Padding for Pad10Star1<S>
where
    S: Suffix,
{
    fn pad<F>(rate: Rate<F>, len: usize) -> Vec<u8>
    where
        F: Permutation,
    {
        // The suffix and pad10*1 need at least one byte: from 1 to r. The
        // rate is positive, so the remainder is defined.
        let r = rate.bytes();
        let mut padding = vec![0u8; r - len % r];
        if let Some(first) = padding.first_mut() {
            *first ^= Self::FIRST;
        }
        if let Some(last) = padding.last_mut() {
            *last ^= PAD_LAST;
        }
        padding
    }
}

/// `SPONGE[F, pad, r]`, incrementally: the state, the rate, and how many
/// bytes of the current block are absorbed (always below the rate: a full
/// block is permuted at once).
#[derive(Clone)]
pub(crate) struct Sponge<F> {
    /// The state `S`.
    state: F,
    /// The rate `r`.
    rate: Rate<F>,
    /// The bytes of the current block absorbed, below `r`.
    at: usize,
}

impl<F> Sponge<F>
where
    F: Permutation,
{
    /// The sponge before any input: the zero state (Algorithm 8, step 5).
    pub(crate) fn new(rate: Rate<F>) -> Self {
        Sponge {
            state: F::zero(),
            rate,
            at: 0,
        }
    }

    /// Absorbs `data` (Algorithm 8, step 6), applying `f` as each block
    /// fills.
    pub(crate) fn absorb(&mut self, mut data: &[u8]) {
        let r = self.rate.bytes();
        while !data.is_empty() {
            let (block, rest) = data.split_at(data.len().min(r - self.at));
            self.state.xor_at(self.at, block);
            self.at += block.len();
            if self.at == r {
                self.state.permute();
                self.at = 0;
            }
            data = rest;
        }
    }

    /// Absorbs the padding `P` of everything absorbed so far, then
    /// squeezes `len` bytes (Algorithm 8, steps 1 and 7 to 10). The
    /// padding ends a block, so the state is permuted and every byte comes
    /// from the first `r` bytes of a state: `r` of them, then `f`, until
    /// there are `len`.
    pub(crate) fn squeeze<P>(mut self, len: usize) -> Vec<u8>
    where
        P: Padding,
    {
        let r = self.rate.bytes();
        // The padding only needs the absorbed length modulo r.
        self.absorb(&P::pad(self.rate, self.at));
        let mut out = vec![0u8; len];
        for (i, block) in out.chunks_mut(r).enumerate() {
            if i > 0 {
                self.state.permute();
            }
            self.state.read_at(0, block);
        }
        out
    }
}

#[cfg(test)]
mod tests;
