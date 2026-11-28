//! SHA-3 ([FIPS 202]): SHA3-224, SHA3-256, SHA3-384 and SHA3-512, the
//! sponge construction (section 4) on the permutation Keccak-f\[1600\]
//! (section 3).
//!
//! The state is 1600 bits, 25 lanes of 64 bits, lane `(x, y)` at index
//! `x + 5y`, each lane little-endian in the byte string (section 3.1.2 and
//! B.1). A hash of `d` bits absorbs `r = 1600 - 2d` bits per call of the
//! permutation (its rate, the `B` of HMAC), and pads the message with the
//! domain bits `01` and `pad10*1` (section 6.1 and 5.1): in bytes, `0x06`
//! after the message and `0x80` in the last byte of the block (B.2), `0x86`
//! when they meet.
//!
//! The constants of the permutation are derived at compile time from their
//! definitions: the rotation offsets of rho by Algorithm 2, the round
//! constants of iota by Algorithms 5 and 6.
//!
//! [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final

#![allow(
    clippy::indexing_slicing,
    reason = "the state is a fixed array of 25 lanes, indexed by x + 5y \
              with x and y below 5, and the buffer by positions below the \
              rate, which the code keeps below the buffer's length"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the arithmetic is on lane coordinates below 5, round numbers \
              below 24, offsets below 300 and buffer positions below 200: \
              none can overflow"
)]

use core::marker::PhantomData;

use baldssl_core::num::low_u32;

use crate::{Digest, secret::wipe};

/// Lanes in the state: a 5 by 5 array (FIPS 202 section 3.1).
const LANES: usize = 25;
/// The side of the state array.
const SIDE: usize = 5;
/// Bits in a lane, `w` (section 3.1, `b = 1600`, `w = 64`).
const LANE_BITS: usize = 64;
/// Bytes in a lane.
const LANE_BYTES: usize = 8;
/// Rounds of Keccak-f\[1600\]: `12 + 2l` with `l = 6` (section 3.4).
const ROUNDS: usize = 24;
/// `l = log2(w)` (section 3.1).
const L: usize = 6;
/// The bits after the message: SHA-3's domain bits `01`, then the first
/// bit of `pad10*1`, as a byte read least significant bit first (B.2).
const DOMAIN_SHA3: u8 = 0x06;
/// The last bit of `pad10*1`, in the last byte of the block (B.2).
const PAD_LAST: u8 = 0x80;
/// The eight bits of the LFSR's register `R` (Algorithm 5).
const LFSR_MASK: u16 = 0xff;
/// The bit `R[8]` that shifts out of the register.
const LFSR_OUT: u32 = 8;

/// The output bit `rc(t)` of the LFSR of FIPS 202 Algorithm 5: the
/// polynomial `x^8 + x^6 + x^5 + x^4 + 1`, from `R = 10000000`.
const fn rc(t: usize) -> bool {
    /// The LFSR's period: `rc(t)` depends on `t mod 255`.
    const PERIOD: usize = 255;
    let steps = t % PERIOD;
    // R as a byte, R[0] in bit 0.
    let mut r: u16 = 1;
    let mut i = 0;
    while i < steps {
        // R = 0 || R, then R[0] ^= R[8], R[4] ^= R[8], R[5] ^= R[8],
        // R[6] ^= R[8], then R = Trunc_8(R).
        r <<= 1;
        let r8 = (r >> LFSR_OUT) & 1;
        r ^= r8 | (r8 << 4) | (r8 << 5) | (r8 << 6);
        r &= LFSR_MASK;
        i += 1;
    }
    r & 1 == 1
}

/// The round constant of round `ir` (Algorithm 6): bit `2^j - 1` of the
/// lane is `rc(j + 7 ir)`, for `j` from 0 to `l`.
const fn round_constant(ir: usize) -> u64 {
    let mut lane = 0u64;
    let mut j = 0;
    while j <= L {
        if rc(j + 7 * ir) {
            lane |= 1 << ((1 << j) - 1);
        }
        j += 1;
    }
    lane
}

/// The round constants of iota, for rounds 0 to 23.
const RC: [u64; ROUNDS] = {
    let mut table = [0; ROUNDS];
    let mut ir = 0;
    while ir < ROUNDS {
        table[ir] = round_constant(ir);
        ir += 1;
    }
    table
};

/// The rotation offsets of rho (Algorithm 2), by lane index `x + 5y`: lane
/// `(0, 0)` is not rotated; from `(1, 0)`, the `t`-th lane on the walk
/// `(x, y) -> (y, 2x + 3y)` is rotated by `(t + 1)(t + 2) / 2` mod 64.
const RHO: [u32; LANES] = {
    let mut table = [0u32; LANES];
    let (mut x, mut y) = (1, 0);
    let mut t = 0;
    while t < ROUNDS {
        let offset = (t + 1) * (t + 2) / 2 % LANE_BITS;
        // An offset below 64: its low 32 bits are the offset.
        table[x + SIDE * y] = low_u32(offset);
        let next_y = (2 * x + 3 * y) % SIDE;
        x = y;
        y = next_y;
        t += 1;
    }
    table
};

/// Keccak-f\[1600\] (Algorithm 7): theta, rho, pi, chi and iota, 24 times.
fn keccak_f(a: &mut [u64; LANES]) {
    for rc in RC {
        // theta: each lane takes the parity of two columns.
        let mut c = [0u64; SIDE];
        for (x, column) in c.iter_mut().enumerate() {
            *column = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..SIDE {
            let d = c[(x + SIDE - 1) % SIDE] ^ c[(x + 1) % SIDE].rotate_left(1);
            for y in 0..SIDE {
                a[x + SIDE * y] ^= d;
            }
        }
        // rho and pi: lane (x, y) rotated, to (y, 2x + 3y).
        let mut b = [0u64; LANES];
        for x in 0..SIDE {
            for y in 0..SIDE {
                let from = x + SIDE * y;
                b[y + SIDE * ((2 * x + 3 * y) % SIDE)] =
                    a[from].rotate_left(RHO[from]);
            }
        }
        // chi: the only non-linear step, along each row.
        for y in 0..SIDE {
            for x in 0..SIDE {
                a[x + SIDE * y] = b[x + SIDE * y]
                    ^ (!b[(x + 1) % SIDE + SIDE * y]
                        & b[(x + 2) % SIDE + SIDE * y]);
            }
        }
        // iota.
        a[0] ^= rc;
        wipe(&mut b);
        wipe(&mut c);
    }
}

/// The parameters of a SHA-3 hash: its rate and its output length, in
/// bytes (FIPS 202 section 6.1). Sealed: the four hashes are the only
/// instances.
pub trait Sha3Params: crate::sealed::Sealed + Clone {
    /// The rate `r` in bytes: `200 - 2 * OUTPUT_LEN`.
    const RATE: usize;
    /// The digest length `d / 8`.
    const OUTPUT_LEN: usize;
}

/// The parameters of SHA3-224: `d = 224`, `r = 1152`.
#[derive(Debug, Clone)]
pub struct Bits224;
/// The parameters of SHA3-256: `d = 256`, `r = 1088`.
#[derive(Debug, Clone)]
pub struct Bits256;
/// The parameters of SHA3-384: `d = 384`, `r = 832`.
#[derive(Debug, Clone)]
pub struct Bits384;
/// The parameters of SHA3-512: `d = 512`, `r = 576`.
#[derive(Debug, Clone)]
pub struct Bits512;

impl crate::sealed::Sealed for Bits224 {}
impl crate::sealed::Sealed for Bits256 {}
impl crate::sealed::Sealed for Bits384 {}
impl crate::sealed::Sealed for Bits512 {}

/// The state width in bytes, `b / 8`: the rate and the capacity together.
const STATE_BYTES: usize = LANES * LANE_BYTES;

impl Sha3Params for Bits224 {
    const RATE: usize = STATE_BYTES - 2 * 28;
    const OUTPUT_LEN: usize = 28;
}
impl Sha3Params for Bits256 {
    const RATE: usize = STATE_BYTES - 2 * 32;
    const OUTPUT_LEN: usize = 32;
}
impl Sha3Params for Bits384 {
    const RATE: usize = STATE_BYTES - 2 * 48;
    const OUTPUT_LEN: usize = 48;
}
impl Sha3Params for Bits512 {
    const RATE: usize = STATE_BYTES - 2 * 64;
    const OUTPUT_LEN: usize = 64;
}

/// SHA-3 with the parameters `P`: [`Sha3_224`], [`Sha3_256`],
/// [`Sha3_384`] or [`Sha3_512`].
#[derive(Clone)]
pub struct Sha3<P> {
    /// The state, lane `(x, y)` at `x + 5y`.
    state: [u64; LANES],
    /// The bytes of a block not yet absorbed.
    buf: [u8; STATE_BYTES],
    /// How many of them.
    buf_len: usize,
    params: PhantomData<P>,
}

/// SHA3-224.
pub type Sha3_224 = Sha3<Bits224>;
/// SHA3-256.
pub type Sha3_256 = Sha3<Bits256>;
/// SHA3-384.
pub type Sha3_384 = Sha3<Bits384>;
/// SHA3-512.
pub type Sha3_512 = Sha3<Bits512>;

impl<P> crate::sealed::Sealed for Sha3<P> where P: Sha3Params {}

impl<P> Sha3<P>
where
    P: Sha3Params,
{
    /// XORs a block of `RATE` bytes into the state, lane by lane, each
    /// little-endian, and permutes.
    fn absorb(state: &mut [u64; LANES], block: &[u8]) {
        for (lane, bytes) in
            state.iter_mut().zip(block.as_chunks::<LANE_BYTES>().0)
        {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        keccak_f(state);
    }
}

impl<P> Drop for Sha3<P> {
    fn drop(&mut self) {
        wipe(&mut self.state);
        wipe(&mut self.buf);
    }
}

impl<P> Digest for Sha3<P>
where
    P: Sha3Params,
{
    const OUTPUT_LEN: usize = P::OUTPUT_LEN;
    const BLOCK_LEN: usize = P::RATE;

    fn new() -> Self {
        Sha3 {
            state: [0; LANES],
            buf: [0; STATE_BYTES],
            buf_len: 0,
            params: PhantomData,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        let rate = P::RATE;
        if self.buf_len > 0 {
            let take = (rate - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take]
                .copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < rate {
                return;
            }
            Self::absorb(&mut self.state, &self.buf[..rate]);
            self.buf_len = 0;
        }
        let mut blocks = data.chunks_exact(rate);
        for block in &mut blocks {
            Self::absorb(&mut self.state, block);
        }
        let rest = blocks.remainder();
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// Pads with the domain bits and `pad10*1` (FIPS 202 B.2), absorbs the
    /// last block, and returns the first `OUTPUT_LEN` bytes of the state:
    /// one squeeze, as `d < r` for every SHA-3 hash.
    fn finalize(mut self) -> Vec<u8> {
        let rate = P::RATE;
        self.buf[self.buf_len..rate].fill(0);
        self.buf[self.buf_len] ^= DOMAIN_SHA3;
        self.buf[rate - 1] ^= PAD_LAST;
        let block = self.buf;
        Self::absorb(&mut self.state, &block[..rate]);
        self.state
            .iter()
            .flat_map(|lane| lane.to_le_bytes())
            .take(P::OUTPUT_LEN)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The derived constants against the first and last ones Keccak's
    /// reference gives (the Keccak team, "Keccak specifications",
    /// <https://keccak.team/keccak_specs_summary.html>): the round
    /// constants of rounds 0, 1 and 23, and the rotation offsets of rho.
    #[test]
    fn constants_are_their_definitions() {
        assert_eq!(RC[0], 0x0000_0000_0000_0001);
        assert_eq!(RC[1], 0x0000_0000_0000_8082);
        assert_eq!(RC[2], 0x8000_0000_0000_808a);
        assert_eq!(RC[23], 0x8000_0000_8000_8008);
        // r[x, y] at x + 5y, rows y = 0 to 4.
        assert_eq!(
            RHO,
            [
                0, 1, 62, 28, 27, //
                36, 44, 6, 55, 20, //
                3, 10, 43, 25, 39, //
                41, 45, 15, 21, 8, //
                18, 2, 61, 56, 14,
            ]
        );
    }

    /// The rates of FIPS 202 section 6.1: `r = 1600 - 2d`.
    #[test]
    fn rates() {
        assert_eq!(Sha3_224::BLOCK_LEN, 144);
        assert_eq!(Sha3_256::BLOCK_LEN, 136);
        assert_eq!(Sha3_384::BLOCK_LEN, 104);
        assert_eq!(Sha3_512::BLOCK_LEN, 72);
    }
}
