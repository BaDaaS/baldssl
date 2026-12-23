//! Keccak-f\[1600\] ([FIPS 202] section 3, Algorithm 7), the permutation
//! SHA-3 and SHAKE run the [sponge](crate::sponge) on: Keccak-p\[1600, 24\],
//! 24 rounds of theta, rho, pi, chi and iota on a state of 1600 bits.
//!
//! The state is 25 lanes of 64 bits, lane `(x, y)` at index `x + 5y`
//! (section 3.1.2). As a byte string, the sponge's view, it is the lanes in
//! index order, each little-endian: byte `i` is byte `i mod 8` of lane
//! `i / 8` (appendix B.1). 200 bytes in all.
//!
//! The constants are derived at compile time from their definitions: the
//! rotation offsets of rho by Algorithm 2, the round constants of iota by
//! Algorithms 5 and 6.
//!
//! [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final

#![allow(
    clippy::indexing_slicing,
    reason = "the state is a fixed array of 25 lanes, indexed by x + 5y \
              with x and y below 5, and by byte positions below 200 \
              divided by 8"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the arithmetic is on lane coordinates below 5, round numbers \
              below 24, offsets below 300 and byte positions below 200: \
              none can overflow"
)]

use baldssl_core::num::low_u32;
use baldssl_math::secret::{Wipe, wipe};

use crate::sponge::Permutation;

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

/// The state of Keccak-f\[1600\], wiped when dropped: it holds what was
/// absorbed (a key, under HMAC).
#[derive(Clone)]
pub(crate) struct KeccakF1600 {
    /// Lane `(x, y)` at `x + 5y`.
    lanes: [u64; LANES],
}

impl Permutation for KeccakF1600 {
    const WIDTH: usize = LANES * LANE_BYTES;

    fn zero() -> Self {
        KeccakF1600 { lanes: [0; LANES] }
    }

    /// XORs `bytes` in, a whole lane at a time where they cover one.
    fn xor_at(&mut self, at: usize, bytes: &[u8]) {
        // The bytes that fit. The bound is at most the length, so `get` is
        // always `Some`: the empty fallback is never taken.
        let bytes = bytes
            .get(..bytes.len().min(Self::WIDTH.saturating_sub(at)))
            .unwrap_or_default();
        // The bytes before the first whole lane, then the whole lanes, then
        // the bytes after them.
        let head = bytes.len().min((LANE_BYTES - at % LANE_BYTES) % LANE_BYTES);
        let (head, rest) = bytes.split_at(head);
        for (i, byte) in (at..).zip(head) {
            self.xor_byte(i, *byte);
        }
        let first = (at + head.len()) / LANE_BYTES;
        let (whole, tail) = rest.as_chunks::<LANE_BYTES>();
        for (lane, chunk) in self.lanes.iter_mut().skip(first).zip(whole) {
            *lane ^= u64::from_le_bytes(*chunk);
        }
        for (i, byte) in ((first + whole.len()) * LANE_BYTES..).zip(tail) {
            self.xor_byte(i, *byte);
        }
    }

    fn read_at(&self, at: usize, out: &mut [u8]) {
        let state = self.lanes.iter().flat_map(|lane| lane.to_le_bytes());
        for (o, byte) in out.iter_mut().zip(state.skip(at)) {
            *o = byte;
        }
    }

    fn permute(&mut self) {
        keccak_f(&mut self.lanes);
    }
}

impl KeccakF1600 {
    /// XORs one byte in, at byte `i` of the state, below 200.
    fn xor_byte(&mut self, i: usize, byte: u8) {
        let mut lane = self.lanes[i / LANE_BYTES].to_le_bytes();
        lane[i % LANE_BYTES] ^= byte;
        self.lanes[i / LANE_BYTES] = u64::from_le_bytes(lane);
    }
}

/// Overwrites the secret state.
impl Wipe for KeccakF1600 {
    fn wipe(&mut self) {
        wipe(&mut self.lanes);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for KeccakF1600 {
    fn drop(&mut self) {
        self.wipe();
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

    /// The byte view against the lanes: XORing at any offset, then reading
    /// back, is the byte-by-byte XOR of FIPS 202 appendix B.1's order.
    #[test]
    fn bytes_are_little_endian_lanes() {
        for at in 0..=KeccakF1600::WIDTH {
            for len in [0, 1, 7, 8, 9, 17, 200] {
                let bytes: Vec<u8> =
                    (0..len).map(|i| low_byte(i * 37 + at + 1)).collect();
                let mut state = KeccakF1600::zero();
                state.xor_at(at, &bytes);
                let mut expected = [0u8; 200];
                for (e, b) in expected.iter_mut().skip(at).zip(&bytes) {
                    *e = *b;
                }
                let mut read = [0u8; 200];
                state.read_at(0, &mut read);
                assert_eq!(read, expected, "at {at}, {len} bytes");
                let lanes: Vec<u8> =
                    state.lanes.iter().flat_map(|l| l.to_le_bytes()).collect();
                assert_eq!(lanes, expected, "at {at}, {len} bytes");
            }
        }
    }

    /// The low byte of `n`, for test data.
    fn low_byte(n: usize) -> u8 {
        n.to_le_bytes()[0]
    }
}
