//! RIPEMD-160, of Dobbertin, Bosselaers and Preneel ([the authors'
//! page][page], with the [pseudo-code][code] the tables below are copied
//! from).
//!
//! It is provided because `openssl dgst -ripemd160`, `openssl rmd160` and
//! `x509 -fingerprint -ripemd160` print it, and because data still uses it,
//! Bitcoin's addresses among them (`RIPEMD-160(SHA-256(key))`). Its 160-bit
//! output bounds collision resistance at 80 bits whatever the design (the
//! birthday bound).
//!
//! The construction is Merkle-Damgard over 512-bit blocks with MD4's
//! padding: little-endian words and a little-endian 64-bit length field.
//! The compression function runs two lines of five rounds of sixteen steps
//! side by side, the left with the functions `f` in order, the right in
//! reverse order with other word orders, rotations and constants, and
//! combines them with the chaining value. Letters (`a` to `e`, `f`, `k`,
//! `r`, `s`) are the pseudo-code's, a primed one being `_p`.
//!
//! [page]: https://homes.esat.kuleuven.be/~bosselae/ripemd160.html
//! [code]: https://homes.esat.kuleuven.be/~bosselae/ripemd/rmd160.txt
#![allow(
    clippy::indexing_slicing,
    reason = "every index is a step below 80, a round below 5, or a word \
              index below 16 from the tables, each in range by construction"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the arithmetic is on step and buffer indices bounded by the \
              block length; the word arithmetic is wrapping"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the pseudo-code's names, kept so that the code reads against it"
)]

use baldssl_core::num::usize_to_u64;
use baldssl_math::secret::{Wipe, wipe};

use super::PADDING_START;
use crate::Digest;

/// The initial value `h0` to `h4` (the pseudo-code), MD5's four words and
/// SHA-1's fifth.
const INIT: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// The block length in bytes, 512 bits.
const BLOCK: usize = 64;
/// The steps of each line.
const STEPS: usize = 80;
/// The steps of a round.
const ROUND: usize = 16;

/// The order of the message words in the left line, `r(j)`.
const R: [usize; STEPS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, //
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, //
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, //
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, //
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];

/// The order of the message words in the right line, `r'(j)`.
const R_P: [usize; STEPS] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, //
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, //
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, //
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, //
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];

/// The left rotations of the left line, `s(j)`.
const S: [u32; STEPS] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, //
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, //
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, //
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, //
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];

/// The left rotations of the right line, `s'(j)`.
const S_P: [u32; STEPS] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, //
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, //
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, //
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, //
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

/// The constants of the left line, one a round, `K(j)`: 0, then the
/// integer part of `2^30` times the square roots of 2, 3, 5 and 7 (the
/// tests recompute them).
const K: [u32; 5] = [0, 0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xa953_fd4e];

/// The constants of the right line, `K'(j)`: the integer part of `2^30`
/// times the cube roots of 2, 3, 5 and 7, then 0.
const K_P: [u32; 5] = [0x50a2_8be6, 0x5c4d_d124, 0x6d70_3ef3, 0x7a6d_76e9, 0];

/// The rotation of `c` at every step.
const ROT_C: u32 = 10;

/// The function of round `round`, `f(j, x, y, z)` for `j` in it.
const fn f(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

/// The processing of one block: the two lines, then their combination
/// with the chaining value (the pseudo-code, "for i := 0 to t-1").
fn compress(h: &mut [u32; 5], block: &[u8; BLOCK]) {
    let (words, _) = block.as_chunks::<4>();
    let mut x = [0u32; ROUND];
    for (word, bytes) in x.iter_mut().zip(words) {
        *word = u32::from_le_bytes(*bytes);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    let [mut a_p, mut b_p, mut c_p, mut d_p, mut e_p] = *h;
    for j in 0..STEPS {
        let round = j / ROUND;
        let t = a
            .wrapping_add(f(round, b, c, d))
            .wrapping_add(x[R[j]])
            .wrapping_add(K[round])
            .rotate_left(S[j])
            .wrapping_add(e);
        (a, e, d, c, b) = (e, d, c.rotate_left(ROT_C), b, t);
        // The right line runs the functions in reverse, `f(79 - j)`.
        let t = a_p
            .wrapping_add(f(4 - round, b_p, c_p, d_p))
            .wrapping_add(x[R_P[j]])
            .wrapping_add(K_P[round])
            .rotate_left(S_P[j])
            .wrapping_add(e_p);
        (a_p, e_p, d_p, c_p, b_p) = (e_p, d_p, c_p.rotate_left(ROT_C), b_p, t);
    }
    let t = h[1].wrapping_add(c).wrapping_add(d_p);
    h[1] = h[2].wrapping_add(d).wrapping_add(e_p);
    h[2] = h[3].wrapping_add(e).wrapping_add(a_p);
    h[3] = h[4].wrapping_add(a).wrapping_add(b_p);
    h[4] = h[0].wrapping_add(b).wrapping_add(c_p);
    h[0] = t;
    wipe(&mut x);
}

/// RIPEMD-160.
#[derive(Clone)]
pub struct Ripemd160 {
    /// The chaining value `h0` to `h4` of the pseudo-code: five 32-bit
    /// words.
    state: [u32; 5],
    /// The bytes buffered toward the next block; the first `buf_len` are
    /// meaningful.
    buf: [u8; BLOCK],
    /// How many bytes of `buf` are buffered, below 64 between calls.
    buf_len: usize,
    /// Message length in bytes; the 64-bit length field needs `len * 8`,
    /// modulo 2^64, as MD4's.
    len: u64,
}

impl crate::sealed::Sealed for Ripemd160 {}

/// Overwrites the chaining value and the buffer.
impl Wipe for Ripemd160 {
    fn wipe(&mut self) {
        wipe(&mut self.state);
        wipe(&mut self.buf);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Ripemd160 {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Digest for Ripemd160 {
    const OUTPUT_LEN: usize = 20;
    const BLOCK_LEN: usize = BLOCK;

    fn new() -> Self {
        Ripemd160 {
            state: INIT,
            buf: [0; BLOCK],
            buf_len: 0,
            len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(usize_to_u64(data.len()));
        if self.buf_len > 0 {
            let take = (BLOCK - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take]
                .copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < BLOCK {
                return;
            }
            compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<BLOCK>();
        for block in blocks {
            compress(&mut self.state, block);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// Pads as MD4 does, with `0x80`, zeros to 56 bytes modulo 64, and the
    /// length in bits as 64 little-endian bits, and writes `h0` to `h4`,
    /// each low-order byte first.
    fn finalize(mut self) -> Vec<u8> {
        let bits = self.len.wrapping_mul(8);
        let mut pad = [0u8; BLOCK];
        pad[0] = PADDING_START;
        let zeros = (119 - self.buf_len) % BLOCK;
        let mut tail = Vec::with_capacity(zeros + 9);
        tail.extend_from_slice(&pad[..=zeros]);
        tail.extend_from_slice(&bits.to_le_bytes());
        self.update(&tail);
        debug_assert_eq!(self.buf_len, 0);
        self.state.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
}

#[cfg(test)]
mod tests {
    use baldssl_test_utils::hex;
    use proptest::prelude::*;

    use super::{BLOCK, K, K_P, R, R_P, ROUND, Ripemd160};
    use crate::Digest;

    /// The test vectors of the authors' page, every one.
    #[test]
    fn known_answers() {
        let million = vec![b'a'; 1_000_000];
        let eight = "1234567890".repeat(8);
        let cases: [(&[u8], &str); 9] = [
            (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
            (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
            (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
            (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
            (
                b"abcdefghijklmnopqrstuvwxyz",
                "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "b0e20b6e3116640286ed3a87a5713079b21f5189",
            ),
            (
                eight.as_bytes(),
                "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
            ),
            (&million, "52783243c1697bdbe16d37f97f68f08325dc1528"),
        ];
        for (m, expected) in cases {
            assert_eq!(Ripemd160::digest(m), hex(expected), "{}", m.len());
        }
    }

    /// The word orders have the structure of their design: round two of
    /// the left line is a permutation `rho` of the words, and each round
    /// applies it once more; the right line starts from `i -> 9i + 5 mod
    /// 16` and is permuted by `rho` in the same way. Checked against the
    /// pseudo-code's tables, so that neither is a typo of the other.
    #[test]
    fn word_orders_are_rho_and_pi() {
        let rho = &R[ROUND..2 * ROUND];
        let mut left: Vec<usize> = (0..ROUND).collect();
        let mut right: Vec<usize> =
            (0..ROUND).map(|i| (9 * i + 5) % 16).collect();
        for round in 0..5 {
            assert_eq!(&R[round * ROUND..(round + 1) * ROUND], &left[..]);
            assert_eq!(&R_P[round * ROUND..(round + 1) * ROUND], &right[..]);
            left = left.iter().map(|&i| rho[i]).collect();
            right = right.iter().map(|&i| rho[i]).collect();
        }
        // Every round reads each word once.
        for round in R.chunks(ROUND).chain(R_P.chunks(ROUND)) {
            let mut sorted = round.to_vec();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..ROUND).collect::<Vec<_>>());
        }
    }

    /// The constants are their definitions: the integer parts of `2^30`
    /// times the square roots (left) and the cube roots (right) of 2, 3, 5
    /// and 7. An `f64` holds the products to about 2^-22, and none falls
    /// that close to an integer.
    #[test]
    fn constants_are_their_definitions() {
        for (i, p) in [2.0f64, 3.0, 5.0, 7.0].into_iter().enumerate() {
            for (k, root) in [(K[i + 1], p.sqrt()), (K_P[i], p.cbrt())] {
                let x = root * 1_073_741_824.0;
                assert!((x.fract() - 0.5).abs() < 0.499, "{p}");
                assert_eq!(f64::from(k), x.floor(), "{p}");
            }
        }
        assert_eq!((K[0], K_P[4]), (0, 0));
    }

    /// The padding the design takes from MD4 for a message of `len`
    /// bytes: the byte `0x80`, the fewest zero bytes that bring the length
    /// to 56 modulo 64, then the length in bits as 64 bits, little-endian.
    /// Written from those words, not from the code's formula.
    fn padding(len: usize) -> Vec<u8> {
        let mut pad = vec![0x80];
        while (len + pad.len()) % 64 != 56 {
            pad.push(0);
        }
        let bits = u128::try_from(len).unwrap() * 8;
        pad.extend_from_slice(&bits.to_le_bytes()[..8]);
        pad
    }

    proptest! {
        /// Length extension, the Merkle-Damgard structure itself: the
        /// digest of `m` is the chaining value after `m` and its padding,
        /// so resuming from it and absorbing `x` gives the digest of
        /// `m || padding(m) || x`. The two lines do not change that; it is
        /// why RIPEMD-160 is not a MAC alone.
        #[test]
        fn digests_extend(
            m in prop::collection::vec(any::<u8>(), 0..300),
            x in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let digest = Ripemd160::digest(&m);
            let padded = m.len() + padding(m.len()).len();
            let mut resumed = Ripemd160 {
                state: core::array::from_fn(|i| u32::from_le_bytes(
                    digest[4 * i..4 * i + 4].try_into().unwrap(),
                )),
                buf: [0; BLOCK],
                buf_len: 0,
                len: u64::try_from(padded).unwrap(),
            };
            resumed.update(&x);
            let extended = [&m[..], &padding(m.len()), &x].concat();
            prop_assert_eq!(resumed.finalize(), Ripemd160::digest(&extended));
        }
    }
}
