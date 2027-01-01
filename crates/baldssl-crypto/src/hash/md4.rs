//! MD4, [RFC 1320].
//!
//! MD4 is broken: Dobbertin found collisions in 1996 ([*Cryptanalysis of
//! MD4*][dobbertin], FSE 1996), Wang, Lai, Feng, Chen and Yu found them by
//! hand ([*Cryptanalysis of the Hash Functions MD4 and RIPEMD*][wang],
//! EUROCRYPT 2005), and [RFC 6150] moves it to Historic. It is provided
//! because OpenSSL's legacy provider still computes it (`openssl dgst -md4
//! -provider legacy`), as NTLM and old data need.
//!
//! The construction is MD5's predecessor: Merkle-Damgard over 512-bit
//! blocks, little-endian words and a little-endian length field
//! (section 3.2), with three rounds of sixteen steps where MD5 has four.
//! Single-letter names (`a` to `d`, `x`, `k`, `s`) are the RFC's.
//!
//! [RFC 1320]: https://www.rfc-editor.org/rfc/rfc1320
//! [RFC 6150]: https://www.rfc-editor.org/rfc/rfc6150
//! [dobbertin]: https://doi.org/10.1007/3-540-60865-6_43
//! [wang]: https://doi.org/10.1007/11426639_1
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::many_single_char_names
)]

use baldssl_core::num::usize_to_u64;
use baldssl_math::secret::{Wipe, wipe};

use super::PADDING_START;
use crate::Digest;

/// The initial value of the buffer `A`, `B`, `C`, `D` ([RFC 1320 section
/// 3.3]), as little-endian words: the bytes `01 23 45 67`, `89 ab cd ef`,
/// `fe dc ba 98` and `76 54 32 10`.
///
/// [RFC 1320 section 3.3]: https://www.rfc-editor.org/rfc/rfc1320#section-3.3
const INIT: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

/// The constant added in round 2, `5A827999` ([RFC 1320 section 3.4]):
/// the square root of 2, as 2^30 times it truncated (the tests recompute
/// it).
///
/// [RFC 1320 section 3.4]: https://www.rfc-editor.org/rfc/rfc1320#section-3.4
const ROUND_2: u32 = 0x5a82_7999;

/// The constant added in round 3, `6ED9EBA1` ([RFC 1320 section 3.4]):
/// the square root of 3, as 2^30 times it truncated (the tests recompute
/// it).
///
/// [RFC 1320 section 3.4]: https://www.rfc-editor.org/rfc/rfc1320#section-3.4
const ROUND_3: u32 = 0x6ed9_eba1;

/// The message word each of a round's sixteen operations adds, the `k` of
/// `[abcd k s]` ([RFC 1320 section 3.4]), round by round.
///
/// [RFC 1320 section 3.4]: https://www.rfc-editor.org/rfc/rfc1320#section-3.4
const K: [[usize; 16]; 3] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15],
    [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15],
];

/// The left rotations of a round's operations, the `s` of `[abcd k s]`
/// ([RFC 1320 section 3.4]): four per round, repeated four times in it.
///
/// [RFC 1320 section 3.4]: https://www.rfc-editor.org/rfc/rfc1320#section-3.4
const S: [[u32; 4]; 3] = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]];

/// The block length in bytes, 512 bits.
const BLOCK: usize = 64;

/// The processing of one block ([RFC 1320 section 3.4]): three rounds of
/// sixteen operations `a = (a + f(b,c,d) + X[k] + t) <<< s`, round `r`
/// with its function, its constant `t` and its order `K[r]` of the message
/// words, the registers turning `ABCD`, `DABC`, `CDAB`, `BCDA`.
///
/// [RFC 1320 section 3.4]: https://www.rfc-editor.org/rfc/rfc1320#section-3.4
fn compress(state: &mut [u32; 4], block: &[u8; BLOCK]) {
    let mut x = [0u32; 16];
    for (i, word) in x.iter_mut().enumerate() {
        *word = u32::from_le_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
    }
    let [mut a, mut b, mut c, mut d] = *state;
    for round in 0..3 {
        for step in 0..16 {
            let (f, t) = match round {
                // F(X,Y,Z) = XY v not(X) Z: if X then Y else Z.
                0 => ((b & c) | (!b & d), 0),
                // G(X,Y,Z) = XY v XZ v YZ: the majority.
                1 => ((b & c) | (b & d) | (c & d), ROUND_2),
                // H(X,Y,Z) = X xor Y xor Z: the parity.
                _ => (b ^ c ^ d, ROUND_3),
            };
            let rotated = a
                .wrapping_add(f)
                .wrapping_add(x[K[round][step]])
                .wrapping_add(t)
                .rotate_left(S[round][step % 4]);
            // The next operation's `a` is this one's `d`: `[DABC ...]`.
            a = d;
            d = c;
            c = b;
            b = rotated;
        }
    }
    for (v, add) in state.iter_mut().zip([a, b, c, d]) {
        *v = v.wrapping_add(add);
    }
    wipe(&mut x);
}

/// MD4.
#[derive(Clone)]
pub struct Md4 {
    /// The buffer `A`, `B`, `C`, `D` of RFC 1320 section 3.3: four 32-bit
    /// words.
    state: [u32; 4],
    /// The bytes buffered toward the next block; the first `buf_len` are
    /// meaningful.
    buf: [u8; BLOCK],
    /// How many bytes of `buf` are buffered, below 64 between calls.
    buf_len: usize,
    /// Message length in bytes; the 64-bit length field needs `len * 8`,
    /// modulo 2^64 (section 3.2).
    len: u64,
}

impl crate::sealed::Sealed for Md4 {}

/// Overwrites the chaining value and the buffer.
impl Wipe for Md4 {
    fn wipe(&mut self) {
        wipe(&mut self.state);
        wipe(&mut self.buf);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Md4 {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Digest for Md4 {
    const OUTPUT_LEN: usize = 16;
    const BLOCK_LEN: usize = BLOCK;

    fn new() -> Self {
        Md4 {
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

    /// Pads with `0x80`, zeros to 56 bytes modulo 64, and the length in
    /// bits as 64 little-endian bits (sections 3.1 and 3.2), and writes the
    /// buffer low-order byte first (section 3.5).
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
mod tests;
