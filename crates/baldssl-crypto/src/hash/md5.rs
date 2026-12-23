//! MD5, [RFC 1321].
//!
//! MD5 is collision-broken (Wang and Yu, [*How to Break MD5 and Other Hash
//! Functions*][wang], EUROCRYPT 2005; Stevens, Lenstra and de Weger,
//! [*Chosen-prefix collisions for MD5*][stevens], EUROCRYPT 2007), and
//! [RFC 6151] retires it for signatures. It is provided because `openssl
//! dgst -md5`, `openssl md5` and `x509 -fingerprint -md5` print it, for
//! fingerprints and for reading legacy data.
//!
//! The construction is Merkle-Damgard over 512-bit blocks, as SHA-1's, with
//! little-endian words and a little-endian length field (section 3.2).
//! Single-letter names (`a` to `d`, `f`, `g`, `x`) are the RFC's.
//!
//! [RFC 1321]: https://www.rfc-editor.org/rfc/rfc1321
//! [RFC 6151]: https://www.rfc-editor.org/rfc/rfc6151
//! [wang]: https://doi.org/10.1007/11426639_2
//! [stevens]: https://doi.org/10.1007/978-3-540-72540-4_1
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::many_single_char_names
)]

use baldssl_core::num::usize_to_u64;
use baldssl_math::secret::{Wipe, wipe};

use super::PADDING_START;
use crate::Digest;

/// The initial value of the buffer `A`, `B`, `C`, `D` ([RFC 1321 section
/// 3.3]), as little-endian words.
///
/// [RFC 1321 section 3.3]: https://www.rfc-editor.org/rfc/rfc1321#section-3.3
const INIT: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

/// The table `T[1..64]` of [RFC 1321 section 3.4], `T[i]` the integer part
/// of `4294967296 * abs(sin(i))`, `i` in radians (the tests recompute it).
///
/// [RFC 1321 section 3.4]: https://www.rfc-editor.org/rfc/rfc1321#section-3.4
const T: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// The left rotations of each step of the four rounds ([RFC 1321 section
/// 3.4]), four per round, repeated four times in it.
///
/// [RFC 1321 section 3.4]: https://www.rfc-editor.org/rfc/rfc1321#section-3.4
const S: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

/// The block length in bytes, 512 bits.
const BLOCK: usize = 64;

/// The processing of one block ([RFC 1321 section 3.4]): four rounds of
/// sixteen steps, round `r` with its function and its order of the
/// message words.
///
/// [RFC 1321 section 3.4]: https://www.rfc-editor.org/rfc/rfc1321#section-3.4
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
    for i in 0..64 {
        let (f, g) = match i / 16 {
            // F(X,Y,Z) = XY v not(X) Z, words in order.
            0 => ((b & c) | (!b & d), i),
            // G(X,Y,Z) = XZ v Y not(Z), words 1, 6, 11, ...
            1 => ((b & d) | (c & !d), (5 * i + 1) % 16),
            // H(X,Y,Z) = X xor Y xor Z, words 5, 8, 11, ...
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            // I(X,Y,Z) = Y xor (X v not(Z)), words 0, 7, 14, ...
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let rotated = a
            .wrapping_add(f)
            .wrapping_add(T[i])
            .wrapping_add(x[g])
            .rotate_left(S[i / 16][i % 4]);
        a = d;
        d = c;
        c = b;
        b = b.wrapping_add(rotated);
    }
    for (v, add) in state.iter_mut().zip([a, b, c, d]) {
        *v = v.wrapping_add(add);
    }
    wipe(&mut x);
}

/// MD5.
#[derive(Clone)]
pub struct Md5 {
    /// The buffer `A`, `B`, `C`, `D` of RFC 1321 section 3.3: four 32-bit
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

impl crate::sealed::Sealed for Md5 {}

/// Overwrites the chaining value and the buffer.
impl Wipe for Md5 {
    fn wipe(&mut self) {
        wipe(&mut self.state);
        wipe(&mut self.buf);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Md5 {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Digest for Md5 {
    const OUTPUT_LEN: usize = 16;
    const BLOCK_LEN: usize = BLOCK;

    fn new() -> Self {
        Md5 {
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
    /// bits as 64 little-endian bits (section 3.1 and 3.2), and writes the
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
mod tests {
    use proptest::prelude::*;

    use super::{Md5, T};
    use crate::Digest;

    /// The padding the standard appends to a message of `len` bytes: the
    /// byte `0x80`, the fewest zero bytes that bring the length to
    /// 56 modulo 64, then the length in bits as 64 bits,
    /// little-endian. Written from the standard's words, not
    /// from the code's formula.
    fn padding(len: usize) -> Vec<u8> {
        let mut pad = vec![0x80];
        while (len + pad.len()) % 64 != 56 {
            pad.push(0);
        }
        let bits = u128::try_from(len).unwrap() * 8;
        let bytes = bits.to_le_bytes();
        pad.extend_from_slice(&bytes[..8]);
        pad
    }

    /// The table is its definition: `T[i]` is the integer part of
    /// `2^32 * |sin(i)|` for `i` from 1 to 64 (RFC 1321 section 3.4). An
    /// `f64` holds the product to about 2^-21, far below one unit, and no
    /// product falls that close to an integer.
    #[test]
    fn table_is_its_definition() {
        for (i, &t) in T.iter().enumerate() {
            let x = f64::from(u32::try_from(i + 1).unwrap()).sin().abs()
                * 4_294_967_296.0;
            assert!(
                (x.fract() - 0.5).abs() < 0.499,
                "T[{}] is near an integer",
                i + 1
            );
            assert_eq!(f64::from(t), x.floor(), "T[{}]", i + 1);
        }
    }

    proptest! {
        /// Length extension, the Merkle-Damgard structure itself: the
        /// digest of `m` is the chaining value after `m` and its padding,
        /// so resuming from it and absorbing `x` gives the digest of
        /// `m || padding(m) || x`. This is why a hash is not a MAC, and why
        /// HMAC hashes twice.
        #[test]
        fn digests_extend(
            m in prop::collection::vec(any::<u8>(), 0..300),
            x in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let digest = Md5::digest(&m);
            let padded = m.len() + padding(m.len()).len();
            let mut resumed = Md5 {
                state: core::array::from_fn(|i| u32::from_le_bytes(
                    digest[4 * i..4 * i + 4].try_into().unwrap(),
                )),
                buf: [0; 64],
                buf_len: 0,
                len: u64::try_from(padded).unwrap(),
            };
            resumed.update(&x);
            let extended = [&m[..], &padding(m.len()), &x].concat();
            prop_assert_eq!(resumed.finalize(), Md5::digest(&extended));
        }
    }
}
