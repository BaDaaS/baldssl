//! SM3, the Chinese national hash standard (GB/T 32905-2016), as the IETF
//! [draft-sca-cfrg-sm3-02] describes it; the sections cited are the
//! draft's.
//!
//! It is provided because `openssl dgst -sm3` and `openssl sm3` print it
//! and SM2 signatures use it.
//!
//! The construction is Merkle-Damgard over 512-bit blocks with SHA-256's
//! padding: big-endian words and a big-endian 64-bit length field
//! (section 5.2). Each block is expanded to 132 words (section 5.3.2), and
//! 64 rounds update eight registers (section 5.3.3); the chaining value is
//! combined by XOR, not by addition as in SHA-256. Names (`a` to `h`,
//! `ss1`, `tt1`, `w`, `w_p` for `W'`) are the draft's.
//!
//! [draft-sca-cfrg-sm3-02]: https://datatracker.ietf.org/doc/html/draft-sca-cfrg-sm3-02
#![allow(
    clippy::indexing_slicing,
    reason = "every index is a round below 64 or an expanded word below 68, \
              in range by construction"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the arithmetic is on round and buffer indices bounded by the \
              block length; the word arithmetic is wrapping"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the draft's names, kept so that the code reads against it"
)]

use baldssl_core::num::usize_to_u64;
use baldssl_math::secret::{Wipe, wipe};

use super::PADDING_START;
use crate::Digest;

/// The initial value `IV` (section 4.1), as big-endian words.
const IV: [u32; 8] = [
    0x7380_166f,
    0x4914_b2b9,
    0x1724_42d7,
    0xda8a_0600,
    0xa96f_30bc,
    0x1631_38aa,
    0xe38d_ee4d,
    0xb0fb_0e4e,
];

/// The constant `T_j` of the first 16 rounds (section 4.2).
const T_LOW: u32 = 0x79cc_4519;
/// The constant `T_j` of the other 48 (section 4.2).
const T_HIGH: u32 = 0x7a87_9d8a;

/// The block length in bytes, 512 bits.
const BLOCK: usize = 64;
/// The rounds of the compression function.
const ROUNDS: usize = 64;
/// The rounds that use `T_LOW` and the XOR functions.
const LOW_ROUNDS: usize = 16;
/// The words of the expanded block before `W'`: `W_0` to `W_67`.
const EXPANDED: usize = ROUNDS + 4;

/// `P_0`, the permutation of the compression function (section 4.4).
const fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

/// `P_1`, the permutation of the message expansion (section 4.4).
const fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

/// `FF_j` (section 4.3): XOR, then majority.
const fn ff(j: usize, x: u32, y: u32, z: u32) -> u32 {
    if j < LOW_ROUNDS {
        x ^ y ^ z
    } else {
        (x & y) | (x & z) | (y & z)
    }
}

/// `GG_j` (section 4.3): XOR, then choice.
const fn gg(j: usize, x: u32, y: u32, z: u32) -> u32 {
    if j < LOW_ROUNDS {
        x ^ y ^ z
    } else {
        (x & y) | (!x & z)
    }
}

/// The message expansion `ME` (section 5.3.2): `W_0` to `W_67`, and
/// `W'_j = W_j xor W_{j + 4}`.
fn expand(block: &[u8; BLOCK]) -> ([u32; EXPANDED], [u32; ROUNDS]) {
    let mut w = [0u32; EXPANDED];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for j in 16..EXPANDED {
        w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
            ^ w[j - 13].rotate_left(7)
            ^ w[j - 6];
    }
    let mut w_p = [0u32; ROUNDS];
    for (j, word) in w_p.iter_mut().enumerate() {
        *word = w[j] ^ w[j + 4];
    }
    (w, w_p)
}

/// The compression function `CF` (section 5.3.3).
fn compress(v: &mut [u32; 8], block: &[u8; BLOCK]) {
    let (mut w, mut w_p) = expand(block);
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *v;
    for j in 0..ROUNDS {
        let t = if j < LOW_ROUNDS { T_LOW } else { T_HIGH };
        // `j mod 32`, below 32, as a rotation count.
        let r = u32::try_from(j % 32).unwrap_or_default();
        let ss1 = a
            .rotate_left(12)
            .wrapping_add(e)
            .wrapping_add(t.rotate_left(r))
            .rotate_left(7);
        let ss2 = ss1 ^ a.rotate_left(12);
        let tt1 = ff(j, a, b, c)
            .wrapping_add(d)
            .wrapping_add(ss2)
            .wrapping_add(w_p[j]);
        let tt2 = gg(j, e, f, g)
            .wrapping_add(h)
            .wrapping_add(ss1)
            .wrapping_add(w[j]);
        (d, c, b, a) = (c, b.rotate_left(9), a, tt1);
        (h, g, f, e) = (g, f.rotate_left(19), e, p0(tt2));
    }
    for (x, y) in v.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *x ^= y;
    }
    wipe(&mut w);
    wipe(&mut w_p);
}

/// SM3.
#[derive(Clone)]
pub struct Sm3 {
    /// The chaining value `V_i` (section 5.3.1): eight 32-bit words.
    v: [u32; 8],
    /// The bytes buffered toward the next block; the first `buf_len` are
    /// meaningful.
    buf: [u8; BLOCK],
    /// How many bytes of `buf` are buffered, below 64 between calls.
    buf_len: usize,
    /// Message length in bytes; the 64-bit length field needs `len * 8`,
    /// modulo 2^64 (section 5.2).
    len: u64,
}

impl crate::sealed::Sealed for Sm3 {}

/// Overwrites the chaining value and the buffer.
impl Wipe for Sm3 {
    fn wipe(&mut self) {
        wipe(&mut self.v);
        wipe(&mut self.buf);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Sm3 {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Digest for Sm3 {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = BLOCK;

    fn new() -> Self {
        Sm3 {
            v: IV,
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
            compress(&mut self.v, &self.buf);
            self.buf_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<BLOCK>();
        for block in blocks {
            compress(&mut self.v, block);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// Pads with a 1 bit, zeros to 448 bits modulo 512, and the length in
    /// bits as 64 big-endian bits (section 5.2), and writes `V_n` as
    /// big-endian words (section 5.3.4).
    fn finalize(mut self) -> Vec<u8> {
        let bits = self.len.wrapping_mul(8);
        let mut pad = [0u8; BLOCK];
        pad[0] = PADDING_START;
        let zeros = (119 - self.buf_len) % BLOCK;
        let mut tail = Vec::with_capacity(zeros + 9);
        tail.extend_from_slice(&pad[..=zeros]);
        tail.extend_from_slice(&bits.to_be_bytes());
        self.update(&tail);
        debug_assert_eq!(self.buf_len, 0);
        self.v.iter().flat_map(|w| w.to_be_bytes()).collect()
    }
}

#[cfg(test)]
mod tests {
    use baldssl_test_utils::hex;
    use proptest::prelude::*;

    use super::{BLOCK, Sm3, expand};
    use crate::Digest;

    /// The two examples of GB/T 32905-2016, as the draft's Appendix A gives
    /// them: "abc" (A.1.5) and "abcd" sixteen times (A.2.3).
    #[test]
    fn known_answers() {
        assert_eq!(
            Sm3::digest(b"abc"),
            hex(
                "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
            )
        );
        assert_eq!(
            Sm3::digest("abcd".repeat(16).as_bytes()),
            hex(
                "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
            )
        );
    }

    /// The expansion of the padded "abc", Appendix A.1.3: `W_0` to `W_67`,
    /// then `W'_0` to `W'_63`.
    const EXPANDED_ABC: [u32; 132] = [
        0x6162_6380,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0018,
        0x9092_e200,
        0x0000_0000,
        0x000c_0606,
        0x719c_70ed,
        0x0000_0000,
        0x8001_801f,
        0x939f_7da9,
        0x0000_0000,
        0x2c6f_a1f9,
        0xadaa_ef14,
        0x0000_0000,
        0x0001_801e,
        0x9a96_5f89,
        0x4971_0048,
        0x23ce_86a1,
        0xb2d1_2f1b,
        0xe1da_e338,
        0xf806_1807,
        0x055d_68be,
        0x86cf_d481,
        0x1f44_7d83,
        0xd902_3dbf,
        0x1858_98e0,
        0xe006_1807,
        0x050d_f55c,
        0xcde0_104c,
        0xa5b9_c955,
        0xa7df_0184,
        0x6e46_cd08,
        0xe3ba_bdf8,
        0x70ca_a422,
        0x0353_af50,
        0xa92d_bca1,
        0x5f33_cfd2,
        0xe16f_6e89,
        0xf70f_e941,
        0xca54_62dc,
        0x85a9_0152,
        0x76af_6296,
        0xc922_bdb2,
        0x6837_8cf5,
        0x9758_5344,
        0x0900_8723,
        0x86fa_ee74,
        0x2ab9_08b0,
        0x4a64_bc50,
        0x864e_6e08,
        0xf07e_6590,
        0x325c_8f78,
        0xaccb_8011,
        0xe11d_b9dd,
        0xb99c_0545,
        0x6162_6380,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0018,
        0x9092_e200,
        0x0000_0000,
        0x000c_0606,
        0x719c_70f5,
        0x9092_e200,
        0x8001_801f,
        0x9393_7baf,
        0x719c_70ed,
        0x2c6f_a1f9,
        0x2dab_6f0b,
        0x939f_7da9,
        0x0001_801e,
        0xb6f9_fe70,
        0xe4db_ef5c,
        0x23ce_86a1,
        0xb2d0_af05,
        0x7b4c_bcb1,
        0xb177_184f,
        0x2693_ee1f,
        0x341e_fb9a,
        0xfe9e_9ebb,
        0x2104_25b8,
        0x1d05_f05e,
        0x66c9_cc86,
        0x1a49_88df,
        0x14e2_2df3,
        0xbde1_51b5,
        0x47d9_1983,
        0x6b4b_3854,
        0x2e5a_adb4,
        0xd573_6d77,
        0xa48c_aed4,
        0xc76b_71a9,
        0xbc89_722a,
        0x91a5_caab,
        0xf45c_4611,
        0x6379_de7d,
        0xda9a_ce80,
        0x97c0_0c1f,
        0x3e2d_54f3,
        0xa263_ee29,
        0x12f1_5216,
        0x7faf_e5b5,
        0x4fd8_53c6,
        0x428e_8445,
        0xdd3c_ef14,
        0x8f4e_e92b,
        0x7684_8be4,
        0x18e5_87c8,
        0xe6af_3c41,
        0x6753_d7d5,
        0x49e2_60d5,
    ];

    /// The message expansion of the padded "abc", every one of its 132
    /// words, as Appendix A.1.3 gives them: `W_0` to `W_67`, then `W'_0` to
    /// `W'_63`.
    #[test]
    fn expansion_of_the_first_example() {
        let mut block = [0u8; BLOCK];
        block[..4].copy_from_slice(&hex("61626380"));
        block[60..].copy_from_slice(&hex("00000018"));
        let (w, w_p) = expand(&block);
        let got: Vec<u32> = w.iter().chain(&w_p).copied().collect();
        assert_eq!(got, EXPANDED_ABC);
    }

    /// The padding of section 5.2 for a message of `len` bytes: the byte
    /// `0x80`, the fewest zero bytes that bring the length to 56 modulo
    /// 64, then the length in bits as 64 bits, big-endian. Written from the
    /// draft's words, not from the code's formula.
    fn padding(len: usize) -> Vec<u8> {
        let mut pad = vec![0x80];
        while (len + pad.len()) % 64 != 56 {
            pad.push(0);
        }
        let bits = u64::try_from(len).unwrap() * 8;
        pad.extend_from_slice(&bits.to_be_bytes());
        pad
    }

    proptest! {
        /// Length extension, the Merkle-Damgard structure itself: the
        /// digest of `m` is the chaining value after `m` and its padding,
        /// so resuming from it and absorbing `x` gives the digest of
        /// `m || padding(m) || x`. The XOR combination does not change it.
        #[test]
        fn digests_extend(
            m in prop::collection::vec(any::<u8>(), 0..300),
            x in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let digest = Sm3::digest(&m);
            let padded = m.len() + padding(m.len()).len();
            let mut resumed = Sm3 {
                v: core::array::from_fn(|i| u32::from_be_bytes(
                    digest[4 * i..4 * i + 4].try_into().unwrap(),
                )),
                buf: [0; BLOCK],
                buf_len: 0,
                len: u64::try_from(padded).unwrap(),
            };
            resumed.update(&x);
            let extended = [&m[..], &padding(m.len()), &x].concat();
            prop_assert_eq!(resumed.finalize(), Sm3::digest(&extended));
        }
    }
}
