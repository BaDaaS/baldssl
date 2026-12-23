//! SHA-384, SHA-512, SHA-512/224 and SHA-512/256, [FIPS 180-4][fips180]
//! sections 5.3.4 to 5.3.6 and 6.4 to 6.7.
//!
//! The four share the compression function and the padding; each has its
//! own initial hash value and keeps a prefix of the final one: SHA-384 its
//! first six words, SHA-512/224 its first 224 bits (three words and a
//! half), SHA-512/256 its first four words (section 6.7). The initial
//! values of SHA-512/t are themselves SHA-512 outputs: the hash of the
//! string `SHA-512/t`, from SHA-512's initial value with every byte XORed
//! with `0xa5` (section 5.3.6), which the tests recompute.
//!
//! Same discipline as `sha256`: fixed-size arrays indexed by loop counters
//! below their length, and `wrapping_*` for addition modulo 2^64.
//! Single-letter names (`a` to `h`, `w`, `t`) are the specification's.
//!
//! [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::many_single_char_names
)]

use baldssl_core::num::usize_to_u64;
use baldssl_math::secret::{Wipe, wipe};

use super::PADDING_START;
use crate::Digest;

/// The constants $K_0, \dots, K_{79}$ ([FIPS 180-4][fips180], section
/// 4.2.3).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
const K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// The initial hash value of SHA-512 ([FIPS 180-4][fips180], section
/// 5.3.5).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
pub(super) const H512: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// The initial hash value of SHA-384 ([FIPS 180-4][fips180], section
/// 5.3.4).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
const H384: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

/// The initial hash value of SHA-512/224 ([FIPS 180-4][fips180], section
/// 5.3.6.1).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
const H512_224: [u64; 8] = [
    0x8c3d_37c8_1954_4da2,
    0x73e1_9966_89dc_d4d6,
    0x1dfa_b7ae_32ff_9c82,
    0x679d_d514_582f_9fcf,
    0x0f6d_2b69_7bd4_4da8,
    0x77e3_6f73_04c4_8942,
    0x3f9d_85a8_6a1d_36c8,
    0x1112_e6ad_91d6_92a1,
];

/// The initial hash value of SHA-512/256 ([FIPS 180-4][fips180], section
/// 5.3.6.2).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
const H512_256: [u64; 8] = [
    0x2231_2194_fc2b_f72c,
    0x9f55_5fa3_c84c_64c2,
    0x2393_b86b_6f53_b151,
    0x9638_7719_5940_eabd,
    0x9628_3ee2_a88e_ffe3,
    0xbe5e_1e25_5386_3992,
    0x2b01_99fc_2c85_b8aa,
    0x0eb7_2ddc_81c5_2ca2,
];

/// The compression function ([FIPS 180-4][fips180], section 6.4.2).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
fn compress(h: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for t in 0..16 {
        let mut word = [0u8; 8];
        word.copy_from_slice(&block[8 * t..8 * t + 8]);
        w[t] = u64::from_be_bytes(word);
    }
    for t in 16..80 {
        let s0 = w[t - 15].rotate_right(1)
            ^ w[t - 15].rotate_right(8)
            ^ (w[t - 15] >> 7);
        let s1 = w[t - 2].rotate_right(19)
            ^ w[t - 2].rotate_right(61)
            ^ (w[t - 2] >> 6);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for t in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (x, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *x = x.wrapping_add(v);
    }
    wipe(&mut w);
}

/// The state of SHA-512's compression over a message, which SHA-384 and
/// SHA-512/t share.
#[derive(Clone)]
struct Engine {
    /// The intermediate hash value $H^{(i)}$, eight 64-bit words (section
    /// 6.4.2).
    h: [u64; 8],
    /// The bytes buffered toward the next block; the first `buf_len` are
    /// meaningful.
    buf: [u8; 128],
    /// How many bytes of `buf` are buffered, below 128 between calls.
    buf_len: usize,
    /// Message length in bytes; the 128-bit length field needs `len * 8`.
    len: u128,
}

/// Overwrites the chaining value and the buffer.
impl Wipe for Engine {
    fn wipe(&mut self) {
        wipe(&mut self.h);
        wipe(&mut self.buf);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Engine {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Engine {
    /// The engine at the initial hash value `iv`, with nothing hashed.
    fn new(iv: [u64; 8]) -> Self {
        Engine {
            h: iv,
            buf: [0; 128],
            buf_len: 0,
            len: 0,
        }
    }

    /// Hashes `data`, after what was before it: whole blocks are compressed,
    /// and the rest is buffered.
    fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(u128::from(usize_to_u64(data.len())));
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take]
                .copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < 128 {
                return;
            }
            compress(&mut self.h, &self.buf);
            self.buf_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<128>();
        for block in blocks {
            compress(&mut self.h, block);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// The final hash value: the padding and the length of the message in bits
    /// are hashed, and end a block.
    fn finalize(mut self) -> [u64; 8] {
        let bits = self.len.wrapping_mul(8);
        let mut pad = [0u8; 128];
        pad[0] = PADDING_START;
        let zeros = (239 - self.buf_len) % 128;
        let mut tail = Vec::with_capacity(zeros + 17);
        tail.extend_from_slice(&pad[..=zeros]);
        tail.extend_from_slice(&bits.to_be_bytes());
        self.update(&tail);
        debug_assert_eq!(self.buf_len, 0);
        self.h
    }
}

/// The first `bytes` bytes of the final hash value, big-endian word by
/// word: the truncation of [FIPS 180-4][fips180], section 6.7 (224 bits of
/// SHA-512/224 end in the middle of the fourth word).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
fn output(h: &[u64; 8], bytes: usize) -> Vec<u8> {
    let mut out: Vec<u8> = h.iter().flat_map(|w| w.to_be_bytes()).collect();
    out.truncate(bytes);
    out
}

/// SHA-512.
#[derive(Clone)]
pub struct Sha512(Engine);

impl crate::sealed::Sealed for Sha512 {}

impl Digest for Sha512 {
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = 128;
    fn new() -> Self {
        Sha512(Engine::new(H512))
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> Vec<u8> {
        output(&self.0.finalize(), Self::OUTPUT_LEN)
    }
}

/// SHA-384: SHA-512 with another IV, truncated to 384 bits.
#[derive(Clone)]
pub struct Sha384(Engine);

impl crate::sealed::Sealed for Sha384 {}

impl Digest for Sha384 {
    const OUTPUT_LEN: usize = 48;
    const BLOCK_LEN: usize = 128;
    fn new() -> Self {
        Sha384(Engine::new(H384))
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> Vec<u8> {
        output(&self.0.finalize(), Self::OUTPUT_LEN)
    }
}

/// SHA-512/224: SHA-512 with its own IV, truncated to 224 bits
/// ([FIPS 180-4][fips180], section 6.7).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
#[derive(Clone)]
pub struct Sha512_224(Engine);

impl crate::sealed::Sealed for Sha512_224 {}

impl Digest for Sha512_224 {
    const OUTPUT_LEN: usize = 28;
    const BLOCK_LEN: usize = 128;
    fn new() -> Self {
        Sha512_224(Engine::new(H512_224))
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> Vec<u8> {
        output(&self.0.finalize(), Self::OUTPUT_LEN)
    }
}

/// SHA-512/256: SHA-512 with its own IV, truncated to 256 bits
/// ([FIPS 180-4][fips180], section 6.7).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
#[derive(Clone)]
pub struct Sha512_256(Engine);

impl crate::sealed::Sealed for Sha512_256 {}

impl Digest for Sha512_256 {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 128;
    fn new() -> Self {
        Sha512_256(Engine::new(H512_256))
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn finalize(self) -> Vec<u8> {
        output(&self.0.finalize(), Self::OUTPUT_LEN)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Engine, H512, H512_224, H512_256, Sha512};
    use crate::Digest;

    /// The padding the standard appends to a message of `len` bytes: the
    /// byte `0x80`, the fewest zero bytes that bring the length to
    /// 112 modulo 128, then the length in bits as 128 bits,
    /// big-endian. Written from the standard's words, not from the code's
    /// formula.
    fn padding(len: usize) -> Vec<u8> {
        let mut pad = vec![0x80];
        while (len + pad.len()) % 128 != 112 {
            pad.push(0);
        }
        let bits = u128::try_from(len).unwrap() * 8;
        pad.extend_from_slice(&bits.to_be_bytes()[0..]);
        pad
    }

    /// The XOR that turns SHA-512's initial value into the one the IV
    /// generation function starts from ([FIPS 180-4][fips180], section
    /// 5.3.6: each byte with `a5`).
    ///
    /// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
    const IV_MASK: u64 = 0xa5a5_a5a5_a5a5_a5a5;

    /// The initial values of SHA-512/224 and SHA-512/256 are what the
    /// standard's IV generation function gives: SHA-512, from the masked
    /// initial value, of `SHA-512/224` and `SHA-512/256`.
    #[test]
    fn initial_values_are_generated() {
        let masked = H512.map(|w| w ^ IV_MASK);
        for (name, iv) in
            [(&b"SHA-512/224"[..], H512_224), (b"SHA-512/256", H512_256)]
        {
            let mut engine = Engine::new(masked);
            engine.update(name);
            assert_eq!(engine.finalize(), iv);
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
            let digest = Sha512::digest(&m);
            let padded = m.len() + padding(m.len()).len();
            let w = size_of::<u64>();
            let mut resumed = Sha512(Engine {
                h: core::array::from_fn(|i| u64::from_be_bytes(
                    digest[w * i..w * i + w].try_into().unwrap(),
                )),
                buf: [0; 128],
                buf_len: 0,
                len: u128::try_from(padded).unwrap(),
            });
            resumed.update(&x);
            let extended = [&m[..], &padding(m.len()), &x].concat();
            prop_assert_eq!(resumed.finalize(), Sha512::digest(&extended));
        }
    }
}
