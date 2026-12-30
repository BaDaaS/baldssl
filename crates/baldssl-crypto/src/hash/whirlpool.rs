//! Whirlpool, as Barreto and Rijmen specify it in [*The WHIRLPOOL Hashing
//! Function*][paper] (revised on May 24, 2003; the designers' package,
//! with their test vectors, archived from Barreto's page), the version ISO/IEC
//! 10118-3 standardizes and OpenSSL's legacy provider computes (`openssl
//! dgst -whirlpool -provider legacy`).
//!
//! Whirlpool is a Merkle-Damgard hash of 512-bit blocks whose compression
//! is the Miyaguchi-Preneel scheme (section 3.11) over a dedicated 512-bit
//! block cipher `W`: ten rounds `rho[k] = sigma[k] . theta . pi . gamma`
//! on an 8 x 8 matrix of bytes, an AES-like design over GF(2^8)
//! (section 3). The 2003 revision is the third version: it replaced the
//! first S-box, found at random, with one built from 4-bit mini-boxes, and
//! the diffusion matrix, whose branch number Shirai and Shibutani showed
//! suboptimal (section 1).
//!
//! The tables are computed when baldssl is compiled, from the paper's
//! definitions: the S-box from the mini-boxes `E` and `R` (section 6.2),
//! and the 64-bit tables of section 7.1, each the S-box times a row of the
//! diffusion matrix. Reading them is indexed by the data, so this
//! implementation does not run in constant time, as OpenSSL's does not:
//! Whirlpool is here for interoperability, not for new secrets.
//!
//! Byte order: a block is a matrix filled row by row (`mu`, section 3.1),
//! and each row is held as a big-endian `u64`, its first byte the most
//! significant. The length field is 256 bits, big-endian (section 3.10).
//!
//! [paper]: https://web.archive.org/web/2017id_/http://www.larc.usp.br/~pbarreto/whirlpool.zip
#![allow(
    clippy::indexing_slicing,
    reason = "every index is a byte or a position below the length of the \
              fixed-size table or block it reads"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the arithmetic is on positions below 256 and on the byte \
              count, which wraps as the length field allows"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the names are the paper's: S, T, the nibbles u and v, r, k, x"
)]

use baldssl_core::num::{
    low_u8, low_u32, u8_to_u32, u8_to_u64, u32_to_usize, usize_to_u64,
};
use baldssl_math::secret::{Wipe, wipe};

use super::PADDING_START;
use crate::Digest;

/// The mini-box `E` (Table 1): `E(u) = B^u` for `u != F`, `E(F) = 0`,
/// in GF(2^4).
const E: [u8; 16] = [
    0x1, 0xb, 0x9, 0xc, 0xd, 0x6, 0xf, 0x3, 0xe, 0x8, 0x7, 0x4, 0xa, 0x2, 0x5,
    0x0,
];

/// The mini-box `R` (Table 2), a permutation of GF(2^4) the designers
/// found by a pseudo-random search.
const R: [u8; 16] = [
    0x7, 0xc, 0xb, 0xd, 0xe, 0x4, 0x9, 0xf, 0x6, 0x3, 0x8, 0xa, 0x2, 0x5, 0x1,
    0x0,
];

/// The first row of the circulant diffusion matrix
/// `C = cir(01, 01, 04, 01, 08, 05, 02, 09)` (section 3.4).
const C: [u8; 8] = [0x01, 0x01, 0x04, 0x01, 0x08, 0x05, 0x02, 0x09];

/// The reduction of GF(2^8): `p8(x) = x^8 + x^4 + x^3 + x^2 + 1`
/// (section 2.1), without its `x^8`.
const REDUCTION: u8 = 0x1d;

/// The number of rounds of `W`, `R = 10` (section 3.9).
const ROUNDS: usize = 10;

/// The block length in bytes, 512 bits.
const BLOCK: usize = 64;

/// The length of the length field in bytes, 256 bits (section 3.10).
const LENGTH_FIELD: usize = 32;

/// The inverse of the permutation `E`.
const fn e_inverse() -> [u8; 16] {
    let mut inverse = [0u8; 16];
    let mut u = 0;
    while u < 16 {
        inverse[u32_to_usize(u8_to_u32(E[u]))] = low_u8(low_u32(u));
        u += 1;
    }
    inverse
}

/// The S-box of section 6.2: the byte `x` is the pair `(u, v)` of its high
/// and low nibbles, and `S(u, v) = (E(E(u) ^ r), E^-1(E^-1(v) ^ r))` with
/// `r = R(E(u) ^ E^-1(v))`.
const fn sbox() -> [u8; 256] {
    let e_inv = e_inverse();
    let mut s = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        let byte = low_u8(low_u32(x));
        let u = E[u32_to_usize(u8_to_u32(byte >> 4))];
        let v = e_inv[u32_to_usize(u8_to_u32(byte & 0xf))];
        let r = R[u32_to_usize(u8_to_u32(u ^ v))];
        let high = E[u32_to_usize(u8_to_u32(u ^ r))];
        let low = e_inv[u32_to_usize(u8_to_u32(v ^ r))];
        s[x] = (high << 4) | low;
        x += 1;
    }
    s
}

/// The product of `a` and `b` in GF(2^8) modulo `p8(x)`: shift and add,
/// reducing by [`REDUCTION`] whenever `x^8` appears.
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= REDUCTION;
        }
        b >>= 1;
    }
    product
}

/// The tables `T_k[x] = S[x] * C_k` of section 7.1, `C_k` the `k`-th row of
/// `C`, `cir` shifting the first row right by `k`, each a big-endian row.
const fn tables() -> [[u64; 256]; 8] {
    let s = sbox();
    let mut t = [[0u64; 256]; 8];
    let mut k = 0;
    while k < 8 {
        let mut x = 0;
        while x < 256 {
            let mut row = 0u64;
            let mut j = 0;
            while j < 8 {
                // Row k of a circulant matrix: c_kj = a_(j - k) mod 8.
                let coefficient = C[(j + 8 - k) % 8];
                row = (row << 8) | u8_to_u64(gf_mul(s[x], coefficient));
                j += 1;
            }
            t[k][x] = row;
            x += 1;
        }
        k += 1;
    }
    t
}

/// The S-box.
const S: [u8; 256] = sbox();

/// The tables of section 7.1.
const T: [[u64; 256]; 8] = tables();

/// The round constants `c^r` (section 3.6), each its first row only, the
/// others being zero: `c^r_0j = S[8(r - 1) + j]`.
const fn round_constants() -> [u64; ROUNDS] {
    let mut c = [0u64; ROUNDS];
    let mut r = 0;
    while r < ROUNDS {
        let mut row = 0u64;
        let mut j = 0;
        while j < 8 {
            row = (row << 8) | u8_to_u64(S[8 * r + j]);
            j += 1;
        }
        c[r] = row;
        r += 1;
    }
    c
}

/// The round constants.
const RC: [u64; ROUNDS] = round_constants();

/// `theta . pi . gamma` (sections 3.2 to 3.4) by the tables: row `i` of the
/// result is the sum over `k` of `T_k[a_((i - k) mod 8, k)]` (section 7.1).
fn mix(a: &[u64; 8]) -> [u64; 8] {
    let bytes: [[u8; 8]; 8] = core::array::from_fn(|i| a[i].to_be_bytes());
    core::array::from_fn(|i| {
        (0..8).fold(0u64, |row, k| {
            row ^ T[k][usize::from(bytes[(i + 8 - k) % 8][k])]
        })
    })
}

/// The compression of one block (section 3.11): `H_i = W[H_(i-1)](eta_i)
/// ^ H_(i-1) ^ eta_i`, with the key schedule of section 3.8 run alongside
/// the cipher of section 3.9.
fn compress(state: &mut [u64; 8], block: &[u8; BLOCK]) {
    let eta: [u64; 8] = core::array::from_fn(|i| {
        u64::from_be_bytes(core::array::from_fn(|j| block[8 * i + j]))
    });
    let mut key = *state;
    // sigma[K^0].
    let mut cipher: [u64; 8] = core::array::from_fn(|i| eta[i] ^ key[i]);
    for rc in RC {
        // K^r = rho[c^r](K^(r-1)): the round constant is its first row.
        key = mix(&key);
        key[0] ^= rc;
        // rho[K^r].
        let mixed = mix(&cipher);
        cipher = core::array::from_fn(|i| mixed[i] ^ key[i]);
    }
    for (i, h) in state.iter_mut().enumerate() {
        *h ^= cipher[i] ^ eta[i];
    }
    wipe(&mut key);
    wipe(&mut cipher);
}

/// Whirlpool.
#[derive(Clone)]
pub struct Whirlpool {
    /// The hash state `H`, eight big-endian rows; `H_0` is zero.
    state: [u64; 8],
    /// The bytes buffered toward the next block; the first `buf_len` are
    /// meaningful.
    buf: [u8; BLOCK],
    /// How many bytes of `buf` are buffered, below 64 between calls.
    buf_len: usize,
    /// Message length in bytes. The length field holds `len * 8` exactly,
    /// which needs 67 of its 256 bits.
    len: u64,
}

impl crate::sealed::Sealed for Whirlpool {}

/// Overwrites the chaining value and the buffer.
impl Wipe for Whirlpool {
    fn wipe(&mut self) {
        wipe(&mut self.state);
        wipe(&mut self.buf);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Whirlpool {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Digest for Whirlpool {
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = BLOCK;

    fn new() -> Self {
        Whirlpool {
            state: [0; 8],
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

    /// Pads with a 1-bit, the fewest 0-bits that make the length an odd
    /// multiple of 256 bits, and the length in bits as 256 big-endian bits
    /// (section 3.10), and writes the state row by row (`mu^-1`, section
    /// 3.12).
    fn finalize(mut self) -> Vec<u8> {
        let bits = u128::from(self.len) * 8;
        let mut pad = [0u8; BLOCK];
        pad[0] = PADDING_START;
        // Zeros so that the length, padding included, is 32 modulo 64.
        let zeros = (BLOCK + BLOCK - LENGTH_FIELD - 1 - self.buf_len) % BLOCK;
        let mut tail = Vec::with_capacity(zeros + 1 + LENGTH_FIELD);
        tail.extend_from_slice(&pad[..=zeros]);
        tail.extend_from_slice(&[0u8; LENGTH_FIELD - 16]);
        tail.extend_from_slice(&bits.to_be_bytes());
        self.update(&tail);
        debug_assert_eq!(self.buf_len, 0);
        self.state
            .iter()
            .flat_map(|row| row.to_be_bytes())
            .collect()
    }
}

#[cfg(test)]
mod tests;
