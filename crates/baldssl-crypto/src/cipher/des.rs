//! DES, the Data Encryption Algorithm of [FIPS 46-3] (1999): a Feistel
//! network of sixteen rounds on 64-bit blocks under a 56-bit key, written
//! from the standard's tables.
//!
//! DES is broken by exhaustive search of its key space (FIPS 46-3 itself
//! keeps single DES for legacy systems only, section 12, and NIST withdrew
//! the standard in 2005). It is provided because OpenSSL's legacy provider
//! still computes it, and MDC-2 (ISO/IEC 10118-2) and Triple DES are built
//! on it.
//!
//! Bits are numbered from the left, bit 1 the most significant, as FIPS
//! 46-3 numbers them (its footnote 1): a block is a big-endian `u64`, and
//! each table below lists, for each output bit in order, the input bit it
//! takes. Bits 8, 16, ..., 64 of the key are parity bits, which the key
//! schedule does not read. The S-box lookups depend on the key and the
//! data, so this implementation does not run in constant time.
//!
//! [FIPS 46-3]: https://csrc.nist.gov/pubs/fips/46-3/final
#![allow(
    clippy::indexing_slicing,
    reason = "every index is a position below the length of the table or \
              of the round keys it reads"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the arithmetic is on bit positions and shift counts, below \
              64, which the tables bound"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the names are FIPS 46-3's: L, R, K, C, D, E, P, S and f"
)]

use baldssl_core::num::{u8_to_u32, u8_to_u64};
use baldssl_math::secret::{Wipe, wipe};

use super::BlockCipher;

/// The initial permutation `IP`.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46,
    38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17,
    9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55,
    47, 39, 31, 23, 15, 7,
];

/// The inverse of the initial permutation, `IP^-1`.
const IP_INVERSE: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46,
    14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20,
    60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33,
    1, 41, 9, 49, 17, 57, 25,
];

/// The bit-selection table `E`, from 32 bits to 48.
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15,
    16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28,
    29, 28, 29, 30, 31, 32, 1,
];

/// The permutation `P` of the cipher function's output.
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14,
    32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
];

/// The selection functions `S1` to `S8` (Appendix 1), each four rows of
/// sixteen: the row is the first and last bits of the 6-bit input, the
/// column its middle four.
const S: [[[u8; 16]; 4]; 8] = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
];

/// Permuted choice 1, `PC-1`: the 28 bits of `C0`, then the 28 of `D0`,
/// from the 64-bit key.
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43,
    35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54,
    46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];

/// Permuted choice 2, `PC-2`: the 48 bits of `K_n` from `C_n D_n`.
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7,
    27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39,
    56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// The left rotations of `C` and `D` before each iteration.
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// The width of `C` and `D`, in bits.
const HALF_KEY: u32 = 28;

/// The output of a table: the input's bit `table[i]`, bits numbered from 1
/// at the most significant of the `width` bits of `input`, becomes the
/// output's bit `i + 1` of `table.len()`.
fn permute(input: u64, width: u32, table: &[u8]) -> u64 {
    table.iter().fold(0, |out, &position| {
        let bit = (input >> (width - u8_to_u32(position))) & 1;
        (out << 1) | bit
    })
}

/// The high 32 bits of `value`.
fn high_half(value: u64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_be_bytes();
    u32::from_be_bytes([first, second, third, fourth])
}

/// The low 32 bits of `value`.
fn low_half(value: u64) -> u32 {
    let [.., fifth, sixth, seventh, eighth] = value.to_be_bytes();
    u32::from_be_bytes([fifth, sixth, seventh, eighth])
}

/// The six bits of `x` from bit `shift` up.
fn six_bits(x: u64, shift: u32) -> u8 {
    let [.., low] = (x >> shift).to_be_bytes();
    low & 0x3f
}

/// The cipher function `f(R, K)`: `P(S1(B1) ... S8(B8))` with
/// `B1 ... B8 = K xor E(R)`.
fn f(r: u32, k: u64) -> u32 {
    let b = permute(u64::from(r), 32, &E) ^ k;
    // B1 is the most significant six of the 48 bits, B8 the least.
    let shifts = (0..8u32).rev().map(|i| 6 * i);
    let s = S.iter().zip(shifts).fold(0u64, |s, (sbox, shift)| {
        let six = six_bits(b, shift);
        let row = ((six >> 4) & 0b10) | (six & 1);
        let column = (six >> 1) & 0xf;
        (s << 4) | u8_to_u64(sbox[usize::from(row)][usize::from(column)])
    });
    // P permutes 32 bits, so its output is in the low half.
    low_half(permute(s, 32, &P))
}

/// DES under one key: the key schedule's sixteen round keys.
#[derive(Clone)]
pub struct Des {
    /// `K_1` to `K_16`, 48 bits each, in the low bits.
    round_keys: [u64; 16],
}

impl Des {
    /// The cipher under `key` (64 bits, big-endian; the parity bits 8, 16,
    /// ..., 64 are not read), its key schedule `KS` computed (Appendix 1):
    /// `PC-1` splits the key into `C0` and `D0`, each rotated left by
    /// one or two bits before each iteration, as the standard's schedule
    /// of left shifts says, and `PC-2` selects `K_n` from
    /// `C_n D_n`.
    #[must_use]
    pub fn new(key: &[u8; 8]) -> Self {
        let mask = (1u64 << HALF_KEY) - 1;
        let cd = permute(u64::from_be_bytes(*key), 64, &PC1);
        let (mut c, mut d) = (cd >> HALF_KEY, cd & mask);
        let mut round_keys = [0u64; 16];
        for (k, &shift) in round_keys.iter_mut().zip(SHIFTS.iter()) {
            c = ((c << shift) | (c >> (HALF_KEY - shift))) & mask;
            d = ((d << shift) | (d >> (HALF_KEY - shift))) & mask;
            *k = permute((c << HALF_KEY) | d, 2 * HALF_KEY, &PC2);
        }
        Des { round_keys }
    }

    /// The sixteen iterations on `block` with the round keys in `order`,
    /// between `IP` and `IP^-1`: `L_n = R_(n-1)` and `R_n = L_(n-1) xor
    /// f(R_(n-1), K_n)`, the preoutput being `R_16 L_16`.
    fn crypt<'k>(block: &mut [u8; 8], order: impl Iterator<Item = &'k u64>) {
        let permuted = permute(u64::from_be_bytes(*block), 64, &IP);
        let mut l = high_half(permuted);
        let mut r = low_half(permuted);
        for &k in order {
            let next = l ^ f(r, k);
            l = r;
            r = next;
        }
        let preoutput = (u64::from(r) << 32) | u64::from(l);
        *block = permute(preoutput, 64, &IP_INVERSE).to_be_bytes();
    }
}

impl crate::sealed::Sealed for Des {}

/// Overwrites the round keys.
impl Wipe for Des {
    fn wipe(&mut self) {
        wipe(&mut self.round_keys);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Des {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl BlockCipher for Des {
    type Block = [u8; 8];

    fn encrypt_block(&self, block: &mut [u8; 8]) {
        Des::crypt(block, self.round_keys.iter());
    }

    /// The same iterations with the round keys in reverse order, `K_16`
    /// first (FIPS 46-3, "Deciphering").
    fn decrypt_block(&self, block: &mut [u8; 8]) {
        Des::crypt(block, self.round_keys.iter().rev());
    }
}

#[cfg(test)]
mod tests;
