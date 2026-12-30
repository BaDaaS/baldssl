//! MDC-2, the Modification Detection Code of ISO/IEC 10118-2 built on DES,
//! as [the *Handbook of Applied Cryptography*][hac] (Algorithm 9.46)
//! describes it and OpenSSL's legacy provider computes it (`openssl dgst
//! -mdc2 -provider legacy`).
//!
//! MDC-2 is a double-length hash: two Matyas-Meyer-Oseas iterations, each
//! a block cipher in the mode `E_k(x) xor x`, whose right halves are
//! swapped after every block, giving a 128-bit digest from the 64-bit
//! blocks of DES. Its keys come from the two chaining values by `g` and
//! `g~`, which set the second and third bits of the first byte to `10` and
//! `01`: no weak or semi-weak DES key has those two bits different, and
//! the two keys can never be equal.
//!
//! The padding is OpenSSL's (its `pad_type` 1, in `crypto/mdc2/mdc2dgst.c`):
//! zero bytes up to a whole block, and none when the message is a whole
//! number of blocks, without a length. So the empty message has the
//! digest `IV || IV~`, and a message whose last block is partial has the
//! digest of that message followed by a zero byte: MDC-2 so padded does
//! not separate them. It inherits DES's timing: not constant time.
//!
//! [hac]: https://cacr.uwaterloo.ca/hac/about/chap9.pdf
#![allow(
    clippy::indexing_slicing,
    reason = "every index is below the block length of eight"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the arithmetic is on buffer positions below eight"
)]

use baldssl_math::secret::{Wipe, wipe};

use crate::{
    Digest,
    cipher::{BlockCipher, Des},
};

/// The block length in bytes: DES's, 64 bits.
const BLOCK: usize = 8;

/// The initial value of the first chaining value, `IV` (Algorithm 9.46,
/// step 2).
const IV: [u8; BLOCK] = [0x52; BLOCK];

/// The initial value of the second chaining value, `IV~`.
const IV_TILDE: [u8; BLOCK] = [0x25; BLOCK];

/// The bits `g` and `g~` set in the first byte of a key: they clear the
/// second and third bits with [`KEY_MASK`], then set them to `10` or `01`.
const G: u8 = 0x40;
/// See [`G`].
const G_TILDE: u8 = 0x20;
/// The first byte of a chaining value without its second and third bits.
const KEY_MASK: u8 = 0x9f;

/// The key `g(U)` or `g~(U)` of a chaining value: its first byte's second
/// and third bits set to `bits`. DES does not read the parity bits, which
/// the algorithm deletes.
fn key(chaining: [u8; BLOCK], bits: u8) -> [u8; BLOCK] {
    let mut k = chaining;
    k[0] = (k[0] & KEY_MASK) | bits;
    k
}

/// `E_k(x) xor x`, the Matyas-Meyer-Oseas step.
fn mmo(k: [u8; BLOCK], x: [u8; BLOCK]) -> [u8; BLOCK] {
    let mut c = x;
    Des::new(&k).encrypt_block(&mut c);
    for (c, x) in c.iter_mut().zip(x) {
        *c ^= x;
    }
    c
}

/// The compression of one block (Algorithm 9.46, step 3): `C = E_g(H)(x)
/// xor x` and `C~ = E_g~(H~)(x) xor x`, then `H = C_L || C~_R` and
/// `H~ = C~_L || C_R`.
fn compress(h: &mut [u8; BLOCK], h_tilde: &mut [u8; BLOCK], x: [u8; BLOCK]) {
    let c = mmo(key(*h, G), x);
    let c_tilde = mmo(key(*h_tilde, G_TILDE), x);
    let half = BLOCK / 2;
    h[..half].copy_from_slice(&c[..half]);
    h[half..].copy_from_slice(&c_tilde[half..]);
    h_tilde[..half].copy_from_slice(&c_tilde[..half]);
    h_tilde[half..].copy_from_slice(&c[half..]);
}

/// MDC-2.
#[derive(Clone)]
pub struct Mdc2 {
    /// The first chaining value, `H`.
    h: [u8; BLOCK],
    /// The second chaining value, `H~`.
    h_tilde: [u8; BLOCK],
    /// The bytes buffered toward the next block; the first `buf_len` are
    /// meaningful.
    buf: [u8; BLOCK],
    /// How many bytes of `buf` are buffered, below 8 between calls.
    buf_len: usize,
}

impl crate::sealed::Sealed for Mdc2 {}

/// Overwrites the chaining values and the buffer.
impl Wipe for Mdc2 {
    fn wipe(&mut self) {
        wipe(&mut self.h);
        wipe(&mut self.h_tilde);
        wipe(&mut self.buf);
    }
}

/// Wipes the value (`Wipe`).
impl Drop for Mdc2 {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Digest for Mdc2 {
    const OUTPUT_LEN: usize = 2 * BLOCK;
    const BLOCK_LEN: usize = BLOCK;

    fn new() -> Self {
        Mdc2 {
            h: IV,
            h_tilde: IV_TILDE,
            buf: [0; BLOCK],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (BLOCK - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take]
                .copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < BLOCK {
                return;
            }
            let block = self.buf;
            compress(&mut self.h, &mut self.h_tilde, block);
            self.buf_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<BLOCK>();
        for &block in blocks {
            compress(&mut self.h, &mut self.h_tilde, block);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// Pads a partial last block with zero bytes and compresses it; a
    /// message of whole blocks is not padded. The digest is `H || H~`.
    fn finalize(mut self) -> Vec<u8> {
        if self.buf_len > 0 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            compress(&mut self.h, &mut self.h_tilde, block);
        }
        [self.h, self.h_tilde].concat()
    }
}

#[cfg(test)]
mod tests;
