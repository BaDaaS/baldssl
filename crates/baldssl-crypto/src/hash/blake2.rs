//! BLAKE2b-512 and BLAKE2s-256, [RFC 7693].
//!
//! They are provided because `openssl dgst -blake2b512`, `-blake2s256` and
//! the commands of the same names print them. BLAKE2b works on 64-bit
//! words, BLAKE2s on 32-bit ones; both are one algorithm with the
//! parameters of section 2.1, which [`Params`] carries, so one engine
//! computes both.
//!
//! The construction is HAIFA-like rather than Merkle-Damgard: the
//! compression function F (section 3.2) takes the byte counter `t` and a
//! final-block flag, so no length padding is appended; the last block is
//! only padded with zeros (section 3.3). That is why a full buffered block
//! is not compressed until more input arrives: it may be the last one.
//! The mixing function G (section 3.1) is ChaCha's quarter-round, with a
//! message word added at each half.
//!
//! Keyed hashing (section 3.3: the key, zero-padded, as the first block)
//! is implemented for the RFC's self-test (Appendix E) and is not exposed:
//! OpenSSL's `dgst` does not key BLAKE2.
//!
//! Every word is little-endian (section 2.4).
//!
//! [RFC 7693]: https://www.rfc-editor.org/rfc/rfc7693
#![allow(
    clippy::indexing_slicing,
    reason = "every index is a word of a 16-word block or vector, a round's \
              permutation entry below 16, or a byte offset below the block \
              length, each in range by construction"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the arithmetic is on byte offsets bounded by the block length \
              and on the byte counter, which cannot reach 2^128; the word \
              arithmetic is wrapping"
)]

use core::ops::{BitXor, BitXorAssign};

use baldssl_core::num::usize_to_u64;
use baldssl_math::secret::{Wipe, wipe};

use super::{sha256::H256, sha512::H512};
use crate::Digest;

/// The message schedule SIGMA (section 2.7): the order of the message words
/// in each round; round `i` uses `SIGMA[i mod 10]`.
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The words of a block and of the work vector.
const WORDS: usize = 16;
/// The parameter block's word `p[0]` without its sizes (section 2.5):
/// bytes 2 and 3 set to 1, the fan-out and depth of sequential hashing.
const PARAMS_P0: u32 = 0x0101_0000;
/// Where the key size sits in `p[0]`, in bits.
const KEY_SIZE_SHIFT: u32 = 8;

/// A word of BLAKE2: `u64` for BLAKE2b, `u32` for BLAKE2s. Sealed: the
/// two are the only instances.
trait Word: Copy + Default + BitXor<Output = Self> + BitXorAssign {
    /// Its bytes, `w / 8`.
    const BYTES: usize;
    /// All bits set, for the final-block flag (section 3.2).
    const ONES: Self;
    /// Addition modulo `2^w`.
    #[must_use]
    fn add(self, other: Self) -> Self;
    /// Right rotation by `n` bits.
    #[must_use]
    fn rotr(self, n: u32) -> Self;
    /// The word whose low 32 bits are `x`, for the parameter block.
    fn from_u32(x: u32) -> Self;
    /// The little-endian word of `bytes`, which has exactly `BYTES` bytes.
    fn from_le(bytes: &[u8]) -> Self;
    /// Its little-endian bytes, appended to `out`.
    fn write_le(self, out: &mut Vec<u8>);
}

impl Word for u64 {
    const BYTES: usize = 8;
    const ONES: Self = u64::MAX;
    fn add(self, other: Self) -> Self {
        self.wrapping_add(other)
    }
    fn rotr(self, n: u32) -> Self {
        self.rotate_right(n)
    }
    fn from_u32(x: u32) -> Self {
        u64::from(x)
    }
    fn from_le(bytes: &[u8]) -> Self {
        // Every caller passes exactly `BYTES` bytes, so the zero is never
        // reached.
        bytes.first_chunk().map_or(0, |b| u64::from_le_bytes(*b))
    }
    fn write_le(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

impl Word for u32 {
    const BYTES: usize = 4;
    const ONES: Self = u32::MAX;
    fn add(self, other: Self) -> Self {
        self.wrapping_add(other)
    }
    fn rotr(self, n: u32) -> Self {
        self.rotate_right(n)
    }
    fn from_u32(x: u32) -> Self {
        x
    }
    fn from_le(bytes: &[u8]) -> Self {
        // Every caller passes exactly `BYTES` bytes, so the zero is never
        // reached.
        bytes.first_chunk().map_or(0, |b| u32::from_le_bytes(*b))
    }
    fn write_le(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

/// The parameters of a BLAKE2 variant (section 2.1).
trait Params {
    /// The word.
    type W: Word;
    /// The rounds of F, `r`.
    const ROUNDS: usize;
    /// The block length in bytes, `bb`: sixteen words.
    const BLOCK: usize;
    /// The rotations of G, `(R1, R2, R3, R4)`.
    const R: [u32; 4];
    /// The initialization vector (section 2.6): SHA-512's for BLAKE2b,
    /// SHA-256's for BLAKE2s, as the section notes.
    const IV: [Self::W; 8];
}

/// BLAKE2b: 64-bit words, 12 rounds, 128-byte blocks.
#[derive(Clone)]
struct B;
/// BLAKE2s: 32-bit words, 10 rounds, 64-byte blocks.
#[derive(Clone)]
struct S;

impl Params for B {
    type W = u64;
    const ROUNDS: usize = 12;
    const BLOCK: usize = 128;
    const R: [u32; 4] = [32, 24, 16, 63];
    const IV: [u64; 8] = H512;
}

impl Params for S {
    type W = u32;
    const ROUNDS: usize = 10;
    const BLOCK: usize = 64;
    const R: [u32; 4] = [16, 12, 8, 7];
    const IV: [u32; 8] = H256;
}

/// The longest block, BLAKE2b's, which sizes the buffer of both.
const MAX_BLOCK: usize = 128;

/// The mixing function G (section 3.1) on the work vector `v`.
#[allow(
    clippy::many_single_char_names,
    reason = "the RFC's names: the four indices and the two message words"
)]
fn g<P>(v: &mut [P::W; WORDS], [a, b, c, d]: [usize; 4], x: P::W, y: P::W)
where
    P: Params,
{
    let [r1, r2, r3, r4] = P::R;
    v[a] = v[a].add(v[b]).add(x);
    v[d] = (v[d] ^ v[a]).rotr(r1);
    v[c] = v[c].add(v[d]);
    v[b] = (v[b] ^ v[c]).rotr(r2);
    v[a] = v[a].add(v[b]).add(y);
    v[d] = (v[d] ^ v[a]).rotr(r3);
    v[c] = v[c].add(v[d]);
    v[b] = (v[b] ^ v[c]).rotr(r4);
}

/// The columns, then the diagonals, of the work vector that G mixes in
/// each round (section 3.2).
const LANES: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];

/// Whether F compresses the last block (section 3.2).
#[derive(Clone, Copy)]
enum Block {
    /// A block with more after it.
    Inner,
    /// The last one: `v[14]` is inverted.
    Last,
}

/// The compression function F (section 3.2) of the block `block`, with
/// the byte counter `t`.
#[allow(
    clippy::many_single_char_names,
    reason = "the RFC's names: the state, the message, the work vector, the \
              counter"
)]
fn compress<P>(h: &mut [P::W; 8], block: &[u8], t: u128, last: Block)
where
    P: Params,
{
    let mut m = [P::W::default(); WORDS];
    for (word, bytes) in m.iter_mut().zip(block.chunks_exact(P::W::BYTES)) {
        *word = P::W::from_le(bytes);
    }
    let mut v = [P::W::default(); WORDS];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&P::IV);
    // `t mod 2^w` and `t >> w`: the counter's low and high words.
    let t = t.to_le_bytes();
    v[12] ^= P::W::from_le(&t[..P::W::BYTES]);
    v[13] ^= P::W::from_le(&t[P::W::BYTES..2 * P::W::BYTES]);
    match last {
        Block::Last => v[14] ^= P::W::ONES,
        Block::Inner => {}
    }
    for round in 0..P::ROUNDS {
        let s = &SIGMA[round % SIGMA.len()];
        for (i, lane) in LANES.iter().enumerate() {
            g::<P>(&mut v, *lane, m[s[2 * i]], m[s[2 * i + 1]]);
        }
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
    wipe(&mut m);
    wipe(&mut v);
}

/// A BLAKE2 computation with the parameters `P`.
#[derive(Clone)]
struct Engine<P>
where
    P: Params,
{
    /// The chaining value, `h` in RFC 7693 section 3.2: eight words of
    /// 64 bits for BLAKE2b, 32 bits for BLAKE2s.
    h: [P::W; 8],
    /// The bytes buffered toward the next block; the first `buf_len` are
    /// meaningful, and only the first `P::BLOCK` are used.
    buf: [u8; MAX_BLOCK],
    /// How many bytes of `buf` are buffered, at most `P::BLOCK`: a full
    /// block waits for more input, as the last one is compressed with the
    /// final flag.
    buf_len: usize,
    /// The bytes compressed so far, `t` (section 3.2).
    t: u128,
    /// The digest length in bytes, `nn`.
    nn: usize,
}

impl<P> Engine<P>
where
    P: Params,
{
    /// A computation of an `nn`-byte digest under `key` (empty for
    /// unkeyed hashing), as section 3.3 begins it. `nn` and the key length
    /// are at most 64 for BLAKE2b and 32 for BLAKE2s, which the callers
    /// fix; a longer key is cut there.
    fn new_keyed(key: &[u8], nn: usize) -> Self {
        let key = &key[..key.len().min(P::BLOCK / 2)];
        // Both are at most 64, so they fit a `u32` and the zeros are never
        // reached.
        let kk = u32::try_from(key.len()).unwrap_or_default();
        let nn_word = u32::try_from(nn).unwrap_or_default();
        let mut h = P::IV;
        h[0] ^= P::W::from_u32(PARAMS_P0 ^ (kk << KEY_SIZE_SHIFT) ^ nn_word);
        let mut buf = [0u8; MAX_BLOCK];
        buf[..key.len()].copy_from_slice(key);
        // The key, zero-padded, is the first block (section 3.3).
        let buf_len = if key.is_empty() { 0 } else { P::BLOCK };
        Engine {
            h,
            buf,
            buf_len,
            t: 0,
            nn,
        }
    }

    /// Absorbs `data`. A full block stays buffered until more input comes,
    /// since only the last block is compressed with the final flag.
    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == P::BLOCK {
                self.t += u128::from(usize_to_u64(P::BLOCK));
                compress::<P>(
                    &mut self.h,
                    &self.buf[..P::BLOCK],
                    self.t,
                    Block::Inner,
                );
                self.buf_len = 0;
            }
            let take = (P::BLOCK - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take]
                .copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    /// Pads the last block with zeros, compresses it with the final flag,
    /// and returns the first `nn` bytes of the little-endian state.
    fn finalize(mut self) -> Vec<u8> {
        self.t += u128::from(usize_to_u64(self.buf_len));
        self.buf[self.buf_len..P::BLOCK].fill(0);
        let block = self.buf;
        compress::<P>(&mut self.h, &block[..P::BLOCK], self.t, Block::Last);
        let mut out = Vec::with_capacity(8 * P::W::BYTES);
        for w in self.h {
            w.write_le(&mut out);
        }
        out.truncate(self.nn);
        out
    }
}

/// Overwrites the chaining value and the buffer.
impl<P> Wipe for Engine<P>
where
    P: Params,
{
    fn wipe(&mut self) {
        wipe(&mut self.h);
        wipe(&mut self.buf);
    }
}

/// Wipes the value (`Wipe`).
impl<P> Drop for Engine<P>
where
    P: Params,
{
    fn drop(&mut self) {
        self.wipe();
    }
}

/// BLAKE2b-512: BLAKE2b with a 64-byte digest (section 4,
/// `id-blake2b512`).
#[derive(Clone)]
pub struct Blake2b512(Engine<B>);

/// BLAKE2s-256: BLAKE2s with a 32-byte digest (section 4,
/// `id-blake2s256`).
#[derive(Clone)]
pub struct Blake2s256(Engine<S>);

impl crate::sealed::Sealed for Blake2b512 {}
impl crate::sealed::Sealed for Blake2s256 {}

impl Digest for Blake2b512 {
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = B::BLOCK;

    fn new() -> Self {
        Blake2b512(Engine::new_keyed(&[], Self::OUTPUT_LEN))
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> Vec<u8> {
        self.0.finalize()
    }
}

impl Digest for Blake2s256 {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = S::BLOCK;

    fn new() -> Self {
        Blake2s256(Engine::new_keyed(&[], Self::OUTPUT_LEN))
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> Vec<u8> {
        self.0.finalize()
    }
}

#[cfg(test)]
mod tests {
    use baldssl_test_utils::hex;

    use super::{B, Blake2b512, Blake2s256, Engine, Params, S};
    use crate::Digest;

    /// The examples of Appendices A and B.
    #[test]
    fn known_answers() {
        assert_eq!(
            Blake2b512::digest(b"abc"),
            hex(concat!(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1",
                "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
            ))
        );
        assert_eq!(
            Blake2s256::digest(b"abc"),
            hex(
                "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
            )
        );
    }

    /// `selftest_seq` of Appendix E: a Fibonacci sequence modulo 2^32 from
    /// `0xDEAD4BAD * seed`, each output its top byte.
    fn selftest_seq(len: usize, seed: u32) -> Vec<u8> {
        let mut a = 0xdead_4badu32.wrapping_mul(seed);
        let mut b = 1u32;
        (0..len)
            .map(|_| {
                let t = a.wrapping_add(b);
                a = b;
                b = t;
                t.to_be_bytes()[0]
            })
            .collect()
    }

    /// The self-test of Appendix E: the 32-byte digest of the unkeyed and
    /// keyed digests of `selftest_seq` inputs, at every digest and input
    /// length of the test.
    fn selftest<P>(md_len: [usize; 4], in_len: [usize; 6]) -> Vec<u8>
    where
        P: Params,
    {
        let mut grand = Engine::<P>::new_keyed(&[], 32);
        for outlen in md_len {
            for inlen in in_len {
                let data = selftest_seq(inlen, u32::try_from(inlen).unwrap());
                let mut e = Engine::<P>::new_keyed(&[], outlen);
                e.update(&data);
                grand.update(&e.finalize());
                let key = selftest_seq(outlen, u32::try_from(outlen).unwrap());
                let mut e = Engine::<P>::new_keyed(&key, outlen);
                e.update(&data);
                grand.update(&e.finalize());
            }
        }
        grand.finalize()
    }

    /// Appendix E's grand hashes, which cover digests of 16 to 64 bytes,
    /// keyed and unkeyed hashing, and inputs on both sides of a block.
    #[test]
    fn rfc_self_test() {
        assert_eq!(
            selftest::<B>([20, 32, 48, 64], [0, 3, 128, 129, 255, 1024]),
            hex(
                "c23a7800d98123bd10f506c61e29da5603d763b8bbad2e737f5e765a7bccd475"
            )
        );
        assert_eq!(
            selftest::<S>([16, 20, 28, 32], [0, 3, 64, 65, 255, 1024]),
            hex(
                "6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"
            )
        );
    }

    /// The IVs are their definition (section 2.6): the first 64 or 32 bits
    /// of the fractional parts of the square roots of the first eight
    /// primes; SHA-512's and SHA-256's, which the SHA-2 modules check, so
    /// here only that they agree with each other: BLAKE2s's word is the
    /// top half of BLAKE2b's.
    #[test]
    fn ivs_agree() {
        for (b, s) in B::IV.iter().zip(S::IV) {
            assert_eq!(u32::try_from(b >> 32).unwrap(), s);
        }
    }
}
