//! The laws of the sponge (see the module documentation), on
//! Keccak-f\[1600\] and on a toy permutation of 16 bytes: the mode is
//! tested on its own, apart from the one permutation it is used with.

use proptest::prelude::*;

use super::*;
use crate::hash::keccak::KeccakF1600;

/// A toy permutation of 128 bits: a rotation, an XOR, a multiplication by
/// an odd constant and a right xorshift, each a bijection of the 128-bit
/// words. Only for testing the mode: it has no cryptographic strength.
#[derive(Clone)]
struct Toy(u128);

impl Permutation for Toy {
    const WIDTH: usize = 16;

    fn zero() -> Self {
        Toy(0)
    }

    fn xor_at(&mut self, at: usize, bytes: &[u8]) {
        let mut state = self.0.to_le_bytes();
        for (s, b) in state.iter_mut().skip(at).zip(bytes) {
            *s ^= b;
        }
        self.0 = u128::from_le_bytes(state);
    }

    fn read_at(&self, at: usize, out: &mut [u8]) {
        for (o, s) in out.iter_mut().zip(self.0.to_le_bytes().iter().skip(at)) {
            *o = *s;
        }
    }

    fn permute(&mut self) {
        let x = self.0.rotate_left(17) ^ 0x0123_4567_89ab_cdef;
        let x = x.wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835);
        self.0 = x ^ (x >> 41);
    }
}

/// The domain bits `01`, for the tests' padding.
struct TestSuffix;

impl Suffix for TestSuffix {
    const BITS: u8 = 0b10;
    const LEN: u32 = 2;
}

type Pad = Pad10Star1<TestSuffix>;

/// Algorithm 8 of FIPS 202 as written: pad the whole input, absorb it a
/// block at a time from the zero state, then squeeze `d` bytes.
#[allow(
    clippy::many_single_char_names,
    reason = "the names of Algorithm 8: N, d, r, P, S and Z"
)]
fn algorithm_8<F>(rate: Rate<F>, n: &[u8], d: usize) -> Vec<u8>
where
    F: Permutation,
{
    let r = rate.bytes();
    let p = [n, &Pad::pad(rate, n.len())].concat();
    let mut s = F::zero();
    for block in p.chunks(r) {
        s.xor_at(0, block);
        s.permute();
    }
    let mut z = Vec::new();
    loop {
        let mut block = vec![0u8; r];
        s.read_at(0, &mut block);
        z.extend(block);
        if z.len() >= d {
            z.truncate(d);
            return z;
        }
        s.permute();
    }
}

/// The incremental sponge on `data` cut into `chunk`-byte updates.
fn incremental<F>(rate: Rate<F>, data: &[u8], chunk: usize, d: usize) -> Vec<u8>
where
    F: Permutation,
{
    let mut sponge = Sponge::new(rate);
    for c in data.chunks(chunk.max(1)) {
        sponge.absorb(c);
    }
    sponge.squeeze::<Pad>(d)
}

/// The laws on the permutation `F` at the rate `r`.
fn laws<F>(r: usize, data: &[u8], chunk: usize, short: usize, long: usize)
where
    F: Permutation,
{
    let rate = Rate::<F>::new(r);
    let full = incremental(rate, data, chunk, long);
    // The incremental sponge is Algorithm 8, however the input is cut.
    assert_eq!(full, algorithm_8(rate, data, long), "rate {r}");
    // Absorbing the empty string changes nothing.
    let mut sponge = Sponge::new(rate);
    sponge.absorb(&[]);
    sponge.absorb(data);
    sponge.absorb(&[]);
    assert_eq!(sponge.squeeze::<Pad>(long), full, "rate {r}");
    // Squeezing is prefix-closed.
    assert_eq!(
        incremental(rate, data, chunk, short),
        full.get(..short).unwrap_or_default(),
        "rate {r}"
    );
}

proptest! {
    /// Every law at every rate of the toy permutation.
    #[test]
    fn laws_on_a_toy_permutation(
        r in 1..Toy::WIDTH,
        data in prop::collection::vec(any::<u8>(), 0..80),
        chunk in 1usize..40,
        a in 0usize..70,
        b in 0usize..70,
    ) {
        laws::<Toy>(r, &data, chunk, a.min(b), a.max(b));
    }

    /// Every law on Keccak-f[1600], at any rate, not only SHA-3's.
    #[test]
    fn laws_on_keccak(
        r in 1..KeccakF1600::WIDTH,
        data in prop::collection::vec(any::<u8>(), 0..420),
        chunk in 1usize..220,
        a in 0usize..420,
        b in 0usize..420,
    ) {
        laws::<KeccakF1600>(r, &data, chunk, a.min(b), a.max(b));
    }

    /// The padding completes the input to a positive whole number of
    /// blocks, adding 1 to `r` bytes.
    #[test]
    fn padding_makes_whole_blocks(r in 1..Toy::WIDTH, m in 0usize..1000) {
        let pad = Pad::pad(Rate::<Toy>::new(r), m);
        prop_assert!((1..=r).contains(&pad.len()));
        prop_assert_eq!((m + pad.len()) % r, 0);
    }
}

/// A check of the toy: no two of its first 2^16 inputs collide, as none
/// can for a bijection.
#[test]
fn toy_is_a_permutation() {
    let mut seen = std::collections::BTreeSet::new();
    for i in 0u128..1 << 16 {
        let mut t = Toy(i);
        t.permute();
        assert!(seen.insert(t.0), "{i}");
    }
}
