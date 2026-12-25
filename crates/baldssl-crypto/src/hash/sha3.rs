//! SHA-3 ([FIPS 202]): SHA3-224, SHA3-256, SHA3-384 and SHA3-512, and the
//! extendable-output functions SHAKE128 and SHAKE256. Each is the
//! [sponge](crate::sponge) on Keccak-f\[1600\] ([`super::keccak`]) at its
//! own rate, padded with its own domain bits and `pad10*1`:
//!
//! - SHA3-`d` is `KECCAK[2d](M || 01, d)`, at the rate `r = 1600 - 2d`
//!   (section 6.1);
//! - SHAKE128 and SHAKE256 are `KECCAK[c](M || 1111, d)` with `c = 256` and
//!   `c = 512` (section 6.2);
//!
//! where `KECCAK[c]` is `SPONGE[Keccak-f[1600], pad10*1, 1600 - c]`
//! (section 5.2). The rate of a hash is also its block length, the `B` of
//! HMAC.
//!
//! [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final

use core::marker::PhantomData;

use super::keccak::KeccakF1600;
use crate::{
    Digest,
    sponge::{Pad10Star1, Permutation, Rate, Sponge, Suffix},
};

/// SHA-3's domain bits, `01` (FIPS 202 section 6.1).
pub(crate) struct Sha3Suffix;

impl Suffix for Sha3Suffix {
    const BITS: u8 = 0b10;
    const LEN: u32 = 2;
}

/// SHAKE's domain bits, `1111` (FIPS 202 section 6.2).
pub(crate) struct ShakeSuffix;

impl Suffix for ShakeSuffix {
    const BITS: u8 = 0b1111;
    const LEN: u32 = 4;
}

/// The parameters of a SHA-3 hash: its rate and its output length, in
/// bytes (FIPS 202 section 6.1). Sealed: the four hashes are the only
/// instances.
pub trait Sha3Params: crate::sealed::Sealed + Clone {
    /// The rate `r` in bytes: `200 - 2 * OUTPUT_LEN`.
    const RATE: usize;
    /// The digest length `d / 8`.
    const OUTPUT_LEN: usize;
}

/// The parameters of SHA3-224: `d = 224`, `r = 1152`.
#[derive(Debug, Clone)]
pub struct Bits224;
/// The parameters of SHA3-256: `d = 256`, `r = 1088`.
#[derive(Debug, Clone)]
pub struct Bits256;
/// The parameters of SHA3-384: `d = 384`, `r = 832`.
#[derive(Debug, Clone)]
pub struct Bits384;
/// The parameters of SHA3-512: `d = 512`, `r = 576`.
#[derive(Debug, Clone)]
pub struct Bits512;

impl crate::sealed::Sealed for Bits224 {}
impl crate::sealed::Sealed for Bits256 {}
impl crate::sealed::Sealed for Bits384 {}
impl crate::sealed::Sealed for Bits512 {}

/// The state width in bytes, `b / 8`: the rate and the capacity together.
const STATE_BYTES: usize = KeccakF1600::WIDTH;

impl Sha3Params for Bits224 {
    const RATE: usize = STATE_BYTES - 2 * 28;
    const OUTPUT_LEN: usize = 28;
}
impl Sha3Params for Bits256 {
    const RATE: usize = STATE_BYTES - 2 * 32;
    const OUTPUT_LEN: usize = 32;
}
impl Sha3Params for Bits384 {
    const RATE: usize = STATE_BYTES - 2 * 48;
    const OUTPUT_LEN: usize = 48;
}
impl Sha3Params for Bits512 {
    const RATE: usize = STATE_BYTES - 2 * 64;
    const OUTPUT_LEN: usize = 64;
}

/// SHA-3 with the parameters `P`: [`Sha3_224`], [`Sha3_256`],
/// [`Sha3_384`] or [`Sha3_512`].
#[derive(Clone)]
pub struct Sha3<P> {
    /// The `Keccak-f[1600]` sponge, with rate `P::RATE` bytes.
    sponge: Sponge<KeccakF1600>,
    /// Marks the parameters `P`; holds no data.
    params: PhantomData<P>,
}

/// SHA3-224.
pub type Sha3_224 = Sha3<Bits224>;
/// SHA3-256.
pub type Sha3_256 = Sha3<Bits256>;
/// SHA3-384.
pub type Sha3_384 = Sha3<Bits384>;
/// SHA3-512.
pub type Sha3_512 = Sha3<Bits512>;

impl<P> crate::sealed::Sealed for Sha3<P> where P: Sha3Params {}

impl<P> Digest for Sha3<P>
where
    P: Sha3Params,
{
    const OUTPUT_LEN: usize = P::OUTPUT_LEN;
    const BLOCK_LEN: usize = P::RATE;

    fn new() -> Self {
        Sha3 {
            sponge: Sponge::new(const { Rate::new(P::RATE) }),
            params: PhantomData,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Pads with SHA-3's domain bits and `pad10*1` (FIPS 202 B.2), and
    /// returns the first `OUTPUT_LEN` bytes: one block, as `d < r` for
    /// every SHA-3 hash.
    fn finalize(self) -> Vec<u8> {
        self.sponge.squeeze::<Pad10Star1<Sha3Suffix>>(P::OUTPUT_LEN)
    }
}

/// An extendable-output function: absorbs any input, then gives any number
/// of bytes, each output a prefix of every longer one (FIPS 202 section
/// 6.2). Sealed: SHAKE128 and SHAKE256 are the only instances.
pub trait Xof: crate::sealed::Sealed + Sized + Clone {
    /// The rate in bytes, `(1600 - 2c) / 8`, which sets the strength: 128
    /// bits for SHAKE128, 256 for SHAKE256.
    const RATE: usize;
    /// A fresh state.
    #[must_use]
    fn new() -> Self;
    /// Absorbs more input.
    fn update(&mut self, data: &[u8]);
    /// Pads and returns `len` bytes of output.
    #[must_use]
    fn finalize_xof(self, len: usize) -> Vec<u8>;

    /// `len` bytes of the output on `data`.
    #[must_use]
    fn digest_xof(data: &[u8], len: usize) -> Vec<u8> {
        let mut x = Self::new();
        x.update(data);
        x.finalize_xof(len)
    }
}

/// The parameters of a SHAKE function: its rate in bytes.
pub trait ShakeParams: crate::sealed::Sealed + Clone {
    /// The rate `r / 8`: `200 - 2 * (c / 8)`.
    const RATE: usize;
}

/// The parameters of SHAKE128: `c = 256`, `r = 1344`.
#[derive(Debug, Clone)]
pub struct Capacity256;
/// The parameters of SHAKE256: `c = 512`, `r = 1088`.
#[derive(Debug, Clone)]
pub struct Capacity512;

impl crate::sealed::Sealed for Capacity256 {}
impl crate::sealed::Sealed for Capacity512 {}

impl ShakeParams for Capacity256 {
    const RATE: usize = STATE_BYTES - 256 / 8;
}
impl ShakeParams for Capacity512 {
    const RATE: usize = STATE_BYTES - 512 / 8;
}

/// SHAKE with the parameters `P`: [`Shake128`] or [`Shake256`].
#[derive(Clone)]
pub struct Shake<P> {
    /// The `Keccak-f[1600]` sponge, with rate `P::RATE` bytes.
    sponge: Sponge<KeccakF1600>,
    /// Marks the parameters `P`; holds no data.
    params: PhantomData<P>,
}

/// SHAKE128.
pub type Shake128 = Shake<Capacity256>;
/// SHAKE256.
pub type Shake256 = Shake<Capacity512>;

impl<P> crate::sealed::Sealed for Shake<P> where P: ShakeParams {}

impl<P> Xof for Shake<P>
where
    P: ShakeParams,
{
    const RATE: usize = P::RATE;

    fn new() -> Self {
        Shake {
            sponge: Sponge::new(const { Rate::new(P::RATE) }),
            params: PhantomData,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Pads with SHAKE's domain bits and `pad10*1` (FIPS 202 B.2), and
    /// squeezes `len` bytes.
    fn finalize_xof(self, len: usize) -> Vec<u8> {
        self.sponge.squeeze::<Pad10Star1<ShakeSuffix>>(len)
    }
}

/// An extendable-output function with its output length fixed at `LEN`
/// bytes, as a [`Digest`]: `SHAKE256(x, 114)`, Ed448's hash
/// ([RFC 8032 section 5.2][rfc8032-5.2]), is `FixedLength<Shake256, 114>`.
/// Its block length is the function's rate.
///
/// Law: its digest of `data` is `X::digest_xof(data, LEN)`, so a
/// `FixedLength` of a longer `LEN` extends it, as [`Xof`] states.
///
/// [rfc8032-5.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
#[derive(Debug, Clone)]
pub struct FixedLength<X, const LEN: usize>(X)
where
    X: Xof;

impl<X, const LEN: usize> crate::sealed::Sealed for FixedLength<X, LEN> where
    X: Xof
{
}

impl<X, const LEN: usize> super::Digest for FixedLength<X, LEN>
where
    X: Xof,
{
    const OUTPUT_LEN: usize = LEN;
    const BLOCK_LEN: usize = X::RATE;

    fn new() -> Self {
        FixedLength(X::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> Vec<u8> {
        self.0.finalize_xof(LEN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sponge::Padding;

    /// The rates of FIPS 202 section 6.1: `r = 1600 - 2d`.
    #[test]
    fn rates() {
        assert_eq!(Sha3_224::BLOCK_LEN, 144);
        assert_eq!(Sha3_256::BLOCK_LEN, 136);
        assert_eq!(Sha3_384::BLOCK_LEN, 104);
        assert_eq!(Sha3_512::BLOCK_LEN, 72);
        assert_eq!(Shake128::RATE, 168);
        assert_eq!(Shake256::RATE, 136);
    }

    /// The first byte of the padding, against the table of FIPS 202
    /// appendix B.2: `0x06` after a SHA-3 message, `0x1F` after a SHAKE
    /// message; when one byte is left, `0x86` and `0x9F`.
    #[test]
    fn padding_bytes() {
        assert_eq!(Pad10Star1::<Sha3Suffix>::FIRST, 0x06);
        assert_eq!(Pad10Star1::<ShakeSuffix>::FIRST, 0x1f);
        let rate = const { Rate::<KeccakF1600>::new(136) };
        assert_eq!(Pad10Star1::<Sha3Suffix>::pad(rate, 135), [0x86]);
        assert_eq!(Pad10Star1::<ShakeSuffix>::pad(rate, 135), [0x9f]);
    }
}
