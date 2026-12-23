//! Samplers of polynomials, from bytes the caller gives, so that the
//! mathematics needs no hash: a scheme draws its bytes from its
//! extendable-output function and passes them in.
//!
//! - The centred binomial distribution of parameter $\eta$: each
//!   coefficient is $x - y$, with $x$ and $y$ the sums of $\eta$ bits of the
//!   input, read least significant bit first, so it lies in $[-\eta, \eta]$
//!   ([FIPS 203] Algorithm 8, $\mathrm{SamplePolyCBD}_\eta$, is its instance
//!   at $N = 256$). Constant time: its bytes are secret.
//! - The uniform distribution on the transform's image, by rejection: the
//!   input is read as a stream of chunks of `STRIDE` bits, least significant
//!   bit first, each chunk's low `BITS` bits a candidate kept when below
//!   $q$, until there are $N$ ([FIPS 203] Algorithm 7, $\mathrm{SampleNTT}$,
//!   is its instance with 12-bit candidates every 12 bits; [FIPS 204]
//!   Algorithm 30, $\mathrm{RejNTTPoly}$, with 23-bit candidates every 24).
//!   Its running time depends on its bytes, which the schemes derive from a
//!   public seed: it is behind the variable-time marker.
//! - The polynomials of weight $\tau$: $\tau$ coefficients $\pm 1$, the
//!   rest 0, by an inside-out Fisher-Yates shuffle whose positions are bytes
//!   of the stream and whose signs are the bits of its first 8 bytes, read
//!   least significant first ([FIPS 204] Algorithm 29,
//!   $\mathrm{SampleInBall}$, is its instance at $N = 256$). Its input is a
//!   hash of public values in ML-DSA: it is behind the variable-time marker.
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

#![allow(
    clippy::indexing_slicing,
    reason = "every index is a bit's below 8 times the checked length, or a \
              coefficient's below N, bounded by the loops' own ranges"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the sums are of at most eta bits, the shifts by fewer than 64 \
              bits, and the indices stay below the lengths"
)]

use super::{
    ntt::{NttParams, NttPoly},
    poly::Poly,
};
use crate::{
    algebra::{
        field::PrimeField,
        fp::{Fp, Modulus},
    },
    ct::Vartime,
};

/// The bits of a byte.
const BYTE_BITS: usize = 8;

/// The widest chunk the uniform sampler reads: a chunk and a byte must fit
/// a word.
const MAX_STRIDE: u32 = 32;

impl<M, const N: usize> Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    /// The centred binomial distribution of parameter `ETA`, from exactly
    /// $2 \eta N / 8$ bytes (checked at compile time): coefficient $i$ is
    /// the sum of bits $2 i \eta$ to $2 i \eta + \eta - 1$ less the sum of
    /// the next $\eta$. No branch and no index depends on the bytes.
    #[must_use]
    pub fn sample_cbd<const ETA: usize, const BYTES: usize>(
        bytes: &[u8; BYTES],
    ) -> Self {
        let () = const {
            assert!(ETA >= 1, "eta >= 1");
            assert!(BYTES * BYTE_BITS == 2 * ETA * N, "2 eta N bits");
        };
        let bit =
            |k: usize| u64::from(bytes[k / BYTE_BITS] >> (k % BYTE_BITS) & 1);
        Poly::from(core::array::from_fn(|i| {
            let start = 2 * i * ETA;
            let x: u64 = (start..start + ETA).map(bit).sum();
            let y: u64 = (start + ETA..start + 2 * ETA).map(bit).sum();
            Fp::<M, 1>::from_u64(x) - Fp::<M, 1>::from_u64(y)
        }))
    }
}

/// The uniform distribution on the transform's image, by rejection; its
/// running time depends on the bytes it reads.
pub trait SampleUniformVartime: Vartime + Sized {
    /// $N$ candidates kept from `next_byte`'s stream, read in chunks of
    /// `STRIDE` bits, least significant bit first, each chunk's low `BITS`
    /// bits a candidate kept when below $q$. The parameters are checked at
    /// compile time: $2^{\mathrm{BITS}} \ge q$, so every residue can come
    /// out, and $\mathrm{BITS} \le \mathrm{STRIDE} \le 32$.
    fn sample_uniform_vartime<const BITS: u32, const STRIDE: u32, S>(
        next_byte: S,
    ) -> Self
    where
        S: FnMut() -> u8;
}

impl<P, const N: usize> SampleUniformVartime for NttPoly<P, N>
where
    P: NttParams<N>,
{
    fn sample_uniform_vartime<const BITS: u32, const STRIDE: u32, S>(
        mut next_byte: S,
    ) -> Self
    where
        S: FnMut() -> u8,
    {
        let q = Fp::<P::Modulus, 1>::MODULUS[0];
        let () = const {
            assert!(
                BITS <= STRIDE && STRIDE <= MAX_STRIDE,
                "BITS <= STRIDE <= 32"
            );
            let q_bits = Fp::<P::Modulus, 1>::MODULUS[0].bit_width();
            assert!(BITS >= q_bits, "2^BITS >= q");
        };
        let mask = (1u64 << BITS) - 1;
        let mut out = [Fp::<P::Modulus, 1>::from_u64(0); N];
        let mut acc: u64 = 0;
        let mut held: u32 = 0;
        let mut j = 0;
        while j < N {
            while held < STRIDE {
                acc |= u64::from(next_byte()) << held;
                held += 8;
            }
            let candidate = acc & mask;
            acc >>= STRIDE;
            held -= STRIDE;
            if candidate < q {
                out[j] = Fp::<P::Modulus, 1>::from_u64(candidate);
                j += 1;
            }
        }
        NttPoly::from(out)
    }
}

/// The weight $\tau$ of a polynomial of [`SampleInBallVartime`].
pub trait BallWeight: crate::sealed::Sealed + 'static {
    /// $\tau$, the number of coefficients $\pm 1$.
    const TAU: usize;
}

/// The weight `TAU`.
#[derive(Debug, Clone, Copy)]
pub enum Weight<const TAU: usize> {}

impl<const TAU: usize> crate::sealed::Sealed for Weight<TAU> {}

impl<const TAU: usize> BallWeight for Weight<TAU> {
    const TAU: usize = TAU;
}

/// The bytes of the signs, a 64-bit word, little-endian.
const SIGN_BYTES: usize = 8;

/// The polynomials of weight $\tau$, by rejection on bytes of a stream;
/// its running time depends on the bytes.
pub trait SampleInBallVartime: Vartime + Sized {
    /// The polynomial of weight `W`'s $\tau$ from `next_byte`'s stream:
    /// 8 bytes of signs, then, for $i$ from $N - \tau$ to $N - 1$, a byte
    /// $j \le i$ (a larger byte is rejected), $c_i = c_j$ and $c_j = \pm 1$
    /// by the next sign bit. Checked at compile time: $\tau \le 64$ (a sign
    /// each) and $\tau \le N \le 256$ (a position each, as a byte).
    fn sample_in_ball_vartime<W, S>(next_byte: S) -> Self
    where
        W: BallWeight,
        S: FnMut() -> u8;
}

impl<M, const N: usize> SampleInBallVartime for Poly<Fp<M, 1>, N>
where
    M: Modulus<1>,
{
    fn sample_in_ball_vartime<W, S>(mut next_byte: S) -> Self
    where
        W: BallWeight,
        S: FnMut() -> u8,
    {
        let () = const {
            assert!(W::TAU <= 64, "a sign bit per nonzero coefficient");
            assert!(W::TAU <= N && N <= 256, "positions are bytes");
        };
        let mut signs_bytes = [0u8; SIGN_BYTES];
        for b in &mut signs_bytes {
            *b = next_byte();
        }
        let mut signs = u64::from_le_bytes(signs_bytes);
        let zero = Fp::<M, 1>::from_u64(0);
        let one = Fp::<M, 1>::from_u64(1);
        let mut c = [zero; N];
        for i in N - W::TAU..N {
            let mut j = usize::from(next_byte());
            while j > i {
                j = usize::from(next_byte());
            }
            c[i] = c[j];
            c[j] = if signs & 1 == 1 { -one } else { one };
            signs >>= 1;
        }
        Poly::from(c)
    }
}

#[cfg(test)]
mod tests;
