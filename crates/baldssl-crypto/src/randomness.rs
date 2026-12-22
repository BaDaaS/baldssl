//! Randomness as a parameter: what key generation, serial numbers and every
//! other draw take, instead of calling the operating system themselves, so
//! that a function's signature says it draws, and its result is a function
//! of its arguments.
//!
//! [`OsRandomness`] is the operating system's generator ([`os_rng`]), the
//! only source a binary uses. In tests, `SeededRandomness` is an HMAC_DRBG
//! ([`crate::drbg`]) seeded with a fixed value, so that a draw repeats.
//!
//! [`Randomness`] is sealed: a source of randomness that secrets depend on
//! is part of what baldssl relies on to sign, and no implementation outside
//! this crate can weaken it.

use crate::os_rng::{self, RngError};

#[cfg(any(test, feature = "testing"))]
use crate::{
    Sha256,
    drbg::{self, Drbg, HmacDrbg},
};

/// A source of random bytes that secrets may depend on.
///
/// The bytes are uniform and independent of everything else the program
/// sees, as far as any adversary can tell: the operating system's
/// cryptographic generator, or a DRBG with a secret seed. On an error, the
/// contents of the buffer are unspecified and must not be used.
pub trait Randomness: crate::sealed::Sealed {
    /// Fills `bytes` with random bytes.
    ///
    /// # Errors
    ///
    /// When the source cannot give them ([`RngError`]).
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), RngError>;
}

/// The operating system's cryptographic generator ([`os_rng::fill`]).
#[derive(Debug, Default)]
pub struct OsRandomness;

impl crate::sealed::Sealed for OsRandomness {}

impl Randomness for OsRandomness {
    #[allow(
        clippy::disallowed_methods,
        reason = "OsRandomness is the operating system's generator: the one \
                  Randomness that calls it"
    )]
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), RngError> {
        os_rng::fill(bytes)
    }
}

/// The nonce a [`SeededRandomness`] instantiates its DRBG with: 16 bytes,
/// half of SHA-256's security strength of 256 bits, as SP 800-90A section
/// 8.6.7 asks. Fixed, as the generator is deterministic by design.
#[cfg(any(test, feature = "testing"))]
const SEEDED_NONCE: &[u8; 16] = b"baldssl-seeded-n";

/// A deterministic source for tests: HMAC_DRBG over SHA-256, instantiated
/// with `seed` as its entropy input. The same seed gives the same bytes.
/// Never a source for a key anyone uses: the seed is in the test.
#[cfg(any(test, feature = "testing"))]
pub struct SeededRandomness(HmacDrbg<Sha256>);

#[cfg(any(test, feature = "testing"))]
impl SeededRandomness {
    /// The source seeded with `seed`, 32 bytes, SHA-256's security strength.
    ///
    /// # Errors
    ///
    /// None in practice: the seed and the nonce have the lengths
    /// [`HmacDrbg::new`] asks for. The error is its own, passed on.
    pub fn new(seed: &[u8; 32]) -> Result<Self, drbg::DrbgError> {
        HmacDrbg::new(
            drbg::Entropy(seed),
            drbg::Nonce(SEEDED_NONCE),
            drbg::Personalization(&[]),
        )
        .map(SeededRandomness)
    }
}

#[cfg(any(test, feature = "testing"))]
impl core::fmt::Debug for SeededRandomness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SeededRandomness")
    }
}

#[cfg(any(test, feature = "testing"))]
impl crate::sealed::Sealed for SeededRandomness {}

#[cfg(any(test, feature = "testing"))]
impl Randomness for SeededRandomness {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), RngError> {
        // One request is at most MAX_BITS_PER_REQUEST bits; a longer fill
        // is several requests. A test never makes the 2^48 requests after
        // which the DRBG asks to be reseeded, so a refusal is unexpected.
        for chunk in bytes.chunks_mut(drbg::MAX_BITS_PER_REQUEST / 8) {
            self.0
                .generate(chunk, drbg::AdditionalInput::NONE)
                .map_err(|_| RngError::Unexpected)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
