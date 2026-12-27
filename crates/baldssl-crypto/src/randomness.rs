//! Randomness as a parameter: what key generation, serial numbers and every
//! other draw take, instead of calling the operating system themselves, so
//! that a function's signature says it draws, and its result is a function
//! of its arguments.
//!
//! The operating system's generator is `baldssl-os`'s `OsRandomness`, the
//! only source a binary uses; this crate performs no IO. In tests,
//! `SeededRandomness` is an HMAC_DRBG ([`crate::drbg`]) seeded with a fixed
//! value, so that a draw repeats.
//!
//! [`Randomness`] is not sealed, unlike the other traits whose laws baldssl
//! relies on to sign: its law (bytes uniform and independent of everything an
//! adversary sees) cannot be checked by a type, the key generation of
//! [`crate::keys`] already takes any `FnMut(&mut [u8])` as its source, and
//! the operating system's generator lives in another crate. Choosing a source
//! of randomness is the caller's responsibility, as it is for those closures.

use core::fmt;

#[cfg(any(test, feature = "testing"))]
use crate::{
    Sha256,
    drbg::{self, Drbg, HmacDrbg},
};

/// Why a source of randomness gave no bytes, in its own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RandomnessError(String);

impl RandomnessError {
    /// The error of a source that gave no bytes, for `reason`.
    #[must_use]
    pub fn new(reason: impl fmt::Display) -> Self {
        RandomnessError(reason.to_string())
    }
}

impl fmt::Display for RandomnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for RandomnessError {}

impl From<RandomnessError> for baldssl_core::Error {
    fn from(e: RandomnessError) -> Self {
        baldssl_core::Error::Randomness {
            context: "reading randomness".into(),
            message: e.to_string(),
        }
    }
}

/// A source of random bytes that secrets may depend on.
///
/// # Laws
///
/// The bytes are uniform and independent of everything else the program
/// sees, as far as any adversary can tell: the operating system's
/// cryptographic generator, or a DRBG with a secret seed. On an error, the
/// contents of the buffer are unspecified and must not be used.
pub trait Randomness {
    /// Fills `bytes` with random bytes.
    ///
    /// # Errors
    ///
    /// When the source cannot give them.
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), RandomnessError>;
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

    /// The source seeded with the number `n`, little-endian in the first 8
    /// bytes of the seed: a test names each source it draws from, so that
    /// two draws differ when their numbers do, and every run draws the same
    /// bytes.
    ///
    /// # Panics
    ///
    /// Never in practice: the seed has the length [`HmacDrbg::new`] asks
    /// for.
    #[must_use]
    #[allow(
        clippy::expect_used,
        reason = "test support: a 32-byte seed instantiates the DRBG, and a \
                  test would fail if it did not"
    )]
    pub fn numbered(n: u64) -> Self {
        // The number, little-endian, in the first 8 bytes; zeros after.
        let mut seed = [0u8; 32];
        for (byte, digit) in seed.iter_mut().zip(n.to_le_bytes()) {
            *byte = digit;
        }
        Self::new(&seed).expect("a 32-byte seed instantiates the DRBG")
    }
}

#[cfg(any(test, feature = "testing"))]
impl core::fmt::Debug for SeededRandomness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SeededRandomness")
    }
}

#[cfg(any(test, feature = "testing"))]
impl Randomness for SeededRandomness {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), RandomnessError> {
        // One request is at most MAX_BITS_PER_REQUEST bits; a longer fill
        // is several requests. A test never makes the 2^48 requests after
        // which the DRBG asks to be reseeded, so a refusal is unexpected.
        for chunk in bytes.chunks_mut(drbg::MAX_BITS_PER_REQUEST / 8) {
            self.0
                .generate(chunk, drbg::AdditionalInput::NONE)
                .map_err(RandomnessError::new)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
