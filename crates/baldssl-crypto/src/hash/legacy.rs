//! The digests of OpenSSL's legacy provider (`providers/legacyprov.c`):
//! MD4, MDC-2 and Whirlpool, which `openssl dgst` computes only with
//! `-provider legacy`. They are a run-time choice of their own, apart from
//! [`Algorithm`](super::Algorithm), so that nothing that selects a digest
//! by name (a certificate's signature, `req -sha256`) can reach them.

use super::{Digest, Md4, Mdc2, Whirlpool};

/// A digest of OpenSSL's legacy provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyAlgorithm {
    /// MD4 ([RFC 1320](https://www.rfc-editor.org/rfc/rfc1320)).
    Md4,
    /// MDC-2 (ISO/IEC 10118-2), on DES.
    Mdc2,
    /// Whirlpool (ISO/IEC 10118-3).
    Whirlpool,
}

impl LegacyAlgorithm {
    /// Every digest of the legacy provider.
    pub const ALL: [LegacyAlgorithm; 3] = [
        LegacyAlgorithm::Md4,
        LegacyAlgorithm::Mdc2,
        LegacyAlgorithm::Whirlpool,
    ];

    /// The lower-case name OpenSSL accepts as `-<name>`, and names its
    /// command by (`apps/progs.pl`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            LegacyAlgorithm::Md4 => "md4",
            LegacyAlgorithm::Mdc2 => "mdc2",
            LegacyAlgorithm::Whirlpool => "whirlpool",
        }
    }

    /// Every name the legacy provider gives it, in its order:
    /// `PROV_NAMES_MD4`, `PROV_NAMES_MDC2` and `PROV_NAMES_WHIRLPOOL` in
    /// `providers/implementations/include/prov/names.h`, the same from 3.0
    /// to 4.1, the object identifier last. Any of them, in any case, names
    /// it as `-<digest>`.
    #[must_use]
    pub fn names(self) -> &'static [&'static str] {
        match self {
            LegacyAlgorithm::Md4 => &["MD4", "1.2.840.113549.2.4"],
            LegacyAlgorithm::Mdc2 => &["MDC2", "2.5.8.3.101"],
            LegacyAlgorithm::Whirlpool => &["WHIRLPOOL", "1.0.10118.3.0.55"],
        }
    }

    /// The name OpenSSL prints for it (`EVP_MD_get0_name`): the first of
    /// [`LegacyAlgorithm::names`].
    #[must_use]
    pub fn fetched_name(self) -> &'static str {
        // Every list above has a first name.
        self.names().first().copied().unwrap_or_default()
    }

    /// Looks a digest up by any of its names ([`LegacyAlgorithm::names`]),
    /// ignoring ASCII case.
    #[must_use]
    pub fn from_name_opt(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|a| a.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
    }

    /// Runs `computation` on the digest this names: the only place a
    /// run-time legacy digest becomes a type, as
    /// [`Algorithm::with`](super::Algorithm::with) is for the others.
    pub fn with<W>(self, computation: W) -> W::Output
    where
        W: WithDigest,
    {
        match self {
            LegacyAlgorithm::Md4 => computation.run::<Md4>(),
            LegacyAlgorithm::Mdc2 => computation.run::<Mdc2>(),
            LegacyAlgorithm::Whirlpool => computation.run::<Whirlpool>(),
        }
    }

    /// Hashes `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        self.with(Hashing(data))
    }
}

/// A computation generic over any digest, which
/// [`LegacyAlgorithm::with`] runs on the digest a run-time name names.
pub trait WithDigest {
    /// What the computation gives.
    type Output;

    /// The computation with the digest `H`.
    fn run<H>(self) -> Self::Output
    where
        H: Digest;
}

/// Hashing bytes, with any digest.
struct Hashing<'a>(&'a [u8]);

impl WithDigest for Hashing<'_> {
    type Output = Vec<u8>;

    fn run<H>(self) -> Vec<u8>
    where
        H: Digest,
    {
        H::digest(self.0)
    }
}

#[cfg(test)]
mod tests;
