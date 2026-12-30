//! Message digests as the command line names them: the `-<digest>` options
//! OpenSSL accepts, implemented or not.

use baldssl_crypto::hash::{Algorithm, LegacyAlgorithm, XofAlgorithm};

/// The digests OpenSSL has that baldssl does not implement, each with every
/// name `-<digest>` takes: the default provider's names that 3.5 and 4.1
/// share (`openssl list -digest-algorithms`, "Provided", from
/// `PROV_NAMES_*` in `providers/implementations/include/prov/names.h`).
const UNIMPLEMENTED_DIGESTS: [&[&str]; 7] = [
    &["MD5-SHA1"],
    &["SHA2-256/192", "SHA-256/192", "SHA256-192"],
    &["KECCAK-224"],
    &["KECCAK-256"],
    &["KECCAK-384"],
    &["KECCAK-512"],
    &[
        "KECCAK-KMAC-128",
        "KECCAK-KMAC128",
        "KECCAK-KMAC-256",
        "KECCAK-KMAC256",
    ],
];

/// Every name of [`UNIMPLEMENTED_DIGESTS`].
fn unimplemented_names() -> impl Iterator<Item = &'static str> {
    UNIMPLEMENTED_DIGESTS.into_iter().flatten().copied()
}

/// What a `-<digest>` option names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestName {
    /// A digest baldssl implements.
    Implemented(Algorithm),
    /// An extendable-output function baldssl implements.
    Xof(XofAlgorithm),
    /// A digest of the legacy provider, which only `-provider legacy`
    /// makes available ([`Providers::legacy_lookup`]).
    ///
    /// [`Providers::legacy_lookup`]: crate::provider::Providers::legacy_lookup
    Legacy(LegacyAlgorithm),
    /// A digest OpenSSL has and baldssl does not, which is refused as
    /// unsupported.
    Unimplemented,
}

impl DigestName {
    /// The digest `-<name>` names, ignoring ASCII case, if it names one.
    #[must_use]
    pub fn from_option_opt(name: &str) -> Option<DigestName> {
        if let Some(xof) = XofAlgorithm::from_name_opt(name) {
            return Some(DigestName::Xof(xof));
        }
        if let Some(legacy) = LegacyAlgorithm::from_name_opt(name) {
            return Some(DigestName::Legacy(legacy));
        }
        match Algorithm::from_name_opt(name) {
            Some(algorithm) => Some(DigestName::Implemented(algorithm)),
            None => unimplemented_names()
                .any(|d| d.eq_ignore_ascii_case(name))
                .then_some(DigestName::Unimplemented),
        }
    }
}

/// A digest the command line can compute: a hash of fixed length, or an
/// extendable-output function, whose length `dgst -xoflen` gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestChoice {
    /// A hash.
    Hash(Algorithm),
    /// An extendable-output function.
    Xof(XofAlgorithm),
    /// A digest of the legacy provider, which is loaded.
    Legacy(LegacyAlgorithm),
}

impl DigestChoice {
    /// Every digest of the default provider: the hashes, then the
    /// functions.
    pub fn all() -> impl Iterator<Item = DigestChoice> {
        Algorithm::ALL
            .into_iter()
            .map(DigestChoice::Hash)
            .chain(XofAlgorithm::ALL.into_iter().map(DigestChoice::Xof))
    }

    /// The lower-case name OpenSSL accepts as `-<name>`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            DigestChoice::Hash(a) => a.name(),
            DigestChoice::Xof(x) => x.name(),
            DigestChoice::Legacy(l) => l.name(),
        }
    }

    /// The name OpenSSL prints for it when it fetched it by name.
    #[must_use]
    pub fn fetched_name(self) -> &'static str {
        match self {
            DigestChoice::Hash(a) => a.fetched_name(),
            DigestChoice::Xof(x) => x.fetched_name(),
            DigestChoice::Legacy(l) => l.fetched_name(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_names() {
        for legacy in LegacyAlgorithm::ALL {
            for name in legacy.names() {
                assert_eq!(
                    DigestName::from_option_opt(name),
                    Some(DigestName::Legacy(legacy))
                );
            }
        }
        assert_eq!(
            DigestName::from_option_opt("md5-sha1"),
            Some(DigestName::Unimplemented)
        );
        assert_eq!(
            DigestName::from_option_opt("SHA256"),
            Some(DigestName::Implemented(Algorithm::Sha256))
        );
        assert_eq!(DigestName::from_option_opt("text"), None);
        // The two lists do not meet: a digest baldssl implements leaves the
        // list of the ones it does not.
        for name in unimplemented_names() {
            assert_eq!(Algorithm::from_name_opt(name), None, "{name}");
        }
        for algorithm in Algorithm::ALL {
            assert_eq!(
                DigestName::from_option_opt(algorithm.name()),
                Some(DigestName::Implemented(algorithm))
            );
        }
        for xof in XofAlgorithm::ALL {
            assert_eq!(
                DigestName::from_option_opt(xof.name()),
                Some(DigestName::Xof(xof))
            );
            assert_eq!(XofAlgorithm::from_name_opt(xof.name()), Some(xof));
        }
        for name in unimplemented_names() {
            assert_eq!(XofAlgorithm::from_name_opt(name), None, "{name}");
        }
        // Every alias names its digest, in any case: the provider's names,
        // as `openssl list -digest-algorithms` gives them.
        for (name, expected) in [
            ("SHA-256", DigestName::Implemented(Algorithm::Sha256)),
            ("sha2-256", DigestName::Implemented(Algorithm::Sha256)),
            (
                "2.16.840.1.101.3.4.2.1",
                DigestName::Implemented(Algorithm::Sha256),
            ),
            ("ssl3-md5", DigestName::Implemented(Algorithm::Md5)),
            ("Sha-1", DigestName::Implemented(Algorithm::Sha1)),
            (
                "SHA2-512/256",
                DigestName::Implemented(Algorithm::Sha512_256),
            ),
            ("shake-128", DigestName::Xof(XofAlgorithm::Shake128)),
            ("rmd160", DigestName::Implemented(Algorithm::Ripemd160)),
            (
                "1.3.36.3.2.1",
                DigestName::Implemented(Algorithm::Ripemd160),
            ),
            (
                "blake2b-512",
                DigestName::Implemented(Algorithm::Blake2b512),
            ),
        ] {
            assert_eq!(
                DigestName::from_option_opt(name),
                Some(expected),
                "{name}"
            );
        }
        // Not OpenSSL's: the legacy `sha512/256` is not a provider name.
        assert_eq!(DigestName::from_option_opt("sha512/256"), None);
        // No name names two digests.
        let mut all: Vec<String> = Algorithm::ALL
            .iter()
            .flat_map(|a| a.names().iter())
            .chain(XofAlgorithm::ALL.iter().flat_map(|x| x.names().iter()))
            .chain(LegacyAlgorithm::ALL.iter().flat_map(|l| l.names().iter()))
            .copied()
            .chain(unimplemented_names())
            .map(str::to_ascii_lowercase)
            .collect();
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count);
        // The names of the hashes and the functions are distinct.
        let names: Vec<_> =
            DigestChoice::all().map(DigestChoice::name).collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len());
    }
}
