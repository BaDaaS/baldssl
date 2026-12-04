//! Message digests as the command line names them: the `-<digest>` options
//! OpenSSL accepts, implemented or not.

use baldssl_crypto::hash::{Algorithm, XofAlgorithm};

/// The digests OpenSSL 3.5 lists that baldssl does not implement
/// (`openssl list -digest-algorithms`), by the names `-<digest>` takes.
const UNIMPLEMENTED_DIGESTS: [&str; 5] =
    ["md4", "sm3", "ripemd160", "blake2b512", "blake2s256"];

/// What a `-<digest>` option names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DigestName {
    /// A digest baldssl implements.
    Implemented(Algorithm),
    /// An extendable-output function baldssl implements.
    Xof(XofAlgorithm),
    /// A digest OpenSSL has and baldssl does not, which is refused as
    /// unsupported.
    Unimplemented,
}

impl DigestName {
    /// The digest `-<name>` names, ignoring ASCII case, if it names one.
    pub(crate) fn from_option_opt(name: &str) -> Option<DigestName> {
        if let Some(xof) = XofAlgorithm::from_name_opt(name) {
            return Some(DigestName::Xof(xof));
        }
        match Algorithm::from_name_opt(name) {
            Some(algorithm) => Some(DigestName::Implemented(algorithm)),
            None => UNIMPLEMENTED_DIGESTS
                .iter()
                .any(|d| d.eq_ignore_ascii_case(name))
                .then_some(DigestName::Unimplemented),
        }
    }
}

/// A digest the command line can compute: a hash of fixed length, or an
/// extendable-output function, whose length `dgst -xoflen` gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DigestChoice {
    /// A hash.
    Hash(Algorithm),
    /// An extendable-output function.
    Xof(XofAlgorithm),
}

impl DigestChoice {
    /// Every digest: the hashes, then the functions.
    pub(crate) fn all() -> impl Iterator<Item = DigestChoice> {
        Algorithm::ALL
            .into_iter()
            .map(DigestChoice::Hash)
            .chain(XofAlgorithm::ALL.into_iter().map(DigestChoice::Xof))
    }

    /// The lower-case name OpenSSL accepts as `-<name>`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            DigestChoice::Hash(a) => a.name(),
            DigestChoice::Xof(x) => x.name(),
        }
    }

    /// The name OpenSSL prints for it when it fetched it by name.
    pub(crate) fn fetched_name(self) -> &'static str {
        match self {
            DigestChoice::Hash(a) => a.fetched_name(),
            DigestChoice::Xof(x) => x.fetched_name(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_names() {
        assert_eq!(
            DigestName::from_option_opt("MD4"),
            Some(DigestName::Unimplemented)
        );
        assert_eq!(
            DigestName::from_option_opt("ripemd160"),
            Some(DigestName::Unimplemented)
        );
        assert_eq!(
            DigestName::from_option_opt("SHA256"),
            Some(DigestName::Implemented(Algorithm::Sha256))
        );
        assert_eq!(DigestName::from_option_opt("text"), None);
        // The two lists do not meet: a digest baldssl implements leaves the
        // list of the ones it does not.
        for name in UNIMPLEMENTED_DIGESTS {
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
        for name in UNIMPLEMENTED_DIGESTS {
            assert_eq!(XofAlgorithm::from_name_opt(name), None, "{name}");
        }
        // The names of the hashes and the functions are distinct.
        let names: Vec<_> =
            DigestChoice::all().map(DigestChoice::name).collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len());
    }
}
