//! Message digests as the command line names them: the `-<digest>` options
//! OpenSSL accepts, implemented or not.

use baldssl_crypto::hash::{Algorithm, LegacyAlgorithm, XofAlgorithm};

use crate::{
    line::{Apps, DigestNameTable, Line},
    provider::Fallback,
};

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
    /// The digest `dgst` uses when none is named: SHA-256 (`SN_sha256` in
    /// `apps/dgst.c`).
    pub const DGST_DEFAULT: DigestChoice =
        DigestChoice::Hash(Algorithm::Sha256);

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

/// The legacy provider's digests that are commands on every release line:
/// the ones `apps/progs.pl` lists among the message digest commands
/// (`md4` and `mdc2`, not `whirlpool`).
const LISTED_LEGACY_COMMANDS: [LegacyAlgorithm; 2] =
    [LegacyAlgorithm::Md4, LegacyAlgorithm::Mdc2];

/// A digest shortcut: a command named after a digest, which runs `dgst`
/// (`sha256` is `dgst -sha256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortcut {
    /// A digest of the default provider.
    Default(DigestChoice),
    /// A digest of the legacy provider, whose command does what
    /// [`Shortcut::preset`] says.
    Legacy(LegacyAlgorithm),
}

/// The digest a shortcut gives `dgst` before its options are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// None: `dgst`'s own default, [`DigestChoice::DGST_DEFAULT`].
    Nothing,
    /// This digest, which a later digest option replaces.
    Digest(DigestChoice),
    /// The name of this legacy provider's digest, looked up once the
    /// options are read, exactly as `-<name>` would be.
    LegacyName(LegacyAlgorithm),
}

impl Preset {
    /// Whether the default provider is activated before the options of the
    /// command that gives `dgst` this preset. `dgst_main` (`apps/dgst.c`)
    /// first looks its own name up. From 4.0 it fetches it
    /// (`EVP_MD_fetch`), which activates the default provider. To 3.6 it
    /// asks libcrypto's table of names (`EVP_get_digestbyname`, in
    /// `crypto/evp/names.c`), which fetches only a name the table does not
    /// know: `dgst`, not a shortcut's digest. So to 3.6 a shortcut's
    /// `-provider` options leave the default provider out unless one names
    /// it.
    #[must_use]
    pub fn fallback(self) -> Fallback {
        match (Line::DIGEST_NAME_TABLE, self) {
            (DigestNameTable::Never, _)
            | (DigestNameTable::WithoutProviderOptions, Preset::Nothing) => {
                Fallback::Activated
            }
            (
                DigestNameTable::WithoutProviderOptions,
                Preset::Digest(_) | Preset::LegacyName(_),
            ) => Fallback::Pending,
        }
    }
}

impl Shortcut {
    /// The shortcuts OpenSSL's `help` lists, on every release line: one per
    /// digest of the default provider, then the legacy provider's that
    /// `apps/progs.pl` lists (`md4` and `mdc2`).
    pub fn listed() -> impl Iterator<Item = Shortcut> {
        DigestChoice::all()
            .map(Shortcut::Default)
            .chain(LISTED_LEGACY_COMMANDS.into_iter().map(Shortcut::Legacy))
    }

    /// Every shortcut of the release line: the [listed] ones, and the
    /// legacy digests `do_cmd` (`apps/openssl.c`) finds where it looks a
    /// name up that is not in its list ([`Apps::DIGEST_NAME_TABLE`]): to
    /// 3.6 in libcrypto's table of names, which knows `whirlpool`; from 4.0
    /// it fetches the name before any provider is loaded, which fails.
    ///
    /// [listed]: Shortcut::listed
    pub fn all() -> impl Iterator<Item = Shortcut> {
        let found: &'static [LegacyAlgorithm] = match Line::DIGEST_NAME_TABLE {
            DigestNameTable::WithoutProviderOptions => &LegacyAlgorithm::ALL,
            DigestNameTable::Never => &[],
        };
        Shortcut::listed().chain(
            found
                .iter()
                .copied()
                .filter(|l| !LISTED_LEGACY_COMMANDS.contains(l))
                .map(Shortcut::Legacy),
        )
    }

    /// The command's name: its digest's lower-case name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Shortcut::Default(d) => d.name(),
            Shortcut::Legacy(l) => l.name(),
        }
    }

    /// What it gives `dgst`. A legacy digest's command looks its own name
    /// up first thing (`dgst_main` in `apps/dgst.c`). To 3.6 in libcrypto's
    /// table of names (`EVP_get_digestbyname`), which knows it, so the name
    /// is kept and `opt_md` resolves it after the options, as for `-md4`.
    /// From 4.0 it fetches the name before the options have loaded any
    /// provider, the fetch fails, and the command computes SHA-256 even
    /// under `-provider legacy`. That is a bug of OpenSSL's, which baldssl
    /// reproduces.
    #[must_use]
    pub fn preset(self) -> Preset {
        match self {
            Shortcut::Default(d) => Preset::Digest(d),
            Shortcut::Legacy(l) => match Line::DIGEST_NAME_TABLE {
                DigestNameTable::WithoutProviderOptions => {
                    Preset::LegacyName(l)
                }
                DigestNameTable::Never => Preset::Nothing,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shortcuts: one per digest of the default provider, presetting
    /// it, and the legacy ones the release line has, presetting what it
    /// says; no two share a name.
    #[test]
    fn shortcuts() {
        let all: Vec<Shortcut> = Shortcut::all().collect();
        let md4 = Shortcut::Legacy(LegacyAlgorithm::Md4);
        let whirlpool = Shortcut::Legacy(LegacyAlgorithm::Whirlpool);
        for d in DigestChoice::all() {
            assert!(all.contains(&Shortcut::Default(d)));
            assert_eq!(Shortcut::Default(d).preset(), Preset::Digest(d));
        }
        let legacy: Vec<&str> = all
            .iter()
            .filter_map(|s| match s {
                Shortcut::Legacy(l) => Some(l.name()),
                Shortcut::Default(_) => None,
            })
            .collect();
        match Line::DIGEST_NAME_TABLE {
            DigestNameTable::WithoutProviderOptions => {
                assert_eq!(legacy, ["md4", "mdc2", "whirlpool"]);
                assert_eq!(
                    md4.preset(),
                    Preset::LegacyName(LegacyAlgorithm::Md4)
                );
            }
            DigestNameTable::Never => {
                assert_eq!(legacy, ["md4", "mdc2"]);
                assert_eq!(md4.preset(), Preset::Nothing);
            }
        }
        // Whether the default provider comes before the options: always
        // from 4.0; to 3.6 for `dgst` alone.
        for shortcut in &all {
            let expected = match Line::DIGEST_NAME_TABLE {
                DigestNameTable::WithoutProviderOptions => Fallback::Pending,
                DigestNameTable::Never => Fallback::Activated,
            };
            match shortcut.preset() {
                Preset::Nothing => {
                    assert_eq!(
                        shortcut.preset().fallback(),
                        Fallback::Activated
                    );
                }
                Preset::Digest(_) | Preset::LegacyName(_) => {
                    assert_eq!(shortcut.preset().fallback(), expected);
                }
            }
        }
        assert_eq!(Preset::Nothing.fallback(), Fallback::Activated);
        // The listed ones are the first, on every line.
        let listed: Vec<Shortcut> = Shortcut::listed().collect();
        assert_eq!(all[..listed.len()], listed);
        assert!(listed.contains(&md4) && !listed.contains(&whirlpool));
        let mut names: Vec<&str> = all.iter().map(|s| s.name()).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
    }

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
