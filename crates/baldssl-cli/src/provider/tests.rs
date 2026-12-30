//! Loading providers, and looking up the legacy provider's digests.

use std::ffi::OsStr;

use super::{LegacyLookup, Provider, Providers};
use crate::{
    error::Error,
    line::{Apps, DigestNameTable, Line},
};

/// The providers `names` load, in order.
fn loaded(names: &[&str]) -> Providers {
    let mut providers = Providers::default();
    for name in names {
        providers.load(OsStr::new(name)).unwrap();
    }
    providers
}

#[test]
fn names() {
    for provider in Provider::ALL {
        let name = provider.name().as_bytes();
        assert_eq!(Provider::from_name_opt(name), Some(provider));
        // Compared as bytes: a case-sensitive file system finds no module.
        assert_eq!(Provider::from_name_opt(&name.to_ascii_uppercase()), None);
    }
    assert_eq!(Provider::from_name_opt(b"fips"), None);
}

/// OpenSSL's two lines for a provider it cannot load
/// (`app_provider_load`).
#[test]
fn unloadable_provider() {
    let mut providers = Providers::default();
    assert_eq!(
        providers.load(OsStr::new("nosuch")),
        Err(Error::Usage(
            "unable to load provider nosuch\nHint: use -provider-path option \
             or OPENSSL_MODULES environment variable."
                .into()
        ))
    );
    assert_eq!(providers, Providers::default());
}

/// The legacy provider's digests: computed with it, in any position;
/// without it, unknown once a provider option is given, and, without one,
/// as the release line's table of names says.
#[test]
fn legacy_lookup() {
    let without_options = match Line::DIGEST_NAME_TABLE {
        DigestNameTable::WithoutProviderOptions => LegacyLookup::Unfetchable,
        DigestNameTable::Never => LegacyLookup::Unknown,
    };
    for (names, expected) in [
        (&[][..], without_options),
        (&["legacy"][..], LegacyLookup::Fetched),
        (&["default", "legacy"][..], LegacyLookup::Fetched),
        (&["legacy", "base"][..], LegacyLookup::Fetched),
        (&["default"][..], LegacyLookup::Unknown),
        (&["base", "null"][..], LegacyLookup::Unknown),
    ] {
        assert_eq!(loaded(names).legacy_lookup(), expected, "{names:?}");
    }
}
