//! Providers, as an application's `-provider` loads them
//! (`opt_provider` and `app_provider_load` in `apps/lib/app_provider.c`,
//! the same from 3.0 to 4.1).
//!
//! libcrypto activates the default provider as a fallback at its first
//! fetch, unless a provider was loaded before it
//! (`provider_activate_fallbacks` in `crypto/provider_core.c`). Whether
//! that fetch comes before the options is the command's [`Fallback`]: when
//! it does, the default provider stays in use whatever `-provider` names,
//! and OpenSSL computes SHA-256 under `-provider legacy` or `-provider
//! base` alone. Loading a provider also brings the legacy provider's
//! digests, which only it computes, and changes how a digest name is looked
//! up ([`Apps::DIGEST_NAME_TABLE`]).

use std::ffi::OsStr;

use crate::{
    error::{Error, Result},
    line::{Apps, DigestNameTable, Line},
};

/// What OpenSSL prints after `<command>: ` for a provider it cannot load
/// (`app_provider_load`), before the name.
const UNABLE_TO_LOAD: &str = "unable to load provider";

/// The line OpenSSL prints after [`UNABLE_TO_LOAD`] (`app_provider_load`).
const HINT: &str =
    "Hint: use -provider-path option or OPENSSL_MODULES environment variable.";

/// A provider baldssl has: OpenSSL's built-in ones (`default`, `base` and
/// `null`, in `crypto/provider_predefined.c`) and the legacy module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// The default provider.
    Default,
    /// The base provider: encoders and decoders, no algorithm.
    Base,
    /// The null provider, which has nothing.
    Null,
    /// The legacy provider (`providers/legacyprov.c`): MD4, MDC-2 and
    /// Whirlpool among baldssl's digests.
    Legacy,
}

impl Provider {
    /// Every provider baldssl has.
    pub const ALL: [Provider; 4] = [
        Provider::Default,
        Provider::Base,
        Provider::Null,
        Provider::Legacy,
    ];

    /// The name `-provider` loads it by.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Provider::Default => "default",
            Provider::Base => "base",
            Provider::Null => "null",
            Provider::Legacy => "legacy",
        }
    }

    /// The provider `name` loads, compared as bytes, as OpenSSL compares
    /// the built-in names and as a case-sensitive file system finds the
    /// module.
    #[must_use]
    pub fn from_name_opt(name: &[u8]) -> Option<Provider> {
        Self::ALL.into_iter().find(|p| p.name().as_bytes() == name)
    }
}

/// Whether the default provider was activated as a fallback before the
/// options load any provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Fallback {
    /// It was: a fetch came first, and the default provider stays in use.
    #[default]
    Activated,
    /// It was not: the default provider is in use only if no provider is
    /// loaded, or if `-provider default` loads it.
    Pending,
}

/// What the provider options of a command line load.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Providers {
    /// The providers loaded, in order.
    loaded: Vec<Provider>,
    /// Whether the default provider was activated before them.
    fallback: Fallback,
}

/// How a name the legacy provider gives a digest is looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum LegacyLookup {
    /// The legacy provider is loaded, and computes it.
    Fetched,
    /// No provider computes it, but libcrypto's table of names knows it
    /// ([`DigestNameTable::WithoutProviderOptions`]): the name is
    /// accepted, and the digest fails when it is set up.
    Unfetchable,
    /// It is unknown: OpenSSL's "Unknown option or message digest".
    Unknown,
}

impl Providers {
    /// No provider loaded yet, the default one activated before or not.
    #[must_use]
    pub fn new(fallback: Fallback) -> Providers {
        Providers {
            loaded: Vec::new(),
            fallback,
        }
    }

    /// Whether the default provider computes its algorithms: activated as a
    /// fallback before the options, or after them because none loaded a
    /// provider, or loaded by name.
    #[must_use]
    pub fn default_in_use(&self) -> bool {
        match self.fallback {
            Fallback::Activated => true,
            Fallback::Pending => {
                self.loaded.is_empty() || self.is_loaded(Provider::Default)
            }
        }
    }

    /// Loads the provider `-provider name` names.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`] with OpenSSL's two lines for a provider baldssl
    /// does not have; the `<command>: ` before the first is the one every
    /// error gets when it is printed.
    pub fn load(&mut self, name: &OsStr) -> Result<()> {
        let Some(provider) = Provider::from_name_opt(name.as_encoded_bytes())
        else {
            return Err(Error::Usage(format!(
                "{UNABLE_TO_LOAD} {}\n{HINT}",
                name.to_string_lossy()
            )));
        };
        self.loaded.push(provider);
        Ok(())
    }

    /// Whether `provider` is loaded.
    #[must_use]
    pub fn is_loaded(&self, provider: Provider) -> bool {
        self.loaded.contains(&provider)
    }

    /// How a name of the legacy provider's digest is looked up, once the
    /// options are read, as `opt_md` (`apps/lib/opt.c`) looks it up.
    pub fn legacy_lookup(&self) -> LegacyLookup {
        if self.is_loaded(Provider::Legacy) {
            return LegacyLookup::Fetched;
        }
        // Every provider option counts (`opt_provider_option_given`), and
        // only `-provider` is taken, so one was given exactly when one was
        // loaded: an unloadable one stops the command.
        match (Line::DIGEST_NAME_TABLE, self.loaded.is_empty()) {
            (DigestNameTable::WithoutProviderOptions, true) => {
                LegacyLookup::Unfetchable
            }
            (DigestNameTable::WithoutProviderOptions, false)
            | (DigestNameTable::Never, _) => LegacyLookup::Unknown,
        }
    }
}

#[cfg(test)]
mod tests;
