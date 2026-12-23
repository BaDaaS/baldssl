//! The workspace-wide error type.
//!
//! Hand-written rather than derived with `thiserror`: the project has no
//! third-party dependencies.

use crate::{base64::Base64Error, der::DerError, pem::PemError};

/// What can go wrong in baldssl's libraries. The command line's own
/// errors, and its exit codes, are `baldssl-cli`'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The source of randomness a computation draws from failed.
    Randomness {
        /// What was being drawn, e.g. `drawing a serial number`.
        context: String,
        /// The source's message.
        message: String,
    },
    /// Malformed base64.
    Base64(Base64Error),
    /// Malformed PEM framing.
    Pem(PemError),
    /// Malformed or non-canonical DER.
    Der(DerError),
    /// Well-formed DER that is not a valid structure of the expected type.
    Invalid(String),
    /// A valid input outside what baldssl handles. The message names the
    /// feature; the website lists what every command supports.
    Unsupported(String),
}

impl Error {
    /// Shorthand for [`Error::Unsupported`].
    pub fn unsupported(what: impl Into<String>) -> Self {
        Error::Unsupported(what.into())
    }

    /// Shorthand for [`Error::Invalid`].
    pub fn invalid(what: impl Into<String>) -> Self {
        Error::Invalid(what.into())
    }
}

impl From<Base64Error> for Error {
    fn from(e: Base64Error) -> Self {
        Error::Base64(e)
    }
}

impl From<PemError> for Error {
    fn from(e: PemError) -> Self {
        Error::Pem(e)
    }
}

impl From<DerError> for Error {
    fn from(e: DerError) -> Self {
        Error::Der(e)
    }
}

#[cfg(not(aeneas))]
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Randomness { context, message } => {
                write!(f, "{context}: {message}")
            }
            Error::Base64(e) => write!(f, "base64: {e:?}"),
            Error::Pem(PemError::Base64(e)) => write!(f, "PEM: base64: {e:?}"),
            Error::Pem(e) => write!(f, "PEM: {e:?}"),
            Error::Der(e) => write!(f, "DER: {e:?}"),
            Error::Invalid(m) => write!(f, "invalid: {m}"),
            Error::Unsupported(m) => {
                write!(
                    f,
                    "unsupported: {m} (what baldssl supports: \
                     https://badaas.be/baldssl/#commands)"
                )
            }
        }
    }
}

#[cfg(not(aeneas))]
impl std::error::Error for Error {}
