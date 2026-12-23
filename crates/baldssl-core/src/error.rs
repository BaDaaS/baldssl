//! The workspace-wide error type.
//!
//! Hand-written rather than derived with `thiserror`: the project has no
//! third-party dependencies.

use crate::{base64::Base64Error, der::DerError, pem::PemError};

/// What can go wrong in baldssl's libraries. The command line's own
/// errors, and its exit codes, are `baldssl-cli`'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// An input file does not exist (exit code 2).
    NotFound {
        /// The path as given on the command line.
        path: String,
    },
    /// Any other I/O failure.
    Io {
        /// What was being done, e.g. `reading cert.pem`.
        context: String,
        /// The operating system message.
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
    /// Bad command-line usage.
    Usage(String),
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
            Error::NotFound { path } => {
                write!(f, "{path}: No such file or directory")
            }
            Error::Io { context, message } => write!(f, "{context}: {message}"),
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
            Error::Usage(m) => write!(f, "{m}"),
        }
    }
}

#[cfg(not(aeneas))]
impl std::error::Error for Error {}
