//! The command line's error: what a command reports, with its exit code.
//!
//! A library's error says what went wrong in its domain
//! ([`baldssl_core::Error`]). Exit codes, usage errors, paths and what a
//! command has already reported are the command line's, and live here.

use core::fmt;

use baldssl_core::{base64::Base64Error, der::DerError, pem::PemError};
use baldssl_crypto::randomness::RandomnessError;

/// What a command's run, or a step of it, fails with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The command reported the failure on standard error itself, in
    /// OpenSSL's words: nothing is to be added there. What it writes on
    /// standard output before failing is `output`, and it exits with
    /// `code`.
    Reported {
        /// The exit code.
        code: u8,
        /// What goes to standard output.
        output: Vec<u8>,
    },
    /// Bad command-line usage.
    Usage(String),
    /// An input file does not exist (exit code 2).
    NotFound {
        /// The path as given on the command line.
        path: String,
    },
    /// Any other input or output failure.
    Io {
        /// What was being done, e.g. `reading cert.pem`.
        context: String,
        /// The operating system's message.
        message: String,
    },
    /// What a library refused: malformed or invalid input, or input
    /// baldssl does not handle.
    Library(baldssl_core::Error),
}

/// A result whose error is the command line's.
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// The exit code of every failure but a missing input and a reported one.
const FAILED: u8 = 1;

/// The exit code of a missing input file.
const NOT_FOUND: u8 = 2;

impl Error {
    /// The process exit code: 2 when an input file is missing, the
    /// reported code for a reported failure, 1 otherwise.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::NotFound { .. } => NOT_FOUND,
            Error::Reported { code, .. } => *code,
            Error::Usage(_) | Error::Io { .. } | Error::Library(_) => FAILED,
        }
    }

    /// Input baldssl does not handle ([`baldssl_core::Error::Unsupported`]).
    pub fn unsupported(what: impl Into<String>) -> Self {
        Error::Library(baldssl_core::Error::unsupported(what))
    }

    /// Input that is not valid ([`baldssl_core::Error::Invalid`]).
    pub fn invalid(what: impl Into<String>) -> Self {
        Error::Library(baldssl_core::Error::invalid(what))
    }
}

/// A library's error, as the command line reports it.
impl From<baldssl_core::Error> for Error {
    fn from(e: baldssl_core::Error) -> Self {
        match e {
            e @ (baldssl_core::Error::Randomness { .. }
            | baldssl_core::Error::Base64(_)
            | baldssl_core::Error::Pem(_)
            | baldssl_core::Error::Der(_)
            | baldssl_core::Error::Invalid(_)
            | baldssl_core::Error::Unsupported(_)) => Error::Library(e),
        }
    }
}

/// The operating system's error, as the command line reports it: a missing
/// file and any other input or output failure as they are.
impl From<baldssl_os::error::Error> for Error {
    fn from(e: baldssl_os::error::Error) -> Self {
        match e {
            baldssl_os::error::Error::NotFound { path } => {
                Error::NotFound { path }
            }
            baldssl_os::error::Error::Io { context, message } => {
                Error::Io { context, message }
            }
            baldssl_os::error::Error::Library(e) => e.into(),
        }
    }
}

/// `baldssl-x509`'s error, as the command line reports it: what the other
/// libraries refuse as they do, and a configuration, an extension or a
/// value that does not read as a usage error, with the library's
/// description.
impl From<baldssl_x509::Error> for Error {
    fn from(e: baldssl_x509::Error) -> Self {
        match e {
            baldssl_x509::Error::Core(e) => e.into(),
            e @ (baldssl_x509::Error::Config(_)
            | baldssl_x509::Error::Extension(_)
            | baldssl_x509::Error::Parse(_)
            | baldssl_x509::Error::Name(_)
            | baldssl_x509::Error::Validity(_)) => Error::Usage(e.to_string()),
        }
    }
}

impl From<Base64Error> for Error {
    fn from(e: Base64Error) -> Self {
        Error::Library(e.into())
    }
}

impl From<PemError> for Error {
    fn from(e: PemError) -> Self {
        Error::Library(e.into())
    }
}

impl From<DerError> for Error {
    fn from(e: DerError) -> Self {
        Error::Library(e.into())
    }
}

impl From<RandomnessError> for Error {
    fn from(e: RandomnessError) -> Self {
        baldssl_core::Error::from(e).into()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound { path } => {
                write!(f, "{path}: No such file or directory")
            }
            Error::Reported { code, .. } => {
                write!(f, "failed (exit code {code})")
            }
            Error::Io { context, message } => write!(f, "{context}: {message}"),
            Error::Usage(m) => write!(f, "{m}"),
            Error::Library(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests;
