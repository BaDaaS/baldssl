//! The operating system's errors: a missing file, and any other input or
//! output failure. What the encodings written refuse is a library's error,
//! carried as it is.

use core::fmt;

/// What a function of `baldssl-os` fails with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// An input file does not exist.
    NotFound {
        /// The path as given.
        path: String,
    },
    /// Any other input or output failure.
    Io {
        /// What was being done, e.g. `reading cert.pem`.
        context: String,
        /// The operating system's message.
        message: String,
    },
    /// What a library refused while its value was written (an encoding or
    /// a text form).
    Library(baldssl_core::Error),
}

/// A result whose error is the operating system's.
pub type Result<T, E = Error> = core::result::Result<T, E>;

impl From<baldssl_core::Error> for Error {
    fn from(e: baldssl_core::Error) -> Self {
        Error::Library(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound { path } => {
                write!(f, "{path}: No such file or directory")
            }
            Error::Io { context, message } => write!(f, "{context}: {message}"),
            Error::Library(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}
