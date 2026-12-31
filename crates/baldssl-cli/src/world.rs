//! What a command asks of the world, typed: each effect is a trait, and a
//! command names in its bounds the effects it performs, as a Haskell
//! function names its effects in its constraints (`MonadIO m => ...`). A
//! function whose bounds do not name an effect cannot perform it.
//!
//! [`ReadInput`] reads files and standard input; [`DrawRandomness`] gives
//! the source of randomness that keys and serial numbers are drawn from;
//! [`Clock`] tells the time. A command reads the clock once and passes the
//! time on as a value, so what depends on it is a function of it.
//! What a command writes is
//! not here: it records it in an [`Outputs`](crate::outputs::Outputs), which
//! only the binary applies.
//!
//! Each effect has two interpreters: [`Os`], the operating system, the only
//! one a binary uses; and, in tests, `Fixture`, an in-memory world given
//! its files and its standard input. A command is generic over the world,
//! so the same code runs in both, and a test gives its inputs without
//! temporary files.

use std::{ffi::OsStr, path::Path};

use crate::error::{Error, Result};
use baldssl_crypto::randomness::Randomness;
#[allow(
    clippy::disallowed_types,
    reason = "Os is the operating system: its randomness is the OS's"
)]
use baldssl_os::OsRandomness;
use baldssl_os::{DirectoryEntry, FileKind};

/// Reading what a command is given: a file, or standard input.
///
/// # Laws
///
/// Reading a file twice gives the same result, bytes or error: no command
/// writes a file while it runs, since it only records what it writes.
/// Standard input is read once; a second read finds it at its end, empty.
/// A path's kind is known exactly when the path can be read. A path read as
/// an entry of a certificate directory gives the bytes the file reads to,
/// when it reads.
pub trait ReadInput {
    /// The bytes of the file `path`, or of standard input without one.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] for a missing file,
    /// with the path as given; [`Error::Io`]
    /// otherwise.
    fn read_input(&mut self, path: Option<&OsStr>) -> Result<Vec<u8>>;

    /// The kind of the file `path` names, once opened: a regular file, or
    /// anything else (a directory, a pipe, a device). Nothing is read.
    ///
    /// # Errors
    ///
    /// As [`ReadInput::read_input`], when the file cannot be opened.
    fn opened_kind(&mut self, path: &OsStr) -> Result<FileKind>;

    /// What is at `path`, read as a numbered file of a certificate
    /// directory ([`baldssl_os::read_entry`]): absent, there but not
    /// readable, or a file's bytes. No error: each failure is one of these
    /// answers, as OpenSSL's directory lookup takes it.
    fn read_entry(&self, path: &OsStr) -> DirectoryEntry;

    /// Whether `path` names a directory ([`baldssl_os::is_directory`]).
    fn is_directory(&self, path: &OsStr) -> bool;
}

/// Drawing randomness that secrets may depend on: the world's source, which
/// the libraries take as a parameter ([`Randomness`]).
pub trait DrawRandomness {
    /// The world's source of randomness.
    type Source: Randomness;

    /// The source, to draw from.
    fn randomness(&mut self) -> &mut Self::Source;
}

/// Telling the time.
pub trait Clock {
    /// Seconds since the Unix epoch, now.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`](baldssl_core::Error::Invalid) when the clock is
    /// before 1970, which no time baldssl writes or checks can start from.
    fn unix_now(&self) -> Result<u64>;

    /// Now, as a `time_t`: seconds since the Unix epoch, signed.
    ///
    /// # Errors
    ///
    /// Those of [`Clock::unix_now`], and
    /// [`Error::Invalid`](baldssl_core::Error::Invalid) when the clock is
    /// past 64 bits.
    fn posix_now(&self) -> Result<i64> {
        i64::try_from(self.unix_now()?)
            .map_err(|_| Error::invalid("the system clock is past 64 bits"))
    }
}

/// The operating system: the world a binary runs in, through `baldssl-os`
/// and the operating system's generator.
#[derive(Debug, Default)]
#[allow(
    clippy::disallowed_types,
    reason = "Os is the operating system: its randomness is the OS's"
)]
pub struct Os {
    /// The operating system's generator.
    randomness: OsRandomness,
}

impl ReadInput for Os {
    #[allow(
        clippy::disallowed_methods,
        reason = "Os is the operating system: it reads the files"
    )]
    fn read_input(&mut self, path: Option<&OsStr>) -> Result<Vec<u8>> {
        Ok(baldssl_os::read_input(path.map(Path::new))?)
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "Os is the operating system: it opens the files"
    )]
    fn opened_kind(&mut self, path: &OsStr) -> Result<FileKind> {
        Ok(baldssl_os::opened_kind(Path::new(path))?)
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "Os is the operating system: it reads the files"
    )]
    fn read_entry(&self, path: &OsStr) -> DirectoryEntry {
        baldssl_os::read_entry(Path::new(path))
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "Os is the operating system: it examines the files"
    )]
    fn is_directory(&self, path: &OsStr) -> bool {
        baldssl_os::is_directory(Path::new(path))
    }
}

impl Clock for Os {
    #[allow(
        clippy::disallowed_methods,
        reason = "Os is the operating system: it reads its clock"
    )]
    fn unix_now(&self) -> Result<u64> {
        Ok(baldssl_os::unix_now()?)
    }
}

#[allow(
    clippy::disallowed_types,
    reason = "Os is the operating system: its randomness is the OS's"
)]
impl DrawRandomness for Os {
    type Source = OsRandomness;

    fn randomness(&mut self) -> &mut OsRandomness {
        &mut self.randomness
    }
}

#[cfg(any(test, feature = "testing"))]
mod fixture;

#[cfg(any(test, feature = "testing"))]
pub use fixture::Fixture;

#[cfg(test)]
mod tests;
