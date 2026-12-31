//! The operating system, for baldssl: the one crate that talks to it.
//! Reading input files and standard input, the numbered files of a
//! certificate directory ([`read_entry`]), opening output files with the
//! access OpenSSL gives them, writing the standard streams, writing
//! encodings and text forms to any writer, the system clock ([`unix_now`]),
//! and the operating system's
//! cryptographic generator ([`os_rng`], [`OsRandomness`]), the only module
//! of baldssl allowed `unsafe`. The world of the commands
//! (`baldssl-cli`'s `Os`) performs its effects through this crate, and no
//! library depends on it.
//!
//! Encodings ([`Pem`], PEM being Privacy-Enhanced Mail, [RFC 7468]) and
//! text forms ([`Text`]) live with their types and do no I/O, which keeps
//! `baldssl-core` extractable to Lean. This crate is the edge where they
//! meet the operating system.
//!
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468

#![allow(
    clippy::disallowed_methods,
    reason = "baldssl-os is where files and the standard streams are read and \
              written: the world and the writer of the outputs call it"
)]

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::error::{Error, Result};
use baldssl_core::{pem::Pem, text::Text};
use baldssl_crypto::randomness::{Randomness, RandomnessError};

pub mod error;
pub mod os_rng;

/// Writing the PEM armour of a value to any [`io::Write`]: a file, standard
/// output, a buffer. Every [`Pem`] type has it.
pub trait WritePem: Pem {
    /// Writes the PEM armour of `self` ([`Pem::to_pem`]) to `out`, then
    /// flushes it.
    ///
    /// # Errors
    ///
    /// The writer's.
    fn write_pem<W>(&self, mut out: W) -> io::Result<()>
    where
        W: io::Write,
    {
        out.write_all(self.to_pem().as_bytes())?;
        out.flush()
    }
}

impl<T> WritePem for T where T: Pem {}

/// Writing the text form of a value to any [`io::Write`]. Every [`Text`]
/// type whose error converts into [`Error`] has it.
pub trait WriteText: Text
where
    Error: From<Self::Error>,
{
    /// Writes the text form of `self` under `layout` ([`Text::to_text`]) to
    /// `out`, then flushes it.
    ///
    /// # Errors
    ///
    /// The errors of [`Text::to_text`], and [`Error::Io`] for the writer's.
    fn write_text<W>(&self, layout: Self::Layout, mut out: W) -> Result<()>
    where
        W: io::Write,
    {
        let text = self.to_text(layout)?;
        out.write_all(&text)
            .and_then(|()| out.flush())
            .map_err(|e| Error::Io {
                context: "writing text".into(),
                message: e.to_string(),
            })
    }
}

impl<T> WriteText for T
where
    T: Text,
    Error: From<T::Error>,
{
}

/// `path`, created (or truncated) for writing, readable and writable by its
/// owner only (mode 0600 where files have modes), as OpenSSL opens key
/// outputs (`bio_open_owner` in `apps/lib/apps.c`). An existing file keeps
/// its mode, as with OpenSSL.
///
/// The WASI build (`wasm32-wasip1`) cannot do this: [`path_open`] in WASI
/// preview 1 takes no permission bits, no other preview 1 function sets
/// them, and Rust's `std::os::wasi::fs::OpenOptionsExt` accordingly has no
/// `mode`. So a file it creates has the runtime's default mode, 0644 under
/// a usual umask on a Unix host, where OpenSSL's is 0600: a private key
/// written to a file there is readable by others. This is a limit of the
/// platform, which the README states.
///
/// [`path_open`]: https://github.com/WebAssembly/WASI/blob/v0.2.0/legacy/preview1/docs.md#path_open
///
/// # Errors
///
/// [`Error::Io`] when the file cannot be created.
pub fn create_owner_only(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).map_err(|e| write_error(path, &e))
}

/// Who may read a file baldssl writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// What the process's umask allows, as OpenSSL's `bio_open_default`
    /// creates a file.
    Default,
    /// Its owner only ([`create_owner_only`]), as OpenSSL's
    /// `bio_open_owner` creates a file that holds a private key.
    OwnerOnly,
}

/// Writes `bytes` to `path`, created (or truncated) with `access`.
///
/// # Errors
///
/// [`Error::Io`] when the file cannot be created or written.
pub fn write_file(path: &Path, access: Access, bytes: &[u8]) -> Result<()> {
    match access {
        Access::Default => fs::write(path, bytes),
        Access::OwnerOnly => create_owner_only(path)?.write_all(bytes),
    }
    .map_err(|e| write_error(path, &e))
}

/// Writes `chunks` one after the other to `path`, created (or truncated)
/// with `access`, or to standard output without a path, then flushes: for
/// an output too large to hold (`rand`), whose memory is one chunk at a
/// time. The file is created before the first chunk is asked for, as
/// OpenSSL opens its output before it writes.
///
/// # Errors
///
/// [`Error::Io`] when the file cannot be created or written, or standard
/// output cannot be written; [`Error::Library`] with the first error a
/// chunk carries. What was
/// written before an error stays written.
pub fn write_chunks<I>(
    path: Option<&Path>,
    access: Access,
    chunks: I,
) -> Result<()>
where
    I: IntoIterator<Item = baldssl_core::Result<Vec<u8>>>,
{
    match path {
        Some(path) => {
            let file = match access {
                Access::Default => {
                    File::create(path).map_err(|e| write_error(path, &e))?
                }
                Access::OwnerOnly => create_owner_only(path)?,
            };
            copy_chunks(file, chunks, |e| write_error(path, &e))
        }
        None => copy_chunks(io::stdout().lock(), chunks, |e| Error::Io {
            context: "writing stdout".into(),
            message: e.to_string(),
        }),
    }
}

/// Writes every chunk to `sink`, then flushes it; an I/O error becomes the
/// error `error` makes of it.
fn copy_chunks<W, I, F>(mut sink: W, chunks: I, error: F) -> Result<()>
where
    W: Write,
    I: IntoIterator<Item = baldssl_core::Result<Vec<u8>>>,
    F: Fn(io::Error) -> Error,
{
    for chunk in chunks {
        sink.write_all(&chunk?).map_err(&error)?;
    }
    sink.flush().map_err(error)
}

/// Writes `bytes` on standard output, then flushes it.
///
/// # Errors
///
/// [`Error::Io`] when standard output cannot be written.
pub fn write_stdout(bytes: &[u8]) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| Error::Io {
            context: "writing stdout".into(),
            message: e.to_string(),
        })
}

/// Writes `bytes` on standard error, then flushes it.
///
/// # Errors
///
/// [`Error::Io`] when standard error cannot be written.
pub fn write_stderr(bytes: &[u8]) -> Result<()> {
    let mut stderr = io::stderr().lock();
    stderr
        .write_all(bytes)
        .and_then(|()| stderr.flush())
        .map_err(|e| Error::Io {
            context: "writing stderr".into(),
            message: e.to_string(),
        })
}

/// The bytes of `path`, or of standard input without one.
///
/// # Errors
///
/// [`Error::NotFound`] for a missing file, [`Error::Io`] otherwise.
pub fn read_input(path: Option<&Path>) -> Result<Vec<u8>> {
    match path {
        None => {
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf).map_err(|e| Error::Io {
                context: "reading stdin".into(),
                message: e.to_string(),
            })?;
            Ok(buf)
        }
        Some(p) => fs::read(p).map_err(|e| {
            let shown = p.display().to_string();
            if e.kind() == io::ErrorKind::NotFound {
                Error::NotFound { path: shown }
            } else {
                Error::Io {
                    context: format!("reading {shown}"),
                    message: e.to_string(),
                }
            }
        }),
    }
}

/// What kind of file an opened path is, as `fstat` tells them apart: a
/// regular file (`S_ISREG`), or anything else (a directory, a pipe, a
/// device such as `/dev/null`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A regular file.
    Regular,
    /// Any other kind.
    Other,
}

/// The kind of the file `path` names, once opened for reading, as
/// OpenSSL's `app_mmap_file` (`apps/lib/apps.c`) opens it and asks
/// `fstat`. Nothing is read.
///
/// # Errors
///
/// As [`read_input`], when the file cannot be opened or examined.
pub fn opened_kind(path: &Path) -> Result<FileKind> {
    let shown = path.display().to_string();
    let file = File::open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            Error::NotFound {
                path: shown.clone(),
            }
        } else {
            Error::Io {
                context: format!("reading {shown}"),
                message: e.to_string(),
            }
        }
    })?;
    let metadata = file.metadata().map_err(|e| Error::Io {
        context: format!("examining {shown}"),
        message: e.to_string(),
    })?;
    Ok(if metadata.is_file() {
        FileKind::Regular
    } else {
        FileKind::Other
    })
}

/// A numbered file of a certificate directory, as OpenSSL's directory
/// lookup finds it (`get_cert_by_subject_ex` in `crypto/x509/by_dir.c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryEntry {
    /// Nothing is there, not even a symbolic link: `lstat` fails, and the
    /// lookup stops numbering the directory's files at this one.
    Absent,
    /// Something is there that does not read: a symbolic link that does
    /// not lead to a file (`stat` fails), or a file that does not open or
    /// read, such as a directory. The lookup passes over it to the next
    /// number.
    Unreadable,
    /// A file, and its bytes.
    Bytes(Vec<u8>),
}

/// What is at `path`, as OpenSSL's directory lookup finds a numbered file:
/// [`DirectoryEntry::Absent`] when `lstat` fails,
/// [`DirectoryEntry::Unreadable`] when `stat` or the read fails, and its
/// bytes otherwise. On Windows, where OpenSSL calls `_stat` for both, a
/// broken link is absent.
///
/// No error is returned: OpenSSL takes every failure as one of these
/// answers.
#[must_use]
pub fn read_entry(path: &Path) -> DirectoryEntry {
    let there = if cfg!(windows) {
        fs::metadata(path).is_ok()
    } else {
        fs::symlink_metadata(path).is_ok()
    };
    if !there {
        return DirectoryEntry::Absent;
    }
    if fs::metadata(path).is_err() {
        return DirectoryEntry::Unreadable;
    }
    // A file that does not read is passed over, as OpenSSL passes over a
    // file that fails to load: the error is the answer, not lost.
    fs::read(path).map_or(DirectoryEntry::Unreadable, DirectoryEntry::Bytes)
}

/// Whether `path` names a directory, following symbolic links, as
/// OpenSSL's `opt_isdir` (`apps/lib/opt.c`) asks `stat` (or Windows'
/// `GetFileAttributes`); a path that cannot be examined is not one.
#[must_use]
pub fn is_directory(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

/// The bytes of `path`, or `None` when it does not exist (a serial file
/// `-CAcreateserial` creates).
///
/// # Errors
///
/// [`Error::Io`] when it exists and cannot be read.
pub fn read_if_present(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io {
            context: format!("reading {}", path.display()),
            message: e.to_string(),
        }),
    }
}

/// The error of writing `path`, as baldssl reports it.
#[must_use]
pub fn write_error(path: &Path, e: &io::Error) -> Error {
    Error::Io {
        context: format!("writing {}", path.display()),
        message: e.to_string(),
    }
}

/// Seconds since the Unix epoch, now, by the system clock.
///
/// # Errors
///
/// [`baldssl_core::Error::Invalid`] when the clock is before 1970, which no
/// time baldssl writes or checks can start from.
pub fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| {
            Error::Library(baldssl_core::Error::invalid(
                "the system clock is before 1970",
            ))
        })
}

/// The operating system's cryptographic generator ([`os_rng::fill`]): the
/// source of randomness a binary uses. Clippy refuses the type outside the
/// world's `Os` (`clippy.toml`), so that a command draws only through its
/// world.
#[derive(Debug, Default)]
#[allow(
    clippy::disallowed_types,
    reason = "the definition of the type, whose derives name it"
)]
pub struct OsRandomness;

#[allow(
    clippy::disallowed_types,
    reason = "the operating system's generator implements its own trait"
)]
impl Randomness for OsRandomness {
    fn fill(
        &mut self,
        bytes: &mut [u8],
    ) -> core::result::Result<(), RandomnessError> {
        os_rng::fill(bytes).map_err(RandomnessError::new)
    }
}

#[cfg(test)]
mod tests;
