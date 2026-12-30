//! The certificate directories of `-CApath`, read as OpenSSL's directory
//! lookup reads them (`X509_LOOKUP_hash_dir`, `crypto/x509/by_dir.c`), the
//! same from OpenSSL 3.0 to 4.1.
//!
//! The value names a list of directories (`add_cert_dir`): it is split at
//! `LIST_SEPARATOR_CHAR` (`:`, or `;` on Windows), empty parts are skipped
//! and a directory named twice is kept once, in the order given. Asked for
//! the certificates filed under a name's hash `h`, each directory in turn
//! is read file by file (`get_cert_by_subject_ex`): `<dir>/<h>.0`,
//! `<dir>/<h>.1`, and so on, where `h` is eight lower-case hexadecimal
//! digits. Numbering stops at the first file that is absent; one that is
//! there but does not read (a broken symbolic link) is passed over; one
//! that reads gives its certificates up to the first that does not
//! ([`CertificateBuf::read_leading`]), as OpenSSL reads them as PEM and
//! keeps what it read before a failure.

use std::ffi::{OsStr, OsString};

use baldssl_os::DirectoryEntry;
use baldssl_x509::{AnchorLookup, CertificateBuf, NameHash};

use crate::{
    args::os_string_opt,
    error::{Error, Result},
    world::ReadInput,
};

/// The separator of a list of directories, OpenSSL's
/// `LIST_SEPARATOR_CHAR`: `;` on Windows.
#[cfg(windows)]
const LIST_SEPARATOR: u8 = b';';
/// The separator of a list of directories, OpenSSL's
/// `LIST_SEPARATOR_CHAR`: `:` off Windows.
#[cfg(not(windows))]
const LIST_SEPARATOR: u8 = b':';

/// The last number of a directory's files under one hash that OpenSSL
/// reads: the number is a C `int` (`k` in `get_cert_by_subject_ex`).
const LAST_NUMBER: i32 = i32::MAX;

/// The directories of a `-CApath` value. They are read in a world
/// ([`HashDirectories::in_world`]), which a command also reads its other
/// inputs from in between.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDirectories {
    /// The directories, in order, each once.
    directories: Vec<OsString>,
}

impl HashDirectories {
    /// The directories `list` names, split at the separator of lists (`:`,
    /// or `;` on Windows) as `add_cert_dir` splits it: byte by byte, the
    /// separator being ASCII, with no quoting.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] for an empty list, which OpenSSL refuses
    /// (`X509_R_INVALID_DIRECTORY`); a list of separators alone names no
    /// directory and is accepted. Off Unix and WASI preview 1, a directory
    /// that is not UTF-8 is not supported (see `args::os_string_opt`).
    pub fn new(list: &OsStr) -> Result<Self> {
        if list.is_empty() {
            return Err(Error::invalid("an empty list of directories"));
        }
        let mut directories: Vec<OsString> = Vec::new();
        for part in list
            .as_encoded_bytes()
            .split(|&byte| byte == LIST_SEPARATOR)
            .filter(|part| !part.is_empty())
        {
            let directory = os_string_opt(part).ok_or_else(|| {
                Error::unsupported("a directory whose name is not UTF-8")
            })?;
            if !directories.contains(&directory) {
                directories.push(directory);
            }
        }
        Ok(HashDirectories { directories })
    }

    /// The directories, in the order they are read.
    #[must_use]
    pub fn directories(&self) -> &[OsString] {
        &self.directories
    }

    /// The directories as they are in `world`, to look anchors up in.
    #[must_use]
    pub fn in_world<'a, W>(&'a self, world: &'a W) -> InWorld<'a, W>
    where
        W: ReadInput,
    {
        InWorld {
            directories: self,
            world,
        }
    }
}

/// [`HashDirectories`] read in the world `W`: an [`AnchorLookup`].
#[derive(Debug)]
pub struct InWorld<'a, W> {
    /// The directories.
    directories: &'a HashDirectories,
    /// The world their files are read from.
    world: &'a W,
}

/// The path of the file numbered `number` under `hash` in `directory`, as
/// OpenSSL writes it (`"%s%c%08lx.%s%d"`): the directory, a `/`, the hash
/// and the number.
fn numbered(directory: &OsStr, hash: NameHash, number: i32) -> OsString {
    let mut path = directory.to_os_string();
    path.push("/");
    path.push(format!("{hash}.{number}"));
    path
}

impl<W> AnchorLookup for InWorld<'_, W>
where
    W: ReadInput,
{
    /// The certificates of every directory's files under `hash`, the
    /// directories in order and each directory's files by number.
    ///
    /// # Errors
    ///
    /// What [`CertificateBuf::read_leading`] refuses, in a file reached.
    fn by_hash(
        &self,
        hash: NameHash,
    ) -> baldssl_x509::Result<Vec<CertificateBuf>> {
        let mut found = Vec::new();
        for directory in &self.directories.directories {
            for number in 0..=LAST_NUMBER {
                let path = numbered(directory, hash, number);
                match self.world.read_entry(&path) {
                    DirectoryEntry::Absent => break,
                    DirectoryEntry::Unreadable => {}
                    DirectoryEntry::Bytes(bytes) => {
                        found.extend(CertificateBuf::read_leading(&bytes)?);
                    }
                }
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests;
