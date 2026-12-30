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

use std::{
    env,
    ffi::{OsStr, OsString},
};

use baldssl_os::DirectoryEntry;
use baldssl_x509::{AnchorLookup, CertificateBuf, NameHash};

use crate::{
    error::{Error, Result},
    world::ReadInput,
};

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
    /// The directories `list` names. The list is split at the separator of
    /// paths (`:`, or `;` on Windows), with the standard library's
    /// [`env::split_paths`], which splits as `add_cert_dir` does: on
    /// Windows it also takes double quotes as quoting, and a Windows path
    /// cannot hold one.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] for an empty list, which OpenSSL refuses
    /// (`X509_R_INVALID_DIRECTORY`); a list of separators alone names no
    /// directory and is accepted.
    pub fn new(list: &OsStr) -> Result<Self> {
        if list.is_empty() {
            return Err(Error::invalid("an empty list of directories"));
        }
        let mut directories: Vec<OsString> = Vec::new();
        for directory in env::split_paths(list) {
            let directory = directory.into_os_string();
            if !directory.is_empty() && !directories.contains(&directory) {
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
