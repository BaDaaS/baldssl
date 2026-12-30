//! A world in memory, for tests: [`Fixture`]. Compiled for this crate's
//! tests and behind the `testing` feature, never into a binary.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    path::{Path, PathBuf},
};

use crate::error::{Error, Result};
use baldssl_crypto::randomness::SeededRandomness;
use baldssl_os::{DirectoryEntry, FileKind};

use super::{Clock, DrawRandomness, ReadInput};

/// A world in memory, for tests: the files it holds, by path, its
/// standard input, a seeded source of randomness, and a stopped clock, so
/// that what a command draws or dates repeats. A file it does not hold is
/// missing.
#[derive(Debug)]
pub struct Fixture {
    /// The files, by path.
    files: BTreeMap<PathBuf, Vec<u8>>,
    /// The paths that are devices such as `/dev/null`: they open and read
    /// empty, but are not regular files.
    others: BTreeSet<PathBuf>,
    /// The paths where something is that does not read, such as a broken
    /// symbolic link.
    unreadable: BTreeSet<PathBuf>,
    /// The directories.
    directories: BTreeSet<PathBuf>,
    /// What is left of standard input.
    stdin: Vec<u8>,
    /// The seeded source.
    randomness: SeededRandomness,
    /// The time the clock shows, in seconds since the Unix epoch.
    now: u64,
}

/// The time a [`Fixture`]'s clock shows unless the test gives another:
/// 2026-01-01T00:00:00Z.
const FIXTURE_TIME: u64 = 1_767_225_600;

/// The seed of a [`Fixture`]'s randomness unless the test gives another.
const FIXTURE_SEED: [u8; 32] = [0; 32];

impl Default for Fixture {
    /// No file, an empty standard input, randomness seeded with
    /// [`FIXTURE_SEED`], and the clock at [`FIXTURE_TIME`].
    fn default() -> Self {
        Fixture {
            files: BTreeMap::new(),
            others: BTreeSet::new(),
            unreadable: BTreeSet::new(),
            directories: BTreeSet::new(),
            stdin: Vec::new(),
            randomness: seeded(&FIXTURE_SEED),
            now: FIXTURE_TIME,
        }
    }
}

/// The source seeded with `seed`.
#[allow(
    clippy::expect_used,
    reason = "test support: a 32-byte seed is what HmacDrbg<Sha256> asks \
              for, so instantiation cannot fail, and if it did the test \
              would"
)]
fn seeded(seed: &[u8; 32]) -> SeededRandomness {
    SeededRandomness::new(seed).expect("a 32-byte seed instantiates")
}

impl Fixture {
    /// The world whose clock shows `now`, in seconds since the Unix epoch.
    #[must_use]
    pub fn with_time(mut self, now: u64) -> Self {
        self.now = now;
        self
    }

    /// The world whose randomness is seeded with `seed`.
    #[must_use]
    pub fn with_seed(mut self, seed: &[u8; 32]) -> Self {
        self.randomness = seeded(seed);
        self
    }

    /// The world with the file `path` holding `bytes` too.
    #[must_use]
    pub fn with_file(
        mut self,
        path: impl Into<PathBuf>,
        bytes: impl Into<Vec<u8>>,
    ) -> Self {
        self.files.insert(path.into(), bytes.into());
        self
    }

    /// The world in which `path` is a device such as `/dev/null`: it opens
    /// and reads empty, but is not a regular file.
    #[must_use]
    pub fn with_other(mut self, path: impl Into<PathBuf>) -> Self {
        self.others.insert(path.into());
        self
    }

    /// The world in which something is at `path` that does not read, such
    /// as a broken symbolic link.
    #[must_use]
    pub fn with_unreadable(mut self, path: impl Into<PathBuf>) -> Self {
        self.unreadable.insert(path.into());
        self
    }

    /// The world in which `path` is a directory.
    #[must_use]
    pub fn with_directory(mut self, path: impl Into<PathBuf>) -> Self {
        self.directories.insert(path.into());
        self
    }

    /// The world whose standard input is `bytes`.
    #[must_use]
    pub fn with_stdin(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.stdin = bytes.into();
        self
    }
}

impl ReadInput for Fixture {
    fn read_input(&mut self, path: Option<&OsStr>) -> Result<Vec<u8>> {
        let Some(path) = path.map(Path::new) else {
            return Ok(std::mem::take(&mut self.stdin));
        };
        match (self.files.get(path), self.others.contains(path)) {
            (Some(bytes), _) => Ok(bytes.clone()),
            (None, true) => Ok(Vec::new()),
            (None, false) => Err(missing(path)),
        }
    }

    fn opened_kind(&mut self, path: &OsStr) -> Result<FileKind> {
        let path = Path::new(path);
        match (self.files.contains_key(path), self.others.contains(path)) {
            (true, _) => Ok(FileKind::Regular),
            (false, true) => Ok(FileKind::Other),
            (false, false) => Err(missing(path)),
        }
    }

    fn read_entry(&self, path: &OsStr) -> DirectoryEntry {
        let path = Path::new(path);
        if let Some(bytes) = self.files.get(path) {
            DirectoryEntry::Bytes(bytes.clone())
        } else if self.others.contains(path) {
            DirectoryEntry::Bytes(Vec::new())
        } else if self.unreadable.contains(path) {
            DirectoryEntry::Unreadable
        } else {
            DirectoryEntry::Absent
        }
    }

    fn is_directory(&self, path: &OsStr) -> bool {
        self.directories.contains(Path::new(path))
    }
}

impl Clock for Fixture {
    fn unix_now(&self) -> Result<u64> {
        Ok(self.now)
    }
}

impl DrawRandomness for Fixture {
    type Source = SeededRandomness;

    fn randomness(&mut self) -> &mut SeededRandomness {
        &mut self.randomness
    }
}

/// The error of a path the world does not hold, as the operating system
/// reports a missing file.
fn missing(path: &Path) -> Error {
    Error::NotFound {
        path: path.display().to_string(),
    }
}
