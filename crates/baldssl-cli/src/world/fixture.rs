//! A world in memory, for tests: [`Fixture`]. Compiled for this crate's
//! tests and behind the `testing` feature, never into a binary.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    path::{Path, PathBuf},
};

use baldssl_core::{Error, Result};
use baldssl_crypto::randomness::SeededRandomness;

use super::{DrawRandomness, ReadInput};

/// A world in memory, for tests: the files it holds, by path, its
/// standard input, and a seeded source of randomness, so that what a
/// command draws repeats. A file it does not hold is missing.
#[derive(Debug)]
pub struct Fixture {
    /// The files, by path.
    files: BTreeMap<PathBuf, Vec<u8>>,
    /// What is left of standard input.
    stdin: Vec<u8>,
    /// The seeded source.
    randomness: SeededRandomness,
}

/// The seed of a [`Fixture`]'s randomness unless the test gives another.
const FIXTURE_SEED: [u8; 32] = [0; 32];

impl Default for Fixture {
    /// No file, an empty standard input, and randomness seeded with
    /// [`FIXTURE_SEED`].
    fn default() -> Self {
        Fixture {
            files: BTreeMap::new(),
            stdin: Vec::new(),
            randomness: seeded(&FIXTURE_SEED),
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
        self.files
            .get(path)
            .cloned()
            .ok_or_else(|| Error::NotFound {
                path: path.display().to_string(),
            })
    }
}

impl DrawRandomness for Fixture {
    type Source = SeededRandomness;

    fn randomness(&mut self) -> &mut SeededRandomness {
        &mut self.randomness
    }
}
