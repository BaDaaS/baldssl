//! A world in memory, for tests: [`Fixture`]. Compiled for this crate's
//! tests and behind the `testing` feature, never into a binary.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    path::{Path, PathBuf},
};

use baldssl_core::{Error, Result};

use super::ReadInput;

/// A world in memory, for tests: the files it holds, by path, and its
/// standard input. A file it does not hold is missing.
#[derive(Debug, Default)]
pub struct Fixture {
    /// The files, by path.
    files: BTreeMap<PathBuf, Vec<u8>>,
    /// What is left of standard input.
    stdin: Vec<u8>,
}

impl Fixture {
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
