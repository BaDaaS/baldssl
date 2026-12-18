//! What a command produces, in the order it produces it: bytes for
//! standard output, messages for standard error, and files. A command
//! records them here and does no output itself; `main` hands them to
//! `baldssl-os`, so a command is tested by what it records.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

use crate::error::{Error, Result};
use baldssl_crypto::randomness::Randomness;
#[cfg(any(test, feature = "testing"))]
use baldssl_crypto::randomness::SeededRandomness;
use baldssl_os::{
    Access, write_chunks, write_file, write_stderr, write_stdout,
};

use crate::random::RandomOutput;

/// One thing a command writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Bytes for standard output.
    Stdout(Vec<u8>),
    /// Bytes for standard error.
    Stderr(Vec<u8>),
    /// Random bytes for the file `path` names, or for standard output
    /// without one, drawn and written a chunk at a time when the effects
    /// are carried out (`rand`).
    Random {
        /// Where, if a file.
        path: Option<PathBuf>,
        /// Who may read the file.
        access: Access,
        /// What is written.
        output: RandomOutput,
    },
    /// A file, created or truncated.
    File {
        /// Where.
        path: PathBuf,
        /// Who may read it.
        access: Access,
        /// Its contents.
        bytes: Vec<u8>,
    },
}

/// Everything a command writes, in order.
#[derive(Debug, Default)]
pub struct Outputs {
    /// The effects, in the order the command produced them.
    effects: Vec<Effect>,
}

impl Outputs {
    /// Bytes for standard output.
    pub fn stdout(&mut self, bytes: impl Into<Vec<u8>>) {
        self.effects.push(Effect::Stdout(bytes.into()));
    }

    /// Bytes for standard error.
    pub fn stderr(&mut self, bytes: impl Into<Vec<u8>>) {
        self.effects.push(Effect::Stderr(bytes.into()));
    }

    /// One line for standard error: `line` and a newline.
    pub fn diagnostic(&mut self, line: impl AsRef<[u8]>) {
        let mut bytes = line.as_ref().to_vec();
        bytes.push(b'\n');
        self.stderr(bytes);
    }

    /// A failure OpenSSL reports with `line` on standard error and exits
    /// with `code`: the line recorded, and the error that says it was.
    pub fn fail(&mut self, code: u8, line: impl AsRef<[u8]>) -> Error {
        self.diagnostic(line);
        Error::Reported {
            code,
            output: Vec::new(),
        }
    }

    /// A file written with `access`.
    pub fn file(
        &mut self,
        path: impl AsRef<Path>,
        access: Access,
        bytes: impl Into<Vec<u8>>,
    ) {
        self.effects.push(Effect::File {
            path: path.as_ref().to_path_buf(),
            access,
            bytes: bytes.into(),
        });
    }

    /// A command's main output: to the file `-out` names, created with
    /// `access`, or to standard output without one.
    pub fn output(
        &mut self,
        path: Option<&OsStr>,
        access: Access,
        bytes: impl Into<Vec<u8>>,
    ) {
        match path {
            Some(p) => self.file(p, access, bytes),
            None => self.stdout(bytes),
        }
    }

    /// Random output ([`Effect::Random`]): to the file `-out` names,
    /// created with `access`, or to standard output without one.
    pub fn generated(
        &mut self,
        path: Option<&OsStr>,
        access: Access,
        output: RandomOutput,
    ) {
        self.effects.push(Effect::Random {
            path: path.map(PathBuf::from),
            access,
            output,
        });
    }

    #[cfg(any(test, feature = "testing"))]
    /// The effects, in order.
    #[must_use]
    pub fn effects(&self) -> &[Effect] {
        &self.effects
    }

    /// Everything for standard output, concatenated. Random output for
    /// standard output is drawn here, from a source seeded with zeros, so
    /// that it repeats ([`Outputs::stdout_bytes_from`] takes another).
    ///
    /// # Panics
    ///
    /// When a draw fails, which fails the test that asked.
    #[cfg(any(test, feature = "testing"))]
    #[allow(
        clippy::unwrap_used,
        reason = "a test helper: a 32-byte seed instantiates the DRBG"
    )]
    #[must_use]
    pub fn stdout_bytes(&self) -> Vec<u8> {
        let mut randomness = SeededRandomness::new(&[0; 32]).unwrap();
        self.stdout_bytes_from(&mut randomness)
    }

    /// Everything for standard output, concatenated, random output drawn
    /// from `randomness`.
    ///
    /// # Panics
    ///
    /// When a draw fails, which fails the test that asked.
    #[cfg(any(test, feature = "testing"))]
    #[allow(
        clippy::unwrap_used,
        reason = "a test helper: a failed draw fails the test that asked"
    )]
    #[must_use]
    pub fn stdout_bytes_from<R>(&self, randomness: &mut R) -> Vec<u8>
    where
        R: Randomness,
    {
        let mut bytes = Vec::new();
        for effect in &self.effects {
            match effect {
                Effect::Stdout(b) => bytes.extend_from_slice(b),
                Effect::Random {
                    path: None, output, ..
                } => {
                    for chunk in output.chunks(randomness) {
                        bytes.extend(chunk.unwrap());
                    }
                }
                Effect::Stderr(_)
                | Effect::Random { path: Some(_), .. }
                | Effect::File { .. } => {}
            }
        }
        bytes
    }

    #[cfg(any(test, feature = "testing"))]
    /// Everything for standard error, concatenated.
    #[must_use]
    pub fn stderr_bytes(&self) -> Vec<u8> {
        self.effects
            .iter()
            .filter_map(|e| match e {
                Effect::Stderr(b) => Some(b.as_slice()),
                Effect::Stdout(_)
                | Effect::Random { .. }
                | Effect::File { .. } => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    /// Carries the effects out: standard error and the files in order, as
    /// they come, and standard output, which OpenSSL buffers when it is
    /// not a terminal, at the end. `extra` is what goes to standard output
    /// after the rest (the output of [`Error::Reported`]).
    ///
    /// Random output is drawn from `randomness`.
    ///
    /// # Errors
    ///
    /// The first effect that fails; the ones before it are done.
    #[allow(
        clippy::disallowed_methods,
        reason = "apply is the writer of the outputs: it performs what \
                  commands record"
    )]
    pub fn apply<R>(self, extra: &[u8], randomness: &mut R) -> Result<()>
    where
        R: Randomness,
    {
        let mut stdout = Vec::new();
        for effect in self.effects {
            match effect {
                Effect::Stdout(bytes) => stdout.extend(bytes),
                Effect::Stderr(bytes) => write_stderr(&bytes)?,
                Effect::File {
                    path,
                    access,
                    bytes,
                } => write_file(&path, access, &bytes)?,
                Effect::Random {
                    path: Some(path),
                    access,
                    output,
                } => write_chunks(
                    Some(&path),
                    access,
                    output.chunks(randomness),
                )?,
                // Too large to buffer: what standard output holds goes
                // first, then the chunks as they are drawn.
                Effect::Random {
                    path: None,
                    access,
                    output,
                } => {
                    if !stdout.is_empty() {
                        write_stdout(&stdout)?;
                        stdout.clear();
                    }
                    write_chunks(None, access, output.chunks(randomness))?;
                }
            }
        }
        stdout.extend_from_slice(extra);
        if stdout.is_empty() {
            return Ok(());
        }
        Ok(write_stdout(&stdout)?)
    }
}
