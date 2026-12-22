//! Random output described rather than drawn: what `openssl rand` writes
//! (`apps/rand.c`), drawn from the world's source of randomness a chunk at a
//! time when the output is written, so that memory does not grow with the count.

use baldssl_core::{Result, hex};
use baldssl_crypto::randomness::Randomness;

use crate::wrapped_base64;

/// The bytes drawn and written at a time: 1024 lines of base64 (48 bytes
/// each), so that chunks encode on whole lines, and below OpenSSL's draws
/// of `2^16` bytes (`buflen` in `apps/rand.c`). The size of a draw does
/// not show in random output.
pub const CHUNK: usize = 48 * 1024;

/// How the bytes are written; the last of `-hex` and `-base64` wins, as
/// both set `format` in `apps/rand.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The bytes themselves.
    Raw,
    /// Lower-case hexadecimal, two digits a byte (`-hex`).
    Hex,
    /// Base64 in lines of 64 characters (`-base64`).
    Base64,
}

/// Whether `-hex` ends with a newline. `-n` only moves it down: no option
/// brings it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Newline {
    /// Dropped (`-n`).
    Dropped,
    /// Written, the default.
    Written,
}

/// What `rand` writes, described rather than drawn: `count` random bytes
/// in `form`, drawn [`CHUNK`] bytes at a time when the output is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomOutput {
    /// How many bytes.
    pub count: u64,
    /// How they are written.
    pub form: Form,
    /// Whether `-hex` ends with a newline.
    pub newline: Newline,
}

impl RandomOutput {
    /// The chunks of the output, each drawn from `randomness` when it is
    /// asked for.
    #[must_use]
    pub fn chunks<R>(self, randomness: &mut R) -> RandomChunks<'_, R>
    where
        R: Randomness,
    {
        RandomChunks {
            output: self,
            randomness,
            left: self.count,
            phase: Phase::Drawing,
        }
    }
}

/// Where [`RandomChunks`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Bytes are left to draw.
    Drawing,
    /// The newline after `-hex` is left.
    Ending,
    /// Everything was given.
    Done,
}

/// The chunks of a [`RandomOutput`]: at most [`CHUNK`] bytes drawn each,
/// then the newline of `-hex`.
#[derive(Debug)]
pub struct RandomChunks<'r, R> {
    /// What is written.
    output: RandomOutput,
    /// Where the bytes are drawn from.
    randomness: &'r mut R,
    /// The bytes left to draw.
    left: u64,
    /// Where it is.
    phase: Phase,
}

impl<R> Iterator for RandomChunks<'_, R>
where
    R: Randomness,
{
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Result<Vec<u8>>> {
        match self.phase {
            Phase::Drawing if self.left > 0 => Some(self.draw()),
            Phase::Drawing => {
                self.phase = Phase::Ending;
                self.next()
            }
            Phase::Ending => {
                self.phase = Phase::Done;
                match (self.output.form, self.output.newline) {
                    (Form::Hex, Newline::Written) => Some(Ok(b"\n".to_vec())),
                    (Form::Hex, Newline::Dropped)
                    | (Form::Raw | Form::Base64, _) => None,
                }
            }
            Phase::Done => None,
        }
    }
}

impl<R> RandomChunks<'_, R>
where
    R: Randomness,
{
    /// The next chunk: up to [`CHUNK`] bytes drawn, then written in the
    /// output's form.
    fn draw(&mut self) -> Result<Vec<u8>> {
        // At most CHUNK, which a usize holds: the fallback is never taken.
        let len = usize::try_from(self.left).map_or(CHUNK, |l| l.min(CHUNK));
        let mut bytes = vec![0u8; len];
        if let Err(e) = self.randomness.fill(&mut bytes) {
            self.phase = Phase::Done;
            return Err(e.into());
        }
        self.left -= baldssl_core::num::usize_to_u64(len);
        Ok(match self.output.form {
            Form::Raw => bytes,
            Form::Hex => hex::plain(&bytes, hex::Case::Lower).into_bytes(),
            Form::Base64 => wrapped_base64::encode(&bytes),
        })
    }
}
