//! Base64 decoding as `openssl enc -d -base64` does it: a port of the
//! three layers OpenSSL stacks, which together decide what is decoded.
//!
//! 1. [`Decoder`] is `EVP_DecodeUpdate` (`crypto/evp/encode.c`): it skips
//!    whitespace, carriage returns and newlines, stops at a `-` (the start of
//!    a PEM line), decodes every complete group of four characters, and fails
//!    on any other byte, on data after padding and on more than two `=`.
//! 2. [`Base64Bio`] is `b64_read` (`crypto/evp/bio_b64.c`): it reads its
//!    input in blocks of [`BLOCK_SIZE`] bytes and, unless the input is one
//!    line (`-A`), skips the leading lines that do not decode and decodes
//!    only whole lines, so that a last line without a newline is dropped.
//! 3. [`decode`] is the loop of `apps/enc.c`, which reads the BIO
//!    [`ENC_BUFFER`] bytes at a time and stops at the first read that
//!    returns nothing, error or not.
//!
//! The result depends on where the blocks fall: an error discards what the
//! read that met it had decoded, but not what earlier reads returned. That
//! is OpenSSL's behaviour, reproduced here byte for byte. Every error exits
//! with status 0 and prints nothing, as `apps/enc.c` does, since a failing
//! read only ends its loop.
//!
//! The input is a byte slice read as `fread` reads a file
//! ([`FileSource`]), so the decoding is a pure function of the bytes: no
//! I/O happens here. OpenSSL 3.5 to 4.1 decode alike: their `b64_read` and
//! `EVP_DecodeUpdate` differ only in assertions and casts. OpenSSL 3.0 does
//! not, and a build for it decodes as the others: 3.0 decodes `-A` by whole
//! blocks (`EVP_DecodeBlock`), so that a line end or a space stops it, and
//! some malformed inputs give more or less than from 3.5.
//!
//! This is a lenient reader, not the inverse of an encoder: it accepts
//! whitespace, line breaks anywhere, non-zero pad bits (`YWJ=` is `ab`) and
//! PEM armour lines, and it truncates where OpenSSL does. The canonical
//! decoder is [`baldssl_core::base64::decode`].

// A faithful port: indices into the blocks are bounded by their lengths,
// which each step checks as OpenSSL's does.
#![allow(
    clippy::indexing_slicing,
    reason = "every index is below a length the same function checked"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "counts are bounded by the block sizes"
)]

use baldssl_core::base64::sextet_opt;

/// The size of a read from the input (`B64_BLOCK_SIZE`,
/// `crypto/evp/bio_b64.c`).
pub(crate) const BLOCK_SIZE: usize = 1024;

/// The size of a read by `apps/enc.c` from the BIO (`BSIZE`, `8 * 1024`).
pub(crate) const ENC_BUFFER: usize = 8 * 1024;

/// The characters of an encoded line (`EVP_ENCODE_B64_LENGTH`,
/// `crypto/evp/encode.c`), which `EVP_DecodeUpdate` keeps before it decodes
/// them.
pub(super) const LINE_CHARS: usize = 64;

/// The characters of a group, which decodes to three bytes.
const GROUP_CHARS: usize = 4;

/// The most padding a group has.
const MAX_PADDING: usize = 2;

/// What `data_ascii2bin` (`crypto/evp/encode.c`) makes of a byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Code {
    /// A base64 character, with its value; `=` has the value 0.
    Digit(u8),
    /// A space or a tab (`B64_WS`).
    Whitespace,
    /// A newline (`B64_EOLN`).
    Newline,
    /// A carriage return (`B64_CR`).
    CarriageReturn,
    /// A `-` (`B64_EOF`), the end of the data, as a PEM line starts.
    End,
    /// Anything else, every byte above 127 included (`B64_ERROR`).
    Invalid,
}

impl Code {
    /// The code of `byte`.
    fn of(byte: u8) -> Code {
        match byte {
            b'=' => Code::Digit(0),
            b' ' | b'\t' => Code::Whitespace,
            b'\n' => Code::Newline,
            b'\r' => Code::CarriageReturn,
            b'-' => Code::End,
            _ => sextet_opt(byte).map_or(Code::Invalid, Code::Digit),
        }
    }

    /// The value of a digit (`=` is 0); `None` for anything else.
    fn value_opt(self) -> Option<u8> {
        match self {
            Code::Digit(v) => Some(v),
            Code::Whitespace
            | Code::Newline
            | Code::CarriageReturn
            | Code::End
            | Code::Invalid => None,
        }
    }
}

/// What a call of [`Decoder::update`] reports (`EVP_DecodeUpdate`'s
/// return value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// An error: an invalid byte, data after padding, too much padding, or
    /// the end in the middle of a group (`-1`).
    Failed,
    /// The end of the data: padding or a `-` after a complete group, or an
    /// empty input (`0`).
    Ended,
    /// More data may follow (`1`).
    More,
}

/// `EVP_ENCODE_CTX` in decoding: the base64 characters of an incomplete
/// line.
#[derive(Debug, Default)]
struct Decoder {
    /// The characters kept, at most [`LINE_CHARS`].
    kept: Vec<u8>,
}

impl Decoder {
    /// Forgets the characters kept (`EVP_DecodeInit`).
    fn init(&mut self) {
        self.kept.clear();
    }

    /// Decodes `input` into `out`, which it clears first, as
    /// `EVP_DecodeUpdate(ctx, out, &outl, in, inl)` writes `outl` bytes
    /// from the start of `out`: on an error too, where `out` holds what was
    /// decoded before it.
    fn update(&mut self, input: &[u8], out: &mut Vec<u8>) -> Status {
        out.clear();
        let mut padding = self.trailing_padding();
        if input.is_empty() {
            return Status::Ended;
        }
        let mut ended = false;
        for &byte in input {
            match Code::of(byte) {
                Code::Invalid => return Status::Failed,
                Code::End => {
                    ended = true;
                    break;
                }
                Code::Whitespace | Code::Newline | Code::CarriageReturn => {}
                Code::Digit(_) => {
                    if byte == b'=' {
                        padding += 1;
                        if padding > MAX_PADDING {
                            return Status::Failed;
                        }
                    } else if padding > 0 {
                        return Status::Failed;
                    }
                    self.kept.push(byte);
                }
            }
            if self.kept.len() == LINE_CHARS && !self.flush(padding, out) {
                return Status::Failed;
            }
        }
        // As OpenSSL's: a whole number of groups is decoded at once, without
        // waiting for the end of the line.
        let kept = self.kept.len();
        if kept > 0 {
            if kept.is_multiple_of(GROUP_CHARS) {
                if !self.flush(padding, out) {
                    return Status::Failed;
                }
            } else if ended {
                return Status::Failed;
            }
        }
        if ended || (self.kept.is_empty() && padding > 0) {
            Status::Ended
        } else {
            Status::More
        }
    }

    /// The `=` at the end of the characters kept, which count as padding
    /// for the next call.
    fn trailing_padding(&self) -> usize {
        self.kept
            .iter()
            .rev()
            .take(MAX_PADDING)
            .take_while(|&&c| c == b'=')
            .count()
    }

    /// Decodes the characters kept (a whole number of groups) into `out`
    /// and forgets them; `false` when they decode to nothing although
    /// padding was seen (`evp_decodeblock_int`, then the checks of
    /// `EVP_DecodeUpdate`).
    fn flush(&mut self, padding: usize, out: &mut Vec<u8>) -> bool {
        let decoded = decode_groups(&self.kept, padding, out);
        self.kept.clear();
        decoded > 0 || padding == 0
    }

    /// Whether characters are left that do not make a whole group, which is
    /// an error at the end of the input (`EVP_DecodeFinal` returns `-1`:
    /// the characters kept are digits, so none is stripped, and their count
    /// is not a multiple of four, since a multiple is decoded at once).
    fn is_incomplete(&self) -> bool {
        !self.kept.is_empty()
    }
}

/// Appends the bytes of `groups`, base64 digits whose count is a multiple
/// of four, to `out`: three bytes a group, and `3 - padding` for the last
/// (`evp_decodeblock_int`, `crypto/evp/encode.c`). Returns how many it
/// appended.
fn decode_groups(groups: &[u8], padding: usize, out: &mut Vec<u8>) -> usize {
    let start = out.len();
    let (groups, _) = groups.as_chunks::<GROUP_CHARS>();
    let count = groups.len();
    for (index, group) in groups.iter().enumerate() {
        let word = group.iter().fold(0u32, |acc, &c| {
            // Every character kept is a digit, so the fallback is never
            // taken.
            (acc << 6) | u32::from(Code::of(c).value_opt().unwrap_or(0))
        });
        let bytes = word.to_be_bytes();
        let last = index + 1 == count;
        let keep = if last { 3 - padding } else { 3 };
        out.extend_from_slice(&bytes[1..=keep]);
    }
    out.len() - start
}

/// A byte slice read as `fread` reads a file: a read returns as many bytes
/// as asked, or fewer at the end, and a short read sets the end-of-file
/// indicator (`feof`), which [`FileSource::at_end`] reports.
#[derive(Debug)]
struct FileSource<'a> {
    /// What is left to read.
    rest: &'a [u8],
    /// Whether a read came back short.
    at_end: bool,
}

impl<'a> FileSource<'a> {
    /// The source of `bytes`.
    fn new(bytes: &'a [u8]) -> Self {
        FileSource {
            rest: bytes,
            at_end: false,
        }
    }

    /// Appends up to `wanted` bytes to `buf`; returns how many.
    fn read(&mut self, buf: &mut Vec<u8>, wanted: usize) -> usize {
        let n = wanted.min(self.rest.len());
        let (taken, rest) = self.rest.split_at(n);
        buf.extend_from_slice(taken);
        self.rest = rest;
        if n < wanted {
            self.at_end = true;
        }
        n
    }

    /// Whether a read came back short (`BIO_eof` on a file BIO).
    fn at_end(&self) -> bool {
        self.at_end
    }
}

/// How the input is laid out, as `-A` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    /// In lines (`BIO_f_base64`'s default): leading lines that do not
    /// decode are skipped, and only whole lines are decoded.
    Lines,
    /// One line (`-A`, `BIO_FLAGS_BASE64_NO_NL`): every block is decoded as
    /// it is read.
    OneLine,
}

/// Where a [`Base64Bio`] is: `b64_read`'s `cont`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// It may read more.
    Reading,
    /// The input ended, or the decoder reported its end.
    Ended,
    /// The decoder failed.
    Failed,
}

impl Progress {
    /// Whether it may read more.
    fn may_read(self) -> bool {
        match self {
            Progress::Reading => true,
            Progress::Ended | Progress::Failed => false,
        }
    }
}

/// `BIO_f_base64` reading from a file: `b64_read`
/// (`crypto/evp/bio_b64.c`).
#[derive(Debug)]
struct Base64Bio<'a> {
    /// The file it reads.
    source: FileSource<'a>,
    /// The decoder.
    decoder: Decoder,
    /// Bytes decoded and not yet returned (`buf`, from `buf_off`).
    decoded: Vec<u8>,
    /// How many of [`Base64Bio::decoded`] were returned.
    returned: usize,
    /// Base64 read and not yet decoded (`tmp`, `tmp_len` long).
    pending: Vec<u8>,
    /// Whether the rest of a line too long for a block is being skipped
    /// (`tmp_nl`).
    skipping_line: bool,
    /// Whether a line that decodes is yet to be found (`start`).
    starting: bool,
    /// Whether it may read more (`cont`).
    progress: Progress,
    /// How the input is laid out.
    layout: Layout,
}

impl<'a> Base64Bio<'a> {
    /// The BIO reading `input`.
    fn new(input: &'a [u8], layout: Layout) -> Self {
        Base64Bio {
            source: FileSource::new(input),
            decoder: Decoder::default(),
            decoded: Vec::new(),
            returned: 0,
            pending: Vec::with_capacity(BLOCK_SIZE),
            skipping_line: false,
            starting: true,
            progress: Progress::Reading,
            layout,
        }
    }

    /// Whether decoded bytes wait to be returned (`BIO_pending`; a file BIO
    /// has none of its own).
    fn has_pending(&self) -> bool {
        self.returned < self.decoded.len()
    }

    /// Whether nothing more will be read (`BIO_eof`).
    fn at_end(&self) -> bool {
        !self.progress.may_read() || self.source.at_end()
    }

    /// Appends up to `wanted` decoded bytes to `out`; returns how many, 0
    /// when it stops, at the end or at an error (`b64_read` returns 0 or
    /// -1, which `apps/enc.c` treats alike).
    fn read(&mut self, out: &mut Vec<u8>, mut wanted: usize) -> usize {
        let mut returned = self.take_decoded(out, wanted);
        wanted -= returned;
        while wanted > 0 {
            let mut more = self.progress.may_read();
            if !more {
                break;
            }
            let space = BLOCK_SIZE - self.pending.len();
            if self.source.read(&mut self.pending, space) == 0 {
                if self.pending.is_empty() {
                    self.progress = if self.decoder.is_incomplete() {
                        Progress::Failed
                    } else {
                        Progress::Ended
                    };
                    self.decoder.init();
                    break;
                }
                self.progress = Progress::Ended;
                more = false;
            }
            let mut len = self.pending.len();
            match (self.starting, self.layout) {
                (true, Layout::Lines) => match self.find_start_opt() {
                    Some(start) => {
                        self.starting = false;
                        self.pending.drain(..start);
                        len = self.pending.len();
                    }
                    None if more => continue,
                    None => break,
                },
                (false, _) if len < BLOCK_SIZE && more => continue,
                (true, Layout::OneLine) | (false, _) => {}
            }
            let status =
                self.decoder.update(&self.pending[..len], &mut self.decoded);
            self.pending.clear();
            self.returned = 0;
            self.progress = match status {
                Status::More => Progress::Reading,
                Status::Ended => Progress::Ended,
                Status::Failed => {
                    self.decoded.clear();
                    Progress::Failed
                }
            };
            match self.progress {
                Progress::Reading | Progress::Ended => {}
                Progress::Failed => break,
            }
            let taken = self.take_decoded(out, wanted);
            returned += taken;
            wanted -= taken;
        }
        returned
    }

    /// Returns up to `wanted` of the bytes waiting, appended to `out`.
    fn take_decoded(&mut self, out: &mut Vec<u8>, wanted: usize) -> usize {
        let waiting = &self.decoded[self.returned..];
        let n = waiting.len().min(wanted);
        out.extend_from_slice(&waiting[..n]);
        self.returned += n;
        if self.returned == self.decoded.len() {
            self.decoded.clear();
            self.returned = 0;
        }
        n
    }

    /// Looks for the first line of [`Base64Bio::pending`] that decodes to
    /// something: its start, if one is there. Otherwise keeps the
    /// incomplete last line for the next read, or drops a block-long line
    /// and skips to its end (`b64_read`'s scan while `start`).
    fn find_start_opt(&mut self) -> Option<usize> {
        let mut line_start = 0;
        let mut scratch = Vec::new();
        for (index, &byte) in self.pending.iter().enumerate() {
            if byte != b'\n' {
                continue;
            }
            let line_end = index + 1;
            if self.skipping_line {
                line_start = line_end;
                self.skipping_line = false;
                continue;
            }
            let status = self
                .decoder
                .update(&self.pending[line_start..line_end], &mut scratch);
            self.decoder.init();
            let decodes = match status {
                Status::More => true,
                Status::Ended | Status::Failed => false,
            };
            if !decodes && scratch.is_empty() {
                line_start = line_end;
                continue;
            }
            return Some(line_start);
        }
        if line_start == 0 {
            if self.pending.len() == BLOCK_SIZE {
                self.skipping_line = true;
                self.pending.clear();
            }
        } else {
            self.pending.drain(..line_start);
        }
        None
    }
}

/// The bytes `openssl enc -d -base64` writes for `input`, read as a file:
/// `apps/enc.c` reads the BIO [`ENC_BUFFER`] bytes at a time while it has
/// bytes waiting or has not reached its end, and stops at the first read
/// that returns nothing.
#[must_use]
pub(crate) fn decode(input: &[u8], layout: Layout) -> Vec<u8> {
    let mut bio = Base64Bio::new(input, layout);
    let mut out = Vec::new();
    while bio.has_pending() || !bio.at_end() {
        if bio.read(&mut out, ENC_BUFFER) == 0 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests;
