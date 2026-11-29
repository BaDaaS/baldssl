//! The hashes against NIST's CAVP vectors: the byte-oriented response files
//! of the [Secure Hash Algorithm Validation System][shavs]
//! (`shabytetestvectors.zip` of the [CAVP SHA test vectors][cavp],
//! `cavp/sha/` of the fixtures) for SHA-1, SHA-224, SHA-256, SHA-384,
//! SHA-512, SHA-512/224 and SHA-512/256, and of the [SHA-3 Validation
//! System][sha3vs] (`sha-3bytetestvectors.zip`, `cavp/sha3/`) for SHA3-224
//! to SHA3-512, all unchanged:
//!
//! - `ShortMsg`: every message length from 0 to one block, in bytes;
//! - `LongMsg`: messages of many blocks;
//! - `Monte`: the pseudorandom test, 100 checkpoints of 1000 chained hashes
//!   each ([`Family`]).
//!
//! The files end their lines with CRLF and record the length in bits; a
//! message of length 0 is written `Msg = 00`.
//!
//! [shavs]: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf
//! [cavp]: https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing
//! [sha3vs]: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha3vs.pdf

use baldssl_test_utils::{fixture, hex};

use super::{Algorithm, XofAlgorithm};

/// The validation system a hash's files come from, which sets two things:
/// the unit of the `[L = n]` header, and the Monte Carlo test.
#[derive(Clone, Copy)]
enum Family {
    /// SHAVS: `L` in bytes; each Monte Carlo step hashes the concatenation
    /// of the three digests before it (section 6.4, figure 1).
    Sha2,
    /// SHA3VS: `L` in bits; each Monte Carlo step hashes the digest before
    /// it (section 6.2.3).
    Sha3,
}

/// Bits per byte, for the SHA3VS headers.
const BITS_PER_BYTE: usize = 8;

impl Family {
    /// The digest length in bytes a header's `L` gives.
    fn digest_len(self, l: usize) -> usize {
        match self {
            Family::Sha2 => l,
            Family::Sha3 => l / BITS_PER_BYTE,
        }
    }
}

/// A hash NIST has vectors for.
struct Files {
    /// The directory of the fixtures that holds them.
    dir: &'static str,
    /// The stem of their names.
    stem: &'static str,
    algorithm: Algorithm,
    /// Its block length in bytes: FIPS 180-4 section 1, figure 1, and
    /// FIPS 202 section 6.1, the rate.
    block: usize,
    family: Family,
}

const fn files(
    dir: &'static str,
    stem: &'static str,
    algorithm: Algorithm,
    block: usize,
    family: Family,
) -> Files {
    Files {
        dir,
        stem,
        algorithm,
        block,
        family,
    }
}

/// Every hash NIST has vectors for: all but MD5.
const FILES: [Files; 11] = [
    files("sha", "SHA1", Algorithm::Sha1, 64, Family::Sha2),
    files("sha", "SHA224", Algorithm::Sha224, 64, Family::Sha2),
    files("sha", "SHA256", Algorithm::Sha256, 64, Family::Sha2),
    files("sha", "SHA384", Algorithm::Sha384, 128, Family::Sha2),
    files("sha", "SHA512", Algorithm::Sha512, 128, Family::Sha2),
    files(
        "sha",
        "SHA512_224",
        Algorithm::Sha512_224,
        128,
        Family::Sha2,
    ),
    files(
        "sha",
        "SHA512_256",
        Algorithm::Sha512_256,
        128,
        Family::Sha2,
    ),
    files("sha3", "SHA3_224", Algorithm::Sha3_224, 144, Family::Sha3),
    files("sha3", "SHA3_256", Algorithm::Sha3_256, 136, Family::Sha3),
    files("sha3", "SHA3_384", Algorithm::Sha3_384, 104, Family::Sha3),
    files("sha3", "SHA3_512", Algorithm::Sha3_512, 72, Family::Sha3),
];

/// Checkpoints of a Monte Carlo test, and hashes between two.
const CHECKPOINTS: usize = 100;
const STEPS: usize = 1000;
/// The fewest long messages a file has.
const LONG_MESSAGES: usize = 64;

/// The `name = value` fields of a response file, in order, without its
/// comments, its `[L = n]` header and its blank lines.
fn fields(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
        .filter_map(|l| l.split_once(" = "))
        .collect()
}

/// The `[L = n]` header, in its family's unit.
fn digest_len(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("[L = ")?.strip_suffix(']'))
        .and_then(|n| n.parse().ok())
        .unwrap()
}

/// Every `Len`, `Msg`, `MD` record of a message file: the message, its
/// length checked against `Len`, and the digest.
fn messages(text: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut fields = fields(text).into_iter();
    while let Some(("Len", bits)) = fields.next() {
        let (Some(("Msg", msg)), Some(("MD", md))) =
            (fields.next(), fields.next())
        else {
            panic!("a Len without its Msg and MD");
        };
        let bits: usize = bits.parse().unwrap();
        let msg = if bits == 0 { Vec::new() } else { hex(msg) };
        assert_eq!(msg.len() * 8, bits, "Len = {bits}");
        out.push((msg, hex(md)));
    }
    out
}

/// Every message of `<dir>/<stem><kind>.rsp`, against its algorithm; the
/// number of records read.
fn check_messages(f: &Files, kind: &str) -> usize {
    let (stem, algorithm) = (f.stem, f.algorithm);
    let text = fixture(&format!("cavp/{}/{stem}{kind}.rsp", f.dir));
    assert_eq!(
        f.family.digest_len(digest_len(&text)),
        algorithm.digest(b"").len(),
        "{stem}"
    );
    let records = messages(&text);
    for (i, (msg, md)) in records.iter().enumerate() {
        assert_eq!(&algorithm.digest(msg), md, "{stem}{kind} record {i}");
    }
    records.len()
}

/// The short messages: one per length from 0 to the block, in bytes, so
/// every padding case of the first block.
#[test]
fn short_messages() {
    for f in &FILES {
        assert_eq!(check_messages(f, "ShortMsg"), f.block + 1, "{}", f.stem);
    }
}

/// The long messages, of many blocks.
#[test]
fn long_messages() {
    for f in &FILES {
        assert!(check_messages(f, "LongMsg") >= LONG_MESSAGES, "{}", f.stem);
    }
}

/// The pseudorandom tests: from the seed, each checkpoint hashes 1000
/// times, as its [`Family`] says, then becomes the next seed.
#[test]
fn monte_carlo() {
    for f in &FILES {
        let (stem, algorithm) = (f.stem, f.algorithm);
        let text = fixture(&format!("cavp/{}/{stem}Monte.rsp", f.dir));
        let mut fields = fields(&text).into_iter();
        let Some(("Seed", seed)) = fields.next() else {
            panic!("{stem}: no seed");
        };
        let mut seed = hex(seed);
        let mut checkpoints = 0;
        while let (Some(("COUNT", count)), Some(("MD", expected))) =
            (fields.next(), fields.next())
        {
            let last = match f.family {
                Family::Sha2 => {
                    let mut md = [seed.clone(), seed.clone(), seed];
                    for _ in 0..STEPS {
                        let next = algorithm.digest(&md.concat());
                        md = [md[1].clone(), md[2].clone(), next];
                    }
                    let [_, _, last] = md;
                    last
                }
                Family::Sha3 => {
                    (0..STEPS).fold(seed, |md, _| algorithm.digest(&md))
                }
            };
            assert_eq!(last, hex(expected), "{stem} COUNT = {count}");
            seed = last;
            checkpoints += 1;
        }
        assert_eq!(checkpoints, CHECKPOINTS, "{stem}");
    }
}

// SHAKE128 and SHAKE256, from `shakebytetestvectors.zip` (`cavp/shake/`):
// the output length in the files is in bits, and every one is a whole
// number of bytes in these byte-oriented files.

/// The XOFs NIST has vectors for, with the stem of their files and their
/// rate in bytes (FIPS 202 section 6.2).
const SHAKE_FILES: [(&str, XofAlgorithm, usize); 2] = [
    ("SHAKE128", XofAlgorithm::Shake128, 168),
    ("SHAKE256", XofAlgorithm::Shake256, 136),
];

/// A header `[name = n]`, as a number.
fn header(text: &str, name: &str) -> usize {
    let prefix = format!("[{name} = ");
    text.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix(prefix.as_str())?.strip_suffix(']'))
        .and_then(|n| n.parse().ok())
        .unwrap()
}

/// Bits to bytes, for a length that must be whole bytes.
fn whole_bytes(bits: usize) -> usize {
    assert_eq!(bits % BITS_PER_BYTE, 0, "{bits} bits");
    bits / BITS_PER_BYTE
}

/// `Len`, `Msg`, `Output` records at the file's `[Outputlen]`: the
/// message of every length from 0 to two blocks, then the long ones.
#[test]
fn shake_messages() {
    for (stem, xof, rate) in SHAKE_FILES {
        for (kind, at_least) in [("ShortMsg", 2 * rate + 1), ("LongMsg", 100)] {
            let text = fixture(&format!("cavp/shake/{stem}{kind}.rsp"));
            let len = whole_bytes(header(&text, "Outputlen"));
            let mut fields = fields(&text).into_iter();
            let mut count = 0;
            while let Some(("Len", bits)) = fields.next() {
                let (Some(("Msg", msg)), Some(("Output", output))) =
                    (fields.next(), fields.next())
                else {
                    panic!("{stem}{kind}: a Len without its Msg and Output");
                };
                let msg = if bits == "0" { Vec::new() } else { hex(msg) };
                assert_eq!(msg.len() * BITS_PER_BYTE, bits.parse().unwrap());
                assert_eq!(
                    xof.digest(&msg, len),
                    hex(output),
                    "{stem}{kind} {count}"
                );
                count += 1;
            }
            assert_eq!(count, at_least, "{stem}{kind}");
        }
    }
}

/// `COUNT`, `Outputlen`, `Msg`, `Output` records: one message, the output
/// at a length of its own.
#[test]
fn shake_variable_output() {
    for (stem, xof, _) in SHAKE_FILES {
        let text = fixture(&format!("cavp/shake/{stem}VariableOut.rsp"));
        let mut fields = fields(&text).into_iter();
        let mut count = 0;
        while let Some(("COUNT", _)) = fields.next() {
            let (
                Some(("Outputlen", bits)),
                Some(("Msg", msg)),
                Some(("Output", output)),
            ) = (fields.next(), fields.next(), fields.next())
            else {
                panic!("{stem}: a COUNT without its fields");
            };
            let len = whole_bytes(bits.parse().unwrap());
            assert_eq!(
                xof.digest(&hex(msg), len),
                hex(output),
                "{stem} {count}"
            );
            count += 1;
        }
        assert!(count > 1000, "{stem}: {count}");
    }
}

/// The bytes of each step's message in the SHAKE Monte Carlo test: 128
/// bits, the leftmost of the output before (SHA3VS section 6.3.3).
const MONTE_MSG_BYTES: usize = 16;
/// The bytes of an output that choose the next length: its rightmost 16
/// bits, big-endian.
const MONTE_LEN_BYTES: usize = 2;

/// The Monte Carlo test of SHA3VS section 6.3.3: each step hashes the
/// leftmost 128 bits of the output before (zero-padded), at a length the
/// rightmost 16 bits of that output chose, within the file's range; from
/// the maximum length, 1000 steps a checkpoint.
#[test]
fn shake_monte_carlo() {
    for (stem, xof, _) in SHAKE_FILES {
        let text = fixture(&format!("cavp/shake/{stem}Monte.rsp"));
        let min = whole_bytes(header(&text, "Minimum Output Length (bits)"));
        let max = whole_bytes(header(&text, "Maximum Output Length (bits)"));
        let range = max - min + 1;
        let mut fields = fields(&text).into_iter();
        let Some(("Msg", seed)) = fields.next() else {
            panic!("{stem}: no seed");
        };
        let mut output = hex(seed);
        let mut len = max;
        let mut checkpoints = 0;
        while let (
            Some(("COUNT", count)),
            Some(("Outputlen", bits)),
            Some(("Output", expected)),
        ) = (fields.next(), fields.next(), fields.next())
        {
            for _ in 0..STEPS {
                let mut msg = [0u8; MONTE_MSG_BYTES];
                let take = output.len().min(MONTE_MSG_BYTES);
                msg[..take].copy_from_slice(&output[..take]);
                output = xof.digest(&msg, len);
                let tail = &output[output.len() - MONTE_LEN_BYTES..];
                let rightmost =
                    usize::from(u16::from_be_bytes([tail[0], tail[1]]));
                len = min + rightmost % range;
            }
            assert_eq!(
                output.len(),
                whole_bytes(bits.parse().unwrap()),
                "{stem} {count}"
            );
            assert_eq!(output, hex(expected), "{stem} COUNT = {count}");
            checkpoints += 1;
        }
        assert_eq!(checkpoints, CHECKPOINTS, "{stem}");
    }
}
