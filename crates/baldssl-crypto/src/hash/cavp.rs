//! The hashes against NIST's CAVP vectors: the byte-oriented response files
//! of the [Secure Hash Algorithm Validation System][shavs] (`shabytetestvectors.zip`
//! of the [CAVP SHA test vectors][cavp], `cavp/sha/` of the fixtures,
//! unchanged), for SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and
//! SHA-512/256:
//!
//! - `ShortMsg`: every message length from 0 to one block, in bytes;
//! - `LongMsg`: messages of many blocks;
//! - `Monte`: the pseudorandom test of [SHAVS][shavs] section 6.4, figure 1,
//!   100 checkpoints of 1000 chained hashes each.
//!
//! The files end their lines with CRLF and record the length in bits; a
//! message of length 0 is written `Msg = 00`.
//!
//! [shavs]: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf
//! [cavp]: https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing

use baldssl_test_utils::{fixture, hex};

use super::Algorithm;

/// Each hash NIST has vectors for (all but MD5), with the stem of its
/// files and its block length in bytes (FIPS 180-4 section 1, figure 1).
const FILES: [(&str, Algorithm, usize); 7] = [
    ("SHA1", Algorithm::Sha1, 64),
    ("SHA224", Algorithm::Sha224, 64),
    ("SHA256", Algorithm::Sha256, 64),
    ("SHA384", Algorithm::Sha384, 128),
    ("SHA512", Algorithm::Sha512, 128),
    ("SHA512_224", Algorithm::Sha512_224, 128),
    ("SHA512_256", Algorithm::Sha512_256, 128),
];

/// The `name = value` fields of a response file, in order, without its
/// comments, its `[L = n]` header and its blank lines.
fn fields(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
        .filter_map(|l| l.split_once(" = "))
        .collect()
}

/// The `[L = n]` header: the digest length in bytes.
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

/// Every message of `<stem><kind>.rsp`, against `algorithm`; the number
/// of records read.
fn check_messages(stem: &str, kind: &str, algorithm: Algorithm) -> usize {
    let text = fixture(&format!("cavp/sha/{stem}{kind}.rsp"));
    assert_eq!(digest_len(&text), algorithm.digest(b"").len(), "{stem}");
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
    for (stem, algorithm, block) in FILES {
        assert_eq!(check_messages(stem, "ShortMsg", algorithm), block + 1);
    }
}

/// The long messages, of many blocks.
#[test]
fn long_messages() {
    for (stem, algorithm, _) in FILES {
        assert!(check_messages(stem, "LongMsg", algorithm) >= 64, "{stem}");
    }
}

/// The pseudorandom test of SHAVS section 6.4, figure 1: from the seed,
/// each checkpoint hashes, 1000 times, the concatenation of the three
/// digests before, then becomes the next seed.
#[test]
fn monte_carlo() {
    for (stem, algorithm, _) in FILES {
        let text = fixture(&format!("cavp/sha/{stem}Monte.rsp"));
        let mut fields = fields(&text).into_iter();
        let Some(("Seed", seed)) = fields.next() else {
            panic!("{stem}: no seed");
        };
        let mut seed = hex(seed);
        let mut checkpoints = 0;
        while let (Some(("COUNT", count)), Some(("MD", expected))) =
            (fields.next(), fields.next())
        {
            let mut md = [seed.clone(), seed.clone(), seed];
            for _ in 3..1003 {
                let next = algorithm.digest(&md.concat());
                md = [md[1].clone(), md[2].clone(), next];
            }
            let [_, _, last] = md;
            assert_eq!(last, hex(expected), "{stem} COUNT = {count}");
            seed = last;
            checkpoints += 1;
        }
        assert_eq!(checkpoints, 100, "{stem}");
    }
}
