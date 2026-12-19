//! The decoder against OpenSSL's answers. Every expected value was printed
//! by `openssl base64 -d` (with and without `-A`) in OpenSSL 4.1.1 and
//! 3.5.10, which agree on all of them.

use proptest::prelude::*;

use super::{BLOCK_SIZE, Code, Decoder, Layout, Status, decode};

/// Inputs, then what OpenSSL decodes in lines and with `-A`.
const CASES: [(&[u8], &[u8], &[u8]); 32] = [
    (b"YWJj\n", b"abc", b"abc"),
    (b"YWJj", b"", b"abc"),
    (b"YWJj\r\n", b"abc", b"abc"),
    (b"YW Jj\n", b"abc", b"abc"),
    (b"YW\tJj\n", b"abc", b"abc"),
    (b"\n\nYWJj\n\n", b"abc", b"abc"),
    (b"   YWJj\n", b"abc", b"abc"),
    (b"YWI\n", b"", b""),
    (b"YWI=\n", b"ab", b"ab"),
    (b"YW=I\n", b"", b""),
    (b"YWI==\n", b"", b""),
    (b"YWI=YWJj\n", b"", b""),
    (b"YW*j\n", b"", b""),
    (b"YWJj*\n", b"", b""),
    (b"Y\n", b"", b""),
    (b"YWJ\n", b"", b""),
    (b"YWJ=\n", b"ab", b"ab"),
    (b"-----BEGIN X-----\nYWJj\n", b"abc", b""),
    (b"", b"", b""),
    (b"\n", b"", b""),
    (b"YW\x00Jj\n", b"", b""),
    (b"YW\xffJj\n", b"", b""),
    (b"=\n", b"", b""),
    (b"==\n", b"", b""),
    (b"YWI=\nYWJj\n", b"", b""),
    (b"YWJj\r", b"", b"abc"),
    (b"YWJj \n", b"abc", b"abc"),
    (b"YWJj\n-----END X-----\nYWJj\n", b"abc", b"abc"),
    (b"YWJj\nYW*j\n", b"", b""),
    (b"*\nYWJj\n", b"abc", b""),
    (b"QUJD\nREVG\n", b"ABCDEF", b"ABCDEF"),
    (b"QUJDREVG", b"", b"ABCDEF"),
];

/// Every small case, in both layouts: empty input, lengths 0 to 2 modulo 3,
/// CRLF, trailing whitespace and blank lines, padding, invalid bytes, and
/// PEM armour.
#[test]
fn known_answers() {
    for (input, lines, one_line) in CASES {
        assert_eq!(decode(input, Layout::Lines), lines, "{input:?}");
        assert_eq!(decode(input, Layout::OneLine), one_line, "-A {input:?}");
    }
}

/// `n` bytes `7 i mod 256`, base64-encoded in lines of 76 characters with a
/// newline after each (Python's `base64.encodebytes`, which the answers
/// were computed on).
fn lines_of_76(n: usize) -> Vec<u8> {
    let raw: Vec<u8> =
        (0..n).map(|i| u8::try_from(i * 7 % 256).unwrap()).collect();
    let encoded = baldssl_core::base64::encode(&raw).into_bytes();
    encoded
        .chunks(76)
        .flat_map(|l| l.iter().chain(b"\n").copied())
        .collect()
}

/// Sizes, a tail after them, and how many bytes OpenSSL then writes in
/// lines and with `-A`: an error discards what the read that met it had
/// decoded, so the count depends on where the blocks fall.
const TRUNCATIONS: [(usize, &[u8], usize, usize); 18] = [
    (600, b"*\n", 0, 0),
    (600, b"YW\n", 576, 576),
    (600, b"YWJj", 603, 603),
    (700, b"*\n", 0, 0),
    (700, b"YW\n", 0, 0),
    (700, b"YWJj", 0, 0),
    (760, b"*\n", 720, 720),
    (760, b"YW\n", 720, 720),
    (760, b"YWJj", 720, 720),
    (3000, b"*\n", 2256, 2256),
    (3000, b"YW\n", 2976, 2976),
    (3000, b"YWJj", 3003, 3003),
    (8000, b"*\n", 7581, 7581),
    (8000, b"YW\n", 7581, 7581),
    (8000, b"YWJj", 7581, 7581),
    (50000, b"*\n", 49272, 49272),
    (50000, b"YW\n", 49272, 49272),
    (50000, b"YWJj", 49272, 49272),
];

#[test]
fn truncations() {
    for (n, tail, lines, one_line) in TRUNCATIONS {
        let input = [lines_of_76(n), tail.to_vec()].concat();
        assert_eq!(decode(&input, Layout::Lines).len(), lines, "{n} {tail:?}");
        assert_eq!(
            decode(&input, Layout::OneLine).len(),
            one_line,
            "-A {n} {tail:?}"
        );
    }
}

/// A line longer than a block, before any line that decodes, is skipped to
/// its end, and decoding starts at the next line.
#[test]
fn long_leading_line() {
    let junk = vec![b'*'; BLOCK_SIZE + 10];
    let input = [junk, b"\nYWJj\n".to_vec()].concat();
    assert_eq!(decode(&input, Layout::Lines), b"abc");
}

/// The decoder's statuses: more to come, the end at padding or a `-`, and
/// the failures.
#[test]
fn statuses() {
    let mut out = Vec::new();
    for (input, status, decoded) in [
        (&b"YWJj"[..], Status::More, &b"abc"[..]),
        (b"YWI=", Status::Ended, b"ab"),
        (b"YWJj-", Status::Ended, b"abc"),
        (b"YW-", Status::Failed, b""),
        // Groups are decoded at 64 characters or at the end of the call, so
        // an error before either has decoded nothing.
        (b"YWJj*", Status::Failed, b""),
        (b"", Status::Ended, b""),
        (b"\r\n \t", Status::More, b""),
    ] {
        let mut decoder = Decoder::default();
        assert_eq!(decoder.update(input, &mut out), status, "{input:?}");
        assert_eq!(out, decoded, "{input:?}");
    }
    // A full line of 64 characters is decoded as it completes: an error
    // after it leaves its 48 bytes in the output, which `EVP_DecodeUpdate`
    // reports with its failure.
    let line = [vec![b'A'; 64], b"*".to_vec()].concat();
    let mut decoder = Decoder::default();
    assert_eq!(decoder.update(&line, &mut out), Status::Failed);
    assert_eq!(out, [0u8; 48]);
}

/// Every byte has the code `data_ascii2bin` gives it.
#[test]
fn codes() {
    let alphabet =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (value, &c) in alphabet.iter().enumerate() {
        assert_eq!(Code::of(c), Code::Digit(u8::try_from(value).unwrap()));
    }
    assert_eq!(Code::of(b'='), Code::Digit(0));
    assert_eq!(Code::of(b'-'), Code::End);
    for byte in 0..=u8::MAX {
        if !alphabet.contains(&byte) && !b"= \t\r\n-".contains(&byte) {
            assert_eq!(Code::of(byte), Code::Invalid, "{byte}");
        }
    }
}

proptest! {
    /// Decoding inverts the encoding of `enc`, in both layouts, at every
    /// length across the block and buffer sizes.
    #[test]
    fn round_trip(data in prop::collection::vec(any::<u8>(), 0..20_000)) {
        for layout in [Layout::Lines, Layout::OneLine] {
            let encoded = crate::enc::encode(&data, layout);
            prop_assert_eq!(decode(&encoded, layout), data.clone());
        }
    }

    /// Whitespace and CRLF line endings change nothing in lines.
    #[test]
    fn whitespace(data in prop::collection::vec(any::<u8>(), 1..2000)) {
        let encoded = crate::enc::encode(&data, Layout::Lines);
        let crlf: Vec<u8> = encoded
            .iter()
            .flat_map(|&b| if b == b'\n' { vec![b'\r', b'\n'] } else { vec![b] })
            .collect();
        prop_assert_eq!(decode(&crlf, Layout::Lines), data.clone());
        let blank = [b"\n \n".to_vec(), encoded, b"\n\n".to_vec()].concat();
        prop_assert_eq!(decode(&blank, Layout::Lines), data);
    }
}
