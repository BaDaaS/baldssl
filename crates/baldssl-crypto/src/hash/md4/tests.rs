//! MD4 against RFC 1320: its test suite, its constants, and the laws of a
//! Merkle-Damgard hash.

use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{Md4, ROUND_2, ROUND_3};
use crate::Digest;

/// The test suite of [RFC 1320 appendix A.5], each message and its digest.
///
/// [RFC 1320 appendix A.5]: https://www.rfc-editor.org/rfc/rfc1320#appendix-A.5
const SUITE: [(&str, &str); 7] = [
    ("", "31d6cfe0d16ae931b73c59d7e0c089c0"),
    ("a", "bde52cb31de33e46245e05fbdbd6fb24"),
    ("abc", "a448017aaf21d8525fc10ae87aa6729d"),
    ("message digest", "d9130a8164549fe818874806e1c7014b"),
    (
        "abcdefghijklmnopqrstuvwxyz",
        "d79e1c308aa5bbcdeea8ed63df412da9",
    ),
    (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "043f8582f241db351ce627e153e7f0e4",
    ),
    (
        "1234567890123456789012345678901234567890\
         1234567890123456789012345678901234567890",
        "e33b4ddc9c38f2199c3e7b164fcc0536",
    ),
];

#[test]
fn rfc_1320_test_suite() {
    for (message, digest) in SUITE {
        assert_eq!(Md4::digest(message.as_bytes()), hex(digest), "{message:?}");
    }
}

/// The round constants are their definitions: the square roots of 2 and
/// 3, as 2^30 times them truncated (RFC 1320 section 3.4, after Knuth's
/// table). An `f64` holds each product to about 2^-22, far below one unit,
/// and neither falls that close to an integer.
#[test]
fn constants_are_their_definitions() {
    for (constant, root) in [(ROUND_2, 2.0_f64), (ROUND_3, 3.0)] {
        let x = root.sqrt() * 1_073_741_824.0;
        assert!((x.fract() - 0.5).abs() < 0.499, "{root} is near an integer");
        assert_eq!(f64::from(constant), x.floor(), "sqrt({root})");
    }
}

/// The padding the standard appends to a message of `len` bytes: the byte
/// `0x80`, the fewest zero bytes that bring the length to 56 modulo 64,
/// then the length in bits as 64 bits, little-endian (RFC 1320 sections
/// 3.1 and 3.2). Written from the standard's words, not from the code's
/// formula.
fn padding(len: usize) -> Vec<u8> {
    let mut pad = vec![0x80];
    while (len + pad.len()) % 64 != 56 {
        pad.push(0);
    }
    let bits = u128::try_from(len).unwrap() * 8;
    pad.extend_from_slice(&bits.to_le_bytes()[..8]);
    pad
}

proptest! {
    /// Updating is a right action of the free monoid of byte strings: the
    /// digest does not depend on how the message is cut.
    #[test]
    fn streaming_is_one_shot(
        message in prop::collection::vec(any::<u8>(), 0..300),
        cuts in prop::collection::vec(0usize..300, 0..6),
    ) {
        let mut cuts: Vec<usize> =
            cuts.into_iter().map(|c| c.min(message.len())).collect();
        cuts.sort_unstable();
        let mut h = Md4::new();
        let mut from = 0;
        for cut in cuts {
            h.update(&message[from..cut]);
            from = cut;
        }
        h.update(&message[from..]);
        prop_assert_eq!(h.finalize(), Md4::digest(&message));
    }

    /// Length extension, the Merkle-Damgard structure itself: the digest
    /// of `m` is the chaining value after `m` and its padding, so resuming
    /// from it and absorbing `x` gives the digest of
    /// `m || padding(m) || x`.
    #[test]
    fn digests_extend(
        m in prop::collection::vec(any::<u8>(), 0..300),
        x in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let digest = Md4::digest(&m);
        let padded = m.len() + padding(m.len()).len();
        let mut resumed = Md4 {
            state: core::array::from_fn(|i| u32::from_le_bytes(
                digest[4 * i..4 * i + 4].try_into().unwrap(),
            )),
            buf: [0; 64],
            buf_len: 0,
            len: u64::try_from(padded).unwrap(),
        };
        resumed.update(&x);
        let extended = [&m[..], &padding(m.len()), &x].concat();
        prop_assert_eq!(resumed.finalize(), Md4::digest(&extended));
    }
}
