//! Whirlpool against the designers' package: the ISO/IEC 10118-3 test
//! vectors, the intermediate values of one round, the properties the paper
//! states of its mini-boxes, and the laws of a Merkle-Damgard hash.

use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{E, R, RC, S, Whirlpool, e_inverse, mix};
use crate::Digest;

/// The test vectors of the designers' package (`iso-test-vectors.txt`, the
/// examples of ISO/IEC 10118-3), each message and its digest.
const ISO: [(&str, &str); 8] = [
    (
        "",
        "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a7\
         3e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3",
    ),
    (
        "a",
        "8aca2602792aec6f11a67206531fb7d7f0dff59413145e6973c45001d0087b42\
         d11bc645413aeff63a42391a39145a591a92200d560195e53b478584fdae231a",
    ),
    (
        "abc",
        "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c\
         7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5",
    ),
    (
        "message digest",
        "378c84a4126e2dc6e56dcc7458377aac838d00032230f53ce1f5700c0ffb4d3b\
         8421557659ef55c106b4b52ac5a4aaa692ed920052838f3362e86dbd37a8903e",
    ),
    (
        "abcdefghijklmnopqrstuvwxyz",
        "f1d754662636ffe92c82ebb9212a484a8d38631ead4238f5442ee13b8054e41b\
         08bf2a9251c30b6a0b8aae86177ab4a6f68f673e7207865d5d9819a3dba4eb3b",
    ),
    (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "dc37e008cf9ee69bf11f00ed9aba26901dd7c28cdec066cc6af42e40f82f3a1e\
         08eba26629129d8fb7cb57211b9281a65517cc879d7b962142c65f5a7af01467",
    ),
    (
        "1234567890123456789012345678901234567890\
         1234567890123456789012345678901234567890",
        "466ef18babb0154d25b9d38a6414f5c08784372bccb204d6549c4afadb601429\
         4d5bd8df2a6c44e538cd047b2681a51a2c60481e88c5a20b2c2a80cf3a9a083b",
    ),
    (
        "abcdbcdecdefdefgefghfghighijhijk",
        "2a987ea40f917061f5d6f0a0e4644f488a7a5a52deee656207c562f988e95c69\
         16bdc8031bc5be1b7b947639fe050b56939baaa0adff9ae6745b7b181c3be3fd",
    ),
];

/// The ninth vector: a million `a`.
const MILLION_A: &str = "0c99005beb57eff50a7cf005560ddf5d29057fd86b20bfd62deca0f1ccea4af5\
     1fc15490eddc47af32bb2b66c34ff9ad8c6008ad677f77126953b226e4ed8b01";

#[test]
fn iso_test_vectors() {
    for (message, digest) in ISO {
        assert_eq!(
            Whirlpool::digest(message.as_bytes()),
            hex(digest),
            "{message:?}"
        );
    }
    let mut h = Whirlpool::new();
    for _ in 0..1000 {
        h.update(&[b'a'; 1000]);
    }
    assert_eq!(h.finalize(), hex(MILLION_A));
}

/// The first round of hashing `abc`, from the designers' package
/// (`iso-intermediate-values.txt`, `i = 1`): from `K_0 = 0`, the round key
/// `K_1 = rho[c^1](K_0)` and the state `W'` after the first round of the
/// cipher on the padded block.
#[test]
fn first_round_of_abc() {
    let k1 = {
        let mut k = mix(&[0; 8]);
        k[0] ^= RC[0];
        k
    };
    assert_eq!(
        k1,
        [
            0x300b_eec0_af90_2967,
            0x2828_2828_2828_2828,
            0x2828_2828_2828_2828,
            0x2828_2828_2828_2828,
            0x2828_2828_2828_2828,
            0x2828_2828_2828_2828,
            0x2828_2828_2828_2828,
            0x2828_2828_2828_2828,
        ]
    );
    // The padded block of `abc` (its 24-bit length in the last byte), and
    // sigma[K_0] of it, K_0 being zero.
    let block = [0x6162_6380_0000_0000, 0, 0, 0, 0, 0, 0, 0x18];
    let mixed = mix(&block);
    let w: [u64; 8] = core::array::from_fn(|i| mixed[i] ^ k1[i]);
    assert_eq!(
        w,
        [
            0x0f34_9aff_3ff3_2fe0,
            0xebcd_cd13_cd26_de87,
            0x2d2c_9898_5a98_b4c2,
            0x8903_838f_8f06_8f0c,
            0,
            0,
            0x0514_0528_110a_2d05,
            0,
        ]
    );
}

/// What the paper states of its mini-boxes (section 6.2): `E` is a
/// permutation without fixed points and without `u` such that
/// `E(E(u)) = u`, and so is `E^-1`; `R` is a permutation.
#[test]
fn mini_boxes() {
    let e_inv = e_inverse();
    for table in [E, e_inv] {
        let mut seen = [false; 16];
        for u in 0..16 {
            let image = usize::from(table[u]);
            assert!(!seen[image], "not a permutation");
            seen[image] = true;
            assert_ne!(image, u, "a fixed point");
            assert_ne!(usize::from(table[image]), u, "an involutive point");
        }
    }
    for u in 0..16 {
        assert_eq!(usize::from(e_inv[usize::from(E[u])]), u);
    }
    let mut seen = [false; 16];
    for r in R {
        assert!(!seen[usize::from(r)]);
        seen[usize::from(r)] = true;
    }
}

/// The S-box is a permutation of the bytes, and its first round constant
/// row is its first eight entries (section 3.6).
#[test]
fn sbox() {
    let mut seen = [false; 256];
    for s in S {
        assert!(!seen[usize::from(s)]);
        seen[usize::from(s)] = true;
    }
    assert_eq!(RC[0].to_be_bytes(), S[..8]);
}

/// The padding the standard appends to a message of `len` bytes: a 1-bit,
/// the fewest 0-bits that make the length an odd multiple of 256 bits, then
/// the length in bits as 256 bits, big-endian (section 3.10). Written from
/// the standard's words, not from the code's formula.
fn padding(len: usize) -> Vec<u8> {
    let mut pad = vec![0x80];
    while (len + pad.len()) % 64 != 32 {
        pad.push(0);
    }
    let bits = u128::try_from(len).unwrap() * 8;
    pad.extend_from_slice(&[0; 16]);
    pad.extend_from_slice(&bits.to_be_bytes());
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
        let mut h = Whirlpool::new();
        let mut from = 0;
        for cut in cuts {
            h.update(&message[from..cut]);
            from = cut;
        }
        h.update(&message[from..]);
        prop_assert_eq!(h.finalize(), Whirlpool::digest(&message));
    }

    /// Length extension, the Merkle-Damgard structure: the digest of `m` is
    /// the chaining value after `m` and its padding, so resuming from it
    /// and absorbing `x` gives the digest of `m || padding(m) || x`.
    #[test]
    fn digests_extend(
        m in prop::collection::vec(any::<u8>(), 0..300),
        x in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let digest = Whirlpool::digest(&m);
        let padded = m.len() + padding(m.len()).len();
        let mut resumed = Whirlpool {
            state: core::array::from_fn(|i| u64::from_be_bytes(
                digest[8 * i..8 * i + 8].try_into().unwrap(),
            )),
            buf: [0; 64],
            buf_len: 0,
            len: u64::try_from(padded).unwrap(),
        };
        resumed.update(&x);
        let extended = [&m[..], &padding(m.len()), &x].concat();
        prop_assert_eq!(resumed.finalize(), Whirlpool::digest(&extended));
    }
}
