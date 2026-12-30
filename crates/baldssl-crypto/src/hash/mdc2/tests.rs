//! MDC-2 against OpenSSL's known answer and the Handbook's algorithm,
//! with the laws of its padding.

use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{IV, IV_TILDE, Mdc2};
use crate::{
    Digest,
    cipher::{BlockCipher, Des},
};

/// OpenSSL's known answer (`test/mdc2test.c`, `pad1`): three whole
/// blocks, so no padding.
#[test]
fn openssl_known_answer() {
    assert_eq!(
        Mdc2::digest(b"Now is the time for all "),
        hex("42e50cd224baceba760bdd2bd409281a")
    );
}

/// One block, against Algorithm 9.46 written out from the Handbook with
/// DES directly: the keys `g(IV)` and `g~(IV)`, the two Matyas-Meyer-Oseas
/// steps, and the exchange of the right halves.
#[test]
fn one_block_is_algorithm_9_46() {
    let x = *b"MDC2-one";
    // g sets the second and third bits of the first byte to 10, g~ to 01.
    // The initial values have them already: 0x52 is 0101 0010 and 0x25 is
    // 0010 0101, so g(IV) = IV and g~(IV~) = IV~. Later blocks, whose
    // chaining values do not, are covered by OpenSSL's known answer.
    let (k, k_tilde) = (IV, IV_TILDE);
    let encrypt = |key: [u8; 8]| {
        let mut c = x;
        Des::new(&key).encrypt_block(&mut c);
        core::array::from_fn::<u8, 8, _>(|i| c[i] ^ x[i])
    };
    let (c, c_tilde) = (encrypt(k), encrypt(k_tilde));
    let expected = [&c[..4], &c_tilde[4..], &c_tilde[..4], &c[4..]].concat();
    assert_eq!(Mdc2::digest(&x), expected);
}

/// With no block to compress, the digest is the initial values.
#[test]
fn empty_message() {
    assert_eq!(Mdc2::digest(b""), [IV, IV_TILDE].concat());
}

proptest! {
    /// Updating is a right action of the free monoid of byte strings: the
    /// digest does not depend on how the message is cut.
    #[test]
    fn streaming_is_one_shot(
        message in prop::collection::vec(any::<u8>(), 0..200),
        cuts in prop::collection::vec(0usize..200, 0..6),
    ) {
        let mut cuts: Vec<usize> =
            cuts.into_iter().map(|c| c.min(message.len())).collect();
        cuts.sort_unstable();
        let mut h = Mdc2::new();
        let mut from = 0;
        for cut in cuts {
            h.update(&message[from..cut]);
            from = cut;
        }
        h.update(&message[from..]);
        prop_assert_eq!(h.finalize(), Mdc2::digest(&message));
    }

    /// Zero padding: a message whose last block is partial has the digest
    /// of the message followed by zero bytes up to the block.
    #[test]
    fn partial_blocks_are_padded_with_zeros(
        message in prop::collection::vec(any::<u8>(), 1..200),
    ) {
        prop_assume!(message.len() % 8 != 0);
        let mut padded = message.clone();
        padded.resize(message.len().div_ceil(8) * 8, 0);
        prop_assert_eq!(Mdc2::digest(&message), Mdc2::digest(&padded));
    }
}
