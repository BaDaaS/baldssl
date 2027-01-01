//! The run-time legacy digests against the types they name.

use proptest::prelude::*;

use super::LegacyAlgorithm;
use crate::{
    hash::{Algorithm, Digest, Md4, Mdc2, Whirlpool, XofAlgorithm},
    mac::{Hmac, Mac},
};

/// The digest and HMAC of each type, as the run-time path should give them.
fn typed<H>(key: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>)
where
    H: Digest,
{
    let tag = Hmac::<H>::mac(key, data);
    (H::digest(data), tag.as_bytes().to_vec())
}

proptest! {
    /// The dispatch over the closed set equals the typed path, for every
    /// member.
    #[test]
    fn dispatch_is_the_typed_path(
        key in prop::collection::vec(any::<u8>(), 0..80),
        data in prop::collection::vec(any::<u8>(), 0..200),
    ) {
        for algorithm in LegacyAlgorithm::ALL {
            let expected = match algorithm {
                LegacyAlgorithm::Md4 => typed::<Md4>(&key, &data),
                LegacyAlgorithm::Mdc2 => typed::<Mdc2>(&key, &data),
                LegacyAlgorithm::Whirlpool => typed::<Whirlpool>(&key, &data),
            };
            let tag = algorithm.hmac(&key, &data);
            prop_assert_eq!(
                (algorithm.digest(&data), tag.as_bytes().to_vec()),
                expected
            );
        }
    }
}

/// OpenSSL's answers for "abc" (`openssl dgst -<name> -provider legacy`,
/// the same on 3.5.10 and 4.1.1): the digest, and its HMAC under the key
/// "key" (`-hmac key`).
const OPENSSL_ANSWERS: [(LegacyAlgorithm, &str, &str); 3] = [
    (
        LegacyAlgorithm::Md4,
        "a448017aaf21d8525fc10ae87aa6729d",
        "32c43d6d6eda7f1e464711473b956b68",
    ),
    (
        LegacyAlgorithm::Mdc2,
        "3ff42120ee863f5d910cf2ee5064f82f",
        "844fe062d7e4c3e9f98a4629957cfb7c",
    ),
    (
        LegacyAlgorithm::Whirlpool,
        "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c\
         7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5",
        "cc54c8afbd90efeb6fc30b50853cd9ecb775f96f8bc6bc0282f86ebf398f4b32\
         ce59ab14a347bb927997c17fdf4dac791d8a87a9faba4b00e2ab7febaea35c88",
    ),
];

#[test]
fn openssl_known_answers() {
    for (algorithm, digest, hmac) in OPENSSL_ANSWERS {
        assert_eq!(
            algorithm.digest(b"abc"),
            baldssl_test_utils::hex(digest),
            "{algorithm:?}"
        );
        assert_eq!(
            algorithm.hmac(b"key", b"abc").as_bytes(),
            baldssl_test_utils::hex(hmac).as_slice(),
            "{algorithm:?}"
        );
    }
}

#[test]
fn names() {
    for algorithm in LegacyAlgorithm::ALL {
        for name in algorithm.names() {
            assert_eq!(LegacyAlgorithm::from_name_opt(name), Some(algorithm));
            assert_eq!(
                LegacyAlgorithm::from_name_opt(&name.to_ascii_lowercase()),
                Some(algorithm)
            );
            // No name of the legacy provider names another digest.
            assert_eq!(Algorithm::from_name_opt(name), None, "{name}");
            assert_eq!(XofAlgorithm::from_name_opt(name), None, "{name}");
        }
    }
    for algorithm in LegacyAlgorithm::ALL {
        assert_eq!(
            LegacyAlgorithm::from_name_opt(algorithm.name()),
            Some(algorithm)
        );
    }
    assert_eq!(LegacyAlgorithm::Mdc2.fetched_name(), "MDC2");
    assert_eq!(LegacyAlgorithm::from_name_opt("md5"), None);
}
