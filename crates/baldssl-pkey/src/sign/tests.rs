//! The laws of [`Signing`], for every key type, and the run-time keys.

use baldssl_crypto::{
    hash::Algorithm as Hash,
    signature::{SignatureAlgorithm, eddsa::Ed25519},
};
use baldssl_math::instances::{P256, P384, P521};
use proptest::prelude::*;

use super::{SignatureCheck, Signing};
use crate::{
    Algorithm, AnyPrivateKey, Compressed, Ec, PrivateKey, PublicKey,
    Uncompressed,
};

/// Every run-time signature algorithm.
fn all_algorithms() -> Vec<SignatureAlgorithm> {
    Hash::ALL
        .into_iter()
        .map(SignatureAlgorithm::Ecdsa)
        .chain([SignatureAlgorithm::Ed25519])
        .collect()
}

/// `choice_opt` is a left inverse of `algorithm` on the key's choices, and
/// is `None` exactly off the image of `algorithm`.
fn retraction<A>(choices: &[A::Choice])
where
    A: Signing,
{
    for &c in choices {
        assert_eq!(A::choice_opt(A::algorithm(c)), Some(c));
    }
    for a in all_algorithms() {
        let in_image = choices.iter().any(|&c| A::algorithm(c) == a);
        assert_eq!(A::choice_opt(a).is_some(), in_image, "{a:?}");
    }
}

#[test]
fn choice_is_a_retraction() {
    retraction::<Ec<P256, Uncompressed>>(&Hash::ALL);
    retraction::<Ec<P384, Uncompressed>>(&Hash::ALL);
    retraction::<Ec<P521, Uncompressed>>(&Hash::ALL);
    retraction::<Ec<P256, Compressed>>(&Hash::ALL);
    retraction::<Ed25519>(&[()]);
}

/// A typed signature verifies under its choice, fits
/// [`Signing::MAX_SIGNATURE_LEN`], is a signature, and the run-time key
/// signs the same bytes; `check_signature` agrees with `verify` on
/// everything that is a signature. That it verifies under no other
/// algorithm is [`verifies_under_its_algorithm_only`], once per key: it is
/// quadratic in the algorithms, which is too slow per random message in an
/// instrumented build.
fn signs<A>(key: &PrivateKey<A>, any: &AnyPrivateKey, message: &[u8])
where
    A: Signing,
{
    let public = PublicKey::from(any);
    for a in all_algorithms() {
        match A::choice_opt(a) {
            Some(choice) => {
                let typed = key.sign(choice, message).unwrap();
                assert_eq!(any.sign(a, message).unwrap(), typed, "{a:?}");
                assert!(typed.len() <= A::MAX_SIGNATURE_LEN, "{a:?}");
                assert!(A::is_signature(&typed));
                assert_eq!(
                    public.max_signature_len(),
                    Ok(A::MAX_SIGNATURE_LEN)
                );
                assert_eq!(
                    public.check_signature(a, message, &typed),
                    Ok(SignatureCheck::Verified)
                );
                let mut other = message.to_vec();
                other.push(0);
                assert_eq!(
                    public.check_signature(a, &other, &typed),
                    Ok(SignatureCheck::Failed)
                );
            }
            None => assert_eq!(
                any.sign(a, message).err(),
                Some(baldssl_core::Error::invalid(
                    "the signature algorithm does not match the key"
                )),
                "{a:?}"
            ),
        }
    }
}

/// A signature verifies under the algorithm that made it and under no
/// other: the pairs of algorithms, all of them, on one message per key.
fn verifies_under_its_algorithm_only(any: &AnyPrivateKey) {
    let public = PublicKey::from(any);
    let message = b"abc";
    for a in all_algorithms() {
        let Ok(signature) = any.sign(a, message) else {
            continue;
        };
        for b in all_algorithms() {
            assert_eq!(
                public.verify(b, message, &signature),
                a == b,
                "{a:?} as {b:?}"
            );
        }
    }
}

#[test]
fn signatures_verify_under_their_algorithm_only() {
    let mut d = [7u8; 66];
    d[0] = 0;
    for (algorithm, secret) in [
        (Algorithm::P256, &[7u8; 32][..]),
        (Algorithm::P384, &[7; 48][..]),
        (Algorithm::P521, &d[..]),
        (Algorithm::Ed25519, &[7; 32][..]),
    ] {
        let key = AnyPrivateKey::from_secret(algorithm, secret).unwrap();
        verifies_under_its_algorithm_only(&key);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn signing_laws(message in prop::collection::vec(any::<u8>(), 0..64)) {
        let p256 = PrivateKey::<Ec<P256, Uncompressed>>::from_secret(&[7; 32]).unwrap();
        signs(&p256, &AnyPrivateKey::from_secret(Algorithm::P256, &[7; 32]).unwrap(), &message);
        let p384 = PrivateKey::<Ec<P384, Uncompressed>>::from_secret(&[7; 48]).unwrap();
        signs(&p384, &AnyPrivateKey::from_secret(Algorithm::P384, &[7; 48]).unwrap(), &message);
        let mut d = [7u8; 66];
        d[0] = 0;
        let p521 = PrivateKey::<Ec<P521, Uncompressed>>::from_secret(&d).unwrap();
        signs(&p521, &AnyPrivateKey::from_secret(Algorithm::P521, &d).unwrap(), &message);
        // A key whose point is compressed signs as the same key: the form
        // is how its public key is written, not the key.
        let p256c = PrivateKey::<Ec<P256, Compressed>>::from_secret(&[7; 32]).unwrap();
        signs(&p256c, &AnyPrivateKey::from_secret(Algorithm::P256, &[7; 32]).unwrap(), &message);
        let ed = PrivateKey::<Ed25519>::from_secret(&[7; 32]).unwrap();
        signs(&ed, &AnyPrivateKey::from_secret(Algorithm::Ed25519, &[7; 32]).unwrap(), &message);
    }
}

/// OpenSSL's defaults: ECDSA with SHA-256 on every curve, Ed25519 alone.
#[test]
fn defaults() {
    for (algorithm, len) in [(Algorithm::P256, 32), (Algorithm::P384, 48)] {
        let key = AnyPrivateKey::from_secret(algorithm, &vec![1; len]).unwrap();
        assert_eq!(
            key.default_signature_algorithm(),
            Ok(SignatureAlgorithm::Ecdsa(Hash::Sha256))
        );
    }
    let key = AnyPrivateKey::from_secret(Algorithm::Ed25519, &[1; 32]).unwrap();
    assert_eq!(
        key.default_signature_algorithm(),
        Ok(SignatureAlgorithm::Ed25519)
    );
}

/// The longest signatures, as OpenSSL reads them (`EVP_PKEY_get_size`,
/// measured with OpenSSL 3.5: a signature file of that length followed by
/// junk verifies, one of a byte more does not).
#[test]
fn longest_signatures() {
    assert_eq!(Ec::<P256, Uncompressed>::MAX_SIGNATURE_LEN, 72);
    assert_eq!(Ec::<P256, Compressed>::MAX_SIGNATURE_LEN, 72);
    assert_eq!(Ec::<P384, Uncompressed>::MAX_SIGNATURE_LEN, 104);
    assert_eq!(Ec::<P521, Uncompressed>::MAX_SIGNATURE_LEN, 139);
    assert_eq!(Ed25519::MAX_SIGNATURE_LEN, 64);
}

proptest! {
    /// What verifies is a signature, and `check_signature` is `verify` on
    /// signatures and `Malformed` elsewhere.
    #[test]
    fn check_refines_verify(bytes in prop::collection::vec(any::<u8>(), 0..80)) {
        let key = AnyPrivateKey::from_secret(Algorithm::P256, &[7; 32]).unwrap();
        let public = PublicKey::from(&key);
        let a = SignatureAlgorithm::Ecdsa(Hash::Sha256);
        let verifies = public.verify(a, b"m", &bytes);
        match public.check_signature(a, b"m", &bytes) {
            Ok(SignatureCheck::Verified) => prop_assert!(verifies),
            Ok(SignatureCheck::Failed | SignatureCheck::Malformed) => {
                prop_assert!(!verifies);
            }
            Err(e) => prop_assert!(false, "a matching algorithm: {e:?}"),
        }
    }
}
