//! The laws of [`Agreeing`], for both key types, and the run-time keys'
//! refusals.

use baldssl_core::encoding::Decodable;
use baldssl_crypto::agreement::{MontgomeryPublicKey, X448, X25519};
use baldssl_math::secret::SecretBytes;
use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{Agreeing, AgreementError, NotAgreeing};
use crate::{Algorithm, AnyPrivateKey, PkeyType, PrivateKey, PublicKey};

/// The private keys of RFC 7748's Diffie-Hellman examples (sections 6.1
/// and 6.2): Alice's and Bob's, then the secret they share.
const X25519_EXAMPLE: [&str; 3] = [
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
];
/// See [`X25519_EXAMPLE`].
const X448_EXAMPLE: [&str; 3] = [
    concat!(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d",
        "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
    ),
    concat!(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d",
        "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
    ),
    concat!(
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b",
        "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
    ),
];

/// Why the run-time keys give no secret: either step's refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The key's.
    Key(NotAgreeing),
    /// The agreement's.
    Agreement(AgreementError),
}

/// The secret `key` shares with `peer`, in the two steps of the run-time
/// keys.
fn agree(
    key: &AnyPrivateKey,
    peer: &PublicKey,
) -> Result<SecretBytes, Refusal> {
    key.agreeing()
        .map_err(Refusal::Key)?
        .agree(peer)
        .map_err(Refusal::Agreement)
}

/// One key of every algorithm, from a fixed secret of its length.
fn one_of_each() -> Vec<AnyPrivateKey> {
    Algorithm::ALL
        .into_iter()
        .map(|algorithm| {
            let secret = vec![1; algorithm.secret_len()];
            AnyPrivateKey::from_secret(algorithm, &secret).unwrap()
        })
        .collect()
}

#[test]
fn rfc7748_examples() {
    for (algorithm, [alice, bob, exp_shared]) in [
        (Algorithm::X25519, X25519_EXAMPLE),
        (Algorithm::X448, X448_EXAMPLE),
    ] {
        let alice = AnyPrivateKey::from_secret(algorithm, &hex(alice)).unwrap();
        let bob = AnyPrivateKey::from_secret(algorithm, &hex(bob)).unwrap();
        let bob_public = PublicKey::from(&bob);
        let alice_public = PublicKey::from(&alice);

        let alice_shares = agree(&alice, &bob_public).unwrap();
        let bob_shares = agree(&bob, &alice_public).unwrap();

        assert_eq!(alice_shares.expose(), hex(exp_shared), "{algorithm:?}");
        assert_eq!(bob_shares.expose(), hex(exp_shared), "{algorithm:?}");
    }
}

/// `public_opt` gives the typed key back from its own variant, and `None`
/// from every other.
fn public_opt_is_a_retraction<A>()
where
    A: Agreeing,
{
    let typed = PrivateKey::<A>::from_secret(&vec![1; A::SECRET_LEN]).unwrap();
    let own = AnyPrivateKey::from_secret(A::ALGORITHM, &vec![1; A::SECRET_LEN])
        .unwrap();
    let own_public = PublicKey::from(&own);

    let back = A::public_opt(&own_public);

    assert_eq!(back, Some(typed.public_key()));
    for key in one_of_each() {
        let public = PublicKey::from(&key);

        let projected = A::public_opt(&public);

        assert_eq!(projected.is_some(), key.algorithm() == A::ALGORITHM);
    }
}

#[test]
fn public_opt_is_a_retraction_for_each() {
    public_opt_is_a_retraction::<X25519>();
    public_opt_is_a_retraction::<X448>();
}

/// The refusals, in OpenSSL's order: the key's algorithm first, whatever
/// the peer; then the peer's.
#[test]
fn refusals() {
    let keys = one_of_each();
    for key in &keys {
        for peer in &keys {
            let peer_public = PublicKey::from(peer);
            let exp = match (key.algorithm(), peer.algorithm()) {
                (own @ (Algorithm::Ed25519 | Algorithm::Ed448), _) => {
                    Err(Refusal::Key(NotAgreeing::Signing(own)))
                }
                (
                    own @ (Algorithm::P256
                    | Algorithm::P384
                    | Algorithm::P521
                    | Algorithm::Secp256k1),
                    _,
                ) => Err(Refusal::Key(NotAgreeing::Unsupported(own))),
                (own @ (Algorithm::X25519 | Algorithm::X448), other)
                    if own != other =>
                {
                    Err(Refusal::Agreement(AgreementError::PeerMismatch {
                        own,
                        peer: other,
                    }))
                }
                (Algorithm::X25519 | Algorithm::X448, _) => Ok(()),
            };

            let agreed = agree(key, &peer_public).map(|_| ());

            assert_eq!(agreed, exp, "{key:?} with {peer_public:?}");
        }
    }
}

/// A peer key of small order: the u-coordinate 0, whose shared secret is
/// all zeros for every private key (RFC 7748 section 6.1).
#[test]
fn small_order_peer() {
    let x25519_zero = MontgomeryPublicKey::<X25519>::decode(&[0; 32]).unwrap();
    let x448_zero = MontgomeryPublicKey::<X448>::decode(&[0; 56]).unwrap();
    for peer in [PublicKey::X25519(x25519_zero), PublicKey::X448(x448_zero)] {
        let algorithm = peer.algorithm();
        let secret = vec![1; algorithm.secret_len()];
        let key = AnyPrivateKey::from_secret(algorithm, &secret).unwrap();

        let agreed = agree(&key, &peer).map(|_| ());

        assert_eq!(
            agreed,
            Err(Refusal::Agreement(AgreementError::SmallOrder)),
            "{algorithm:?}"
        );
    }
}

#[test]
fn type_names() {
    let exp_names = [
        (Algorithm::P256, "EC"),
        (Algorithm::P384, "EC"),
        (Algorithm::P521, "EC"),
        (Algorithm::Secp256k1, "EC"),
        (Algorithm::Ed25519, "ED25519"),
        (Algorithm::Ed448, "ED448"),
        (Algorithm::X25519, "X25519"),
        (Algorithm::X448, "X448"),
    ];
    let names: Vec<_> = Algorithm::ALL
        .map(|a| (a, PkeyType::from(a).name()))
        .into_iter()
        .collect();
    assert_eq!(names, exp_names);
}

/// Agreement is symmetric, and the run-time keys agree on the typed keys'
/// secret.
fn symmetric<A>(alice_secret: &[u8], bob_secret: &[u8])
where
    A: Agreeing,
{
    let alice = PrivateKey::<A>::from_secret(alice_secret).unwrap();
    let bob = PrivateKey::<A>::from_secret(bob_secret).unwrap();
    let any_alice =
        AnyPrivateKey::from_secret(A::ALGORITHM, alice_secret).unwrap();
    let any_bob = AnyPrivateKey::from_secret(A::ALGORITHM, bob_secret).unwrap();
    let bob_public = PublicKey::from(&any_bob);

    let alice_shares = A::agree_opt(alice.key_pair(), bob.public_key());
    let bob_shares = A::agree_opt(bob.key_pair(), alice.public_key());
    let run_time = agree(&any_alice, &bob_public).ok();

    let alice_shares = alice_shares.map(|s| s.expose().to_vec());
    assert_eq!(alice_shares, bob_shares.map(|s| s.expose().to_vec()));
    assert_eq!(alice_shares, run_time.map(|s| s.expose().to_vec()));
}

proptest! {
    #[test]
    fn x25519_is_symmetric(
        alice in any::<[u8; 32]>(),
        bob in any::<[u8; 32]>(),
    ) {
        symmetric::<X25519>(&alice, &bob);
    }

    #[test]
    fn x448_is_symmetric(
        alice in any::<[u8; 56]>(),
        bob in any::<[u8; 56]>(),
    ) {
        symmetric::<X448>(&alice, &bob);
    }
}
