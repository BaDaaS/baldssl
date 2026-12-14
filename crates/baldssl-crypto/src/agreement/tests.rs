//! X25519 against [RFC 7748]: the vectors of sections 5.2 and 6.1, and its
//! laws as properties.
//!
//! [RFC 7748]: https://www.rfc-editor.org/rfc/rfc7748

use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{Montgomery, MontgomeryKeyPair, UCoordinate, X25519, x_opt};
use crate::algebra::{
    encoding::{Decodable, Encodable},
    field::PrimeField,
};

/// `X25519(k, u)`, hexadecimal in.
fn x(k: &str, u: &str) -> Vec<u8> {
    x_opt::<X25519>(&hex(k), &hex(u)).unwrap().expose().to_vec()
}

/// `X25519(k, u)` as owned bytes.
fn xb(k: &[u8], u: &[u8]) -> Vec<u8> {
    x_opt::<X25519>(k, u).unwrap().expose().to_vec()
}

/// The two vectors of section 5.2.
#[test]
fn rfc7748_vectors() {
    assert_eq!(
        x(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        ),
        hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    );
    // The second u-coordinate has its most significant bit set, which the
    // function masks.
    assert_eq!(
        x(
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        ),
        hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
    );
}

/// The iterated vectors of section 5.2: from `k = u = 9`, each step sets
/// `k` to `X25519(k, u)` and `u` to the old `k`; after 1 and 1,000 steps.
/// The 1,000,000-step vector is left out: it takes minutes.
#[test]
fn rfc7748_iterated() {
    let mut k =
        hex("0900000000000000000000000000000000000000000000000000000000000000");
    let mut u = k.clone();
    for step in 1..=1000 {
        let next = x_opt::<X25519>(&k, &u).unwrap().expose().to_vec();
        u = core::mem::replace(&mut k, next);
        if step == 1 {
            assert_eq!(
                k,
                hex(
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
                )
            );
        }
    }
    assert_eq!(
        k,
        hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );
}

/// The Diffie-Hellman example of section 6.1: both public keys and the
/// shared secret.
#[test]
fn rfc7748_diffie_hellman() {
    let alice = MontgomeryKeyPair::<X25519>::from_secret_opt(&hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ))
    .unwrap();
    let bob = MontgomeryKeyPair::<X25519>::from_secret_opt(&hex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ))
    .unwrap();
    assert_eq!(
        alice.public(),
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob.public(),
        hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let shared =
        hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(alice.agree_opt(bob.public()).unwrap().expose(), shared);
    assert_eq!(bob.agree_opt(alice.public()).unwrap().expose(), shared);
}

/// A key agreement OpenSSL 3.5.9 made (`genpkey -algorithm X25519` twice,
/// then `pkeyutl -derive` both ways, which agreed): the public keys and the
/// shared secret it gave, from the raw secrets.
#[test]
fn openssl_agreement() {
    let a = MontgomeryKeyPair::<X25519>::from_secret_opt(&hex(
        "7044b12566cc3138dbdbb1d1cf97ba6ef03c0b28e752defefe09cceea2510a52",
    ))
    .unwrap();
    let b = MontgomeryKeyPair::<X25519>::from_secret_opt(&hex(
        "c8243afc428ea6c89253ef52b16a342e559ebcf2dedf1b2dc662e6938702a473",
    ))
    .unwrap();
    assert_eq!(
        a.public(),
        hex("c3ea1554a33bd8361d27f28effe55a4d66514ec4bf39e4d3f1e2ffb468b4e25d")
    );
    assert_eq!(
        b.public(),
        hex("a5f9b767308f287f5eb693e4580a012743c1ec126c76f14749ea05b8609cc466")
    );
    let shared =
        hex("a40ef5fa03672ec7a19fdef9325bb2acd0de5be2e3ea25dc77e53d82e470220e");
    assert_eq!(a.agree_opt(b.public()).unwrap().expose(), shared);
    assert_eq!(b.agree_opt(a.public()).unwrap().expose(), shared);
}

/// A u-coordinate decodes from `M::BYTES` bytes only.
fn u_lengths<M>()
where
    M: Montgomery,
{
    assert!(UCoordinate::<M>::decode_opt(&vec![0; M::BYTES - 1]).is_none());
    assert!(UCoordinate::<M>::decode_opt(&vec![0; M::BYTES + 1]).is_none());
    let u = UCoordinate::<M>::decode_opt(&vec![0; M::BYTES]).unwrap();
    assert_eq!(u.encode().len(), M::BYTES);
}

/// The lengths of every instance.
#[test]
fn u_coordinate_lengths() {
    u_lengths::<X25519>();
}

/// Where the lenient decoding and the canonical encoding differ: the
/// masked bit and the values from `p` up decode, and encode back without
/// the bit and reduced.
#[test]
fn u_coordinate_non_canonical() {
    let mut high = [0u8; 32];
    high[0] = 9;
    high[31] = 0x80;
    let mut nine = [0u8; 32];
    nine[0] = 9;
    let u = UCoordinate::<X25519>::decode_opt(&high).unwrap();
    assert_eq!(u.encode(), nine);
    let p = UCoordinate::<X25519>::decode_opt(&p_le()).unwrap();
    assert_eq!(p.encode(), [0u8; 32]);
}

/// Inputs of another length are refused, not truncated or padded.
#[test]
fn lengths() {
    assert!(x_opt::<X25519>(&[0; 31], &[9; 32]).is_none());
    assert!(x_opt::<X25519>(&[0; 32], &[9; 33]).is_none());
    assert!(MontgomeryKeyPair::<X25519>::from_secret_opt(&[1; 31]).is_none());
    let pair = MontgomeryKeyPair::<X25519>::from_secret_opt(&[1; 32]).unwrap();
    assert!(pair.agree_opt(&[9; 31]).is_none());
}

/// A peer key of small order gives the all-zero secret, which `agree_opt`
/// refuses (section 6.1): `u = 0`, and `u = 1`, a point of order 4, which
/// the clamped scalar (a multiple of 8) sends to the identity.
#[test]
fn small_order_peers() {
    let pair =
        MontgomeryKeyPair::<X25519>::from_secret_opt(&[0x42; 32]).unwrap();
    for u in [0u8, 1] {
        let mut peer = [0u8; 32];
        peer[0] = u;
        assert_eq!(
            x_opt::<X25519>(&[0x42; 32], &peer).unwrap().expose(),
            [0; 32]
        );
        assert!(pair.agree_opt(&peer).is_none(), "u = {u}");
    }
}

/// `p = 2^255 - 19`, little-endian.
fn p_le() -> [u8; 32] {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
}

/// Encoding is a section of decoding: `decode(encode(u)) = u`, compared
/// on encodings, for the element that `bytes` reduces to.
fn u_round_trip<M>(bytes: &[u8])
where
    M: Montgomery,
{
    let u = UCoordinate::<M>::new(M::Field::from_le_bytes_mod_order(bytes));
    let encoded = u.encode();
    let decoded = UCoordinate::<M>::decode_opt(&encoded).unwrap();
    assert_eq!(decoded.encode(), encoded);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// The round trip on X25519's coordinates.
    #[test]
    fn u_coordinate_round_trip(bytes in any::<[u8; 40]>()) {
        u_round_trip::<X25519>(&bytes);
    }

    /// Diffie-Hellman commutes: `X(a, X(b, 9)) = X(b, X(a, 9))`.
    #[test]
    fn diffie_hellman_commutes(a in any::<[u8; 32]>(), b in any::<[u8; 32]>()) {
        let alice = MontgomeryKeyPair::<X25519>::from_secret_opt(&a).unwrap();
        let bob = MontgomeryKeyPair::<X25519>::from_secret_opt(&b).unwrap();
        let ab = alice.agree_opt(bob.public()).unwrap();
        let ba = bob.agree_opt(alice.public()).unwrap();
        prop_assert_eq!(ab.expose(), ba.expose());
    }

    /// Clamping: the bits it clears or sets do not change the result (the
    /// three low bits of the first byte, the two high bits of the last).
    #[test]
    fn clamping(k in any::<[u8; 32]>(), u in any::<[u8; 32]>(), low in 0u8..8, high in 0u8..4) {
        let mut other = k;
        other[0] = (other[0] & 0xf8) | low;
        other[31] = (other[31] & 0x3f) | (high << 6);
        prop_assert_eq!(
            xb(&k, &u),
            xb(&other, &u)
        );
    }

    /// The most significant bit of `u` is masked: setting it changes
    /// nothing.
    #[test]
    fn high_bit_masked(k in any::<[u8; 32]>(), mut u in any::<[u8; 32]>()) {
        u[31] &= 0x7f;
        let mut set = u;
        set[31] |= 0x80;
        prop_assert_eq!(
            xb(&k, &u),
            xb(&k, &set)
        );
    }

    /// Non-canonical u-coordinates are reduced (section 5): `u + p`, which
    /// is from `p` to `2^255 - 1` for `u < 19`, acts as `u`.
    #[test]
    fn non_canonical_reduced(k in any::<[u8; 32]>(), small in 0u8..19) {
        let mut u = [0u8; 32];
        u[0] = small;
        // p's low byte is 0xed, and 0xed + 18 = 0xff: no carry.
        let mut plus_p = p_le();
        plus_p[0] += small;
        prop_assert_eq!(
            xb(&k, &u),
            xb(&k, &plus_p)
        );
    }
}
