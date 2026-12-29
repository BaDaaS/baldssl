//! X25519 and X448 against [RFC 7748]: the vectors of sections 5.2, 6.1
//! and 6.2, and their laws as properties.
//!
//! [RFC 7748]: https://www.rfc-editor.org/rfc/rfc7748

use baldssl_math::algebra::{
    encoding::{Decodable, Encodable},
    field::PrimeField,
};
use baldssl_test_utils::hex;
use proptest::{collection::vec, prelude::*};

use super::{
    Montgomery, MontgomeryKeyPair, MontgomeryPublicKey, UCoordinate, X448,
    X25519, x_opt,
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
        alice.public().as_bytes(),
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob.public().as_bytes(),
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
        a.public().as_bytes(),
        hex("c3ea1554a33bd8361d27f28effe55a4d66514ec4bf39e4d3f1e2ffb468b4e25d")
    );
    assert_eq!(
        b.public().as_bytes(),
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
    u_lengths::<X448>();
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
    let p448 = UCoordinate::<X448>::decode_opt(&p448_le()).unwrap();
    assert_eq!(p448.encode(), [0u8; 56]);
}

/// Inputs of another length are refused, not truncated or padded.
#[test]
fn lengths() {
    assert!(x_opt::<X25519>(&[0; 31], &[9; 32]).is_none());
    assert!(x_opt::<X25519>(&[0; 32], &[9; 33]).is_none());
    assert!(MontgomeryKeyPair::<X25519>::from_secret_opt(&[1; 31]).is_none());
    let short_peer = MontgomeryPublicKey::<X25519>::decode(&[9; 31]);
    assert_eq!(
        short_peer.err(),
        Some(baldssl_math::algebra::encoding::InvalidEncoding)
    );
}

proptest! {
    /// A public key is any string of its length, and re-encodes to itself:
    /// the decoder is the inverse of the encoder, and refuses every other
    /// length.
    #[test]
    fn public_keys_are_their_bytes(bytes in vec(any::<u8>(), 0..64)) {
        let decoded = MontgomeryPublicKey::<X25519>::decode(&bytes);
        if let Ok(key) = decoded {
            prop_assert_eq!(bytes.len(), X25519::BYTES);
            prop_assert_eq!(key.encode(), bytes);
        } else {
            prop_assert_ne!(bytes.len(), X25519::BYTES);
        }
    }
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
        let peer = MontgomeryPublicKey::<X25519>::decode(&peer).unwrap();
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

/// `X448(k, u)`, hexadecimal in.
fn x448(k: &str, u: &str) -> Vec<u8> {
    x_opt::<X448>(&hex(k), &hex(u)).unwrap().expose().to_vec()
}

/// The two X448 vectors of section 5.2.
#[test]
fn rfc7748_x448_vectors() {
    assert_eq!(
        x448(
            concat!(
                "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121",
                "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
            ),
            concat!(
                "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9",
                "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
            ),
        ),
        hex(concat!(
            "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f",
            "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f",
        ))
    );
    assert_eq!(
        x448(
            concat!(
                "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5",
                "38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
            ),
            concat!(
                "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b",
                "165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
            ),
        ),
        hex(concat!(
            "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7",
            "ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d",
        ))
    );
}

/// The iterated X448 vectors of section 5.2, from `k = u = 5`, after 1
/// and 1,000 steps (the 1,000,000-step vector is left out).
#[test]
fn rfc7748_x448_iterated() {
    let mut k = vec![0u8; 56];
    k[0] = 5;
    let mut u = k.clone();
    for step in 1..=1000 {
        let next = x_opt::<X448>(&k, &u).unwrap().expose().to_vec();
        u = core::mem::replace(&mut k, next);
        if step == 1 {
            assert_eq!(
                k,
                hex(concat!(
                    "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a",
                    "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113",
                ))
            );
        }
    }
    assert_eq!(
        k,
        hex(concat!(
            "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4",
            "af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38",
        ))
    );
}

/// The X448 Diffie-Hellman example of section 6.2.
#[test]
fn rfc7748_x448_diffie_hellman() {
    let alice = MontgomeryKeyPair::<X448>::from_secret_opt(&hex(concat!(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d",
        "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
    )))
    .unwrap();
    let bob = MontgomeryKeyPair::<X448>::from_secret_opt(&hex(concat!(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d",
        "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
    )))
    .unwrap();
    assert_eq!(
        alice.public().as_bytes(),
        hex(concat!(
            "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c",
            "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
        ))
    );
    assert_eq!(
        bob.public().as_bytes(),
        hex(concat!(
            "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430",
            "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
        ))
    );
    let shared = hex(concat!(
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b",
        "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
    ));
    assert_eq!(alice.agree_opt(bob.public()).unwrap().expose(), shared);
    assert_eq!(bob.agree_opt(alice.public()).unwrap().expose(), shared);
}

/// An X448 key agreement OpenSSL 3.5.9 made (`genpkey -algorithm X448`
/// twice, `pkeyutl -derive` both ways, which agreed).
#[test]
fn openssl_x448_agreement() {
    let a = MontgomeryKeyPair::<X448>::from_secret_opt(&hex(concat!(
        "045ae545d1bf3813d68df7264de1d8dd474cad9a49b0ec41c9e80ecf",
        "fb208066757638e34e6d6bb2f1d14cbec6148793c6ae732a1ff27091",
    )))
    .unwrap();
    let b = MontgomeryKeyPair::<X448>::from_secret_opt(&hex(concat!(
        "006ab3f6e84ea120c76b0cf7b78d50fa0dd49944dc1873210f6b7655",
        "f5138fe67f70ae0523f7dea8754df991ebf5aa92791d7d1088cc1dfd",
    )))
    .unwrap();
    assert_eq!(
        a.public().as_bytes(),
        hex(concat!(
            "bb7612999120121820d530c7b4ba8b1972421999ee86607823d2c157",
            "f6ba1fc821ae16b576b6772b8eca376ed7d331df70b2c1477098b7f8",
        ))
    );
    assert_eq!(
        b.public().as_bytes(),
        hex(concat!(
            "b10732a3bccbc66a173c54a1b665b1ac855ae056998454949550432e",
            "f9ee5e092ebd3189a777ff5b8555b4271d6cd96d14e8ed6376ddd23a",
        ))
    );
    let shared = hex(concat!(
        "4eb8df935b06f18659c444430fde1dac8d429ae8fa7591d6152d7d54",
        "9c15888436c4b8f1cb8cacef3d027bd3387f21cc0f2112f40cd0816e",
    ));
    assert_eq!(a.agree_opt(b.public()).unwrap().expose(), shared);
    assert_eq!(b.agree_opt(a.public()).unwrap().expose(), shared);
}

/// X448's small-order peers, `u = 0` and `u = 1`: the clamped scalar is a
/// multiple of the cofactor 4, so the secret is all zeros and refused.
#[test]
fn x448_small_order_peers() {
    let pair = MontgomeryKeyPair::<X448>::from_secret_opt(&[0x42; 56]).unwrap();
    for u in [0u8, 1] {
        let mut peer = [0u8; 56];
        peer[0] = u;
        assert_eq!(xb448(&[0x42; 56], &peer), [0; 56]);
        let peer = MontgomeryPublicKey::<X448>::decode(&peer).unwrap();
        assert!(pair.agree_opt(&peer).is_none(), "u = {u}");
    }
}

/// `X448(k, u)` as owned bytes.
fn xb448(k: &[u8], u: &[u8]) -> Vec<u8> {
    x_opt::<X448>(k, u).unwrap().expose().to_vec()
}

/// `p = 2^448 - 2^224 - 1`, little-endian: 28 bytes of `ff`, then `fe`
/// and 27 more of `ff`.
fn p448_le() -> [u8; 56] {
    let mut p = [0xff; 56];
    p[28] = 0xfe;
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

    /// The round trip on X448's coordinates.
    #[test]
    fn x448_u_coordinate_round_trip(bytes in prop::collection::vec(any::<u8>(), 64)) {
        u_round_trip::<X448>(&bytes);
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

    /// X448's Diffie-Hellman commutes.
    #[test]
    fn x448_diffie_hellman_commutes(
        a in prop::collection::vec(any::<u8>(), 56),
        b in prop::collection::vec(any::<u8>(), 56),
    ) {
        let alice = MontgomeryKeyPair::<X448>::from_secret_opt(&a).unwrap();
        let bob = MontgomeryKeyPair::<X448>::from_secret_opt(&b).unwrap();
        let ab = alice.agree_opt(bob.public()).unwrap();
        let ba = bob.agree_opt(alice.public()).unwrap();
        prop_assert_eq!(ab.expose(), ba.expose());
    }

    /// X448's clamping: the two low bits of the first byte and the top bit
    /// of the last do not change the result.
    #[test]
    fn x448_clamping(
        k in prop::collection::vec(any::<u8>(), 56),
        u in prop::collection::vec(any::<u8>(), 56),
        low in 0u8..4,
        top in any::<bool>(),
    ) {
        let mut other = k.clone();
        other[0] = (other[0] & 0xfc) | low;
        other[55] = (other[55] & 0x7f) | if top { 0x80 } else { 0 };
        prop_assert_eq!(xb448(&k, &u), xb448(&other, &u));
    }

    /// X448's non-canonical u-coordinates are reduced: `u + p` acts as `u`,
    /// for a small `u` (p's low byte is 0xff, so `u + p` for `u` in 1..=255
    /// carries into byte 28, the `fe`, which becomes `ff` and stops).
    #[test]
    fn x448_non_canonical_reduced(
        k in prop::collection::vec(any::<u8>(), 56),
        small in 0u8..=255,
    ) {
        let mut u = [0u8; 56];
        u[0] = small;
        let mut plus_p = p448_le();
        if small > 0 {
            plus_p[0] = small - 1;
            for byte in &mut plus_p[1..28] {
                *byte = 0;
            }
            plus_p[28] = 0xff;
        }
        prop_assert_eq!(xb448(&k, &u), xb448(&k, &plus_p));
    }
}
