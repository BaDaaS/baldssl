//! Ed448 against RFC 8032's test vectors, its keys and signatures as laws,
//! and the decoding and verification rules OpenSSL applies to it.

use baldssl_math::{
    algebra::{
        curve::Curve,
        encoding::{Decodable, Encodable},
        field::PrimeField,
        model::{CurveModel, ProjectiveModel},
    },
    instances::Edwards448,
    models::edwards::{
        affine::{Affine, DecodingRules},
        extended::Extended,
    },
};
use baldssl_test_utils::{array, hex};
use proptest::prelude::*;

use super::{
    Ed448, Ed448Parameters, PublicKey, Scalar, Signature, clamp, expand,
    halves, hash_scalar,
};
use crate::{
    keys::EdDsaKeyPair,
    signature::{Signer, Verifier},
};

/// The vectors of [RFC 8032, section 7.4][rfc8032-7.4] without a context,
/// one per line: name, secret key, public key, message (`-` when empty),
/// signature.
///
/// [rfc8032-7.4]: https://www.rfc-editor.org/rfc/rfc8032#section-7.4
const RFC8032_ED448: &str = include_str!("rfc8032-ed448.txt");

/// A vector of [`RFC8032_ED448`].
struct Vector {
    name: String,
    secret: [u8; 57],
    public: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    RFC8032_ED448
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let fields: Vec<&str> = l.split(' ').collect();
            let [name, secret, public, message, signature] = fields[..] else {
                panic!("a vector has five fields: {l}");
            };
            Vector {
                name: name.to_owned(),
                secret: array(secret),
                public: hex(public),
                message: if message == "-" {
                    Vec::new()
                } else {
                    hex(message)
                },
                signature: hex(signature),
            }
        })
        .collect()
}

#[test]
fn rfc8032_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 8);
    for v in vectors {
        let pair = EdDsaKeyPair::<Ed448Parameters>::from_seed(v.secret);

        let signature = Ed448::sign(&pair, &v.message).unwrap();
        let public = PublicKey::<Ed448Parameters>::decode(&v.public).unwrap();
        let decoded =
            Signature::<Ed448Parameters>::decode(&v.signature).unwrap();

        assert_eq!(pair.public().as_bytes(), v.public, "{}", v.name);
        assert_eq!(signature.encode(), v.signature, "{}", v.name);
        assert!(Ed448::verify(&public, &v.message, &decoded), "{}", v.name);
        let mut other = v.message.clone();
        other.push(0);
        assert!(!Ed448::verify(&public, &other, &decoded), "{}", v.name);
    }
}

/// $y = p + 1$, which is 1 modulo $p$: the identity, $x = 0$, in a
/// non-canonical encoding (56 bytes of $y$, then the byte of the sign).
fn non_canonical_identity() -> Vec<u8> {
    // p = 2^448 - 2^224 - 1, so p + 1 = 2^448 - 2^224: little-endian, 28
    // zero bytes, then 28 bytes 0xff.
    let mut bytes = vec![0; 28];
    bytes.extend([0xff; 28]);
    bytes.push(0);
    bytes
}

/// OpenSSL's Ed448 rules refuse a non-canonical $y$, which its Ed25519
/// rules accept, and a point with $x = 0$ (the identity, in either sign),
/// which RFC 8032's rules accept with the sign bit clear; they accept the
/// point of order 4.
#[test]
fn decoding_rules() {
    let mut identity = vec![1];
    identity.extend([0; 56]);
    let mut identity_with_sign = identity.clone();
    identity_with_sign[56] = 0x80;
    let non_canonical = non_canonical_identity();
    let four = order_four().to_affine().encode();

    let ed448 = |bytes: &[u8]| {
        Affine::<Edwards448>::decode_with(bytes, DecodingRules::OpenSslEd448)
            .is_ok()
    };
    let lenient = |bytes: &[u8]| {
        Affine::<Edwards448>::decode_with(bytes, DecodingRules::OpenSsl).is_ok()
    };
    let strict = |bytes: &[u8]| {
        Affine::<Edwards448>::decode_with(bytes, DecodingRules::Rfc8032).is_ok()
    };

    assert!(!ed448(&non_canonical));
    assert!(lenient(&non_canonical));
    assert!(!strict(&non_canonical));
    assert!(!ed448(&identity));
    assert!(!ed448(&identity_with_sign));
    assert!(strict(&identity));
    assert!(!strict(&identity_with_sign));
    assert!(ed448(&four));
    assert!(PublicKey::<Ed448Parameters>::decode(&non_canonical).is_err());
    assert!(PublicKey::<Ed448Parameters>::decode(&identity).is_err());
}

proptest! {
    /// A signature verifies under its key and message, re-encodes to its
    /// bytes, and does not verify for another message.
    #[test]
    fn signs_and_verifies(
        seed in any::<[u8; 32]>(),
        message in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut full = [0; 57];
        full[..32].copy_from_slice(&seed);
        let pair = EdDsaKeyPair::<Ed448Parameters>::from_seed(full);

        let signature = Ed448::sign(&pair, &message).unwrap();

        let encoded = signature.encode();
        prop_assert_eq!(&Signature::<Ed448Parameters>::decode(&encoded).unwrap(), &signature);
        prop_assert!(Ed448::verify(pair.public(), &message, &signature));
        let mut other = message.clone();
        other.push(1);
        prop_assert!(!Ed448::verify(pair.public(), &other, &signature));
    }
}

/// The point $(1, 0)$, of order 4 on edwards448.
fn order_four() -> Extended<Edwards448> {
    let mut bytes = vec![0; 57];
    // y = 0, x = 1: the sign bit is that of x, 1, which is odd.
    bytes[56] = 0x80;
    Extended::from(
        Affine::<Edwards448>::decode_with(&bytes, DecodingRules::Rfc8032)
            .unwrap(),
    )
}

/// The secret scalar $s$ of a vector's key (section 5.2.5).
fn secret_scalar(v: &Vector) -> Scalar<Ed448Parameters> {
    let h = expand::<Ed448Parameters>(&v.secret);
    let (low, _) = halves::<Ed448Parameters>(&h);
    Scalar::<Ed448Parameters>::from_le_bytes_mod_order(
        clamp::<Ed448Parameters>(low).expose(),
    )
}

/// A signature of a vector's message as a signer would make it with the
/// nonce `r`, but with `big_r` as the encoding of $R$: $k = H(\mathrm{dom4}
/// \| \underline{R} \| A \| M)$ over those bytes and $S = r + k s$.
fn signature_with_r(
    v: &Vector,
    r: Scalar<Ed448Parameters>,
    big_r: Vec<u8>,
) -> Vec<u8> {
    let k = hash_scalar::<Ed448Parameters>(&[&big_r, &v.public, &v.message]);
    let mut bytes = big_r;
    let mut s_le = (r + k * secret_scalar(v)).to_bytes_le();
    s_le.resize(57, 0);
    bytes.extend(s_le);
    bytes
}

/// Signatures of RFC 8032's 1-octet message under its key, made by
/// [`signature_with_r`], and OpenSSL's verdict on each: 3.0.22, 3.5.10 and
/// 4.1.1 (`pkeyutl -verify -rawin`) all accept the first and refuse the
/// others, as their decoder refuses $R$ with $x = 0$ in any encoding
/// ([`DecodingRules::OpenSslEd448`]), though the equation holds.
///
/// - $R = 7B + T$ with $T = (1, 0)$ of order 4: $S B - k A = R - T$, so the
///   cofactored equation holds and the cofactorless one does not;
/// - $R = O$, the nonce 0, encoded canonically ($y = 1$);
/// - $R = O$ encoded with $y = p + 1$, not canonical.
const OPENSSL_VERDICTS: [(&str, bool); 3] = [
    (
        concat!(
            "08154a31986a20283875b894f5eef4918febafccd2f65d4a4f3806f27a19972a",
            "dcbd45648e3c270d7528496ead6584b9881064371ab768f880a544fc14dd8dc0",
            "c0b7865bb2cd07e1d606ee2e813335e51331ab6e82dfe34388e169660f0219e7",
            "87733ea5b32bce8e67ef8114b12eba7c3b00",
        ),
        true,
    ),
    (
        concat!(
            "0100000000000000000000000000000000000000000000000000000000000000",
            "00000000000000000000000000000000000000000000000000386d4cea6aa377",
            "c2f3d23b55f9f0fcce532c9280a16d701d1855b5ab2562476d0532a54dd97899",
            "bf4811383742d142ba5d7bbf391f801c0f00",
        ),
        false,
    ),
    (
        concat!(
            "00000000000000000000000000000000000000000000000000000000ffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffff007c18cf33b55a36",
            "cf11f408084e973d042218cb7bdeaeeaf91a52dd963d1004524f8c9cdb772f4b",
            "2eccf98c50387eb0191e7fbcff624ea12300",
        ),
        false,
    ),
];

#[test]
fn verdicts_as_openssl() {
    let v = vectors().remove(1);
    let public = PublicKey::<Ed448Parameters>::decode(&v.public).unwrap();
    let seven = Scalar::<Ed448Parameters>::from_u64(7);
    let zero = Scalar::<Ed448Parameters>::from_u64(0);
    let torsion = (Edwards448::scalar_mul(&Extended::generator(), &seven)
        + order_four())
    .to_affine()
    .encode();
    let mut identity = vec![1];
    identity.extend([0; 56]);
    let made = [
        signature_with_r(&v, seven, torsion),
        signature_with_r(&v, zero, identity),
        signature_with_r(&v, zero, non_canonical_identity()),
    ];

    for (bytes, (exp_hex, exp_verdict)) in made.iter().zip(OPENSSL_VERDICTS) {
        let verified = Signature::<Ed448Parameters>::decode(bytes)
            .is_ok_and(|s| Ed448::verify(&public, &v.message, &s));
        assert_eq!(bytes, &hex(exp_hex));
        assert_eq!(verified, exp_verdict, "{exp_hex}");
    }
}
