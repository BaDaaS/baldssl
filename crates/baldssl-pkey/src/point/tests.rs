//! The forms of a public point, as types: each form's encoding and its
//! decoder, the conversions between the forms, and the prefixes that are
//! no form.

use baldssl_core::encoding::{Decodable, Encodable};
use baldssl_math::{
    instances::{P256, P384, P521, Secp256k1},
    models::weierstrass::{COMPRESSED_EVEN, COMPRESSED_ODD, UNCOMPRESSED},
};
use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{Compressed, Ec, EcPublicKey, Form, PointForm, Uncompressed};
use crate::{KeyAlgorithm, NamedCurve};

/// The public point of the P-256 key with secret 01 02 .. 20, compressed,
/// as OpenSSL 3.0.22, 3.5.9 and 4.1.0 write it (`openssl ec -conv_form
/// compressed`, then the SubjectPublicKeyInfo of `-pubout`).
const EXP_P256_COMPRESSED: &str =
    "02515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f";

/// The prefixes that are no form: the identity, the hybrid forms, and
/// bytes SEC 1 does not use.
const NOT_A_FORM: [u8; 5] = [0x00, 0x01, 0x05, 0x06, 0x07];

#[test]
fn every_prefix_names_its_form() {
    assert_eq!(Form::of_prefix_opt(UNCOMPRESSED), Some(Form::Uncompressed));
    for prefix in [COMPRESSED_EVEN, COMPRESSED_ODD] {
        assert_eq!(Form::of_prefix_opt(prefix), Some(Form::Compressed));
    }
    for prefix in NOT_A_FORM {
        assert_eq!(Form::of_prefix_opt(prefix), None, "{prefix:#04x}");
    }
}

/// Each form type's run-time name is the form its encodings announce.
#[test]
fn each_form_names_itself() {
    assert_eq!(Uncompressed::FORM, Form::Uncompressed);
    assert_eq!(Compressed::FORM, Form::Compressed);
}

#[test]
fn compressed_is_openssls() {
    let secret: Vec<u8> = (1..=32).collect();
    let pair = Ec::<P256, Compressed>::from_secret(&secret).unwrap();
    let compressed = Ec::<P256, Compressed>::subject_public_key(&pair);
    assert_eq!(compressed.encode(), hex(EXP_P256_COMPRESSED));
    let read =
        EcPublicKey::<P256, Compressed>::decode(&hex(EXP_P256_COMPRESSED));
    assert_eq!(read, Ok(compressed));
}

/// In the form `F`: the encoding announces `F`, decodes in `F`'s type to
/// the key and re-encodes to the same bytes (each decoder is the inverse
/// of its encoder), and does not decode in the other form's type `G`.
fn round_trips_in<C, F, G>(key: EcPublicKey<C, F>)
where
    C: NamedCurve,
    F: PointForm,
    EcPublicKey<C, F>:
        Encodable<Bytes = Vec<u8>> + Decodable<Error = baldssl_core::Error>,
    EcPublicKey<C, G>: Decodable<Error = baldssl_core::Error>,
{
    let bytes = key.encode();
    assert_eq!(Form::of_prefix_opt(bytes[0]), Some(F::FORM));
    let read = EcPublicKey::<C, F>::decode(&bytes).unwrap();
    assert_eq!(read, key);
    assert_eq!(read.encode(), bytes);
    // The other form's prefix fails as a point, not as a form.
    assert_eq!(
        EcPublicKey::<C, G>::decode(&bytes).err(),
        Some(baldssl_core::Error::invalid(
            "public key: not a point of the curve"
        ))
    );
}

/// Both forms round-trip; the conversions between them are inverse, keep
/// the point, and converting then encoding is the other form's encoding.
fn forms<C>(secret: &[u8])
where
    C: NamedCurve,
{
    let Ok(pair) = Ec::<C, Uncompressed>::from_secret(secret) else {
        return;
    };
    let uncompressed = Ec::<C, Uncompressed>::subject_public_key(&pair);
    let compressed = Ec::<C, Compressed>::subject_public_key(&pair);
    round_trips_in::<C, Uncompressed, Compressed>(uncompressed);
    round_trips_in::<C, Compressed, Uncompressed>(compressed);
    let converted = EcPublicKey::<C, Compressed>::from(uncompressed);
    assert_eq!(converted, compressed);
    assert_eq!(converted.key(), uncompressed.key());
    assert_eq!(converted.encode(), compressed.encode());
    assert_eq!(
        EcPublicKey::<C, Uncompressed>::from(converted),
        uncompressed
    );
}

/// A point whose prefix is no form is not a key in either form, whatever
/// follows it.
fn refuses_other_prefixes<C>(secret: &[u8])
where
    C: NamedCurve,
{
    let Ok(pair) = Ec::<C, Uncompressed>::from_secret(secret) else {
        return;
    };
    let mut uncompressed =
        Ec::<C, Uncompressed>::subject_public_key(&pair).encode();
    let mut compressed =
        Ec::<C, Compressed>::subject_public_key(&pair).encode();
    for prefix in NOT_A_FORM {
        uncompressed[0] = prefix;
        compressed[0] = prefix;
        let not_a_point = Some(baldssl_core::Error::invalid(
            "public key: not a point of the curve",
        ));
        assert_eq!(
            EcPublicKey::<C, Uncompressed>::decode(&uncompressed).err(),
            not_a_point
        );
        assert_eq!(
            EcPublicKey::<C, Compressed>::decode(&compressed).err(),
            not_a_point
        );
    }
}

proptest! {
    #[test]
    fn each_form_round_trips(secret in prop::collection::vec(any::<u8>(), 66)) {
        forms::<P256>(&secret[..32]);
        forms::<P384>(&secret[..48]);
        forms::<P521>(&secret);
        forms::<Secp256k1>(&secret[..32]);
    }

    #[test]
    fn a_prefix_that_is_no_form_is_refused(
        secret in prop::collection::vec(any::<u8>(), 66),
    ) {
        refuses_other_prefixes::<P256>(&secret[..32]);
        refuses_other_prefixes::<P384>(&secret[..48]);
        refuses_other_prefixes::<P521>(&secret);
        refuses_other_prefixes::<Secp256k1>(&secret[..32]);
    }
}
