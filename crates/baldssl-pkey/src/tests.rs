//! PKCS#8 against the keys OpenSSL wrote, and key generation.

use baldssl_core::{
    Error,
    der::syntax::{ObjectId, decode, encode},
    encoding::{Decodable, Encodable},
    pem::{self, Pem},
};
use baldssl_crypto::randomness::SeededRandomness;
use baldssl_test_utils::{fixture, hex};
use proptest::prelude::*;

use baldssl_crypto::signature::eddsa::Ed25519;
use baldssl_math::instances::{P256, P384, P521, Secp256k1};

use super::{
    Algorithm, AnyPrivateKey, Compressed, ED25519_KEY_LEN, Ec, Form,
    KeyAlgorithm, NamedCurve, PrivateKey, PrivateKeyDer, PublicKey,
    PublicKeyField, Signing, Uncompressed, WithKeyAlgorithm,
    sign::WithSigningKey,
};
use crate::asn1::{
    CURVE_PRIVATE_KEY, EC_PRIVATE_KEY, ID_EC_PUBLIC_KEY, ID_ED448, ID_ED25519,
    ID_RSASSA_PSS, ID_X448, ID_X25519, PRIME256V1, PRIVATE_KEY_INFO,
    RSA_ENCRYPTION, SECP384R1, SECP521R1,
};

/// The scalar as OpenSSL printed it (possibly with a leading `00`), at the
/// full length of the group order.
fn secret(alg: Algorithm, printed: &str) -> Vec<u8> {
    let bytes = hex(printed);
    let skip = bytes.len().saturating_sub(alg.secret_len());
    let mut out = vec![0u8; alg.secret_len().saturating_sub(bytes.len())];
    out.extend_from_slice(&bytes[skip..]);
    out
}

/// Same public key and byte-identical PKCS#8 for the twenty keys OpenSSL
/// generated (`scripts/interop/keypairs.py`).
#[test]
fn pkcs8_matches_openssl() {
    let mut seen = 0;
    for line in fixture("keys/keypairs.txt").lines() {
        let [name, private, public, der] =
            line.split_whitespace().collect::<Vec<_>>()[..]
        else {
            continue;
        };
        let Ok(alg) = name.parse::<Algorithm>() else {
            continue;
        };
        let key =
            AnyPrivateKey::from_secret(alg, &secret(alg, private)).unwrap();
        assert_eq!(key.algorithm(), alg);
        assert_eq!(key.public_key_bytes(), hex(public), "{name} public key");
        assert_eq!(key.encode(), hex(der), "{name} PKCS#8");
        records_round_trip(&key.encode());
        seen += 1;
    }
    assert_eq!(seen, 20);
}

/// For one algorithm, as a type: two generated keys differ, re-deriving
/// from the secret gives the same key, the encodings read back, and the
/// Debug output cannot contain the secret. Keys of another algorithm are
/// another type, so they cannot be compared here by mistake.
fn check_generated<A>()
where
    A: KeyAlgorithm,
{
    let a =
        PrivateKey::<A>::generate(&mut SeededRandomness::numbered(1)).unwrap();
    let b =
        PrivateKey::<A>::generate(&mut SeededRandomness::numbered(2)).unwrap();
    assert_ne!(a.public_key(), b.public_key(), "{:?}", A::ALGORITHM);
    let again = PrivateKey::<A>::from_secret(a.secret().expose()).unwrap();
    assert_eq!(again.public_key(), a.public_key());
    assert_eq!(again.encode(), a.encode());
    records_round_trip(&a.encode());
    assert!(a.to_pem().starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert_eq!(
        format!("{a:?}"),
        format!("PrivateKey {{ algorithm: {:?}, .. }}", A::ALGORITHM)
    );
}

#[test]
fn generated_keys_are_valid_and_distinct() {
    check_generated::<Ec<P256, Uncompressed>>();
    check_generated::<Ec<P384, Uncompressed>>();
    check_generated::<Ec<P521, Uncompressed>>();
    check_generated::<Ec<P256, Compressed>>();
    check_generated::<Ed25519>();
}

/// The run-time enum dispatches to the typed key of the algorithm named.
#[test]
fn any_private_key_dispatches() {
    for alg in Algorithm::ALL {
        let key =
            AnyPrivateKey::generate(alg, &mut SeededRandomness::numbered(3))
                .unwrap();
        assert_eq!(key.algorithm(), alg);
        let again =
            AnyPrivateKey::from_secret(alg, key.secret().expose()).unwrap();
        assert_eq!(again.encode(), key.encode());
        assert_eq!(again.public_key_bytes(), key.public_key_bytes());
        assert_eq!(
            format!("{key:?}"),
            format!("PrivateKey {{ algorithm: {alg:?}, .. }}")
        );
    }
}

/// Generation is a function of its randomness: the same seed gives the
/// same key, of every algorithm, and another seed another key.
#[test]
fn generation_is_a_function_of_the_seed() {
    let key = |alg, seed: u8| {
        let mut randomness = SeededRandomness::new(&[seed; 32]).unwrap();
        AnyPrivateKey::generate(alg, &mut randomness)
            .unwrap()
            .encode()
    };
    for alg in Algorithm::ALL {
        assert_eq!(key(alg, 1), key(alg, 1), "{alg:?}");
        assert_ne!(key(alg, 1), key(alg, 2), "{alg:?}");
    }
}

/// [`AnyPrivateKey::der`] writes PKCS#8 for [`PrivateKeyDer::Pkcs8`], and
/// for [`PrivateKeyDer::Traditional`] the traditional form where the
/// algorithm has one and PKCS#8 where it has none; in both forms the key
/// decodes back to itself.
#[test]
fn der_forms() {
    for alg in Algorithm::ALL {
        let key =
            AnyPrivateKey::generate(alg, &mut SeededRandomness::numbered(4))
                .unwrap();
        let pkcs8 = key.der(PrivateKeyDer::Pkcs8);
        assert_eq!(pkcs8.expose(), key.pkcs8().expose());
        let traditional = key.der(PrivateKeyDer::Traditional);
        let expected = key.traditional_opt().unwrap_or_else(|| key.pkcs8());
        assert_eq!(traditional.expose(), expected.expose());
        match alg {
            Algorithm::P256
            | Algorithm::P384
            | Algorithm::P521
            | Algorithm::Secp256k1 => {
                assert_ne!(traditional.expose(), pkcs8.expose());
            }
            Algorithm::Ed25519
            | Algorithm::Ed448
            | Algorithm::X25519
            | Algorithm::X448 => {
                assert_eq!(traditional.expose(), pkcs8.expose());
            }
        }
        for der in [pkcs8, traditional] {
            let back = AnyPrivateKey::decode(der.expose()).unwrap();
            assert_eq!(back.secret().expose(), key.secret().expose());
        }
    }
}

/// Each invalid secret is refused with the error of its rule.
#[test]
fn invalid_secrets() {
    let range = Some(Error::invalid("private scalar not in [1, n - 1]"));
    let length = Some(Error::invalid("private key length"));
    assert_eq!(
        PrivateKey::<Ec<P256, Uncompressed>>::from_secret(&[0u8; 32]).err(),
        range
    );
    assert_eq!(
        PrivateKey::<Ec<P256, Uncompressed>>::from_secret(&[0xffu8; 32]).err(),
        range
    );
    assert_eq!(
        PrivateKey::<Ec<P256, Uncompressed>>::from_secret(&[1u8; 31]).err(),
        length
    );
    assert_eq!(
        PrivateKey::<Ec<P256, Uncompressed>>::from_secret(&[1u8; 33]).err(),
        length
    );
    assert_eq!(PrivateKey::<Ed25519>::from_secret(&[1u8; 31]).err(), length);
    assert_eq!(
        AnyPrivateKey::from_secret(Algorithm::P384, &[0u8; 48]).err(),
        range
    );
    let mut one = vec![0u8; 66];
    one[65] = 1;
    assert!(
        PrivateKey::<Ec<P521, Uncompressed>>::from_secret(&one).is_ok(),
        "d = 1"
    );
}

/// The PKCS#8 written reads back, with the descriptions, to records that
/// write the same bytes: the outer PrivateKeyInfo, and the ECPrivateKey or
/// CurvePrivateKey inside it.
fn records_round_trip(der: &[u8]) {
    let (version, ((oid, (params, ())), (inner, ()))) =
        decode(&PRIVATE_KEY_INFO, der).expect("PrivateKeyInfo");
    assert_eq!(version, 0);
    let record = (
        version,
        ((oid.clone(), (params.clone(), ())), (inner.clone(), ())),
    );
    assert_eq!(encode(&PRIVATE_KEY_INFO, &record), der);
    if oid == ID_EC_PUBLIC_KEY {
        let ec = decode(&EC_PRIVATE_KEY, &inner).expect("ECPrivateKey");
        assert_eq!(ec.0, 1, "ECPrivateKey version");
        assert!(ec.1.1.0.is_none(), "no [0] parameters");
        assert!(ec.1.1.1.0.is_some(), "[1] public key");
        assert_eq!(encode(&EC_PRIVATE_KEY, &ec), inner);
    } else {
        // RFC 8410's keys: no parameters, and the secret alone.
        let alg = Algorithm::ALL
            .into_iter()
            .find(|alg| alg.algorithm_identifier().0 == oid)
            .expect("a key algorithm's identifier");
        assert!(params.is_none(), "{alg:?} has no parameters");
        let secret =
            decode(&CURVE_PRIVATE_KEY, &inner).expect("CurvePrivateKey");
        assert_eq!(secret.len(), alg.secret_len(), "{alg:?}");
    }
}

/// The identifiers, written as contents octets, are the ones their dotted
/// forms name.
#[test]
fn object_identifiers() {
    for (id, dotted) in [
        (ID_EC_PUBLIC_KEY, "1.2.840.10045.2.1"),
        (ID_ED25519, "1.3.101.112"),
        (PRIME256V1, "1.2.840.10045.3.1.7"),
        (SECP384R1, "1.3.132.0.34"),
        (SECP521R1, "1.3.132.0.35"),
        (RSA_ENCRYPTION, "1.2.840.113549.1.1.1"),
        (ID_RSASSA_PSS, "1.2.840.113549.1.1.10"),
        (ID_X25519, "1.3.101.110"),
        (ID_X448, "1.3.101.111"),
        (ID_ED448, "1.3.101.113"),
    ] {
        assert_eq!(Some(id), ObjectId::from_dotted_opt(dotted), "{dotted}");
    }
}

/// Names parse as OpenSSL spells them: short names in any case, NIST names
/// exactly (OpenSSL 3.0.22, 3.5.10 and 4.1.1 refuse `p-256` in
/// `ec_paramgen_curve`); `secp256r1` does not.
#[test]
fn algorithm_names() {
    for (name, algorithm) in [
        ("P-256", Algorithm::P256),
        ("prime256v1", Algorithm::P256),
        ("PRIME256V1", Algorithm::P256),
        ("P-384", Algorithm::P384),
        ("secp384r1", Algorithm::P384),
        ("SECP384R1", Algorithm::P384),
        ("Secp256k1", Algorithm::Secp256k1),
        ("P-521", Algorithm::P521),
        ("secp521r1", Algorithm::P521),
        ("ED25519", Algorithm::Ed25519),
        ("ed25519", Algorithm::Ed25519),
    ] {
        assert_eq!(name.parse::<Algorithm>().unwrap(), algorithm, "{name}");
    }
    for name in ["secp256r1", "P256", "p-256", "p-384", "p-521", "ec", ""] {
        assert_eq!(
            name.parse::<Algorithm>().err(),
            Some(Error::unsupported(format!("key algorithm {name}")))
        );
    }
}

/// The algorithm a type is, through the eliminator: `a.with(Name) == a` for
/// every `a` is the law that the eliminator picks the type `a` names.
struct Name;

impl WithKeyAlgorithm for Name {
    type Output = Algorithm;

    fn run<A>(self) -> Algorithm
    where
        A: KeyAlgorithm,
    {
        A::ALGORITHM
    }
}

#[test]
fn the_eliminator_names_its_type() {
    for alg in Algorithm::ALL {
        assert_eq!(alg.with(Name), alg);
    }
}

/// The run-time key and the typed key of one secret agree on every
/// operation: the dispatch of [`AnyPrivateKey`] and [`PublicKey`] is the
/// typed path. `None` when the secret is not a key.
struct Agrees<'a>(&'a [u8]);

impl WithKeyAlgorithm for Agrees<'_> {
    type Output = Option<()>;

    fn run<A>(self) -> Self::Output
    where
        A: KeyAlgorithm,
    {
        let typed = PrivateKey::<A>::from_secret(self.0).ok()?;
        let any = AnyPrivateKey::from_secret(A::ALGORITHM, self.0).unwrap();
        assert_eq!(any.algorithm(), A::ALGORITHM);
        assert_eq!(
            any.traditional_opt().map(|t| t.expose().to_vec()),
            A::traditional_opt(typed.key_pair(), typed.public_key_field())
                .map(|t| t.expose().to_vec())
        );
        assert_eq!(any.pkcs8().expose(), typed.pkcs8().expose());
        assert_eq!(any.public_key_field(), typed.public_key_field());
        assert_eq!(any.encode(), typed.encode());
        assert_eq!(any.secret().expose(), typed.secret().expose());
        assert_eq!(any.public_key_bytes(), typed.public_key_bytes());
        assert_eq!(
            PublicKey::from(&any),
            A::public_into_any(A::subject_public_key(typed.key_pair()))
        );
        assert_eq!(
            PublicKey::from(&any).public_key_bytes(),
            typed.public_key_bytes()
        );
        assert_eq!(PublicKey::from(&any).algorithm(), A::ALGORITHM);
        let signs = any.with_signing(SignsAsTyped(self.0));
        let exp_signs =
            !matches!(A::ALGORITHM, Algorithm::X25519 | Algorithm::X448);
        assert_eq!(signs.is_ok(), exp_signs);
        Some(())
    }
}

/// For a key that signs, the run-time key signs as the typed key of the
/// same secret: the signing eliminator is the typed path too.
struct SignsAsTyped<'a>(&'a [u8]);

impl WithSigningKey for SignsAsTyped<'_> {
    type Output = ();

    fn run<A>(self, _key: &PrivateKey<A>)
    where
        A: Signing,
    {
        let typed = PrivateKey::<A>::from_secret(self.0).unwrap();
        let any = AnyPrivateKey::from_secret(A::ALGORITHM, self.0).unwrap();
        let exp_algorithm = A::algorithm(A::DEFAULT);
        assert_eq!(any.default_signature_algorithm(), Ok(exp_algorithm));
        let signature = any.sign(exp_algorithm, b"m").unwrap();
        let exp_signature = typed.sign(A::DEFAULT, b"m").unwrap();
        assert_eq!(signature, exp_signature);
    }
}

/// The laws of [`KeyAlgorithm`], for one algorithm and one secret: `None`
/// when the secret is not a key.
struct Laws<'a>(&'a [u8]);

impl WithKeyAlgorithm for Laws<'_> {
    type Output = Option<()>;

    fn run<A>(self) -> Self::Output
    where
        A: KeyAlgorithm,
    {
        let pair = A::from_secret(self.0).ok()?;
        // from_secret(secret(p)) is p.
        let again = A::from_secret(A::secret(&pair).expose()).unwrap();
        assert_eq!(A::secret(&again).expose(), A::secret(&pair).expose());
        assert_eq!(A::public_key(&again), A::public_key(&pair));
        assert_eq!(A::secret(&pair).expose(), self.0);
        // pkcs8 decodes, and re-encodes to the same bytes, its public key
        // written or not; the public key is the secret's either way, and an
        // EC key written with its point reads back in its form, its type.
        for field in PublicKeyField::ALL {
            let pkcs8 = A::pkcs8(&pair, field);
            let read = AnyPrivateKey::decode(pkcs8.expose()).unwrap();
            assert_eq!(read.algorithm(), A::ALGORITHM);
            let public = A::public_into_any(A::subject_public_key(&pair));
            match field {
                PublicKeyField::Included => {
                    records_round_trip(pkcs8.expose());
                    assert_eq!(PublicKey::from(&read), public);
                }
                // Read without its point, a key is uncompressed: the same
                // point, as its own uncompressed type.
                PublicKeyField::Omitted => assert_eq!(
                    PublicKey::from(&read).public_key_bytes(),
                    AnyPrivateKey::from_secret(A::ALGORITHM, self.0)
                        .unwrap()
                        .public_key_bytes()
                ),
            }
            assert_eq!(read.pkcs8().expose(), pkcs8.expose());
            // traditional_opt round-trips through SEC 1, in DER and in PEM,
            // to the key whose PKCS#8 is pkcs8.
            if let Some(sec1) = A::traditional_opt(&pair, field) {
                let from_der = AnyPrivateKey::decode(sec1.expose()).unwrap();
                assert_eq!(from_der.public_key_field(), field);
                assert_eq!(from_der.pkcs8().expose(), pkcs8.expose());
                assert_eq!(
                    from_der.traditional_opt().map(|t| t.expose().to_vec()),
                    Some(sec1.expose().to_vec())
                );
                let block = pem::encode("EC PRIVATE KEY", sec1.expose());
                let from_pem =
                    AnyPrivateKey::from_pem(block.as_bytes()).unwrap();
                assert_eq!(from_pem.pkcs8().expose(), pkcs8.expose());
            }
        }
        // The key a SubjectPublicKeyInfo holds reads back to itself, in its
        // type, and as a run-time key.
        let public = A::subject_public_key(&pair);
        assert_eq!(A::read_public(&public.encode()).unwrap(), public);
        assert_eq!(
            A::read_public_any(&public.encode()).unwrap(),
            A::public_into_any(public)
        );
        Some(())
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// The laws of `KeyAlgorithm` and the dispatch, for every algorithm,
    /// over secrets: the first bytes of `bytes`, as many as the algorithm
    /// takes.
    #[test]
    fn key_algorithm_laws(bytes in prop::collection::vec(any::<u8>(), 66)) {
        for alg in Algorithm::ALL {
            let secret = &bytes[..alg.secret_len()];
            let laws = alg.with(Laws(secret));
            prop_assert_eq!(laws, alg.with(Agrees(secret)));
        }
        // The compressed EC types obey the laws too, for the same secrets.
        compressed_laws::<P256>(&bytes[..32])?;
        compressed_laws::<P384>(&bytes[..48])?;
        compressed_laws::<P521>(&bytes)?;
        compressed_laws::<Secp256k1>(&bytes[..32])?;
    }
}

/// The laws for the curve `C`'s compressed type, which no run-time
/// algorithm names (keys of it come from their encodings): they hold
/// exactly for the secrets they hold for in the uncompressed type.
fn compressed_laws<C>(secret: &[u8]) -> Result<(), TestCaseError>
where
    C: NamedCurve,
{
    prop_assert_eq!(
        Laws(secret).run::<Ec<C, Compressed>>(),
        Laws(secret).run::<Ec<C, Uncompressed>>()
    );
    Ok(())
}

/// Every Ed25519 public key a typed key gives is `ED25519_KEY_LEN` bytes,
/// which [`crate::Ed25519PublicKey`]'s conversion from it relies on.
#[test]
fn ed25519_public_keys_are_32_bytes() {
    for seed in 0..=u8::MAX {
        let key = PrivateKey::<Ed25519>::from_secret(&[seed; 32]).unwrap();
        assert_eq!(key.public_key().as_bytes().len(), ED25519_KEY_LEN);
        assert_eq!(key.public_key_bytes().len(), ED25519_KEY_LEN);
    }
}

/// An X25519, an X448 and an Ed448 key OpenSSL 4.1.1 generated
/// (`genpkey`), with the SubjectPublicKeyInfo `pkey -pubout -outform DER`
/// wrote for each: the key reads, gives OpenSSL's public key, and
/// re-encodes to OpenSSL's PKCS#8, byte for byte.
#[test]
fn curve_keys_as_openssl() {
    for (exp_algorithm, pkcs8, exp_spki) in [
        (
            Algorithm::X25519,
            concat!(
                "302e020100300506032b656e04220420082353dec38707d05ae1e53e123eecf0",
                "5f83557e00e49191314d439c31b3fa51",
            ),
            concat!(
                "302a300506032b656e032100f9c9898b11ac59ee8a33208f21b0e4287aed612a",
                "66c020e0d51a119f68674d5c",
            ),
        ),
        (
            Algorithm::X448,
            concat!(
                "3046020100300506032b656f043a0438f89f55a70bd4651646e7da7cd75f4ebc",
                "e4d90da71f8eec540112f20c0b336a34f24933ba8b2e4d6578980c5927d6329e",
                "5b990dfdadf22980",
            ),
            concat!(
                "3042300506032b656f033900bed8d87a0a95f96b3237fd92c630b9e9dc67906d",
                "d67932c9b2d9e55b48ccb16a47e703c6e1c8458ea7c0f3be78d189b39dafdc77",
                "893936bf",
            ),
        ),
        (
            Algorithm::Ed448,
            concat!(
                "3047020100300506032b6571043b0439c37e0672e668d131fea02643cba9c84f",
                "c192be44624660da147058c23e0e779e76e4ac75689bf6ea77c3fac277668665",
                "2d4009075cdc00cbc7",
            ),
            concat!(
                "3043300506032b6571033a00056ef9b484b245237c330221563e2b66c977db3f",
                "2fd0d8377e10c0cdbbfbcd6928128d0e74baab0094bffb7770cf880f3c8ec49d",
                "70f532b480",
            ),
        ),
    ] {
        let exp_pkcs8 = hex(pkcs8);
        let key = AnyPrivateKey::decode(&exp_pkcs8).unwrap();
        let algorithm = key.algorithm();
        let spki = PublicKey::from(&key).encode();
        let encoded = key.encode();
        assert_eq!(algorithm, exp_algorithm);
        assert_eq!(spki, hex(exp_spki), "{exp_algorithm:?}");
        assert_eq!(encoded, exp_pkcs8, "{exp_algorithm:?}");
    }
}

/// `in_form` re-expresses an EC key's point and nothing else: there and
/// back gives the key's encodings, the compressed public key is the SEC 1
/// compression of the point (its x-coordinate after the parity of y), and
/// the public key commutes with the change of form; a key that is not EC
/// comes back as it was. `with_public_key_field` leaves the key and only
/// drops the public key from its encodings.
#[test]
fn point_forms_and_the_public_key_field() {
    let mut randomness = SeededRandomness::numbered(7);
    for algorithm in Algorithm::ALL {
        let key = AnyPrivateKey::generate(algorithm, &mut randomness).unwrap();
        let pkcs8 = key.pkcs8().expose().to_vec();
        let point = key.public_key_bytes();
        let public = PublicKey::from(&key);
        let compressed =
            AnyPrivateKey::from_secret(algorithm, key.secret().expose())
                .unwrap()
                .in_form(Form::Compressed);
        assert_eq!(
            PublicKey::from(&compressed),
            public.clone().in_form(Form::Compressed),
            "{algorithm:?}: the public key commutes with the form"
        );
        let short = compressed.public_key_bytes();
        if algorithm.ec_parameters_opt().is_none() {
            assert_eq!(compressed.pkcs8().expose(), pkcs8.as_slice());
            assert_eq!(public.clone().in_form(Form::Compressed), public);
            continue;
        }
        let width = (point.len() - 1) / 2;
        assert_eq!(short.len(), 1 + width, "{algorithm:?}");
        assert_eq!(short[0], 0x02 | (point[2 * width] & 1), "{algorithm:?}");
        assert_eq!(short[1..], point[1..=width], "{algorithm:?}");
        let back = compressed.in_form(Form::Uncompressed);
        assert_eq!(back.pkcs8().expose(), pkcs8.as_slice(), "{algorithm:?}");
        let without = back.with_public_key_field(PublicKeyField::Omitted);
        assert_eq!(without.public_key_field(), PublicKeyField::Omitted);
        assert_eq!(without.public_key_bytes(), point, "{algorithm:?}");
        let sec1 = without.der(PrivateKeyDer::Traditional);
        let read = AnyPrivateKey::decode(sec1.expose()).unwrap();
        assert_eq!(read.public_key_field(), PublicKeyField::Omitted);
    }
}

/// The ECParameters of a curve as `openssl ec -param_out` writes them in
/// DER: P-256's is its OID, `BggqhkjOPQMBBw==` in OpenSSL 3.5.10's PEM; a
/// key that is not EC has none.
#[test]
fn ec_parameters() {
    assert_eq!(
        Algorithm::P256
            .ec_parameters_opt()
            .map(|p| p.as_bytes().to_vec()),
        Some(hex("06082a8648ce3d030107"))
    );
    assert_eq!(Algorithm::Ed25519.ec_parameters_opt(), None);
}
