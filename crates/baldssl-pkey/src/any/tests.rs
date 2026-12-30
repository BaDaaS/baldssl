//! Keys of any type: read by label, by algorithm and by structure, as
//! OpenSSL tells them apart, with the RSA key of `rsa`'s tests.

use baldssl_core::{
    Error,
    encoding::{Decodable, Encodable},
    pem::{self, Pem},
    text::Text,
};
use baldssl_crypto::{
    hash::Algorithm as Hash,
    keys::rsa::{RsaKeyParameters, TWO_PRIMES},
    randomness::SeededRandomness,
    signature::{
        SignatureAlgorithm,
        rsa::pss::{PssParameters, SaltLength},
    },
};
use baldssl_math::bignum::BigUint;
use baldssl_test_utils::hex;

use super::{KeySpec, Pkey, PkeyGenerationVartime as _, PkeyPublic, PkeyType};
use crate::{
    Algorithm, AnyPrivateKey, PrivateKeyDer, PublicKey,
    RsaGenerationVartime as _, RsaPrivateKey, RsaPublicKey, SignatureCheck,
    rsa::tests::{LAYOUT_3_5, LAYOUT_4_1, assert_same, key},
};

/// The `SubjectPublicKeyInfo` of the 512-bit key of `rsa`'s tests, as
/// `openssl pkey -pubout -outform DER` writes it (3.5.9 and 4.1.0 agree).
const SPKI: &str = concat!(
    "305c300d06092a864886f70d0101010500034b003048024100a53f97337150de",
    "096cc71601a2bf8253955a91eaac6954eb7ff43e8ae0234a4477dc7aeb8ae297",
    "51c5681510c17e81cca1ad245088647c7cf1f1ff7d4bef238d0203010001",
);

/// `openssl pkey -pubin -noout -text` of it, 3.5.9.
const PUB_TEXT_3_5: &str = concat!(
    "Public-Key: (512 bit)\n",
    "Modulus:\n",
    "    00:a5:3f:97:33:71:50:de:09:6c:c7:16:01:a2:bf:\n",
    "    82:53:95:5a:91:ea:ac:69:54:eb:7f:f4:3e:8a:e0:\n",
    "    23:4a:44:77:dc:7a:eb:8a:e2:97:51:c5:68:15:10:\n",
    "    c1:7e:81:cc:a1:ad:24:50:88:64:7c:7c:f1:f1:ff:\n",
    "    7d:4b:ef:23:8d\n",
    "Exponent: 65537 (0x10001)\n",
);

/// The same, 4.1.0.
const PUB_TEXT_4_1: &str = concat!(
    "Public-Key: (512 bit)\n",
    "Modulus:\n",
    "    a5:3f:97:33:71:50:de:09:6c:c7:16:01:a2:bf:82:53:\n",
    "    95:5a:91:ea:ac:69:54:eb:7f:f4:3e:8a:e0:23:4a:44:\n",
    "    77:dc:7a:eb:8a:e2:97:51:c5:68:15:10:c1:7e:81:cc:\n",
    "    a1:ad:24:50:88:64:7c:7c:f1:f1:ff:7d:4b:ef:23:8d\n",
    "Exponent: 65537 (0x10001)\n",
);

/// The RSA key of `rsa`'s tests, in its four forms: PKCS#8 and
/// traditional, PEM and DER, all read as the same RSA key.
#[test]
fn rsa_in_every_form() {
    let key = key();
    let pkcs8_pem = key.to_pem();
    let traditional_pem =
        pem::encode("RSA PRIVATE KEY", key.traditional().expose());

    let forms = [
        Pkey::from_pem(pkcs8_pem.as_bytes()),
        Pkey::from_pem(traditional_pem.as_bytes()),
        Pkey::decode(key.pkcs8().expose()),
        Pkey::decode(key.traditional().expose()),
    ];

    for read in forms {
        let Ok(Pkey::Rsa(read)) = read else {
            panic!("not read as RSA: {read:?}");
        };
        assert_same(&read, &key);
    }
}

/// A key of any type writes and prints what the key it holds does.
#[test]
fn rsa_operations_commute() {
    let key = key();
    let exp_pem = key.to_pem();
    let exp_traditional = key.traditional();
    let exp_pkcs8 = key.pkcs8();
    let exp_text = key.to_text(LAYOUT_4_1).unwrap();

    let pkey = Pkey::Rsa(key);
    let traditional = pkey.der(PrivateKeyDer::Traditional);
    let pkcs8 = pkey.der(PrivateKeyDer::Pkcs8);

    assert_eq!(pkey.to_pem(), exp_pem);
    assert_eq!(traditional.expose(), exp_traditional.expose());
    assert_eq!(pkcs8.expose(), exp_pkcs8.expose());
    assert_eq!(pkey.to_text(LAYOUT_4_1).unwrap(), exp_text);
}

/// The public key: OpenSSL's `SubjectPublicKeyInfo` byte for byte, read
/// back as RSA, and its text as both release lines print it.
#[test]
fn rsa_public() {
    let exp_der = hex(SPKI);

    let public = Pkey::Rsa(key()).public_key();
    let der = public.encode();
    let from_der = PkeyPublic::decode(&exp_der).unwrap();
    let from_pem = PkeyPublic::from_pem(public.to_pem().as_bytes()).unwrap();

    assert!(matches!(public, PkeyPublic::Rsa(_)));
    assert_eq!(der, exp_der);
    assert_eq!(from_der, public);
    assert_eq!(from_pem, public);
    for (layout, exp_text) in
        [(LAYOUT_3_5, PUB_TEXT_3_5), (LAYOUT_4_1, PUB_TEXT_4_1)]
    {
        let text = String::from_utf8(public.to_text(layout).unwrap()).unwrap();
        assert_eq!(text, exp_text);
    }
}

/// An RSA public key's reader refuses each departure from what its writer
/// writes but the parameters, which it reads whatever they are (see the
/// RSA module's `is_rsa_encryption`): trailing bytes, a non-minimal and a
/// negative modulus.
#[test]
fn rsa_public_refusals() {
    let der = hex(SPKI);
    // The offset in SPKI of the zero byte that keeps the modulus, whose top
    // bit is set, non-negative.
    let sign_byte = 24;
    let with = |at: usize, byte: u8| {
        let mut changed = der.clone();
        changed[at] = byte;
        changed
    };
    let refused = [
        with(sign_byte, 0x80),
        with(sign_byte + 1, 0x7f),
        [&der[..], &[0]].concat(),
    ];

    for changed in refused {
        let read = RsaPublicKey::decode(&changed);
        assert!(read.is_err(), "{changed:02x?}");
    }
}

/// A traditional key under a PKCS#8 label is not one, and an EC key's label
/// does not make an RSA key one.
#[test]
fn rsa_under_another_label() {
    let traditional = key().traditional();
    for label in ["PRIVATE KEY", "EC PRIVATE KEY"] {
        let mislabelled = pem::encode(label, traditional.expose());
        let read = Pkey::from_pem(mislabelled.as_bytes());
        assert!(read.is_err(), "{label}");
    }
}

/// The other keys stay typed.
#[test]
fn typed_keys() {
    for algorithm in Algorithm::ALL {
        let key = AnyPrivateKey::generate(
            algorithm,
            &mut SeededRandomness::numbered(1),
        )
        .unwrap();
        let exp_public = PkeyPublic::Typed(PublicKey::from(&key));

        let from_pem = Pkey::from_pem(key.to_pem().as_bytes()).unwrap();
        let from_der = Pkey::decode(&key.encode()).unwrap();
        let public = PkeyPublic::decode(&exp_public.encode()).unwrap();

        assert!(matches!(from_pem, Pkey::Typed(_)));
        assert!(matches!(from_der, Pkey::Typed(_)));
        assert_eq!(from_pem.public_key(), exp_public);
        assert_eq!(public, exp_public);
    }
}

/// What is not a key keeps the reason: no block, an encrypted key in either
/// PEM form, and DER of no key.
#[test]
fn errors() {
    let encrypted = pem::encode("ENCRYPTED PRIVATE KEY", &[0x30, 0x00]);
    let headers = "-----BEGIN RSA PRIVATE KEY-----\n\
        Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n\
        -----END RSA PRIVATE KEY-----\n";

    let none = Pkey::from_pem(b"no key here");
    let pkcs8 = Pkey::from_pem(encrypted.as_bytes());
    let traditional = Pkey::from_pem(headers.as_bytes());
    let empty = Pkey::decode(&[0x30, 0x00]);

    assert!(matches!(none, Err(Error::Pem(_))));
    assert!(matches!(pkcs8, Err(Error::Unsupported(_))));
    assert!(matches!(traditional, Err(Error::Unsupported(_))));
    assert!(empty.is_err());
}

/// An RSA key through the sum: it signs with PKCS#1 v1.5, and its public
/// key checks the signature. Any bytes are one, which verifies or not, a
/// short one included.
#[test]
fn rsa_signatures() {
    let key = Pkey::Rsa(key());
    let public = key.public_key();
    let message = b"abc";
    let pkcs1 = SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256);
    let pss = SignatureAlgorithm::RsaPss(PssParameters {
        hash: Hash::Sha256,
        mgf1: Hash::Sha256,
        salt_length: SaltLength::Auto,
    });

    let signature = key.sign(pkcs1, message).unwrap();

    assert_eq!(signature.len(), public.max_signature_len().unwrap());
    let short = signature.get(..10).unwrap();
    for (algorithm, message, signature, exp_check) in [
        (pkcs1, &b"abc"[..], &signature[..], SignatureCheck::Verified),
        (pkcs1, b"abd", &signature, SignatureCheck::Failed),
        (pkcs1, b"abc", short, SignatureCheck::Failed),
        (pss, b"abc", &signature, SignatureCheck::Failed),
    ] {
        let check = public.check_signature(algorithm, message, signature);
        assert_eq!(check, Ok(exp_check), "{algorithm:?}");
    }
    assert!(key.sign(pss, message).is_err());
}

/// Every key names its type, and signs and checks with its own algorithms
/// only, as [`PkeyPublic::signs_with`] says.
#[test]
fn keys_and_algorithms() {
    let typed = |algorithm| {
        let key = AnyPrivateKey::generate(
            algorithm,
            &mut SeededRandomness::numbered(2),
        )
        .unwrap();
        let signing = key.default_signature_algorithm().unwrap();
        (Pkey::Typed(key), signing)
    };
    let pkcs1 = SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256);
    let keys = [
        (typed(Algorithm::P256), "EC"),
        (typed(Algorithm::P521), "EC"),
        (typed(Algorithm::Ed25519), "ED25519"),
        ((Pkey::Rsa(key()), pkcs1), "RSA"),
    ];
    let algorithms = [
        SignatureAlgorithm::Ecdsa(Hash::Sha256),
        SignatureAlgorithm::Ed25519,
        pkcs1,
    ];
    for ((key, own), exp_name) in &keys {
        let public = key.public_key();
        assert_eq!(key.key_type().name(), *exp_name);
        assert_eq!(public.key_type(), key.key_type());
        for algorithm in algorithms {
            let exp_signs = algorithm == *own;
            let signed = key.sign(algorithm, b"abc");
            let check = public.check_signature(algorithm, b"abc", b"");
            assert_eq!(public.signs_with(algorithm), exp_signs);
            assert_eq!(signed.is_ok(), exp_signs, "{algorithm:?}");
            assert_eq!(check.is_ok(), exp_signs, "{algorithm:?}");
        }
        let signature = key.sign(*own, b"abc").unwrap();
        assert!(public.verify(*own, b"abc", &signature));
        assert!(signature.len() <= public.max_signature_len().unwrap());
    }
}

/// Generating a key through the run-time spec gives the key the typed
/// path gives from the same randomness, for every typed algorithm and for
/// RSA, and of the type the spec names.
#[test]
fn generation_is_the_typed_generation() {
    for algorithm in Algorithm::ALL {
        let spec = KeySpec::Typed(algorithm);
        let key = Pkey::generate_vartime(
            &spec,
            &mut SeededRandomness::numbered(1),
            &mut (),
        )
        .unwrap();
        let typed = AnyPrivateKey::generate(
            algorithm,
            &mut SeededRandomness::numbered(1),
        )
        .unwrap();
        assert_eq!(key.key_type(), PkeyType::from(algorithm));
        assert_eq!(
            key.der(PrivateKeyDer::Pkcs8).expose(),
            typed.der(PrivateKeyDer::Pkcs8).expose()
        );
    }
    let parameters = RsaKeyParameters {
        bits: RSA_BITS,
        e: BigUint::from(RSA_F4),
        primes: TWO_PRIMES,
    };
    let key = Pkey::generate_vartime(
        &KeySpec::Rsa(parameters.clone()),
        &mut SeededRandomness::numbered(1),
        &mut (),
    )
    .unwrap();
    let typed = RsaPrivateKey::generate_vartime(
        &parameters,
        &mut SeededRandomness::numbered(1),
        &mut (),
    )
    .unwrap();
    assert_eq!(key.key_type(), PkeyType::Rsa);
    assert_eq!(
        key.der(PrivateKeyDer::Pkcs8).expose(),
        typed.pkcs8().expose()
    );
}

/// The smallest RSA key OpenSSL generates, in bits, which keeps the test
/// fast (`RSA_MIN_MODULUS_BITS`, `include/openssl/rsa.h`).
const RSA_BITS: usize = 512;
/// The public exponent `RSA_F4` (`include/openssl/rsa.h`).
const RSA_F4: u64 = 65_537;

/// A public key's bytes are the `subjectPublicKey` of its encoding, for a
/// typed key and for an RSA key, and the public key of a private key is
/// [`Pkey::public_key`].
#[test]
fn public_key_bytes_are_the_subject_public_key() {
    let rsa = Pkey::Rsa(key());
    let typed = Pkey::Typed(
        AnyPrivateKey::generate(
            Algorithm::P256,
            &mut SeededRandomness::numbered(1),
        )
        .unwrap(),
    );
    for private in [rsa, typed] {
        let public = PkeyPublic::from(&private);
        assert_eq!(public, private.public_key());
        let spki = crate::asn1::SubjectPublicKeyInfo::decode(&public.encode())
            .unwrap();
        assert_eq!(public.public_key_bytes(), spki.key);
    }
}

/// The conversions into the keys of any type are their variants, and
/// commute with taking the public key: the public key of a converted
/// private key is the converted public key.
#[test]
fn conversions_commute_with_the_public_key() {
    let typed = AnyPrivateKey::generate(
        Algorithm::Ed25519,
        &mut SeededRandomness::numbered(1),
    )
    .unwrap();
    let typed_public = PublicKey::from(&typed);
    assert_eq!(
        Pkey::from(typed).public_key(),
        PkeyPublic::from(typed_public)
    );
    let rsa_public = RsaPublicKey::from(&key());
    assert_eq!(Pkey::from(key()).public_key(), PkeyPublic::from(rsa_public));
}

/// The default signature algorithm: the typed key's, and RSASSA-PKCS1-v1_5
/// with SHA-256 for an RSA key, as OpenSSL signs by default.
#[test]
fn default_signature_algorithms() {
    assert_eq!(
        Pkey::Rsa(key()).default_signature_algorithm().unwrap(),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256)
    );
    let ec = AnyPrivateKey::generate(
        Algorithm::P256,
        &mut SeededRandomness::numbered(1),
    )
    .unwrap();
    assert_eq!(
        Pkey::from(ec).default_signature_algorithm().unwrap(),
        SignatureAlgorithm::Ecdsa(Hash::Sha256)
    );
    let x25519 = AnyPrivateKey::generate(
        Algorithm::X25519,
        &mut SeededRandomness::numbered(1),
    )
    .unwrap();
    assert!(Pkey::from(x25519).default_signature_algorithm().is_err());
}

/// A key from a secret is the typed key from it, and two secrets give two
/// keys.
#[test]
fn from_secret_is_the_typed_key() {
    let key = Pkey::from_secret(Algorithm::Ed25519, &[1; 32]).unwrap();
    let typed =
        AnyPrivateKey::from_secret(Algorithm::Ed25519, &[1; 32]).unwrap();
    assert_eq!(
        key.der(PrivateKeyDer::Pkcs8).expose(),
        typed.der(PrivateKeyDer::Pkcs8).expose()
    );
    let other = Pkey::from_secret(Algorithm::Ed25519, &[2; 32]).unwrap();
    assert_ne!(key.public_key(), other.public_key());
    assert!(Pkey::from_secret(Algorithm::Ed25519, &[1; 31]).is_err());
}
