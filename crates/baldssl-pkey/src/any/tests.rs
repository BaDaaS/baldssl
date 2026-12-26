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
    randomness::SeededRandomness,
    signature::{
        SignatureAlgorithm,
        rsa::pss::{PssParameters, SaltLength},
    },
};
use baldssl_test_utils::hex;

use super::{Pkey, PkeyPublic, RSA_PSS_PUBLIC_KEY_LABEL};
use crate::{
    Algorithm, AnyPrivateKey, Pkcs1PublicKey, PrivateKeyDer, PublicKey,
    RsaPublicKey, SignatureCheck,
    rsa::tests::{LAYOUT_3_5, LAYOUT_4_1, assert_same, key},
    rsa_pss::tests::RESTRICTED as RSA_PSS_RESTRICTED,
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

    let public = Pkey::Rsa(key()).public();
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
        (
            with(sign_byte, 0x80),
            baldssl_core::der::DerError::UnexpectedValue,
        ),
        (
            with(sign_byte + 1, 0x7f),
            baldssl_core::der::DerError::InvalidInteger,
        ),
        (
            [&der[..], &[0]].concat(),
            baldssl_core::der::DerError::TrailingData,
        ),
    ];

    for (changed, error) in refused {
        let read = RsaPublicKey::decode(&changed);
        assert_eq!(read.err(), Some(Error::Der(error)), "{changed:02x?}");
    }
}

/// The `RSAPublicKey` of the 512-bit key of `rsa`'s tests, as `openssl rsa
/// -RSAPublicKey_out -outform DER` writes it (3.5.10).
const PKCS1: &str = concat!(
    "3048024100a53f97337150de096cc71601a2bf8253955a91eaac6954eb7ff43e8a",
    "e0234a4477dc7aeb8ae29751c5681510c17e81cca1ad245088647c7cf1f1ff7d4b",
    "ef238d0203010001",
);

/// The same in PEM, as `openssl rsa -RSAPublicKey_out` writes it (3.5.10).
const PKCS1_PEM: &str = "-----BEGIN RSA PUBLIC KEY-----
MEgCQQClP5czcVDeCWzHFgGiv4JTlVqR6qxpVOt/9D6K4CNKRHfceuuK4pdRxWgV
EMF+gcyhrSRQiGR8fPHx/31L7yONAgMBAAE=
-----END RSA PUBLIC KEY-----
";

/// The `RSAPublicKey` of the restricted RSA-PSS key of `rsa_pss`'s tests,
/// as `openssl rsa -pubin -RSAPublicKey_out` writes it in PEM (3.5.10).
const PSS_PKCS1_PEM: &str = "-----BEGIN RSA-PSS PUBLIC KEY-----
MIGJAoGBAPBtmZMltyvot4h/vq/UWs1jfYqkgjmKKJ3MdTpc4pERtbe6RMgA4I68
YlKhduwRkVqvB6KmE3GDFyu2yG8qsFgsV3QwpPwzfPPtpPH3/ira27Gmd7LElXBQ
maAHLmuFLVlI/ta4PIECmR4GmzQysFCIKf86yptt1S2LP0aaaP8nAgMBAAE=
-----END RSA-PSS PUBLIC KEY-----
";

/// An RSA key's `RSAPublicKey`: OpenSSL's bytes, in DER and in PEM, and a
/// public key file in either form, or a SubjectPublicKeyInfo, is read as
/// the same key.
#[test]
fn rsa_pkcs1_public() {
    let exp_der = hex(PKCS1);
    let public = Pkey::Rsa(key()).public();
    let PkeyPublic::Rsa(rsa) = &public else {
        panic!("not RSA: {public:?}");
    };

    let pkcs1 = Pkcs1PublicKey::from(rsa);
    let read = [
        PkeyPublic::read_der(&exp_der),
        PkeyPublic::read_der(&hex(SPKI)),
        PkeyPublic::read_pem(PKCS1_PEM.as_bytes()),
        PkeyPublic::read_pem(public.to_pem().as_bytes()),
        PkeyPublic::from_pkcs1(&exp_der),
    ];

    assert_eq!(pkcs1.encode(), exp_der);
    assert_eq!(pkcs1.to_pem(), PKCS1_PEM);
    assert_eq!(RsaPublicKey::from(pkcs1), *rsa);
    for read in read {
        assert_eq!(read.unwrap(), public);
    }
}

/// An RSA-PSS key's `RSAPublicKey` leaves its restrictions out, and OpenSSL
/// writes it under its own label.
#[test]
fn rsa_pss_pkcs1_public() {
    let pss = PkeyPublic::decode(&hex(RSA_PSS_RESTRICTED)).unwrap();
    let PkeyPublic::RsaPss(pss) = pss else {
        panic!("not RSA-PSS: {pss:?}");
    };

    let pkcs1 = Pkcs1PublicKey::from(pss.key()).encode();
    let pem = pem::encode(RSA_PSS_PUBLIC_KEY_LABEL, &pkcs1);

    assert_eq!(pem, PSS_PKCS1_PEM);
}

/// A 512-bit RSA-PSS private key without restrictions, as `openssl genpkey
/// -algorithm RSA-PSS` makes it (3.5.10).
const RSA_PSS_PRIVATE: &str = "-----BEGIN PRIVATE KEY-----
MIIBUwIBADALBgkqhkiG9w0BAQoEggE/MIIBOwIBAAJBALMKucDqQIsW3sMaNJQY
LQ0h8ceNQSXCEmWN+2M9pLFeaq1Ax6pqy50WkiVXp6VOfhDmW7nF1Dv+cR8YHR5V
9XkCAwEAAQJAX3NZYmLAdCaGLid7XnShF/4/wu4ojDOx0RhnrBnCAph6E20+CsYs
9wqvyG9jQ7TF2Ea8PLdtq7hH/89vMAAiPQIhANwwlu4l0lqder7imrjcE/5eCL+b
VXZa03ur7RqXfMSnAiEA0Cj6lUQspc2PZHtnesENHkreVrp2tYgz+v7rzKPxGN8C
IQC1dwn8TIlXCrANPv3aWe3UVbUKDD9bojDmnGN05eH6wwIgcxs19fSM++J/uIDE
6Ax4xJeB+1OA8UEv/UuZ+L9vQuECIQCEqyuhH9gtiDtLu2nEyamlMlc6w/9uYM1z
Ce6pBSfLVg==
-----END PRIVATE KEY-----
";

/// An RSA-PSS private key, in PEM or DER, is reported unsupported, not as
/// a key that does not decode.
#[test]
fn rsa_pss_private_keys_are_unsupported() {
    let block = pem::decode_first(RSA_PSS_PRIVATE.as_bytes(), &["PRIVATE KEY"])
        .unwrap();
    let exp = Some(Error::unsupported("RSA-PSS private keys"));

    let from_pem = Pkey::from_pem(RSA_PSS_PRIVATE.as_bytes());
    let from_der = Pkey::decode(&block.contents);

    assert_eq!(from_pem.err(), exp);
    assert_eq!(from_der.err(), exp);
}

/// `RSAPublicKey`'s reader is the inverse of its writer on what it writes
/// and refuses each departure: trailing bytes, a non-minimal and a negative
/// modulus; a public key file that is neither form keeps the
/// SubjectPublicKeyInfo's reason.
#[test]
fn rsa_pkcs1_public_refusals() {
    let der = hex(PKCS1);
    // The offset of the zero byte that keeps the modulus non-negative.
    let sign_byte = 4;
    let with = |at: usize, byte: u8| {
        let mut changed = der.clone();
        changed[at] = byte;
        changed
    };
    let refused = [
        (
            with(sign_byte, 0x80),
            baldssl_core::der::DerError::UnexpectedValue,
        ),
        (
            with(sign_byte + 1, 0x7f),
            baldssl_core::der::DerError::InvalidInteger,
        ),
        (
            [&der[..], &[0]].concat(),
            baldssl_core::der::DerError::TrailingData,
        ),
    ];

    let round_trip = Pkcs1PublicKey::decode(&der).unwrap().encode();
    let neither = PkeyPublic::read_der(&[0x30, 0x00]);
    let no_block = PkeyPublic::read_pem(b"no key here");

    assert_eq!(round_trip, der);
    for (changed, error) in refused {
        let read = Pkcs1PublicKey::decode(&changed);
        assert_eq!(read.err(), Some(Error::Der(error)), "{changed:02x?}");
    }
    assert_eq!(
        neither.err(),
        Some(Error::Der(baldssl_core::der::DerError::UnexpectedEnd))
    );
    assert_eq!(
        no_block.err(),
        Some(Error::Pem(baldssl_core::pem::PemError::NoBlock))
    );
}

/// A traditional key under a PKCS#8 label is not one, and an EC key's label
/// does not make an RSA key one.
#[test]
fn rsa_under_another_label() {
    let traditional = key().traditional();
    // Under PRIVATE KEY it is read as PKCS#8, whose AlgorithmIdentifier
    // (a SEQUENCE) is the INTEGER n here; under EC PRIVATE KEY as an
    // ECPrivateKey, whose version must be 1.
    for (label, error) in [
        (
            "PRIVATE KEY",
            Error::Der(baldssl_core::der::DerError::UnexpectedTag {
                expected: 0x30,
                found: Some(0x02),
            }),
        ),
        ("EC PRIVATE KEY", Error::invalid("ECPrivateKey: version 0")),
    ] {
        let mislabelled = pem::encode(label, traditional.expose());
        let read = Pkey::from_pem(mislabelled.as_bytes());
        assert_eq!(read.err(), Some(error), "{label}");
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
        assert_eq!(from_pem.public(), exp_public);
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

    assert_eq!(
        none.err(),
        Some(Error::Pem(baldssl_core::pem::PemError::NoBlock))
    );
    assert_eq!(
        pkcs8.err(),
        Some(Error::unsupported(
            "encrypted private keys (ENCRYPTED PRIVATE KEY)"
        ))
    );
    assert_eq!(
        traditional.err(),
        Some(Error::unsupported(
            "encrypted PEM keys (Proc-Type and DEK-Info headers)"
        ))
    );
    assert_eq!(
        empty.err(),
        Some(Error::Der(baldssl_core::der::DerError::UnexpectedEnd))
    );
}

/// An RSA key through the sum: it signs with PKCS#1 v1.5, and its public
/// key checks the signature. Any bytes are one, which verifies or not, a
/// short one included.
#[test]
fn rsa_signatures() {
    let key = Pkey::Rsa(key());
    let public = key.public();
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
    assert_eq!(
        key.sign(pss, message).err(),
        Some(Error::invalid("not an algorithm the key signs with"))
    );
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
        let public = key.public();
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
