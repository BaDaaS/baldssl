//! RSA private keys against OpenSSL: the encodings it writes read back
//! and re-encode byte for byte, `-text` is its own on both release lines,
//! and the records refuse what their writers never write.

use baldssl_core::{
    encoding::{Decodable, Encodable},
    pem::{self, Pem},
    text::Text,
};
use baldssl_crypto::{
    keys::rsa::RsaKeyParameters, randomness::SeededRandomness,
};
use baldssl_math::{
    algebra::{natural::NaturalVartime, neutral::Zero},
    bignum::BigUint,
};
use proptest::prelude::*;

use super::{RsaGenerationVartime, RsaPrivateKey, RsaPrivateKeyRecord};
use crate::{
    BnSignByte, EcKeySize, KeyLayout, PKEY_INDENT, asn1::PrivateKeyRecord,
};

fn hex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// A 512-bit key `openssl genpkey -algorithm RSA -pkeyopt
/// rsa_keygen_bits:512` generated (3.5.9), in PEM: PKCS#8.
const PEM: &str = concat!(
    "-----BEGIN PRIVATE KEY-----\n",
    "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEApT+XM3FQ3glsxxYB\n",
    "or+CU5VakeqsaVTrf/Q+iuAjSkR33HrriuKXUcVoFRDBfoHMoa0kUIhkfHzx8f99\n",
    "S+8jjQIDAQABAkEAhQ/jjMTePSyRru4FeyuCohNNztmM43RB/dKK2gEJ6a5VCuPZ\n",
    "/y0hMlK55b/9A2oVAxQWWI2Ac2f+i4Z1z2WY8QIhANMyM/ENU53rHVBkGAVWsMMN\n",
    "GXsy4wjqV8JOnjAPDifDAiEAyE4GdIJMH/W5cFjPHnDbxBGcwRio51+7HPRKdNos\n",
    "Im8CIQCZwrkyTMON+7lR6C3c5Sq4N3dPzNKikQrnuplM4AksRQIhALSc1mk8DBRN\n",
    "Z7aL/cZ/EUrMbsIW0EZBJeFHzdNr3pv1AiBKbLPK6YQMXJ1LdSBjM1vQ3Jqgf+yK\n",
    "0BH3DkkxZ0eGRw==\n",
    "-----END PRIVATE KEY-----\n",
);

/// Its PKCS#8 DER, as `openssl pkey -outform DER` writes it in 4.1.0 (and
/// 3.5.9 in PEM).
const PKCS8: &str = concat!(
    "30820156020100300d06092a864886f70d0101010500048201403082013c0201",
    "00024100a53f97337150de096cc71601a2bf8253955a91eaac6954eb7ff43e8a",
    "e0234a4477dc7aeb8ae29751c5681510c17e81cca1ad245088647c7cf1f1ff7d",
    "4bef238d0203010001024100850fe38cc4de3d2c91aeee057b2b82a2134dced9",
    "8ce37441fdd28ada0109e9ae550ae3d9ff2d213252b9e5bffd036a1503141658",
    "8d807367fe8b8675cf6598f1022100d33233f10d539deb1d5064180556b0c30d",
    "197b32e308ea57c24e9e300f0e27c3022100c84e0674824c1ff5b97058cf1e70",
    "dbc4119cc118a8e75fbb1cf44a74da2c226f02210099c2b9324cc38dfbb951e8",
    "2ddce52ab837774fccd2a2910ae7ba994ce0092c45022100b49cd6693c0c144d",
    "67b68bfdc67f114acc6ec216d0464125e147cdd36bde9bf502204a6cb3cae984",
    "0c5c9d4b752063335bd0dc9aa07fec8ad011f70e493167478647",
);

/// Its traditional `RSAPrivateKey`, as `openssl pkey -outform DER` writes
/// it in 3.5.9 (and `-traditional` in both lines).
const TRADITIONAL: &str = concat!(
    "3082013c020100024100a53f97337150de096cc71601a2bf8253955a91eaac69",
    "54eb7ff43e8ae0234a4477dc7aeb8ae29751c5681510c17e81cca1ad24508864",
    "7c7cf1f1ff7d4bef238d0203010001024100850fe38cc4de3d2c91aeee057b2b",
    "82a2134dced98ce37441fdd28ada0109e9ae550ae3d9ff2d213252b9e5bffd03",
    "6a15031416588d807367fe8b8675cf6598f1022100d33233f10d539deb1d5064",
    "180556b0c30d197b32e308ea57c24e9e300f0e27c3022100c84e0674824c1ff5",
    "b97058cf1e70dbc4119cc118a8e75fbb1cf44a74da2c226f02210099c2b9324c",
    "c38dfbb951e82ddce52ab837774fccd2a2910ae7ba994ce0092c45022100b49c",
    "d6693c0c144d67b68bfdc67f114acc6ec216d0464125e147cdd36bde9bf50220",
    "4a6cb3cae9840c5c9d4b752063335bd0dc9aa07fec8ad011f70e493167478647",
);

/// `openssl pkey -noout -text`, 3.5.9: the sign byte, 15 bytes a line.
const TEXT_3_5: &str = concat!(
    "Private-Key: (512 bit, 2 primes)\n",
    "modulus:\n",
    "    00:a5:3f:97:33:71:50:de:09:6c:c7:16:01:a2:bf:\n",
    "    82:53:95:5a:91:ea:ac:69:54:eb:7f:f4:3e:8a:e0:\n",
    "    23:4a:44:77:dc:7a:eb:8a:e2:97:51:c5:68:15:10:\n",
    "    c1:7e:81:cc:a1:ad:24:50:88:64:7c:7c:f1:f1:ff:\n",
    "    7d:4b:ef:23:8d\n",
    "publicExponent: 65537 (0x10001)\n",
    "privateExponent:\n",
    "    00:85:0f:e3:8c:c4:de:3d:2c:91:ae:ee:05:7b:2b:\n",
    "    82:a2:13:4d:ce:d9:8c:e3:74:41:fd:d2:8a:da:01:\n",
    "    09:e9:ae:55:0a:e3:d9:ff:2d:21:32:52:b9:e5:bf:\n",
    "    fd:03:6a:15:03:14:16:58:8d:80:73:67:fe:8b:86:\n",
    "    75:cf:65:98:f1\n",
    "prime1:\n",
    "    00:d3:32:33:f1:0d:53:9d:eb:1d:50:64:18:05:56:\n",
    "    b0:c3:0d:19:7b:32:e3:08:ea:57:c2:4e:9e:30:0f:\n",
    "    0e:27:c3\n",
    "prime2:\n",
    "    00:c8:4e:06:74:82:4c:1f:f5:b9:70:58:cf:1e:70:\n",
    "    db:c4:11:9c:c1:18:a8:e7:5f:bb:1c:f4:4a:74:da:\n",
    "    2c:22:6f\n",
    "exponent1:\n",
    "    00:99:c2:b9:32:4c:c3:8d:fb:b9:51:e8:2d:dc:e5:\n",
    "    2a:b8:37:77:4f:cc:d2:a2:91:0a:e7:ba:99:4c:e0:\n",
    "    09:2c:45\n",
    "exponent2:\n",
    "    00:b4:9c:d6:69:3c:0c:14:4d:67:b6:8b:fd:c6:7f:\n",
    "    11:4a:cc:6e:c2:16:d0:46:41:25:e1:47:cd:d3:6b:\n",
    "    de:9b:f5\n",
    "coefficient:\n",
    "    4a:6c:b3:ca:e9:84:0c:5c:9d:4b:75:20:63:33:5b:\n",
    "    d0:dc:9a:a0:7f:ec:8a:d0:11:f7:0e:49:31:67:47:\n",
    "    86:47\n",
);

/// `openssl pkey -noout -text`, 4.1.0: no sign byte, 16 bytes a line.
const TEXT_4_1: &str = concat!(
    "Private-Key: (512 bit, 2 primes)\n",
    "modulus:\n",
    "    a5:3f:97:33:71:50:de:09:6c:c7:16:01:a2:bf:82:53:\n",
    "    95:5a:91:ea:ac:69:54:eb:7f:f4:3e:8a:e0:23:4a:44:\n",
    "    77:dc:7a:eb:8a:e2:97:51:c5:68:15:10:c1:7e:81:cc:\n",
    "    a1:ad:24:50:88:64:7c:7c:f1:f1:ff:7d:4b:ef:23:8d\n",
    "publicExponent: 65537 (0x10001)\n",
    "privateExponent:\n",
    "    85:0f:e3:8c:c4:de:3d:2c:91:ae:ee:05:7b:2b:82:a2:\n",
    "    13:4d:ce:d9:8c:e3:74:41:fd:d2:8a:da:01:09:e9:ae:\n",
    "    55:0a:e3:d9:ff:2d:21:32:52:b9:e5:bf:fd:03:6a:15:\n",
    "    03:14:16:58:8d:80:73:67:fe:8b:86:75:cf:65:98:f1\n",
    "prime1:\n",
    "    d3:32:33:f1:0d:53:9d:eb:1d:50:64:18:05:56:b0:c3:\n",
    "    0d:19:7b:32:e3:08:ea:57:c2:4e:9e:30:0f:0e:27:c3\n",
    "prime2:\n",
    "    c8:4e:06:74:82:4c:1f:f5:b9:70:58:cf:1e:70:db:c4:\n",
    "    11:9c:c1:18:a8:e7:5f:bb:1c:f4:4a:74:da:2c:22:6f\n",
    "exponent1:\n",
    "    99:c2:b9:32:4c:c3:8d:fb:b9:51:e8:2d:dc:e5:2a:b8:\n",
    "    37:77:4f:cc:d2:a2:91:0a:e7:ba:99:4c:e0:09:2c:45\n",
    "exponent2:\n",
    "    b4:9c:d6:69:3c:0c:14:4d:67:b6:8b:fd:c6:7f:11:4a:\n",
    "    cc:6e:c2:16:d0:46:41:25:e1:47:cd:d3:6b:de:9b:f5\n",
    "coefficient:\n",
    "    4a:6c:b3:ca:e9:84:0c:5c:9d:4b:75:20:63:33:5b:d0:\n",
    "    dc:9a:a0:7f:ec:8a:d0:11:f7:0e:49:31:67:47:86:47\n",
);

/// The layouts of `pkey -text` in 3.5 and 4.x (`baldssl-x509`'s
/// `TextLayout` gives them by release line).
pub(crate) const LAYOUT_3_5: KeyLayout = KeyLayout {
    bytes_per_line: 15,
    bn_sign_byte: BnSignByte::Printed,
    ec_key_size: EcKeySize::Bits,
    indent: PKEY_INDENT,
};
pub(crate) const LAYOUT_4_1: KeyLayout = KeyLayout {
    bytes_per_line: 16,
    bn_sign_byte: BnSignByte::Omitted,
    ec_key_size: EcKeySize::BitsAndSecurity,
    indent: PKEY_INDENT,
};

/// Two keys are the same key: their traditional encodings, which hold every
/// part, are equal (a key does not compare, as its parts are secret).
pub(crate) fn assert_same(a: &RsaPrivateKey, b: &RsaPrivateKey) {
    assert_eq!(a.traditional().expose(), b.traditional().expose());
}

/// The key of [`PEM`].
pub(crate) fn key() -> RsaPrivateKey {
    let block = pem::decode_first(PEM.as_bytes(), &["PRIVATE KEY"]).unwrap();
    RsaPrivateKey::try_from(&block).unwrap()
}

/// OpenSSL's PEM, PKCS#8 and traditional encodings of one key read back to
/// it, and the key writes each byte for byte.
#[test]
fn openssl_encodings() {
    let key = key();
    assert_eq!(key.to_pem(), PEM);
    assert_eq!(key.encode(), hex(PKCS8));
    assert_eq!(key.pkcs8().expose(), &hex(PKCS8)[..]);
    assert_eq!(key.traditional().expose(), &hex(TRADITIONAL)[..]);
    assert_same(&RsaPrivateKey::decode(&hex(PKCS8)).unwrap(), &key);
    let record = RsaPrivateKeyRecord::decode(&hex(TRADITIONAL)).unwrap();
    assert_same(&RsaPrivateKey::try_from(&record).unwrap(), &key);
    assert_eq!(record.to_der().expose(), &hex(TRADITIONAL)[..]);
    // The square: record, then key, then record, gives the same bytes.
    let rewritten =
        RsaPrivateKeyRecord::from(&RsaPrivateKey::try_from(&record).unwrap());
    assert_eq!(rewritten.to_der().expose(), record.to_der().expose());
    let record = PrivateKeyRecord::decode(&hex(PKCS8)).unwrap();
    assert_same(&RsaPrivateKey::try_from(&record).unwrap(), &key);
    let traditional = pem::PemBlock {
        label: "RSA PRIVATE KEY".into(),
        contents: hex(TRADITIONAL),
    };
    assert_same(&RsaPrivateKey::try_from(&traditional).unwrap(), &key);
    let ec = pem::PemBlock {
        label: "EC PRIVATE KEY".into(),
        ..traditional
    };
    assert!(RsaPrivateKey::try_from(&ec).is_err());
}

/// `openssl pkey -text`, byte for byte, in both release lines' layouts.
#[test]
fn openssl_text() {
    let key = key();
    for (layout, expected) in [(LAYOUT_3_5, TEXT_3_5), (LAYOUT_4_1, TEXT_4_1)] {
        let text = String::from_utf8(key.to_text(layout).unwrap()).unwrap();
        assert_eq!(text, expected);
    }
}

/// What the records refuse: a version other than 0, another algorithm,
/// absent parameters, parts that disagree (with OpenSSL's reason), and
/// trailing bytes.
#[test]
fn refusals() {
    let traditional = hex(TRADITIONAL);
    // The version is the INTEGER at offset 4 (after a long-form header).
    let mut multi = traditional.clone();
    multi[6] = 1;
    let record = RsaPrivateKeyRecord::decode(&multi).unwrap();
    assert!(
        RsaPrivateKey::try_from(&record)
            .is_err_and(|e| e.to_string().contains("more than two primes"))
    );
    // The coefficient's last byte changed: no longer the inverse of q.
    let mut broken = traditional.clone();
    let last = broken.len() - 1;
    broken[last] ^= 1;
    let record = RsaPrivateKeyRecord::decode(&broken).unwrap();
    assert!(
        RsaPrivateKey::try_from(&record)
            .is_err_and(|e| e.to_string().contains("iqmp not inverse of q"))
    );
    let mut trailing = traditional;
    trailing.push(0);
    assert!(RsaPrivateKeyRecord::decode(&trailing).is_err());
    // rsaEncryption without its NULL parameters.
    let key = key();
    let inner = key.traditional();
    let bare = PrivateKeyRecord::new(
        (crate::asn1::RSA_ENCRYPTION, (None, ())),
        baldssl_math::secret::SecretBytes::new(inner.expose().to_vec()),
    );
    assert!(RsaPrivateKey::try_from(&bare).is_err());
    let ed25519 = PrivateKeyRecord::new(
        (crate::asn1::ID_ED25519, (None, ())),
        baldssl_math::secret::SecretBytes::new(inner.expose().to_vec()),
    );
    assert!(RsaPrivateKey::try_from(&ed25519).is_err());
}

/// The sizes OpenSSL refuses, with its reason; and `Debug` shows no secret.
#[test]
fn generation_errors_and_debug() {
    let e = BigUint::from(65_537u64);
    // Below OpenSSL's RSA_MIN_MODULUS_BITS, on either generation.
    let too_small = RsaKeyParameters {
        bits: 511,
        e: e.clone(),
    };
    assert!(
        RsaPrivateKey::generate_vartime(
            &too_small,
            &mut SeededRandomness::numbered(1),
            &mut (),
        )
        .is_err_and(|err| err.to_string().contains("key size too small"))
    );
    let even = RsaKeyParameters {
        bits: 2048,
        e: BigUint::from(65_536u64),
    };
    assert!(
        RsaPrivateKey::generate_vartime(
            &even,
            &mut SeededRandomness::numbered(2),
            &mut (),
        )
        .is_err_and(|err| {
            err.to_string().contains("pub exponent out of range")
        })
    );
    let debug = format!(
        "{:?}",
        RsaPrivateKeyRecord::decode(&hex(TRADITIONAL)).unwrap()
    );
    assert_eq!(
        debug,
        "RsaPrivateKeyRecord { version: 0, modulus: BigUint(512 bits), .. }"
    );
    let zero = BigUint::zero();
    assert!(format!("{zero:?}").contains("bits"));
}

/// A generated key writes and reads back as itself, in both forms.
#[test]
fn generated_key_round_trips() {
    let parameters = RsaKeyParameters {
        bits: 2048,
        e: BigUint::from(65_537u64),
    };
    let key = RsaPrivateKey::generate_vartime(
        &parameters,
        &mut SeededRandomness::numbered(3),
        &mut (),
    )
    .unwrap();
    assert_eq!(key.key_pair().n().bits(), 2048);
    assert_same(&RsaPrivateKey::decode(key.pkcs8().expose()).unwrap(), &key);
    let record = RsaPrivateKeyRecord::decode(key.traditional().expose());
    assert_same(&RsaPrivateKey::try_from(&record.unwrap()).unwrap(), &key);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Every byte string that reads as a record re-encodes to itself (the
    /// readers are canonical), whatever OpenSSL's key is changed into.
    #[test]
    fn records_are_canonical(i in 0usize..318, b in any::<u8>()) {
        let mut der = hex(TRADITIONAL);
        if let Some(byte) = der.get_mut(i) {
            *byte = b;
        }
        if let Ok(record) = RsaPrivateKeyRecord::decode(&der) {
            let again = record.to_der();
            prop_assert_eq!(again.expose(), &der[..]);
        }
        let mut der = hex(PKCS8);
        if let Some(byte) = der.get_mut(i) {
            *byte = b;
        }
        if let Ok(record) = PrivateKeyRecord::decode(&der) {
            let again = record.to_der();
            prop_assert_eq!(again.expose(), &der[..]);
        }
    }
}

/// RSA generation is a function of its randomness: the same seed gives the
/// same key, and another seed another.
#[test]
fn generation_is_a_function_of_the_seed() {
    let parameters = RsaKeyParameters {
        bits: 2048,
        e: BigUint::from(65_537u64),
    };
    let key = |seed: u8| {
        let mut randomness = SeededRandomness::new(&[seed; 32]).unwrap();
        RsaPrivateKey::generate_vartime(&parameters, &mut randomness, &mut ())
            .unwrap()
            .pkcs8()
    };
    assert_eq!(key(1).expose(), key(1).expose());
    assert_ne!(key(1).expose(), key(2).expose());
}
