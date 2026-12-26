//! RSA private keys against OpenSSL: the encodings it writes read back
//! and re-encode byte for byte, `-text` is its own on both release lines,
//! and the records refuse what their writers never write.

use baldssl_core::{
    der::syntax::RawTlv,
    encoding::{Decodable, Encodable},
    pem::{self, Pem},
    text::Text,
};
use baldssl_crypto::{
    keys::rsa::{RsaKeyParameters, TWO_PRIMES},
    randomness::SeededRandomness,
};
use baldssl_math::{
    algebra::{natural::NaturalVartime, neutral::Zero},
    bignum::BigUint,
};
use proptest::prelude::*;

use super::{
    RsaGenerationVartime, RsaPrivateKey, RsaPrivateKeyRecord, RsaPublicKey,
};
use crate::{
    BnSignByte, EcKeySize, KeyLayout, PKEY_INDENT,
    asn1::{PrivateKeyRecord, RSA_ENCRYPTION, SubjectPublicKeyInfo},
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
    assert_eq!(
        RsaPrivateKey::try_from(&ec).err(),
        Some(baldssl_core::Error::invalid(
            "PEM: EC PRIVATE KEY where an RSA private key was expected"
        ))
    );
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

/// What the records refuse: version 1 without other primes, a version
/// above 1, an empty `otherPrimeInfos`, another algorithm, parts that
/// disagree (with OpenSSL's reason), and trailing bytes.
#[test]
fn refusals() {
    let traditional = hex(TRADITIONAL);
    // The version is the INTEGER at offset 4 (after a long-form header).
    for (version, error) in [
        (
            1,
            baldssl_core::Error::invalid("RSA key: invalid multi-prime key"),
        ),
        (
            2,
            baldssl_core::Error::unsupported("RSA private keys of version 2"),
        ),
    ] {
        let mut other = traditional.clone();
        other[6] = version;
        let record = RsaPrivateKeyRecord::decode(&other).unwrap();
        assert_eq!(
            RsaPrivateKey::try_from(&record).err(),
            Some(error),
            "{version}"
        );
    }
    // An empty SEQUENCE OF after the coefficient, the outer length (two
    // bytes after 0x30 0x82) two more.
    let mut empty = traditional.clone();
    empty.extend_from_slice(&[0x30, 0x00]);
    let length = u16::from_be_bytes([empty[2], empty[3]]) + 2;
    empty[2..4].copy_from_slice(&length.to_be_bytes());
    assert_eq!(
        RsaPrivateKeyRecord::decode(&empty).err(),
        Some(baldssl_core::Error::invalid(
            "RSA key: otherPrimeInfos without a prime"
        ))
    );
    // The coefficient's last byte changed: no longer the inverse of q.
    let mut broken = traditional.clone();
    let last = broken.len() - 1;
    broken[last] ^= 1;
    let record = RsaPrivateKeyRecord::decode(&broken).unwrap();
    assert_eq!(
        RsaPrivateKey::try_from(&record).err(),
        Some(baldssl_core::Error::invalid(
            "RSA key: iqmp not inverse of q"
        ))
    );
    let mut trailing = traditional;
    trailing.push(0);
    assert_eq!(
        RsaPrivateKeyRecord::decode(&trailing).err(),
        Some(baldssl_core::Error::Der(
            baldssl_core::der::DerError::TrailingData
        ))
    );
    let key = key();
    let inner = key.traditional();
    let ed25519 = PrivateKeyRecord::new(
        (crate::asn1::ID_ED25519, (None, ())),
        baldssl_math::secret::SecretBytes::new(inner.expose().to_vec()),
    );
    assert_eq!(
        RsaPrivateKey::try_from(&ed25519).err(),
        Some(baldssl_core::Error::invalid("not an rsaEncryption key"))
    );
}

/// The sizes OpenSSL refuses, with its reason; and `Debug` shows no secret.
#[test]
fn generation_errors_and_debug() {
    let e = BigUint::from(65_537u64);
    // Below OpenSSL's RSA_MIN_MODULUS_BITS, on either generation.
    let too_small = RsaKeyParameters {
        bits: 511,
        e: e.clone(),
        primes: TWO_PRIMES,
    };
    assert_eq!(
        RsaPrivateKey::generate_vartime(
            &too_small,
            &mut SeededRandomness::numbered(1),
            &mut (),
        )
        .err(),
        Some(baldssl_core::Error::invalid("key size too small"))
    );
    let even = RsaKeyParameters {
        bits: 2048,
        e: BigUint::from(65_536u64),
        primes: TWO_PRIMES,
    };
    assert_eq!(
        RsaPrivateKey::generate_vartime(
            &even,
            &mut SeededRandomness::numbered(2),
            &mut (),
        )
        .err(),
        Some(baldssl_core::Error::invalid("pub exponent out of range"))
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
        primes: TWO_PRIMES,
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
        primes: TWO_PRIMES,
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

/// A 1024-bit key of three primes OpenSSL 3.5.10 generated
/// (`rsa_keygen_primes:3`), its traditional encoding (`multi(1)`, with
/// `otherPrimeInfos`).
const TRADITIONAL_THREE_PRIMES: &str = concat!(
    "3082027d02010102818100b5325929970ffd98ceb2effa9600b0d7bfa0f58b42",
    "1af964f2c06cd3a3d43ce125303593d03ea274cf0708bbbbe79dba4ea07a9d67",
    "1eba0be1d2c67cad54eea5c346cfc7c7f699f12b6fd8baf13cf6403a74fb3a97",
    "1a18138a15daab0bfc635ba82b9aa0537280f167d5754b4eec3f89f8351aeae0",
    "555653c357ae135ce11ca7020301000102818079a988bca835906d5dbc3feddd",
    "72314b6bdbc382f1abf2f0991e22f427f885b816a43c1537aa16a29faf6ab0f8",
    "ac25e3dcc0f957e31a20e56ca8f0ec37819b0b54323852cb375ae05897d3e40b",
    "815be4d0b8b20669af23fe3c9406cc73563a8aa60b5d9d714df1243defa4aafa",
    "4efb6146870b0d3138a830d3c1d9324e63c901022b3a64b2ab0bfc1b1e72935a",
    "9c9bad22e95c43d8c3d88f42d3c996882ae5244f858641f2aea48f8debf06e69",
    "022b1b3ea585f2f5990220a3417990bef61df88f49048c31e02c231d24963b49",
    "b09fab436e1a76ba400ba165f5022b37e08e5c416eb0a0b5312e7f3835387828",
    "73402540c0ee48edd99f59b4c5c756d57f9bf3e4c2fe22ed8329022b0902d364",
    "56537ce4033f7bec653f83cfade2565836b6585ac0d266c379a089d685a2abcb",
    "fcf0e535f38ff1022b295f937d4ba49a3f81543115ae4751b3abfb29f3a2e752",
    "4c8e36d623d8a69072b5cc6e2e968158f495e69430818a308187022b1d2838a9",
    "6b8dc826ad83f79ad2e1867015d75b8979a1f6b0ba87fa155cc472599e81da7e",
    "dc27256fbae5f3022b037cb1fa2130ddc5326f5c079a3cfab52107969d047d08",
    "61ee8d20adb9608d44869e852132f74394ef475d022b022172f84036406f07cb",
    "8bf7d3b9610122f5ac93ef6b26c6c6a418ff0e1963f58c65e244089684c2d983",
    "07",
);

/// That key, as `openssl pkey` writes it (PKCS#8).
const PEM_THREE_PRIMES: &str = concat!(
    "-----BEGIN PRIVATE KEY-----\n",
    "MIIClwIBADANBgkqhkiG9w0BAQEFAASCAoEwggJ9AgEBAoGBALUyWSmXD/2YzrLv\n",
    "+pYAsNe/oPWLQhr5ZPLAbNOj1DzhJTA1k9A+onTPBwi7u+eduk6gep1nHroL4dLG\n",
    "fK1U7qXDRs/Hx/aZ8Stv2LrxPPZAOnT7OpcaGBOKFdqrC/xjW6grmqBTcoDxZ9V1\n",
    "S07sP4n4NRrq4FVWU8NXrhNc4RynAgMBAAECgYB5qYi8qDWQbV28P+3dcjFLa9vD\n",
    "gvGr8vCZHiL0J/iFuBakPBU3qhain69qsPisJePcwPlX4xog5Wyo8Ow3gZsLVDI4\n",
    "Uss3WuBYl9PkC4Fb5NC4sgZpryP+PJQGzHNWOoqmC12dcU3xJD3vpKr6TvthRocL\n",
    "DTE4qDDTwdkyTmPJAQIrOmSyqwv8Gx5yk1qcm60i6VxD2MPYj0LTyZaIKuUkT4WG\n",
    "QfKupI+N6/BuaQIrGz6lhfL1mQIgo0F5kL72HfiPSQSMMeAsIx0kljtJsJ+rQ24a\n",
    "drpAC6Fl9QIrN+COXEFusKC1MS5/ODU4eChzQCVAwO5I7dmfWbTFx1bVf5vz5ML+\n",
    "Iu2DKQIrCQLTZFZTfOQDP3vsZT+Dz63iVlg2tlhawNJmw3mgidaFoqvL/PDlNfOP\n",
    "8QIrKV+TfUukmj+BVDEVrkdRs6v7KfOi51JMjjbWI9imkHK1zG4uloFY9JXmlDCB\n",
    "ijCBhwIrHSg4qWuNyCatg/ea0uGGcBXXW4l5ofawuof6FVzEclmegdp+3Cclb7rl\n",
    "8wIrA3yx+iEw3cUyb1wHmjz6tSEHlp0EfQhh7o0grblgjUSGnoUhMvdDlO9HXQIr\n",
    "AiFy+EA2QG8Hy4v307lhASL1rJPvaybGxqQY/w4ZY/WMZeJECJaEwtmDBw==\n",
    "-----END PRIVATE KEY-----\n",
);

/// Its `openssl pkey -noout -text`, OpenSSL 3.5.10.
const TEXT_THREE_PRIMES_3_5: &str = concat!(
    "Private-Key: (1024 bit, 3 primes)\n",
    "modulus:\n",
    "    00:b5:32:59:29:97:0f:fd:98:ce:b2:ef:fa:96:00:\n",
    "    b0:d7:bf:a0:f5:8b:42:1a:f9:64:f2:c0:6c:d3:a3:\n",
    "    d4:3c:e1:25:30:35:93:d0:3e:a2:74:cf:07:08:bb:\n",
    "    bb:e7:9d:ba:4e:a0:7a:9d:67:1e:ba:0b:e1:d2:c6:\n",
    "    7c:ad:54:ee:a5:c3:46:cf:c7:c7:f6:99:f1:2b:6f:\n",
    "    d8:ba:f1:3c:f6:40:3a:74:fb:3a:97:1a:18:13:8a:\n",
    "    15:da:ab:0b:fc:63:5b:a8:2b:9a:a0:53:72:80:f1:\n",
    "    67:d5:75:4b:4e:ec:3f:89:f8:35:1a:ea:e0:55:56:\n",
    "    53:c3:57:ae:13:5c:e1:1c:a7\n",
    "publicExponent: 65537 (0x10001)\n",
    "privateExponent:\n",
    "    79:a9:88:bc:a8:35:90:6d:5d:bc:3f:ed:dd:72:31:\n",
    "    4b:6b:db:c3:82:f1:ab:f2:f0:99:1e:22:f4:27:f8:\n",
    "    85:b8:16:a4:3c:15:37:aa:16:a2:9f:af:6a:b0:f8:\n",
    "    ac:25:e3:dc:c0:f9:57:e3:1a:20:e5:6c:a8:f0:ec:\n",
    "    37:81:9b:0b:54:32:38:52:cb:37:5a:e0:58:97:d3:\n",
    "    e4:0b:81:5b:e4:d0:b8:b2:06:69:af:23:fe:3c:94:\n",
    "    06:cc:73:56:3a:8a:a6:0b:5d:9d:71:4d:f1:24:3d:\n",
    "    ef:a4:aa:fa:4e:fb:61:46:87:0b:0d:31:38:a8:30:\n",
    "    d3:c1:d9:32:4e:63:c9:01\n",
    "prime1:\n",
    "    3a:64:b2:ab:0b:fc:1b:1e:72:93:5a:9c:9b:ad:22:\n",
    "    e9:5c:43:d8:c3:d8:8f:42:d3:c9:96:88:2a:e5:24:\n",
    "    4f:85:86:41:f2:ae:a4:8f:8d:eb:f0:6e:69\n",
    "prime2:\n",
    "    1b:3e:a5:85:f2:f5:99:02:20:a3:41:79:90:be:f6:\n",
    "    1d:f8:8f:49:04:8c:31:e0:2c:23:1d:24:96:3b:49:\n",
    "    b0:9f:ab:43:6e:1a:76:ba:40:0b:a1:65:f5\n",
    "exponent1:\n",
    "    37:e0:8e:5c:41:6e:b0:a0:b5:31:2e:7f:38:35:38:\n",
    "    78:28:73:40:25:40:c0:ee:48:ed:d9:9f:59:b4:c5:\n",
    "    c7:56:d5:7f:9b:f3:e4:c2:fe:22:ed:83:29\n",
    "exponent2:\n",
    "    09:02:d3:64:56:53:7c:e4:03:3f:7b:ec:65:3f:83:\n",
    "    cf:ad:e2:56:58:36:b6:58:5a:c0:d2:66:c3:79:a0:\n",
    "    89:d6:85:a2:ab:cb:fc:f0:e5:35:f3:8f:f1\n",
    "coefficient:\n",
    "    29:5f:93:7d:4b:a4:9a:3f:81:54:31:15:ae:47:51:\n",
    "    b3:ab:fb:29:f3:a2:e7:52:4c:8e:36:d6:23:d8:a6:\n",
    "    90:72:b5:cc:6e:2e:96:81:58:f4:95:e6:94\n",
    "prime3:\n",
    "    1d:28:38:a9:6b:8d:c8:26:ad:83:f7:9a:d2:e1:86:\n",
    "    70:15:d7:5b:89:79:a1:f6:b0:ba:87:fa:15:5c:c4:\n",
    "    72:59:9e:81:da:7e:dc:27:25:6f:ba:e5:f3\n",
    "exponent3:\n",
    "    03:7c:b1:fa:21:30:dd:c5:32:6f:5c:07:9a:3c:fa:\n",
    "    b5:21:07:96:9d:04:7d:08:61:ee:8d:20:ad:b9:60:\n",
    "    8d:44:86:9e:85:21:32:f7:43:94:ef:47:5d\n",
    "coefficient3:\n",
    "    02:21:72:f8:40:36:40:6f:07:cb:8b:f7:d3:b9:61:\n",
    "    01:22:f5:ac:93:ef:6b:26:c6:c6:a4:18:ff:0e:19:\n",
    "    63:f5:8c:65:e2:44:08:96:84:c2:d9:83:07\n",
);

/// The same, OpenSSL 4.1.1.
const TEXT_THREE_PRIMES_4_1: &str = concat!(
    "Private-Key: (1024 bit, 3 primes)\n",
    "modulus:\n",
    "    b5:32:59:29:97:0f:fd:98:ce:b2:ef:fa:96:00:b0:d7:\n",
    "    bf:a0:f5:8b:42:1a:f9:64:f2:c0:6c:d3:a3:d4:3c:e1:\n",
    "    25:30:35:93:d0:3e:a2:74:cf:07:08:bb:bb:e7:9d:ba:\n",
    "    4e:a0:7a:9d:67:1e:ba:0b:e1:d2:c6:7c:ad:54:ee:a5:\n",
    "    c3:46:cf:c7:c7:f6:99:f1:2b:6f:d8:ba:f1:3c:f6:40:\n",
    "    3a:74:fb:3a:97:1a:18:13:8a:15:da:ab:0b:fc:63:5b:\n",
    "    a8:2b:9a:a0:53:72:80:f1:67:d5:75:4b:4e:ec:3f:89:\n",
    "    f8:35:1a:ea:e0:55:56:53:c3:57:ae:13:5c:e1:1c:a7\n",
    "publicExponent: 65537 (0x10001)\n",
    "privateExponent:\n",
    "    79:a9:88:bc:a8:35:90:6d:5d:bc:3f:ed:dd:72:31:4b:\n",
    "    6b:db:c3:82:f1:ab:f2:f0:99:1e:22:f4:27:f8:85:b8:\n",
    "    16:a4:3c:15:37:aa:16:a2:9f:af:6a:b0:f8:ac:25:e3:\n",
    "    dc:c0:f9:57:e3:1a:20:e5:6c:a8:f0:ec:37:81:9b:0b:\n",
    "    54:32:38:52:cb:37:5a:e0:58:97:d3:e4:0b:81:5b:e4:\n",
    "    d0:b8:b2:06:69:af:23:fe:3c:94:06:cc:73:56:3a:8a:\n",
    "    a6:0b:5d:9d:71:4d:f1:24:3d:ef:a4:aa:fa:4e:fb:61:\n",
    "    46:87:0b:0d:31:38:a8:30:d3:c1:d9:32:4e:63:c9:01\n",
    "prime1:\n",
    "    3a:64:b2:ab:0b:fc:1b:1e:72:93:5a:9c:9b:ad:22:e9:\n",
    "    5c:43:d8:c3:d8:8f:42:d3:c9:96:88:2a:e5:24:4f:85:\n",
    "    86:41:f2:ae:a4:8f:8d:eb:f0:6e:69\n",
    "prime2:\n",
    "    1b:3e:a5:85:f2:f5:99:02:20:a3:41:79:90:be:f6:1d:\n",
    "    f8:8f:49:04:8c:31:e0:2c:23:1d:24:96:3b:49:b0:9f:\n",
    "    ab:43:6e:1a:76:ba:40:0b:a1:65:f5\n",
    "exponent1:\n",
    "    37:e0:8e:5c:41:6e:b0:a0:b5:31:2e:7f:38:35:38:78:\n",
    "    28:73:40:25:40:c0:ee:48:ed:d9:9f:59:b4:c5:c7:56:\n",
    "    d5:7f:9b:f3:e4:c2:fe:22:ed:83:29\n",
    "exponent2:\n",
    "    09:02:d3:64:56:53:7c:e4:03:3f:7b:ec:65:3f:83:cf:\n",
    "    ad:e2:56:58:36:b6:58:5a:c0:d2:66:c3:79:a0:89:d6:\n",
    "    85:a2:ab:cb:fc:f0:e5:35:f3:8f:f1\n",
    "coefficient:\n",
    "    29:5f:93:7d:4b:a4:9a:3f:81:54:31:15:ae:47:51:b3:\n",
    "    ab:fb:29:f3:a2:e7:52:4c:8e:36:d6:23:d8:a6:90:72:\n",
    "    b5:cc:6e:2e:96:81:58:f4:95:e6:94\n",
    "prime3:\n",
    "    1d:28:38:a9:6b:8d:c8:26:ad:83:f7:9a:d2:e1:86:70:\n",
    "    15:d7:5b:89:79:a1:f6:b0:ba:87:fa:15:5c:c4:72:59:\n",
    "    9e:81:da:7e:dc:27:25:6f:ba:e5:f3\n",
    "exponent3:\n",
    "    03:7c:b1:fa:21:30:dd:c5:32:6f:5c:07:9a:3c:fa:b5:\n",
    "    21:07:96:9d:04:7d:08:61:ee:8d:20:ad:b9:60:8d:44:\n",
    "    86:9e:85:21:32:f7:43:94:ef:47:5d\n",
    "coefficient3:\n",
    "    02:21:72:f8:40:36:40:6f:07:cb:8b:f7:d3:b9:61:01:\n",
    "    22:f5:ac:93:ef:6b:26:c6:c6:a4:18:ff:0e:19:63:f5:\n",
    "    8c:65:e2:44:08:96:84:c2:d9:83:07\n",
);

/// OpenSSL's key of three primes: its PKCS#8 PEM and traditional encoding
/// read back to it, it writes each byte for byte, and its text is OpenSSL's
/// in both release lines' layouts, the third prime numbered 3.
#[test]
fn three_primes() {
    let traditional = hex(TRADITIONAL_THREE_PRIMES);
    let record = RsaPrivateKeyRecord::decode(&traditional).unwrap();
    assert_eq!(record.to_der().expose(), &traditional[..]);
    let key = RsaPrivateKey::try_from(&record).unwrap();
    assert_eq!(key.key_pair().others().len(), 1);
    assert_eq!(key.traditional().expose(), &traditional[..]);
    assert_eq!(key.to_pem(), PEM_THREE_PRIMES);
    let block =
        pem::decode_first(PEM_THREE_PRIMES.as_bytes(), &["PRIVATE KEY"])
            .unwrap();
    assert_same(&RsaPrivateKey::try_from(&block).unwrap(), &key);
    for (layout, expected) in [
        (LAYOUT_3_5, TEXT_THREE_PRIMES_3_5),
        (LAYOUT_4_1, TEXT_THREE_PRIMES_4_1),
    ] {
        let text = String::from_utf8(key.to_text(layout).unwrap()).unwrap();
        assert_eq!(text, expected);
    }
}

/// `rsaEncryption` with any parameters reads, public and private, as
/// OpenSSL reads them (3.0.22, 3.5.9 and 4.1.1): absent, an empty OCTET
/// STRING, an empty SEQUENCE, an INTEGER; and the key is written back with
/// NULL, its canonical form. Another algorithm is still refused.
#[test]
fn any_rsa_encryption_parameters() {
    let key = key();
    let public = RsaPublicKey::from(&key);
    let canonical = public.encode();
    let spki = SubjectPublicKeyInfo::decode(&canonical).unwrap();
    for parameters in [
        None,
        Some(RawTlv::from_tag_and_contents(0x04, &[])),
        Some(RawTlv::from_tag_and_contents(0x30, &[])),
        Some(RawTlv::from_tag_and_contents(0x02, &[0x00])),
    ] {
        let algorithm = (RSA_ENCRYPTION, (parameters.clone(), ()));
        let lenient = SubjectPublicKeyInfo {
            algorithm: algorithm.clone(),
            key: spki.key.clone(),
        }
        .encode();
        let read = RsaPublicKey::decode(&lenient).unwrap();
        assert_eq!(read.encode(), canonical, "{parameters:?}");
        let record = PrivateKeyRecord::new(algorithm, key.traditional());
        let read = RsaPrivateKey::try_from(&record).unwrap();
        assert_same(&read, &key);
        assert_eq!(read.pkcs8().expose(), key.pkcs8().expose());
    }
    let other = SubjectPublicKeyInfo {
        algorithm: (crate::asn1::ID_ED25519, (None, ())),
        key: spki.key,
    }
    .encode();
    assert_eq!(
        RsaPublicKey::decode(&other).err(),
        Some(baldssl_core::Error::invalid("not an rsaEncryption key"))
    );
}
