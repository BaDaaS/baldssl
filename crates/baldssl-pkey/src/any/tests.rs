//! Keys of any type: read by label, by algorithm and by structure, as
//! OpenSSL tells them apart, with the RSA key of `rsa`'s tests.

use baldssl_core::{
    encoding::{Decodable, Encodable},
    pem::{self, Pem},
    text::Text,
};

use super::{Pkey, PkeyPublic};
use crate::{
    AnyPrivateKey, BnSignByte, EcKeySize, KeyLayout, PKEY_INDENT,
    PrivateKeyDer, RsaPrivateKey,
};

fn hex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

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

const LAYOUT_3_5: KeyLayout = KeyLayout {
    bytes_per_line: 15,
    bn_sign_byte: BnSignByte::Printed,
    ec_key_size: EcKeySize::Bits,
    indent: PKEY_INDENT,
};
const LAYOUT_4_1: KeyLayout = KeyLayout {
    bytes_per_line: 16,
    bn_sign_byte: BnSignByte::Omitted,
    ec_key_size: EcKeySize::BitsAndSecurity,
    indent: PKEY_INDENT,
};

/// The RSA key of `rsa`'s tests, in its four forms: PKCS#8 and
/// traditional, PEM and DER, all read as the same RSA key.
#[test]
fn rsa_in_every_form() {
    let key = crate::rsa::tests_support::key();
    let pkcs8_pem = key.to_pem();
    let traditional_pem =
        pem::encode("RSA PRIVATE KEY", key.traditional().expose());
    let forms = [
        Pkey::from_pem(pkcs8_pem.as_bytes()).unwrap(),
        Pkey::from_pem(traditional_pem.as_bytes()).unwrap(),
        Pkey::decode(key.pkcs8().expose()).unwrap(),
        Pkey::decode(key.traditional().expose()).unwrap(),
    ];
    for read in forms {
        let Pkey::Rsa(read) = read else {
            panic!("not read as RSA");
        };
        assert_eq!(read, key);
    }
    let pkey = Pkey::Rsa(key.clone());
    assert_eq!(pkey.to_pem(), pkcs8_pem);
    assert_eq!(
        pkey.der(PrivateKeyDer::Traditional).expose(),
        key.traditional().expose()
    );
    assert_eq!(
        pkey.der(PrivateKeyDer::Pkcs8).expose(),
        key.pkcs8().expose()
    );
    assert_eq!(
        pkey.to_text(LAYOUT_4_1).unwrap(),
        key.to_text(LAYOUT_4_1).unwrap()
    );
}

/// The public key: OpenSSL's `SubjectPublicKeyInfo` byte for byte, read
/// back as RSA, and its text as both release lines print it.
#[test]
fn rsa_public() {
    let key = crate::rsa::tests_support::key();
    let public = Pkey::Rsa(key).public();
    assert!(matches!(public, PkeyPublic::Rsa(_)));
    assert_eq!(public.encode(), hex(SPKI));
    assert_eq!(PkeyPublic::decode(&hex(SPKI)).unwrap(), public);
    assert_eq!(
        PkeyPublic::from_pem(public.to_pem().as_bytes()).unwrap(),
        public
    );
    for (layout, expected) in
        [(LAYOUT_3_5, PUB_TEXT_3_5), (LAYOUT_4_1, PUB_TEXT_4_1)]
    {
        assert_eq!(
            String::from_utf8(public.to_text(layout).unwrap()).unwrap(),
            expected
        );
    }
}

/// The other keys stay typed, and keep the typed keys' errors.
#[test]
fn typed_keys() {
    let ec = AnyPrivateKey::generate(crate::Algorithm::P256).unwrap();
    let read = Pkey::from_pem(ec.to_pem().as_bytes()).unwrap();
    assert!(matches!(read, Pkey::Typed(_)));
    assert!(matches!(
        Pkey::decode(&ec.encode()).unwrap(),
        Pkey::Typed(_)
    ));
    let public = read.public();
    assert!(matches!(
        PkeyPublic::decode(&public.encode()).unwrap(),
        PkeyPublic::Typed(_)
    ));
    assert!(Pkey::from_pem(b"no key here").is_err());
    assert!(Pkey::decode(&[0x30, 0x00]).is_err());
    let _: RsaPrivateKey = crate::rsa::tests_support::key();
}
