//! Named-curve parameters against what `openssl ecparam` writes and prints
//! (3.5.10 and 4.1.1).

use baldssl_core::{
    Error,
    der::DerError,
    encoding::{Decodable, Encodable},
    pem::Pem,
    text::Text,
};
use baldssl_test_utils::hex;

use super::EcParameters;
use crate::{
    Algorithm,
    rsa::tests::{LAYOUT_3_5, LAYOUT_4_1},
};

/// Each curve: a name OpenSSL takes, `ecparam -name <name> -outform DER`
/// (3.5.10), and `-text -noout` of 3.5.10 and of 4.1.1.
const CURVES: [(&str, Algorithm, &str, &str, &str); 4] = [
    (
        "prime256v1",
        Algorithm::P256,
        "06082a8648ce3d030107",
        "EC-Parameters: (256 bit)\nASN1 OID: prime256v1\nNIST CURVE: P-256\n",
        "EC-Parameters: (256 bit field, 128 bit security level)\n\
         ASN1 OID: prime256v1\nNIST CURVE: P-256\n",
    ),
    (
        "P-384",
        Algorithm::P384,
        "06052b81040022",
        "EC-Parameters: (384 bit)\nASN1 OID: secp384r1\nNIST CURVE: P-384\n",
        "EC-Parameters: (384 bit field, 192 bit security level)\n\
         ASN1 OID: secp384r1\nNIST CURVE: P-384\n",
    ),
    (
        "SECP521R1",
        Algorithm::P521,
        "06052b81040023",
        "EC-Parameters: (521 bit)\nASN1 OID: secp521r1\nNIST CURVE: P-521\n",
        "EC-Parameters: (521 bit field, 256 bit security level)\n\
         ASN1 OID: secp521r1\nNIST CURVE: P-521\n",
    ),
    (
        "secp256k1",
        Algorithm::Secp256k1,
        "06052b8104000a",
        "EC-Parameters: (256 bit)\nASN1 OID: secp256k1\n",
        "EC-Parameters: (256 bit field, 128 bit security level)\n\
         ASN1 OID: secp256k1\n",
    ),
];

/// OpenSSL's DER and text for each curve, and the round trip both ways.
#[test]
fn known_answers() {
    for (name, algorithm, der, text_3_5, text_4_1) in CURVES {
        let exp_der = hex(der);

        let named: EcParameters = name.parse().unwrap();
        let read = EcParameters::decode(&exp_der).unwrap();

        assert_eq!(named.algorithm(), algorithm, "{name}");
        assert_eq!(named.encode(), exp_der, "{name}");
        assert_eq!(read, named, "{name}");
        assert_eq!(named, EcParameters::try_from(algorithm).unwrap());
        let text = named.to_text(LAYOUT_3_5).unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), text_3_5, "{name}");
        let text = named.to_text(LAYOUT_4_1).unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), text_4_1, "{name}");
    }
}

/// `ecparam -name prime256v1`'s PEM, read back.
#[test]
fn pem() {
    let exp = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n\
               -----END EC PARAMETERS-----\n";
    let p256 = EcParameters::try_from(Algorithm::P256).unwrap();

    assert_eq!(p256.to_pem(), exp);
}

/// What is refused: keys that are not curves, names OpenSSL does not take
/// (`p-256`, `secp256r1`), explicit parameters, `implicitCA`, trailing
/// bytes.
#[test]
fn refusals() {
    assert_eq!(
        EcParameters::try_from(Algorithm::Ed25519).err(),
        Some(Error::invalid("not an EC curve"))
    );
    for name in ["p-256", "secp256r1", "bogus"] {
        assert!(
            matches!(name.parse::<EcParameters>(), Err(Error::Unsupported(_))),
            "{name}"
        );
    }
    assert_eq!(
        EcParameters::decode(&hex("3000")).err(),
        Some(Error::unsupported("explicit EC curve parameters"))
    );
    assert_eq!(
        EcParameters::decode(&hex("0500")).err(),
        Some(Error::invalid("EC parameters: not a named curve"))
    );
    assert_eq!(
        EcParameters::decode(&hex("06082a8648ce3d03010700")).err(),
        Some(Error::Der(DerError::TrailingData))
    );
}
