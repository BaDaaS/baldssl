//! The readers of a certificate's extensions and its fingerprint, against
//! certificates OpenSSL 3.5.10 writes with `openssl x509 -new -force_pubkey
//! leaf.pub -CA ca -CAkey ca -set_serial 9 -not_before 20270101000000Z
//! -not_after 20280101000000Z -extfile ... -extensions <section>`, with
//! Ed25519 keys, and the fingerprints `openssl x509 -fingerprint` prints.

use std::net::{IpAddr, Ipv6Addr};

use baldssl_crypto::hash::Algorithm as Hash;
use baldssl_test_utils::hex;

use crate::{
    BasicConstraints, Certificate, GeneralName, KeyUsage, LeafPurpose,
    error::Error,
    extension::ExtensionValue,
    oid::{
        ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
        ID_CE_SUBJECT_KEY_IDENTIFIER,
    },
};

/// Section `full`: `basicConstraints = critical, CA:FALSE`, `keyUsage =
/// critical, digitalSignature, keyEncipherment`, `extendedKeyUsage =
/// serverAuth, clientAuth`, `subjectAltName = email:admin@example.com,
/// DNS:example.com, URI:https://example.com/, IP:192.0.2.1,
/// IP:2001:db8::1`; OpenSSL adds the key identifiers.
const FULL: &str = "308201bf30820171a003020102020109300506032b657030273110300e0\
    60355040a0c074578616d706c653113301106035504030c0a4578616d706c65204341301e17\
    0d3237303130313030303030305a170d3238303130313030303030305a300f310d300b06035\
    504030c0466756c6c302a300506032b65700321008139770ea87d175f56a35466c34c7ecccb\
    8d8a91b4ee37a25df60f5b8fc9b394a381d93081d6300c0603551d130101ff04023000300e0\
    603551d0f0101ff0404030205a0301d0603551d250416301406082b0601050507030106082b\
    0601050507030230570603551d110450304e811161646d696e406578616d706c652e636f6d8\
    20b6578616d706c652e636f6d861468747470733a2f2f6578616d706c652e636f6d2f8704c0\
    000201871020010db8000000000000000000000001301d0603551d0e0416041469684e51da5\
    5f16e535caadcc0c5c5ac1773c3a7301f0603551d230418301680149ad19e0f16eef714cb90\
    c6f195dbce66e94580f9300506032b65700341006b70ab6977cf3e7230d1515c02313ee6200\
    108e889b37b3456f26d5128d2fd0e4597c38aeb8690cf0a7687355f6356b99ec3ed45fdc098\
    37d3a3618a39572301";

/// Section `ca`: `basicConstraints = critical, CA:TRUE, pathlen:1`,
/// `keyUsage = critical, keyCertSign, cRLSign`.
const CA: &str = "308201483081fba003020102020109300506032b657030273110300e06035\
    5040a0c074578616d706c653113301106035504030c0a4578616d706c65204341301e170d32\
    37303130313030303030305a170d3238303130313030303030305a300d310b3009060355040\
    30c026361302a300506032b65700321008139770ea87d175f56a35466c34c7ecccb8d8a91b4\
    ee37a25df60f5b8fc9b394a366306430120603551d130101ff040830060101ff020101300e0\
    603551d0f0101ff040403020106301d0603551d0e0416041469684e51da55f16e535caadcc0\
    c5c5ac1773c3a7301f0603551d230418301680149ad19e0f16eef714cb90c6f195dbce66e94\
    580f9300506032b6570034100bf7b4e726aa29e61c496ba529169200826e26b6ab0855b8bcf\
    304b507e88a4baa34a819517ed3585087f73dac4471827f4a33c6c90c0d7c3fec9bd8bb8651\
    a0f";

/// Section `othername`: `basicConstraints = critical, CA:FALSE`,
/// `subjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:user@example.com`.
const OTHER_NAME: &str = "3082016730820119a003020102020109300506032b65703027311\
    0300e060355040a0c074578616d706c653113301106035504030c0a4578616d706c65204341\
    301e170d3237303130313030303030305a170d3238303130313030303030305a30143112301\
    006035504030c096f746865726e616d65302a300506032b65700321008139770ea87d175f56\
    a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394a37d307b300c0603551d130101ff0\
    4023000302b0603551d1104243022a020060a2b060104018237140203a0120c107573657240\
    6578616d706c652e636f6d301d0603551d0e0416041469684e51da55f16e535caadcc0c5c5a\
    c1773c3a7301f0603551d230418301680149ad19e0f16eef714cb90c6f195dbce66e94580f9\
    300506032b6570034100e180baddec0689b1cc91af648eaf319cfb47ba2fccf15a049157ee6\
    9684828863d15ea3f83917e3173af498c0c04ba43d42378fd33d111c47b632af28b334f0e";

/// `openssl x509 -noout -fingerprint -sha256` of [`FULL`].
const FULL_SHA256: &str =
    "f917912444c8b501da21e96c2888d80f858e525900a4b6dddbdfdd8624dad6d0";
/// `-sha1`.
const FULL_SHA1: &str = "d6c2ff106f4098c07155b29e34bf3ab99074f942";
/// `-sha256` of [`CA`].
const CA_SHA256: &str =
    "465419e4b178b2cb82c9c1a6a8d254ec7ec36bc8bdfe8741b0a2816c85e4945f";
/// `openssl x509 -noout -ext subjectKeyIdentifier` of [`FULL`].
const FULL_SUBJECT_KEY_ID: &str = "69684e51da55f16e535caadcc0c5c5ac1773c3a7";

/// Every reader on a certificate with every kind of extension they read.
#[test]
fn full() {
    let der = hex(FULL);
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(
        cert.basic_constraints(),
        Ok(Some(BasicConstraints {
            ca: false,
            path_length: None,
        }))
    );
    assert_eq!(cert.is_ca(), Ok(false));
    assert_eq!(
        cert.key_usage(),
        Ok(Some(
            KeyUsage::DIGITAL_SIGNATURE.union(KeyUsage::KEY_ENCIPHERMENT)
        ))
    );
    assert_eq!(
        cert.extended_key_usage(),
        Ok(Some(vec![
            LeafPurpose::Server.object_id(),
            LeafPurpose::Client.object_id(),
        ]))
    );
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    assert_eq!(
        cert.subject_alt_names(),
        Ok(vec![
            GeneralName::Email("admin@example.com".parse().unwrap()),
            GeneralName::Dns("example.com".parse().unwrap()),
            GeneralName::Uri("https://example.com/".parse().unwrap()),
            GeneralName::Ip(IpAddr::from([192, 0, 2, 1])),
            GeneralName::Ip(IpAddr::V6(v6)),
        ])
    );
    assert_eq!(
        cert.subject_key_identifier_opt(),
        Some(hex(FULL_SUBJECT_KEY_ID))
    );
    assert_eq!(cert.extensions().unwrap().len(), 6);
    assert_eq!(cert.fingerprint(Hash::Sha256), hex(FULL_SHA256));
    assert_eq!(cert.fingerprint(Hash::Sha1), hex(FULL_SHA1));
}

/// A CA: basic constraints with a path length, and its key usage; no
/// extended key usage and no alternative names.
#[test]
fn ca() {
    let der = hex(CA);
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(
        cert.basic_constraints(),
        Ok(Some(BasicConstraints {
            ca: true,
            path_length: Some(1),
        }))
    );
    assert_eq!(cert.is_ca(), Ok(true));
    assert_eq!(
        cert.key_usage(),
        Ok(Some(KeyUsage::KEY_CERT_SIGN.union(KeyUsage::CRL_SIGN)))
    );
    assert_eq!(cert.extended_key_usage(), Ok(None));
    assert_eq!(cert.subject_alt_names(), Ok(Vec::new()));
    assert_eq!(cert.extensions().unwrap().len(), 4);
    assert_eq!(cert.fingerprint(Hash::Sha256), hex(CA_SHA256));
}

/// An alternative name of a kind `GeneralName` does not hold is refused,
/// not left out; the other readers still read the certificate.
#[test]
fn other_name_is_unsupported() {
    let der = hex(OTHER_NAME);
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(
        cert.subject_alt_names(),
        Err(Error::unsupported(
            "a GeneralName other than an email address, a DNS name, a URI \
             or an IP address"
        ))
    );
    assert_eq!(cert.is_ca(), Ok(false));
    assert_eq!(cert.key_usage(), Ok(None));
}

/// The typed list of extensions agrees with the reader of each kind, and
/// keeps no kind it reads opaque: reading every extension then picking one
/// is reading that one.
#[test]
fn extensions_agree_with_the_readers() {
    for (name, der) in [("full", hex(FULL)), ("ca", hex(CA))] {
        let cert = Certificate::from_der(&der).unwrap();
        let mut typed = 0;
        for extension in cert.extensions().unwrap() {
            match extension.value {
                ExtensionValue::BasicConstraints { ca, path_length } => {
                    let read = Some(BasicConstraints { ca, path_length });
                    assert_eq!(cert.basic_constraints(), Ok(read), "{name}");
                    typed += 1;
                }
                ExtensionValue::KeyUsage(usage) => {
                    assert_eq!(cert.key_usage(), Ok(Some(usage)), "{name}");
                    typed += 1;
                }
                ExtensionValue::ExtendedKeyUsage(purposes) => {
                    let read = cert.extended_key_usage();
                    assert_eq!(read, Ok(Some(purposes)), "{name}");
                    typed += 1;
                }
                ExtensionValue::SubjectKeyIdentifier(id) => {
                    let read = cert.subject_key_identifier_opt();
                    assert_eq!(read, Some(id), "{name}");
                    typed += 1;
                }
                ExtensionValue::Other { oid, .. } => {
                    let kinds = [
                        ID_CE_BASIC_CONSTRAINTS,
                        ID_CE_KEY_USAGE,
                        ID_CE_EXT_KEY_USAGE,
                        ID_CE_SUBJECT_KEY_IDENTIFIER,
                    ];
                    assert!(
                        !kinds.contains(&oid),
                        "{name}: a kind read typed is opaque"
                    );
                }
                ExtensionValue::AuthorityKeyIdentifier(_)
                | ExtensionValue::SubjectAltName(_)
                | ExtensionValue::NameConstraints(_) => {
                    panic!("{name}: a kind the typed reading keeps opaque");
                }
            }
        }
        assert!(typed >= 3, "{name}: {typed} typed");
    }
}
