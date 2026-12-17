//! Known answers from OpenSSL 3.0.22, 3.5.10 and 4.1.1, which print the
//! same text: `openssl x509 -text` of certificates carrying each value,
//! between the extension's header line and the newline
//! `X509V3_extensions_print` adds. Every test is a table of test vectors.

use super::*;
use crate::oid::ID_CE_CERTIFICATE_POLICIES;

/// The indentation of an extension's value under a certificate.
const VALUE_INDENT: usize = 16;

/// The text of the Certificate Policies value `hex`, under a certificate.
fn policies_text(hex: &str) -> Result<Vec<u8>> {
    let value = baldssl_test_utils::hex(hex);
    let oid = ID_CE_CERTIFICATE_POLICIES;
    let ext = Extension {
        oid: oid.as_oid(),
        critical: false,
        value: &value,
    };
    certificate_policies(&ext, VALUE_INDENT)
}

/// Every field, as `openssl req -x509` encodes this configuration:
///
/// ```text
/// certificatePolicies = 2.23.140.1.2.1, 2.5.29.32.0, @p1, ia5org, @p2
/// [p1]
/// policyIdentifier = 1.3.6.1.4.1.44947.1.1.1
/// CPS.1 = http://cps.example.com/
/// CPS.2 = http://cps2.example.com/
/// userNotice.1 = @n1
/// [n1]
/// explicitText = "Explicit text"
/// organization = "Org"
/// noticeNumbers = 1, 2, 300000000000000000000000000000000000000
/// [p2]
/// policyIdentifier = 2.23.140.1.1
/// userNotice.1 = @n2
/// [n2]
/// organization = "IA5 Org"
/// noticeNumbers = 7
/// ```
const EVERY_FIELD: &str = concat!(
    "3081d83008060667810c01020130060604551d200030819a060b2b0601040182",
    "df1301010130818a302306082b060105050702011617687474703a2f2f637073",
    "2e6578616d706c652e636f6d2f302406082b060105050702011618687474703a",
    "2f2f637073322e6578616d706c652e636f6d2f303d06082b0601050507020230",
    "3130201a034f72673019020101020102021100e1b1e5f90f944d6e1c9e66c000",
    "0000001a0d4578706c6963697420746578743027060567810c0101301e301c06",
    "082b060105050702023010300e1607494135204f72673003020107",
);

/// The text of [`EVERY_FIELD`].
const EVERY_FIELD_TEXT: &str = concat!(
    "                Policy: 2.23.140.1.2.1\n",
    "                Policy: X509v3 Any Policy\n",
    "                Policy: 1.3.6.1.4.1.44947.1.1.1\n",
    "                  CPS: http://cps.example.com/\n",
    "                  CPS: http://cps2.example.com/\n",
    "                  User Notice:\n",
    "                    Organization: Org\n",
    "                    Numbers: 1, 2, 0xE1B1E5F90F944D6E1C9E66C000000000\n",
    "                    Explicit Text: Explicit text\n",
    "                Policy: 2.23.140.1.1\n",
    "                  User Notice:\n",
    "                    Organization: IA5 Org\n",
    "                    Number: 7",
);

/// A policy identifier past OpenSSL's 80-byte buffer: unlike an access
/// method, it is written whole.
const LONG_IDENTIFIER: &str = concat!(
    "302d302b06292b06010401baef9a15baef9a15baef9a15baef9a15baef9a15",
    "baef9a15baef9a15baef9a15baef9a15",
);

/// The text of [`LONG_IDENTIFIER`].
const LONG_IDENTIFIER_TEXT: &str = concat!(
    "                Policy: 1.3.6.1.4.1.123456789.123456789.123456789.",
    "123456789.123456789.123456789.123456789.123456789.123456789",
);

/// Values and OpenSSL's text for them: every field, the long identifier,
/// and edge cases built by hand.
const POLICY_TEXTS: [(&str, &[u8]); 16] = [
    (EVERY_FIELD, EVERY_FIELD_TEXT.as_bytes()),
    (LONG_IDENTIFIER, LONG_IDENTIFIER_TEXT.as_bytes()),
        // A NUL ends the CPS, as `%.*s` stops there.
        (
            "301d301b0604551d20003013301106082b0601050507020116056162006364",
            b"                Policy: X509v3 Any Policy\n                  CPS: ab",
        ),
        (
            "301830160604551d2000300e300c06082b060105050702011600",
            b"                Policy: X509v3 Any Policy\n                  CPS: ",
        ),
        // Bytes outside ASCII are written as they are.
        (
            "301b30190604551d20003011300f06082b060105050702011603e90178",
            b"                Policy: X509v3 Any Policy\n                  CPS: \xe9\x01x",
        ),
        // An unknown qualifier, two spaces further in.
        (
            "301330110604551d20003009300706022a03020105",
            b"                Policy: X509v3 Any Policy\n                    Unknown Qualifier: 1.2.3",
        ),
        (
            "301830160604551d2000300e300c06082b060105050702023000",
            b"                Policy: X509v3 Any Policy\n                  User Notice:\n",
        ),
        (
            "301d301b0604551d20003013301106082b0601050507020230051a03766973",
            b"                Policy: X509v3 Any Policy\n                  User Notice:\n                    Explicit Text: vis",
        ),
        // A BMPString's first octet is a NUL for ASCII text.
        (
            "301e301c0604551d20003014301206082b0601050507020230061e0400410042",
            b"                Policy: X509v3 Any Policy\n                  User Notice:\n                    Explicit Text: ",
        ),
        (
            "301d301b0604551d20003013301106082b0601050507020230051603696135",
            b"                Policy: X509v3 Any Policy\n                  User Notice:\n                    Explicit Text: ia5",
        ),
        (
            "301f301d0604551d20003015301306082b06010505070202300730050c014f3000",
            b"                Policy: X509v3 Any Policy\n                  User Notice:\n                    Organization: O\n                    Number: ",
        ),
        (
            "302230200604551d20003018301606082b06010505070202300a30080c014f30030201fd",
            b"                Policy: X509v3 Any Policy\n                  User Notice:\n                    Organization: O\n                    Number: -3",
        ),
        (
            "302630240604551d2000301c301a06082b06010505070202300e300a1a034f005830030201010c00",
            b"                Policy: X509v3 Any Policy\n                  User Notice:\n                    Organization: O\n                    Number: 1\n                    Explicit Text: ",
        ),
        // Qualifiers present but empty still end the policy's line.
        (
            "301230080604551d20003000300606022a033000",
            b"                Policy: X509v3 Any Policy\n\n                Policy: 1.2.3\n",
        ),
        ("3000", b""),
        (
            "303830360604551d2000302e300f06082b0601050507020230030c0174300d06082b06010505070201160175300c06082b060105050702023000",
            b"                Policy: X509v3 Any Policy\n                  User Notice:\n                    Explicit Text: t\n                  CPS: u\n                  User Notice:\n",
        ),
];

#[test]
fn policy_texts() {
    for (hex, text) in POLICY_TEXTS {
        assert_eq!(policies_text(hex).unwrap(), text, "{hex}");
    }
}

/// The values OpenSSL's template does not decode, which OpenSSL prints
/// raw: each is refused.
const REFUSED: [&str; 9] = [
    // A CPS that is not an IA5String.
    "301930170604551d2000300f300d06082b060105050702010c0178",
    // A qualifier without its value, unknown or CPS.
    "3010300e0604551d20003006300406022a03",
    "301630140604551d2000300c300a06082b06010505070201",
    // A BMPString of an odd length.
    "301d301b0604551d20003013301106082b0601050507020230051e03004100",
    // A T61String, not a DisplayText.
    "301d301b0604551d20003013301106082b0601050507020230051403743631",
    // A padded notice number.
    "302330210604551d20003019301706082b06010505070202300b30090c014f300402020005",
    // The explicit text before the notice reference.
    "302530230604551d2000301b301906082b06010505070202300d0c017430080c014f3003020101",
    // A notice reference without its numbers.
    "301d301b0604551d20003013301106082b06010505070202300530030c014f",
    // A user notice that is not a SEQUENCE.
    "301930170604551d2000300f300d06082b06010505070202020101",
];

#[test]
fn refuses_what_openssl_does_not_decode() {
    for hex in REFUSED {
        assert!(
            matches!(
                policies_text(hex),
                Err(Error::Core(baldssl_core::Error::Unsupported(_)))
            ),
            "{hex}"
        );
    }
}

/// What [`check_any`] does with a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Any {
    /// Keeps it, as `ossl_asn1_ex_c2i` does.
    Kept,
    /// Refuses it, as OpenSSL does or because the release lines decode it
    /// differently.
    Refused,
}

/// Values of type ANY and what [`check_any`] does with them.
const ANY_VALUES: [(&[u8], Any); 18] = [
    (&[0x30, 0x00], Any::Kept),
    (&[0x31, 0x00], Any::Kept),
    (&[0x05, 0x00], Any::Kept),
    (&[0x01, 0x01, 0xff], Any::Kept),
    (&[0x03, 0x01, 0x07], Any::Kept),
    (&[0x02, 0x01, 0x05], Any::Kept),
    (&[0x0c, 0x01, b'x'], Any::Kept),
    (&[0x80, 0x00], Any::Kept),
    (&[0xa1, 0x02, 0x05, 0x00], Any::Kept),
    (&[0x05, 0x01, 0x00], Any::Refused),
    (&[0x01, 0x00], Any::Refused),
    (&[0x03, 0x01, 0x08], Any::Refused),
    (&[0x03, 0x00], Any::Refused),
    (&[0x02, 0x02, 0x00, 0x05], Any::Refused),
    (&[0x1e, 0x01, 0x00], Any::Refused),
    (&[0x1c, 0x02, 0x00, 0x00], Any::Refused),
    (&[0x17, 0x01, b'0'], Any::Refused),
    (&[0x24, 0x00], Any::Refused),
];

#[test]
fn any_values() {
    for (bytes, outcome) in ANY_VALUES {
        let tlv = Reader::new(bytes).read().unwrap();
        let got = match check_any(&tlv) {
            Ok(()) => Any::Kept,
            Err(_) => Any::Refused,
        };
        assert_eq!(got, outcome, "{bytes:02x?}");
    }
}
