//! Known answers from OpenSSL 3.0.22, 3.5.10 and 4.1.1, which print the
//! same text: `openssl x509 -text` of certificates carrying each value
//! (added with `-addext nameConstraints=DER:...`), between the extension's
//! header line and the newline `X509V3_extensions_print` adds. Every test
//! is a table of test vectors.

use super::*;
use crate::objects::ObjectNames;

/// The indentation of an extension's value under a certificate.
const VALUE_INDENT: usize = 16;

/// Values and OpenSSL's text for them:
///
/// - every name kind baldssl prints, IPv4 and IPv6 constraints with their
///   masks, and both fields;
/// - absent and empty fields: the newline between the two is written when
///   both are present, even empty, and a heading only above subtrees;
/// - `print_nc_ipadd` on every way to split: the address takes 16 octets,
///   else 4, else all of them, and the mask the rest;
/// - `minimum` and `maximum`, decoded but not printed, a negative one
///   included; and names through `GENERAL_NAME_print`.
const NAME_CONSTRAINT_TEXTS: [(&str, &str); 20] = [
    (
        concat!(
            "30819ea07b300e820c2e6578616d706c652e636f6d300e810c406578616d706c",
            "652e636f6d300a87080a000000ff0000003022872020010db800000000000000",
            "0000000000ffffffff0000000000000000000000003012a410300e310c300a06",
            "035504030c034f7267300e860c2e6578616d706c652e6f7267300588032a0304",
            "a11f3011820f6261642e6578616d706c652e636f6d300a870800000000000000",
            "00",
        ),
        concat!(
            "                Permitted:\n",
            "                  DNS:.example.com\n",
            "                  email:@example.com\n",
            "                  IP:10.0.0.0/255.0.0.0\n",
            "                  IP:2001:DB8:0:0:0:0:0:0/FFFF:FFFF:0:0:0:0:0:0\n",
            "                  DirName:CN = Org\n",
            "                  URI:.example.org\n",
            "                  Registered ID:1.2.3.4\n",
            "                Excluded:\n",
            "                  DNS:bad.example.com\n",
            "                  IP:0.0.0.0/0.0.0.0",
        ),
    ),
    (
        "3007a1053003820178",
        "                Excluded:\n                  DNS:x",
    ),
    (
        "3007a0053003820178",
        "                Permitted:\n                  DNS:x",
    ),
    (
        "3009a000a1053003820178",
        "\n                Excluded:\n                  DNS:x",
    ),
    (
        "3009a0053003820178a100",
        "                Permitted:\n                  DNS:x\n",
    ),
    ("3004a000a100", "\n"),
    ("3000", ""),
    (
        "3006a00430028700",
        "                Permitted:\n                  IP:<invalid length=0>/<invalid length=0>",
    ),
    (
        "3009a00730058703616263",
        "                Permitted:\n                  IP:<invalid length=3>/<invalid length=0>",
    ),
    (
        "300aa0083006870401020304",
        "                Permitted:\n                  IP:1.2.3.4/<invalid length=0>",
    ),
    (
        "300ba009300787050102030405",
        "                Permitted:\n                  IP:1.2.3.4/<invalid length=1>",
    ),
    (
        "3016a01430128710000102030405060708090a0b0c0d0e0f",
        "                Permitted:\n                  IP:1:203:405:607:809:A0B:C0D:E0F/<invalid length=0>",
    ),
    (
        "301aa01830168714000102030405060708090a0b0c0d0e0f10111213",
        "                Permitted:\n                  IP:1:203:405:607:809:A0B:C0D:E0F/16.17.18.19",
    ),
    (
        concat!(
            "3027a02530238721000102030405060708090a0b0c0d0e0f1011121314",
            "15161718191a1b1c1d1e1f20",
        ),
        "                Permitted:\n                  IP:1:203:405:607:809:A0B:C0D:E0F/<invalid length=17>",
    ),
    (
        "300da00b3009820178800105810107",
        "                Permitted:\n                  DNS:x",
    ),
    (
        "300aa0083006820178800100",
        "                Permitted:\n                  DNS:x",
    ),
    (
        "300aa0083006820178810107",
        "                Permitted:\n                  DNS:x",
    ),
    (
        "300aa00830068201788001ff",
        "                Permitted:\n                  DNS:x",
    ),
    (
        "300aa00830068204610062e9",
        "                Permitted:\n                  DNS:a.b.",
    ),
    (
        "3008a0063004a3023000",
        "                Permitted:\n                  X400Name:<unsupported>",
    ),
];

#[test]
fn name_constraint_texts() {
    for (hex, exp_text) in NAME_CONSTRAINT_TEXTS {
        let value = baldssl_test_utils::hex(hex);
        let text = NameConstraintsView::try_from(value.as_slice())
            .and_then(|constraints| {
                constraints.to_text(Indented {
                    indent: VALUE_INDENT,
                    objects: ObjectNames::TABLE,
                })
            })
            .unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), exp_text, "{hex}");
    }
}

/// Why a value is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// OpenSSL's `NAME_CONSTRAINTS` template fails and OpenSSL prints the
    /// contents raw, which baldssl does not reproduce.
    Unsupported,
    /// Bytes after the value, which OpenSSL ignores, refused as in every
    /// extension baldssl prints.
    Der,
}

/// Values refused, and why: a non-minimal, empty or constructed bound,
/// the bounds or the fields out of order, a field after the bounds, a
/// subtree without its base; and bytes after the value.
const REFUSED: [(&str, Refusal); 8] = [
    ("300ba009300782017880020005", Refusal::Unsupported),
    ("3009a00730058201788000", Refusal::Unsupported),
    ("300ca00a3008820178a003020105", Refusal::Unsupported),
    ("300da00b3009820178810107800105", Refusal::Unsupported),
    ("300ea1053003820178a0053003820179", Refusal::Unsupported),
    ("3009a00730058201780500", Refusal::Unsupported),
    ("3004a0023000", Refusal::Unsupported),
    ("3007a00530038201780500", Refusal::Der),
];

#[test]
fn refusals() {
    for (hex, exp_refusal) in REFUSED {
        let value = baldssl_test_utils::hex(hex);
        let text = NameConstraintsView::try_from(value.as_slice()).and_then(
            |constraints| {
                constraints.to_text(Indented {
                    indent: VALUE_INDENT,
                    objects: ObjectNames::TABLE,
                })
            },
        );
        let got = match text {
            Err(Error::Core(baldssl_core::Error::Unsupported(_))) => {
                Some(Refusal::Unsupported)
            }
            Err(Error::Core(baldssl_core::Error::Der(_))) => Some(Refusal::Der),
            Ok(_) | Err(_) => None,
        };
        assert_eq!(got, Some(exp_refusal), "{hex}");
    }
}
