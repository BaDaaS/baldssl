//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates carrying each value (added with
//! `-addext nameConstraints=DER:...`), between the extension's header line
//! and the newline `X509V3_extensions_print` adds.

use baldssl_core::Error;

use super::*;
use crate::oid::ID_CE_NAME_CONSTRAINTS;

/// The indentation of an extension's value under a certificate.
const VALUE_INDENT: usize = 16;

/// The bytes of a hexadecimal text.
fn unhex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
        })
        .collect()
}

/// What [`name_constraints`] writes for the value `hex`.
fn written(hex: &str) -> Result<Vec<u8>> {
    let value = unhex(hex);
    let oid = ID_CE_NAME_CONSTRAINTS;
    let ext = Extension {
        oid: oid.as_oid(),
        critical: true,
        value: &value,
    };
    match name_constraints(&ext, VALUE_INDENT)? {
        Printed::Written(bytes) => Ok(bytes),
        Printed::Line(_) | Printed::Values { .. } | Printed::Raw => {
            panic!("nameConstraints is written by its i2r method")
        }
    }
}

/// Every name kind baldssl prints, IPv4 and IPv6 constraints with their
/// masks, and both fields.
#[test]
fn every_field_as_openssl() {
    let hex = concat!(
        "30819ea07b300e820c2e6578616d706c652e636f6d300e810c406578616d706c",
        "652e636f6d300a87080a000000ff0000003022872020010db800000000000000",
        "0000000000ffffffff0000000000000000000000003012a410300e310c300a06",
        "035504030c034f7267300e860c2e6578616d706c652e6f7267300588032a0304",
        "a11f3011820f6261642e6578616d706c652e636f6d300a870800000000000000",
        "00",
    );
    let want = concat!(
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
    );
    assert_eq!(String::from_utf8(written(hex).unwrap()).unwrap(), want);
}

/// Absent and empty fields: the newline between the two is written when
/// both are present, even empty, and a heading only above subtrees.
#[test]
fn fields_as_openssl() {
    let cases = [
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
    ];
    for (hex, want) in cases {
        let got = String::from_utf8(written(hex).unwrap()).unwrap();
        assert_eq!(got, want, "{hex}");
    }
}

/// `print_nc_ipadd` on every way to split: the address takes 16 octets,
/// else 4, else all of them, and the mask the rest.
#[test]
fn ip_constraints_as_openssl() {
    let pad = "                Permitted:\n                  IP:";
    let cases = [
        ("3006a00430028700", "<invalid length=0>/<invalid length=0>"),
        (
            "3009a00730058703616263",
            "<invalid length=3>/<invalid length=0>",
        ),
        ("300aa0083006870401020304", "1.2.3.4/<invalid length=0>"),
        ("300ba009300787050102030405", "1.2.3.4/<invalid length=1>"),
        (
            "3016a01430128710000102030405060708090a0b0c0d0e0f",
            "1:203:405:607:809:A0B:C0D:E0F/<invalid length=0>",
        ),
        (
            "301aa01830168714000102030405060708090a0b0c0d0e0f10111213",
            "1:203:405:607:809:A0B:C0D:E0F/16.17.18.19",
        ),
        (
            concat!(
                "3027a02530238721000102030405060708090a0b0c0d0e0f1011121314",
                "15161718191a1b1c1d1e1f20",
            ),
            "1:203:405:607:809:A0B:C0D:E0F/<invalid length=17>",
        ),
    ];
    for (hex, want) in cases {
        let got = String::from_utf8(written(hex).unwrap()).unwrap();
        assert_eq!(got, format!("{pad}{want}"), "{hex}");
    }
}

/// `minimum` and `maximum` are decoded but not printed, a negative one
/// included; the other names go through `GENERAL_NAME_print`.
#[test]
fn subtrees_as_openssl() {
    let dns_x = "                Permitted:\n                  DNS:x";
    let cases = [
        ("300da00b3009820178800105810107", dns_x),
        ("300aa0083006820178800100", dns_x),
        ("300aa0083006820178810107", dns_x),
        ("300aa00830068201788001ff", dns_x),
        (
            "300aa00830068204610062e9",
            "                Permitted:\n                  DNS:a.b.",
        ),
        (
            "3008a0063004a3023000",
            "                Permitted:\n                  X400Name:<unsupported>",
        ),
    ];
    for (hex, want) in cases {
        let got = String::from_utf8(written(hex).unwrap()).unwrap();
        assert_eq!(got, want, "{hex}");
    }
}

/// Where OpenSSL's `NAME_CONSTRAINTS` template fails and it prints the
/// contents raw: a non-minimal, empty or constructed bound, the bounds or
/// the fields out of order, a field after the bounds, a subtree without
/// its base.
#[test]
fn refuses_what_openssl_does_not_decode() {
    let cases = [
        "300ba009300782017880020005",
        "3009a00730058201788000",
        "300ca00a3008820178a003020105",
        "300da00b3009820178810107800105",
        "300ea1053003820178a0053003820179",
        "3009a00730058201780500",
        "3004a0023000",
    ];
    for hex in cases {
        assert!(
            matches!(written(hex), Err(Error::Unsupported(_))),
            "{hex}: {:?}",
            written(hex)
        );
    }
}

/// Bytes after the value, which OpenSSL ignores, are refused as they are
/// in every extension baldssl prints.
#[test]
fn refuses_trailing_bytes() {
    assert!(matches!(
        written("3007a00530038201780500"),
        Err(Error::Der(_))
    ));
}
