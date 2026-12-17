//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates carrying each value (added with
//! `-addext <name>=DER:...`), from the extension's header line through the
//! newline `X509V3_extensions_print` adds.

use baldssl_core::{Error, der::syntax::ObjectId};

use super::*;
use crate::{
    TextLayout,
    ext::{ExtensionIndent, print_extension},
    oid::{
        ID_CE_INHIBIT_ANY_POLICY, ID_CE_POLICY_CONSTRAINTS,
        ID_CE_POLICY_MAPPINGS,
    },
    profile::AnyProfile,
};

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

/// The extension `oid` with the value `hex`, as a certificate's `-text`
/// prints it.
fn printed(oid: &ObjectId, hex: &str) -> Result<String> {
    let value = unhex(hex);
    let ext = Extension {
        oid: oid.as_oid(),
        critical: false,
        value: &value,
    };
    let mut out = Vec::new();
    print_extension(
        &mut out,
        &ext,
        ExtensionIndent::Certificate,
        TextLayout::of::<AnyProfile>(),
    )?;
    Ok(String::from_utf8(out).unwrap())
}

/// Asserts each value prints as OpenSSL printed it under `header`.
fn assert_cases(oid: &ObjectId, header: &str, cases: &[(&str, &str)]) {
    for (hex, value) in cases {
        let want = format!("            {header}: \n                {value}\n");
        assert_eq!(printed(oid, hex).unwrap(), want, "{hex}");
    }
}

/// Asserts each value is refused, where OpenSSL's template fails.
fn assert_refused(oid: &ObjectId, cases: &[&str]) {
    for hex in cases {
        assert!(
            matches!(printed(oid, hex), Err(Error::Unsupported(_))),
            "{hex}: {:?}",
            printed(oid, hex)
        );
    }
}

/// One field or both, a negative number, one too large for decimal; and
/// no field at all, for which `i2v` returns no value and OpenSSL prints the
/// contents raw.
#[test]
fn policy_constraints_as_openssl() {
    assert_cases(
        &ID_CE_POLICY_CONSTRAINTS,
        "X509v3 Policy Constraints",
        &[
            (
                "3006800100810105",
                "Require Explicit Policy:0, Inhibit Policy Mapping:5",
            ),
            ("3003800103", "Require Explicit Policy:3"),
            ("3003810102", "Inhibit Policy Mapping:2"),
            ("30038001ff", "Require Explicit Policy:-1"),
            (
                "301380110100000000000000000000000000000000",
                "Require Explicit Policy:0x0100000000000000000000000000000000",
            ),
            ("3000", "0."),
        ],
    );
}

/// A non-minimal or empty number, the fields out of order, a field after
/// them.
#[test]
fn policy_constraints_refused() {
    assert_refused(
        &ID_CE_POLICY_CONSTRAINTS,
        &[
            "300480020005",
            "30028000",
            "3006810105800100",
            "30058001010500",
        ],
    );
}

/// Long names and dotted forms, the dotted form cut to 79 characters; and
/// no mapping, printed raw.
#[test]
fn policy_mappings_as_openssl() {
    let long = concat!(
        "1.3.6.1.4.1.123456789.123456789.123456789.123456789.123456789.",
        "123456789.1234567",
    );
    let long_mapping = format!("{long}:{long}");
    assert_cases(
        &ID_CE_POLICY_MAPPINGS,
        "X509v3 Policy Mappings",
        &[
            (
                concat!(
                    "3020300a0604551d200006022a033012060667810c0102010608",
                    "2b06010505070301",
                ),
                concat!(
                    "X509v3 Any Policy:1.2.3, ",
                    "2.23.140.1.2.1:TLS Web Server Authentication",
                ),
            ),
            (
                concat!(
                    "3059305706292b06010401baef9a15baef9a15baef9a15baef9a15",
                    "baef9a15baef9a15baef9a15baef9a15baef9a15062a2b06010401",
                    "baef9a15baef9a15baef9a15baef9a15baef9a15baef9a15baef9a",
                    "15baef9a15baef9a1507",
                ),
                &long_mapping,
            ),
            ("3000", "0."),
        ],
    );
}

/// A mapping without its subject policy, with a third policy, with an
/// INTEGER for a policy.
#[test]
fn policy_mappings_refused() {
    assert_refused(
        &ID_CE_POLICY_MAPPINGS,
        &[
            "3006300406022a03",
            "300e300c06022a0306022a0406022a05",
            "3009300706022a03020101",
        ],
    );
}

/// `i2s_ASN1_INTEGER`, decimal below 128 bits, hexadecimal above.
#[test]
fn inhibit_any_policy_as_openssl() {
    assert_cases(
        &ID_CE_INHIBIT_ANY_POLICY,
        "X509v3 Inhibit Any Policy",
        &[
            ("020100", "0"),
            ("020105", "5"),
            ("0201fe", "-2"),
            (
                "02110100000000000000000000000000000000",
                "0x0100000000000000000000000000000000",
            ),
        ],
    );
}

/// A non-minimal or empty number, an ENUMERATED; and bytes after the
/// value, which OpenSSL ignores and baldssl refuses, as in every extension.
#[test]
fn inhibit_any_policy_refused() {
    assert_refused(&ID_CE_INHIBIT_ANY_POLICY, &["02020005", "0200", "0a0105"]);
    assert!(matches!(
        printed(&ID_CE_INHIBIT_ANY_POLICY, "0201050500"),
        Err(Error::Der(_))
    ));
}
