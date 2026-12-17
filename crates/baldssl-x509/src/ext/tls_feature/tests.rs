//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates carrying each value (added with
//! `-addext 1.3.6.1.5.5.7.1.24=DER:...`), from the extension's header line
//! through the newline `X509V3_extensions_print` adds.

use baldssl_core::Error;

use super::*;
use crate::{
    TextLayout,
    ext::{ExtensionIndent, print_extension},
    oid::ID_PE_TLS_FEATURE,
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

/// The TLS Feature extension with the value `hex`, as a certificate's
/// `-text` prints it.
fn printed(hex: &str) -> Result<String> {
    let value = unhex(hex);
    let oid = ID_PE_TLS_FEATURE;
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

/// Must-staple, both named features, numbers OpenSSL does not name (a
/// negative one, and 5's negation), the largest a `long` holds; and no
/// feature, printed raw.
#[test]
fn features_as_openssl() {
    let cases = [
        ("3003020105", "status_request"),
        ("3006020105020111", "status_request, status_request_v2"),
        ("30090201060201050201fb", "6, status_request, -5"),
        ("300a02087fffffffffffffff", "9223372036854775807"),
        ("3000", "0."),
    ];
    for (hex, value) in cases {
        let want =
            format!("            TLS Feature: \n                {value}\n");
        assert_eq!(printed(hex).unwrap(), want, "{hex}");
    }
}

/// A non-minimal number and an ENUMERATED, which OpenSSL cannot decode;
/// numbers outside a `long`, on which OpenSSL 4.1 writes an error.
#[test]
fn refuses_what_openssl_does_not_print_cleanly() {
    for hex in [
        "300402020005",
        "30030a0105",
        "300b0209008000000000000000",
        "301302110100000000000000000000000000000000",
    ] {
        assert!(
            matches!(printed(hex), Err(Error::Unsupported(_))),
            "{hex}: {:?}",
            printed(hex)
        );
    }
}
