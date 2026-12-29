//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates carrying each value (added with
//! `-addext 1.3.6.1.5.5.7.1.24=DER:...`), between the extension's header
//! line and the newline `X509V3_extensions_print` adds.

use super::*;

/// The indentation of an extension's value under a certificate.
const VALUE_INDENT: usize = 16;

/// Values, in hexadecimal, and their text: must-staple, both named
/// features, numbers OpenSSL does not name (a negative one, and 5's
/// negation), the largest a `long` holds; and no feature, printed raw.
const TLS_FEATURE_TEXTS: [(&str, &str); 5] = [
    ("3003020105", "                status_request"),
    (
        "3006020105020111",
        "                status_request, status_request_v2",
    ),
    (
        "30090201060201050201fb",
        "                6, status_request, -5",
    ),
    (
        "300a02087fffffffffffffff",
        "                9223372036854775807",
    ),
    ("3000", "                0."),
];

#[test]
fn tls_feature_texts() {
    for (hex, exp_text) in TLS_FEATURE_TEXTS {
        let value = baldssl_test_utils::hex(hex);
        let text = TlsFeature::try_from(value.as_slice())
            .and_then(|feature| feature.to_text(VALUE_INDENT))
            .unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), exp_text, "{hex}");
    }
}

/// Values refused: a non-minimal number and an ENUMERATED, which OpenSSL
/// cannot decode; numbers outside a `long`, on which OpenSSL 4.1 writes an
/// error.
const REFUSED: [&str; 4] = [
    "300402020005",
    "30030a0105",
    "300b0209008000000000000000",
    "301302110100000000000000000000000000000000",
];

#[test]
fn refusals() {
    for hex in REFUSED {
        let value = baldssl_test_utils::hex(hex);
        let text = TlsFeature::try_from(value.as_slice())
            .and_then(|feature| feature.to_text(VALUE_INDENT));
        assert_eq!(
            text.err(),
            Some(Error::Core(baldssl_core::Error::unsupported(
                "malformed TLS Feature"
            ))),
            "{hex}"
        );
    }
}
