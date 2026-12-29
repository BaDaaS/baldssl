//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates carrying each value (added with
//! `-addext 2.16.840.1.113730.1.<n>=DER:...`). Every test is a table of
//! test vectors.

use baldssl_core::{der::syntax::ObjectId, text::Text};

use super::*;
use crate::{
    TextLayout,
    cert::Extension,
    ext::{ExtensionIndent, ExtensionLayout},
    oid::{
        NETSCAPE_BASE_URL, NETSCAPE_CA_POLICY_URL, NETSCAPE_CA_REVOCATION_URL,
        NETSCAPE_COMMENT, NETSCAPE_RENEWAL_URL, NETSCAPE_REVOCATION_URL,
        NETSCAPE_SSL_SERVER_NAME,
    },
    profile::AnyProfile,
};

/// The indentation of an extension's value under a certificate.
const VALUE_INDENT: usize = 16;

/// An extension under a certificate, in a layout every line shares.
const UNDER_CERTIFICATE: ExtensionLayout = ExtensionLayout {
    indent: ExtensionIndent::Certificate,
    text: TextLayout::of::<AnyProfile>(),
};

/// Netscape Cert Type values and their text: every bit, unused bits that
/// are set cleared, and no bit set, printed raw.
const CERT_TYPE_TEXTS: [(&[u8], &str); 6] = [
    (
        &[0x03, 0x02, 0x00, 0xff],
        "                SSL Client, SSL Server, S/MIME, Object Signing, \
         Unused, SSL CA, S/MIME CA, Object Signing CA",
    ),
    (
        &[0x03, 0x02, 0x01, 0x82],
        "                SSL Client, S/MIME CA",
    ),
    (
        &[0x03, 0x02, 0x01, 0x83],
        "                SSL Client, S/MIME CA",
    ),
    (&[0x03, 0x01, 0x00], "                ..."),
    (&[0x03, 0x02, 0x00, 0x00], "                ...."),
    (&[0x03, 0x03, 0x00, 0x00, 0xff], "                ....."),
];

#[test]
fn cert_types() {
    for (value, exp_text) in CERT_TYPE_TEXTS {
        let text = NetscapeCertType::try_from(value)
            .and_then(|types| types.to_text(VALUE_INDENT))
            .unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), exp_text, "{value:02x?}");
    }
}

/// IA5String values and their text: the bytes up to a NUL, as they are,
/// and an empty string printed raw.
const STRING_TEXTS: [(&[u8], &[u8]); 4] = [
    (b"\x16\x0bhello world", b"                hello world"),
    (b"\x16\x03a\x00b", b"                a"),
    (b"\x16\x04\xff\n\x01x", b"                \xff\n\x01x"),
    (b"\x16\x00", b"                .."),
];

#[test]
fn strings() {
    for (value, exp_text) in STRING_TEXTS {
        let text = NetscapeString::try_from(value)
            .and_then(|string| string.to_text(VALUE_INDENT))
            .unwrap();
        assert_eq!(text, exp_text, "{value:02x?}");
    }
}

#[test]
fn refusals() {
    // Eight unused bits, which OpenSSL fails to decode.
    let cert_type = NetscapeCertType::try_from(&[0x03, 0x02, 0x08, 0x00][..])
        .and_then(|types| types.to_text(VALUE_INDENT));
    // A UTF8String, where an IA5String is expected.
    let string = NetscapeString::try_from(&b"\x0c\x01u"[..])
        .and_then(|string| string.to_text(VALUE_INDENT));
    for (text, reason) in [
        (cert_type, "BIT STRING with over 7 unused bits"),
        (string, "Netscape extension that is not an IA5String"),
    ] {
        assert_eq!(
            text.err(),
            Some(Error::Core(baldssl_core::Error::unsupported(reason)))
        );
    }
}

/// The string extensions and the whole text of each holding `s`.
const NAMED_STRINGS: [(ObjectId, &str); 7] = [
    (NETSCAPE_BASE_URL, "Netscape Base Url"),
    (NETSCAPE_REVOCATION_URL, "Netscape Revocation Url"),
    (NETSCAPE_CA_REVOCATION_URL, "Netscape CA Revocation Url"),
    (NETSCAPE_RENEWAL_URL, "Netscape Renewal Url"),
    (NETSCAPE_CA_POLICY_URL, "Netscape CA Policy Url"),
    (NETSCAPE_SSL_SERVER_NAME, "Netscape SSL Server Name"),
    (NETSCAPE_COMMENT, "Netscape Comment"),
];

#[test]
fn every_string_extension_has_its_name() {
    for (oid, name) in NAMED_STRINGS {
        let ext = Extension {
            oid: oid.as_oid(),
            critical: false,
            value: b"\x16\x01s",
        };
        let text = ext.to_text(UNDER_CERTIFICATE).unwrap();
        let exp_text = format!("            {name}: \n                s\n");
        assert_eq!(String::from_utf8(text).unwrap(), exp_text);
    }
}
