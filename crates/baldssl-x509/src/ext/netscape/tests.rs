//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates carrying each value (added with
//! `-addext 2.16.840.1.113730.1.<n>=DER:...`), from the extension's header
//! line through the newline `X509V3_extensions_print` adds.

use baldssl_core::{Error, der::syntax::ObjectId};

use crate::{
    TextLayout,
    cert::Extension,
    ext::{ExtensionIndent, print_extension},
    oid::{
        NETSCAPE_BASE_URL, NETSCAPE_CA_POLICY_URL, NETSCAPE_CA_REVOCATION_URL,
        NETSCAPE_CERT_TYPE, NETSCAPE_COMMENT, NETSCAPE_RENEWAL_URL,
        NETSCAPE_REVOCATION_URL, NETSCAPE_SSL_SERVER_NAME,
    },
    profile::AnyProfile,
};

/// The extension `oid` with the value `value`, as `-text` prints it.
fn printed(oid: &ObjectId, value: &[u8]) -> baldssl_core::Result<Vec<u8>> {
    let ext = Extension {
        oid: oid.as_oid(),
        critical: false,
        value,
    };
    let mut out = Vec::new();
    print_extension(
        &mut out,
        &ext,
        ExtensionIndent::Certificate,
        TextLayout::of::<AnyProfile>(),
    )?;
    Ok(out)
}

/// The text of an extension named `name` whose value prints as `value`.
fn expected(name: &str, value: &[u8]) -> Vec<u8> {
    let mut out =
        format!("            {name}: \n                ").into_bytes();
    out.extend_from_slice(value);
    out.push(b'\n');
    out
}

#[test]
fn cert_type_names_the_set_bits() {
    for (value, exp_text) in [
        (
            &[0x03, 0x02, 0x00, 0xff][..],
            &b"SSL Client, SSL Server, S/MIME, Object Signing, Unused, SSL CA, \
               S/MIME CA, Object Signing CA"[..],
        ),
        (&[0x03, 0x02, 0x01, 0x82], b"SSL Client, S/MIME CA"),
        (&[0x03, 0x02, 0x01, 0x83], b"SSL Client, S/MIME CA"),
        (&[0x03, 0x01, 0x00], b"..."),
        (&[0x03, 0x02, 0x00, 0x00], b"...."),
        (&[0x03, 0x03, 0x00, 0x00, 0xff], b"....."),
    ] {
        let text = printed(&NETSCAPE_CERT_TYPE, value).unwrap();
        let exp_printed = expected("Netscape Cert Type", exp_text);
        assert_eq!(text, exp_printed, "{value:02x?}");
    }
    let eight_unused = printed(&NETSCAPE_CERT_TYPE, &[0x03, 0x02, 0x08, 0x00]);
    assert!(matches!(eight_unused, Err(Error::Unsupported(_))));
}

#[test]
fn strings_print_up_to_a_nul() {
    for (value, exp_text) in [
        (&b"\x16\x0bhello world"[..], &b"hello world"[..]),
        (b"\x16\x03a\x00b", b"a"),
        (b"\x16\x04\xff\n\x01x", b"\xff\n\x01x"),
        (b"\x16\x00", b".."),
    ] {
        let text = printed(&NETSCAPE_COMMENT, value).unwrap();
        let exp_printed = expected("Netscape Comment", exp_text);
        assert_eq!(text, exp_printed, "{value:02x?}");
    }
    let utf8 = printed(&NETSCAPE_COMMENT, b"\x0c\x01u");
    assert!(matches!(utf8, Err(Error::Unsupported(_))));
}

#[test]
fn every_string_extension_has_its_name() {
    for (oid, exp_name) in [
        (&NETSCAPE_BASE_URL, "Netscape Base Url"),
        (&NETSCAPE_REVOCATION_URL, "Netscape Revocation Url"),
        (&NETSCAPE_CA_REVOCATION_URL, "Netscape CA Revocation Url"),
        (&NETSCAPE_RENEWAL_URL, "Netscape Renewal Url"),
        (&NETSCAPE_CA_POLICY_URL, "Netscape CA Policy Url"),
        (&NETSCAPE_SSL_SERVER_NAME, "Netscape SSL Server Name"),
    ] {
        let text = printed(oid, b"\x16\x01s").unwrap();
        let exp_printed = expected(exp_name, b"s");
        assert_eq!(text, exp_printed);
    }
}
