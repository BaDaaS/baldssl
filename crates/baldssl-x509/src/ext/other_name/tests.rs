//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates whose Subject Alternative Name
//! (for [`value`]) or CRL Distribution Points (for [`print`]) holds each
//! `otherName`, added with `-addext <oid>=DER:...`. A refusal is a value
//! for which OpenSSL prints the extension raw. The 3.0 label comes from
//! `i2v_GENERAL_NAME` in OpenSSL 3.0.22's `crypto/x509/v3_san.c`.

use baldssl_core::{Error, der::syntax::RawTlv};

use super::*;

/// The contents of an `otherName` of type `oid` (dotted) with the value
/// `value`, a whole TLV.
fn other(oid: &str, value: &[u8]) -> Vec<u8> {
    let oid = ObjectId::from_dotted_opt(oid).unwrap();
    let mut contents =
        RawTlv::from_tag_and_contents(tag::OID, oid.as_oid().as_bytes())
            .as_bytes()
            .to_vec();
    contents.extend_from_slice(
        RawTlv::from_tag_and_contents(OTHER_NAME_VALUE, value).as_bytes(),
    );
    contents
}

/// A TLV of the tag `tag` and the contents `contents`.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    RawTlv::from_tag_and_contents(tag, contents)
        .as_bytes()
        .to_vec()
}

/// A UTF8String.
fn utf8(contents: &[u8]) -> Vec<u8> {
    tlv(tag::UTF8_STRING, contents)
}

/// An IA5String.
fn ia5(contents: &[u8]) -> Vec<u8> {
    tlv(tag::IA5_STRING, contents)
}

/// `id-on-xmppAddr`.
const XMPP: &str = "1.3.6.1.5.5.7.8.5";
/// `id-on-dnsSRV`.
const SRV: &str = "1.3.6.1.5.5.7.8.7";
/// Microsoft's UPN.
const UPN: &str = "1.3.6.1.4.1.311.20.2.3";

/// The line `X509V3_EXT_val_prn` prints for the `otherName` `contents`.
fn line(contents: &[u8], label: OtherNameLabel) -> Result<Vec<u8>> {
    let Value { name, value } = value(contents, label)?;
    let mut out = name.unwrap().into_bytes();
    out.push(b':');
    out.extend_from_slice(&value.unwrap());
    Ok(out)
}

/// The line in OpenSSL 3.4 and later.
fn bare(contents: &[u8]) -> Vec<u8> {
    line(contents, OtherNameLabel::Bare).unwrap()
}

#[test]
fn named_types_print_their_string() {
    for (oid, value, expected) in [
        (
            "1.3.6.1.5.5.7.8.9",
            utf8(b"m@x"),
            &b"othername: SmtpUTF8Mailbox:m@x"[..],
        ),
        (XMPP, utf8(b"j@x"), b"othername: XmppAddr:j@x"),
        (SRV, ia5(b"_s.x"), b"othername: SRVName:_s.x"),
        (UPN, utf8(b"u@x"), b"othername: UPN:u@x"),
        ("1.3.6.1.5.5.7.8.8", utf8(b"r"), b"othername: NAIRealm:r"),
        (XMPP, utf8(b""), b"othername: XmppAddr:"),
        (XMPP, utf8(b"\xff\x01"), b"othername: XmppAddr:\xff\x01"),
    ] {
        assert_eq!(bare(&other(oid, &value)), expected);
    }
}

#[test]
fn openssl_3_0_to_3_3_add_a_colon() {
    let xmpp = other(XMPP, &utf8(b"j@x"));
    assert_eq!(
        line(&xmpp, OtherNameLabel::TrailingColon).unwrap(),
        b"othername: XmppAddr::j@x"
    );
    let unknown = other("1.2.3.4", &utf8(b"u"));
    assert_eq!(
        line(&unknown, OtherNameLabel::TrailingColon).unwrap(),
        b"othername: 1.2.3.4::u"
    );
}

#[test]
fn other_types_print_a_string_or_unsupported() {
    for (oid, value, expected) in [
        (
            "1.2.3.4",
            utf8("caf\u{e9}".as_bytes()),
            "othername: 1.2.3.4:caf\u{e9}".as_bytes(),
        ),
        ("1.2.3.5", ia5(b"i"), b"othername: 1.2.3.5:i"),
        ("1.2.3.4", utf8(b"\xe9"), b"othername: 1.2.3.4:\xe9"),
        ("2.5.4.3", utf8(b"x"), b"othername: commonName:x"),
        (
            "1.2.3.6",
            tlv(tag::INTEGER, b"\x05"),
            b"othername: 1.2.3.6:<unsupported>",
        ),
        (
            "1.2.3.4",
            utf8(b"a\x00b"),
            b"othername: 1.2.3.4:<unsupported>",
        ),
        (
            "1.2.3.4",
            tlv(tag::SEQUENCE, &utf8(b"x")),
            b"othername: 1.2.3.4:<unsupported>",
        ),
        (
            "1.2.3.4",
            tlv(tag::SEQUENCE, b"\xff"),
            b"othername: 1.2.3.4:<unsupported>",
        ),
        (
            "1.2.3.4",
            tlv(tag::OCTET_STRING, b"\x00\x01"),
            b"othername: 1.2.3.4:<unsupported>",
        ),
        (
            "1.2.3.4",
            tlv(tag::context(0), b"x"),
            b"othername: 1.2.3.4:<unsupported>",
        ),
        (
            "1.2.3.4",
            tlv(tag::VISIBLE_STRING, b"v"),
            b"othername: 1.2.3.4:<unsupported>",
        ),
    ] {
        assert_eq!(bare(&other(oid, &value)), expected, "{oid}");
    }
}

#[test]
fn a_long_type_is_cut_to_255_characters() {
    let dotted = format!("1.2.{}", ["123456789"; 30].join("."));
    let printed = bare(&other(&dotted, &utf8(b"x")));
    let cut = dotted.get(..255).unwrap();
    assert_eq!(printed, format!("othername: {cut}:x").into_bytes());
}

#[test]
fn values_openssl_fails_on_are_refused() {
    let two_values = other("1.2.3.4", &[utf8(b"a"), utf8(b"b")].concat());
    let mut trailing = other("1.2.3.4", &utf8(b"a"));
    trailing.extend_from_slice(&utf8(b"b"));
    let missing = {
        let oid = ObjectId::from_dotted_opt("1.2.3.4").unwrap();
        tlv(tag::OID, oid.as_oid().as_bytes())
    };
    let malformed = [missing, two_values, trailing];
    let refused = [
        other(XMPP, &ia5(b"j@x")),
        other(SRV, &utf8(b"s")),
        other(XMPP, &utf8(b"a\x00b")),
        other("1.2.3.4", &tlv(tag::INTEGER, b"\x00\x05")),
        other("1.2.3.4", &tlv(tag::BOOLEAN, b"\x00\x00")),
        other("1.2.3.4", &tlv(tag::NULL, b"\x00")),
        other("1.2.3.4", &tlv(tag::OID, b"\x80")),
        other("1.2.3.4", &tlv(tag::BIT_STRING, b"\x08\x00")),
        other("1.2.3.4", &tlv(tag::BMP_STRING, b"a")),
        other("1.2.3.4", &tlv(tag::UNIVERSAL_STRING, b"abc")),
    ];
    for contents in malformed.iter().chain(&refused) {
        assert!(
            line(contents, OtherNameLabel::Bare).is_err(),
            "{contents:02x?}"
        );
    }
    for contents in &refused {
        assert!(
            matches!(
                line(contents, OtherNameLabel::Bare),
                Err(Error::Unsupported(_))
            ),
            "{contents:02x?}"
        );
    }
}

#[test]
fn general_name_print_stops_at_nul_and_checks_the_type() {
    for (contents, expected) in [
        (other(XMPP, &utf8(b"j\x00k")), &b"othername:XmppAddr:j"[..]),
        (other(SRV, &ia5(b"_s")), b"othername:SRVName:_s"),
        (other("1.2.3.4", &utf8(b"u")), b"othername:<unsupported>"),
        (other(SRV, &utf8(b"v")), b"othername:<unsupported>"),
        (other(UPN, &utf8(b"")), b"othername:UPN:"),
    ] {
        assert_eq!(print(&contents).unwrap(), expected);
    }
}

/// `c2i_ibuf`'s padding rule, on the boundaries of the sign octet: an
/// INTEGER value prints as `<unsupported>` when OpenSSL decodes it, and is
/// refused when it does not.
#[test]
fn integers_must_be_minimal() {
    for (contents, exp_minimal) in [
        (&b""[..], false),
        (b"\x00", true),
        (b"\xff", true),
        (b"\x00\x7f", false),
        (b"\x00\x80", true),
        (b"\xff\x7f", true),
        (b"\xff\x80", false),
        (b"\xff\x00\x00", true),
        (b"\x01\x00", true),
    ] {
        let integer = tlv(tag::INTEGER, contents);
        let printed = line(&other("1.2.3.4", &integer), OtherNameLabel::Bare);
        assert_eq!(printed.is_ok(), exp_minimal, "{contents:02x?}");
    }
}

#[test]
fn known_types_round_trip_their_identifiers() {
    for known in Known::ALL {
        let oid = known.oid();
        assert_eq!(Known::from_oid_opt(&oid.as_oid()), Some(known));
    }
}
