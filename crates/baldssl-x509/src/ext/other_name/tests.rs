//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates whose Subject Alternative Name
//! (the [`GeneralNameStyle::ConfValue`] style) or CRL Distribution Points
//! (the [`GeneralNameStyle::Print`] style) holds each
//! `otherName`, added with `-addext <oid>=DER:...`. A refusal is a value
//! for which OpenSSL prints the extension raw. The 3.0 label comes from
//! `i2v_GENERAL_NAME` in OpenSSL 3.0.22's `crypto/x509/v3_san.c`.

use baldssl_core::der::syntax::RawTlv;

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

/// The `CONF_VALUE` style of OpenSSL 3.4 and later.
const BARE: GeneralNameStyle =
    GeneralNameStyle::ConfValue(OtherNameLabel::Bare);
/// The `CONF_VALUE` style of OpenSSL 3.0 to 3.3.
const TRAILING_COLON: GeneralNameStyle =
    GeneralNameStyle::ConfValue(OtherNameLabel::TrailingColon);

/// `otherName`s in the `GENERAL_NAME_print` style, and their text: it
/// stops at a NUL byte and checks a named type's string type.
fn printed_other_names() -> Vec<(Vec<u8>, GeneralNameStyle, Vec<u8>)> {
    vec![
        (
            other(XMPP, &utf8(b"j\x00k")),
            GeneralNameStyle::Print,
            b"othername:XmppAddr:j".to_vec(),
        ),
        (
            other(SRV, &ia5(b"_s")),
            GeneralNameStyle::Print,
            b"othername:SRVName:_s".to_vec(),
        ),
        (
            other("1.2.3.4", &utf8(b"u")),
            GeneralNameStyle::Print,
            b"othername:<unsupported>".to_vec(),
        ),
        (
            other(SRV, &utf8(b"v")),
            GeneralNameStyle::Print,
            b"othername:<unsupported>".to_vec(),
        ),
        (
            other(UPN, &utf8(b"")),
            GeneralNameStyle::Print,
            b"othername:UPN:".to_vec(),
        ),
    ]
}

/// `otherName`s of types OpenSSL does not name, a `CONF_VALUE` style, and
/// the text: a UTF8String or IA5String, or `<unsupported>` for another
/// value or a NUL byte; a long type is cut to 255 characters.
fn unnamed_other_names() -> Vec<(Vec<u8>, GeneralNameStyle, Vec<u8>)> {
    let unsupported = b"othername: 1.2.3.4:<unsupported>".to_vec();
    let long = format!("1.2.{}", ["123456789"; 30].join("."));
    let cut = long.get(..255).unwrap_or_default().to_owned();
    vec![
        (
            other("1.2.3.4", &utf8("caf\u{e9}".as_bytes())),
            BARE,
            "othername: 1.2.3.4:caf\u{e9}".as_bytes().to_vec(),
        ),
        (
            other("1.2.3.5", &ia5(b"i")),
            BARE,
            b"othername: 1.2.3.5:i".to_vec(),
        ),
        (
            other("1.2.3.4", &utf8(b"\xe9")),
            BARE,
            b"othername: 1.2.3.4:\xe9".to_vec(),
        ),
        (
            other("2.5.4.3", &utf8(b"x")),
            BARE,
            b"othername: commonName:x".to_vec(),
        ),
        (
            other("1.2.3.6", &tlv(tag::INTEGER, b"\x05")),
            BARE,
            b"othername: 1.2.3.6:<unsupported>".to_vec(),
        ),
        (
            other("1.2.3.4", &utf8(b"a\x00b")),
            BARE,
            unsupported.clone(),
        ),
        (
            other("1.2.3.4", &tlv(tag::SEQUENCE, &utf8(b"x"))),
            BARE,
            unsupported.clone(),
        ),
        (
            other("1.2.3.4", &tlv(tag::SEQUENCE, b"\xff")),
            BARE,
            unsupported.clone(),
        ),
        (
            other("1.2.3.4", &tlv(tag::OCTET_STRING, b"\x00\x01")),
            BARE,
            unsupported.clone(),
        ),
        (
            other("1.2.3.4", &tlv(tag::context(0), b"x")),
            BARE,
            unsupported.clone(),
        ),
        (
            other("1.2.3.4", &tlv(tag::VISIBLE_STRING, b"v")),
            BARE,
            unsupported.clone(),
        ),
        (
            other("1.2.3.4", &tlv(tag::OID, b"\x2a\x03\x04")),
            BARE,
            unsupported.clone(),
        ),
        (
            other("1.2.3.4", &tlv(tag::NULL, b"")),
            BARE,
            unsupported.clone(),
        ),
        (
            other("1.2.3.4", &tlv(tag::BOOLEAN, b"\xff")),
            BARE,
            unsupported,
        ),
        (
            other(&long, &utf8(b"x")),
            BARE,
            format!("othername: {cut}:x").into_bytes(),
        ),
    ]
}

/// `otherName`s, a `CONF_VALUE` style, and the text: the named types print
/// their string (as bytes, empty or not); OpenSSL 3.0 to 3.3 add a colon.
fn other_name_texts() -> Vec<(Vec<u8>, GeneralNameStyle, Vec<u8>)> {
    vec![
        (
            other("1.3.6.1.5.5.7.8.9", &utf8(b"m@x")),
            BARE,
            b"othername: SmtpUTF8Mailbox:m@x".to_vec(),
        ),
        (
            other(XMPP, &utf8(b"j@x")),
            BARE,
            b"othername: XmppAddr:j@x".to_vec(),
        ),
        (
            other(SRV, &ia5(b"_s.x")),
            BARE,
            b"othername: SRVName:_s.x".to_vec(),
        ),
        (
            other(UPN, &utf8(b"u@x")),
            BARE,
            b"othername: UPN:u@x".to_vec(),
        ),
        (
            other("1.3.6.1.5.5.7.8.8", &utf8(b"r")),
            BARE,
            b"othername: NAIRealm:r".to_vec(),
        ),
        (
            other(XMPP, &utf8(b"")),
            BARE,
            b"othername: XmppAddr:".to_vec(),
        ),
        (
            other(XMPP, &utf8(b"\xff\x01")),
            BARE,
            b"othername: XmppAddr:\xff\x01".to_vec(),
        ),
        (
            other(XMPP, &utf8(b"j@x")),
            TRAILING_COLON,
            b"othername: XmppAddr::j@x".to_vec(),
        ),
        (
            other("1.2.3.4", &utf8(b"u")),
            TRAILING_COLON,
            b"othername: 1.2.3.4::u".to_vec(),
        ),
    ]
}

#[test]
fn other_names() {
    for (contents, style, exp_text) in other_name_texts()
        .into_iter()
        .chain(unnamed_other_names())
        .chain(printed_other_names())
    {
        let text = OtherName::try_from(contents.as_slice())
            .and_then(|other| other.to_text(GeneralNameLayout::table(style)))
            .unwrap();
        assert_eq!(text, exp_text, "{contents:02x?}");
    }
}

/// Why OpenSSL prints the extension raw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// A malformed `otherName`.
    Der,
    /// A value OpenSSL's decoding may refuse, or a named type of the wrong
    /// string type or holding a NUL byte.
    Unsupported,
}

/// `otherName`s refused in the `CONF_VALUE` style, and why: no value, two
/// values, bytes after the value; a named type of the wrong string type or
/// holding a NUL byte; values `ASN1_ANY` does not decode.
fn refused_other_names() -> Vec<(Vec<u8>, Refusal)> {
    let two_values = other("1.2.3.4", &[utf8(b"a"), utf8(b"b")].concat());
    let mut trailing = other("1.2.3.4", &utf8(b"a"));
    trailing.extend_from_slice(&utf8(b"b"));
    let oid = ObjectId::from_dotted_opt("1.2.3.4").unwrap();
    let missing = tlv(tag::OID, oid.as_oid().as_bytes());
    vec![
        (missing, Refusal::Der),
        (two_values, Refusal::Der),
        (trailing, Refusal::Der),
        (other(XMPP, &ia5(b"j@x")), Refusal::Unsupported),
        (other(SRV, &utf8(b"s")), Refusal::Unsupported),
        (other(XMPP, &utf8(b"a\x00b")), Refusal::Unsupported),
        (
            other("1.2.3.4", &tlv(tag::INTEGER, b"\x00\x05")),
            Refusal::Unsupported,
        ),
        (
            other("1.2.3.4", &tlv(tag::BOOLEAN, b"\x00\x00")),
            Refusal::Unsupported,
        ),
        (
            other("1.2.3.4", &tlv(tag::NULL, b"\x00")),
            Refusal::Unsupported,
        ),
        (
            other("1.2.3.4", &tlv(tag::OID, b"\x80")),
            Refusal::Unsupported,
        ),
        (
            other("1.2.3.4", &tlv(tag::BIT_STRING, b"\x08\x00")),
            Refusal::Unsupported,
        ),
        (
            other("1.2.3.4", &tlv(tag::BMP_STRING, b"a")),
            Refusal::Unsupported,
        ),
        (
            other("1.2.3.4", &tlv(tag::UNIVERSAL_STRING, b"abc")),
            Refusal::Unsupported,
        ),
    ]
}

#[test]
fn refusals() {
    for (contents, exp_refusal) in refused_other_names() {
        let text = OtherName::try_from(contents.as_slice())
            .and_then(|other| other.to_text(GeneralNameLayout::table(BARE)));
        let refusal = match text {
            Err(Error::Core(baldssl_core::Error::Unsupported(_))) => {
                Some(Refusal::Unsupported)
            }
            Err(Error::Core(baldssl_core::Error::Der(_))) => Some(Refusal::Der),
            Ok(_) | Err(_) => None,
        };
        assert_eq!(refusal, Some(exp_refusal), "{contents:02x?}");
    }
}

/// INTEGER contents on the boundaries of the sign octet, and whether
/// `c2i_ibuf`'s padding rule accepts them: a value OpenSSL decodes prints
/// as `<unsupported>`, one it does not is refused.
const INTEGERS: [(&[u8], bool); 9] = [
    (b"", false),
    (b"\x00", true),
    (b"\xff", true),
    (b"\x00\x7f", false),
    (b"\x00\x80", true),
    (b"\xff\x7f", true),
    (b"\xff\x80", false),
    (b"\xff\x00\x00", true),
    (b"\x01\x00", true),
];

#[test]
fn integers_must_be_minimal() {
    for (contents, exp_minimal) in INTEGERS {
        let integer = tlv(tag::INTEGER, contents);
        let other_name = other("1.2.3.4", &integer);
        let text = OtherName::try_from(other_name.as_slice())
            .and_then(|other| other.to_text(GeneralNameLayout::table(BARE)));
        assert_eq!(text.is_ok(), exp_minimal, "{contents:02x?}");
    }
}

#[test]
fn known_types_round_trip_their_identifiers() {
    for known in Known::ALL {
        let oid = known.oid();
        assert_eq!(Known::from_oid_opt(&oid.as_oid()), Some(known));
    }
}
