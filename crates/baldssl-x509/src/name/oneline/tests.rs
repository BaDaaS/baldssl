//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! the `DirName:` value of a Subject Alternative Name holding each name,
//! in `openssl x509 -text` of a certificate made with
//! `-addext 2.5.29.17=DER:...`. A refused value is one OpenSSL fails to
//! decode: it prints the extension raw, and 4.1 writes errors to standard
//! error.

use baldssl_core::{
    Error,
    der::syntax::{ObjectId, RawTlv},
};

use proptest::{collection::vec, prelude::*};

use super::*;

/// `countryName`.
const C: &str = "2.5.4.6";
/// `commonName`.
const CN: &str = "2.5.4.3";
/// `organizationName`.
const O: &str = "2.5.4.10";
/// `organizationalUnitName`.
const OU: &str = "2.5.4.11";
/// The universal tag of a GeneralString ([X.680] 8.6), which OpenSSL
/// does not decode in a name.
///
/// [X.680]: https://www.itu.int/rec/T-REC-X.680
const GENERAL_STRING: u8 = 0x1b;
/// The 79 characters left of an attribute type's dotted form.
const CUT_OID: &str = "1.2.123456789.123456789.123456789.123456789.\
                       123456789.123456789.123456789.12345";

/// One `AttributeTypeAndValue`: `oid` and a value of type `tag`.
fn attribute(oid: &str, tag: u8, value: &[u8]) -> Vec<u8> {
    let oid = ObjectId::from_dotted_opt(oid).unwrap();
    let mut contents =
        RawTlv::from_tag_and_contents(tag::OID, oid.as_oid().as_bytes())
            .as_bytes()
            .to_vec();
    contents.extend_from_slice(
        RawTlv::from_tag_and_contents(tag, value).as_bytes(),
    );
    RawTlv::from_tag_and_contents(tag::SEQUENCE, &contents)
        .as_bytes()
        .to_vec()
}

/// One RDN of `attributes`, in this order.
fn rdn(attributes: &[Vec<u8>]) -> Vec<u8> {
    RawTlv::from_tag_and_contents(tag::SET, &attributes.concat())
        .as_bytes()
        .to_vec()
}

/// The name of `rdns` as `X509_NAME_oneline` prints it.
fn oneline(rdns: &[Vec<u8>]) -> Result<String> {
    let contents = rdns.concat();
    Name::from_contents(&contents)?.oneline()
}

/// A name of one attribute, `O`, of type `tag`.
fn organization(tag: u8, value: &[u8]) -> Result<String> {
    oneline(&[rdn(&[attribute(O, tag, value)])])
}

#[test]
fn bytes_outside_ascii_are_hex() {
    let name = [
        rdn(&[attribute(C, tag::PRINTABLE_STRING, b"BE")]),
        rdn(&[attribute(
            O,
            tag::UTF8_STRING,
            "Caf\u{e9} \u{20ac}".as_bytes(),
        )]),
    ];
    assert_eq!(oneline(&name).unwrap(), r"/C=BE/O=Caf\xC3\xA9 \xE2\x82\xAC");
    assert_eq!(
        organization(tag::UTF8_STRING, b"\x00\x01\x1f\x7f~ ").unwrap(),
        r"/O=\x00\x01\x1F\x7F~ "
    );
}

#[test]
fn separators_are_escaped() {
    assert_eq!(
        organization(tag::UTF8_STRING, br#"a/b+c\d=e,f"g"#).unwrap(),
        r#"/O=a\/b\+c\d=e,f"g"#
    );
}

#[test]
fn values_print_as_encoded() {
    for (tag, value, expected) in [
        (tag::BMP_STRING, &b"\x00h\x00\xe9"[..], r"/O=\x00h\x00\xE9"),
        (
            tag::UNIVERSAL_STRING,
            b"\x00\x00\x00h\x00\x00\x00\xe9",
            r"/O=\x00\x00\x00h\x00\x00\x00\xE9",
        ),
        (tag::T61_STRING, b"caf\xe9", r"/O=caf\xE9"),
        (tag::IA5_STRING, b"\xffz", r"/O=\xFFz"),
        (tag::PRINTABLE_STRING, b"a@\xff", r"/O=a@\xFF"),
        (tag::NUMERIC_STRING, b"ab", "/O=ab"),
        (tag::UTF8_STRING, b"", "/O="),
    ] {
        assert_eq!(organization(tag, value).unwrap(), expected, "{tag:02x}");
    }
}

#[test]
fn multi_valued_rdns_join_with_plus() {
    let name = [
        rdn(&[
            attribute(O, tag::UTF8_STRING, b"x"),
            attribute(CN, tag::UTF8_STRING, b"y"),
        ]),
        rdn(&[attribute(OU, tag::UTF8_STRING, b"z")]),
    ];
    assert_eq!(oneline(&name).unwrap(), "/O=x+CN=y/OU=z");
    assert_eq!(oneline(&[]).unwrap(), "");
}

#[test]
fn unknown_types_print_dotted_and_cut() {
    let name = [rdn(&[attribute("1.2.3.4", tag::UTF8_STRING, b"x")])];
    assert_eq!(oneline(&name).unwrap(), "/1.2.3.4=x");
    let long = format!("1.2.{}", ["123456789"; 9].join("."));
    let name = [rdn(&[attribute(&long, tag::UTF8_STRING, b"x")])];
    assert_eq!(oneline(&name).unwrap(), format!("/{CUT_OID}=x"));
}

#[test]
fn text_ends_before_the_attribute_past_255_characters() {
    let with_tail = |n: usize| {
        oneline(&[
            rdn(&[attribute(O, tag::UTF8_STRING, &vec![b'a'; n])]),
            rdn(&[attribute(CN, tag::UTF8_STRING, b"b")]),
        ])
        .unwrap()
    };
    let a = |n: usize| "a".repeat(n);
    // `/O=` and 247 letters, then `/CN=b`: exactly 255 characters.
    assert_eq!(with_tail(247), format!("/O={}/CN=b", a(247)));
    assert_eq!(with_tail(248), format!("/O={}", a(248)));
    let three: Vec<Vec<u8>> = (0..3)
        .map(|_| rdn(&[attribute(O, tag::UTF8_STRING, &[b'a'; 100])]))
        .collect();
    assert_eq!(
        oneline(&three).unwrap(),
        format!("/O={}/O={}", a(100), a(100))
    );
    let first = [rdn(&[attribute(O, tag::UTF8_STRING, &[b'a'; 300])])];
    assert_eq!(oneline(&first).unwrap(), "");
}

#[test]
fn values_openssl_cannot_decode_are_refused() {
    for (tag, value) in [
        (tag::VISIBLE_STRING, &b"v/s"[..]),
        (GENERAL_STRING, b"abcd"),
        (tag::INTEGER, b"\x05"),
        (tag::BMP_STRING, b"abc"),
        (tag::BMP_STRING, b"\xd8\x00"),
        (tag::UNIVERSAL_STRING, b"abc"),
        (tag::UNIVERSAL_STRING, b"\x00\x11\x00\x00"),
        (tag::UTF8_STRING, b"\xed\xa0\x80"),
        (tag::UTF8_STRING, b"caf\xe9"),
    ] {
        assert!(
            matches!(organization(tag, value), Err(Error::Unsupported(_))),
            "{tag:02x} {value:02x?}"
        );
    }
}

#[test]
fn a_refused_value_past_the_cut_is_still_refused() {
    let name = [
        rdn(&[attribute(O, tag::UTF8_STRING, &[b'a'; 250])]),
        rdn(&[attribute(CN, tag::VISIBLE_STRING, b"b")]),
    ];
    assert!(matches!(oneline(&name), Err(Error::Unsupported(_))));
}

proptest! {
    /// The text is the longest run of whole leading attributes that fits
    /// in 255 characters: a prefix of the entries, within the capacity,
    /// and the next entry would not fit.
    #[test]
    fn the_cut_keeps_the_longest_fitting_prefix(
        lengths in vec(0usize..120, 0..8),
    ) {
        let rdns: Vec<Vec<u8>> = lengths
            .iter()
            .map(|&n| rdn(&[attribute(O, tag::UTF8_STRING, &vec![b'a'; n])]))
            .collect();
        let entries: Vec<String> =
            lengths.iter().map(|&n| format!("/O={}", "a".repeat(n))).collect();
        let text = oneline(&rdns).unwrap();
        let kept = (0..=entries.len())
            .rfind(|&k| entries[..k].concat() == text)
            .unwrap();
        prop_assert!(text.len() < ONELINE_BUFFER);
        if let Some(next) = entries.get(kept) {
            prop_assert!(text.len() + next.len() >= ONELINE_BUFFER);
        }
    }
}
