//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! the `DirName:` value of a Subject Alternative Name holding each name,
//! in `openssl x509 -text` of a certificate made with
//! `-addext 2.5.29.17=DER:...`. A refused value is one OpenSSL fails to
//! decode: it prints the extension raw, and 4.1 writes errors to standard
//! error.

use baldssl_core::{
    der::{
        Reader,
        syntax::{ObjectId, RawTlv},
    },
    text::Text,
};

use proptest::{collection::vec, prelude::*};

use super::*;
use crate::{
    name::{NameLayout, NameStyle},
    objects::ObjectNames,
};

/// The slashed layout in the table's names: these attribute types have one
/// identifier on every release line.
const SLASHED: NameLayout = NameLayout {
    style: NameStyle::Slashed,
    objects: ObjectNames::TABLE,
};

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

/// One RDN of one attribute, of type UTF8String.
fn utf8_rdn(oid: &str, value: &[u8]) -> Vec<u8> {
    rdn(&[attribute(oid, tag::UTF8_STRING, value)])
}

/// Names, as their RDNs, and their text: bytes outside printable ASCII in
/// hexadecimal, the separators escaped, multi-valued RDNs joined by `+`,
/// the empty name, an attribute type without a short name dotted and cut
/// to 79 characters; and the text cut before the attribute that would pass
/// 255 characters (`/O=`, 247 letters and `/CN=b` are exactly 255).
fn slashed_texts() -> [(Vec<Vec<u8>>, String); 12] {
    let a = |n: usize| "a".repeat(n);
    let long_oid = format!("1.2.{}", ["123456789"; 9].join("."));
    let hundred = || utf8_rdn(O, &[b'a'; 100]);
    [
        (
            vec![
                rdn(&[attribute(C, tag::PRINTABLE_STRING, b"BE")]),
                utf8_rdn(O, "Caf\u{e9} \u{20ac}".as_bytes()),
            ],
            r"/C=BE/O=Caf\xC3\xA9 \xE2\x82\xAC".to_owned(),
        ),
        (
            vec![utf8_rdn(O, b"\x00\x01\x1f\x7f~ ")],
            r"/O=\x00\x01\x1F\x7F~ ".to_owned(),
        ),
        (
            vec![utf8_rdn(O, br#"a/b+c\d=e,f"g"#)],
            r#"/O=a\/b\+c\d=e,f"g"#.to_owned(),
        ),
        (
            vec![
                rdn(&[
                    attribute(O, tag::UTF8_STRING, b"x"),
                    attribute(CN, tag::UTF8_STRING, b"y"),
                ]),
                utf8_rdn(OU, b"z"),
            ],
            "/O=x+CN=y/OU=z".to_owned(),
        ),
        (vec![], String::new()),
        (vec![utf8_rdn("1.2.3.4", b"x")], "/1.2.3.4=x".to_owned()),
        (vec![utf8_rdn(&long_oid, b"x")], format!("/{CUT_OID}=x")),
        (
            vec![utf8_rdn(O, &[b'a'; 247]), utf8_rdn(CN, b"b")],
            format!("/O={}/CN=b", a(247)),
        ),
        (
            vec![utf8_rdn(O, &[b'a'; 248]), utf8_rdn(CN, b"b")],
            format!("/O={}", a(248)),
        ),
        (
            vec![hundred(), hundred(), hundred()],
            format!("/O={}/O={}", a(100), a(100)),
        ),
        (vec![utf8_rdn(O, &[b'a'; 300])], String::new()),
        (vec![utf8_rdn(O, b"")], "/O=".to_owned()),
    ]
}

#[test]
fn slashed_names() {
    for (rdns, exp_text) in slashed_texts() {
        let text = Name::from_contents(&rdns.concat())
            .and_then(|name| name.to_text(SLASHED))
            .unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), exp_text);
    }
}

/// Values of an organization name, by type, and the name's text: every
/// type prints its bytes as encoded.
const ORGANIZATION_TEXTS: [(u8, &[u8], &str); 6] = [
    (tag::BMP_STRING, b"\x00h\x00\xe9", r"/O=\x00h\x00\xE9"),
    (
        tag::UNIVERSAL_STRING,
        b"\x00\x00\x00h\x00\x00\x00\xe9",
        r"/O=\x00\x00\x00h\x00\x00\x00\xE9",
    ),
    (tag::T61_STRING, b"caf\xe9", r"/O=caf\xE9"),
    (tag::IA5_STRING, b"\xffz", r"/O=\xFFz"),
    (tag::PRINTABLE_STRING, b"a@\xff", r"/O=a@\xFF"),
    (tag::NUMERIC_STRING, b"ab", "/O=ab"),
];

#[test]
fn organization_texts() {
    for (tag, value, exp_text) in ORGANIZATION_TEXTS {
        let rdns = [rdn(&[attribute(O, tag, value)])];
        let text = Name::from_contents(&rdns.concat())
            .and_then(|name| name.to_text(SLASHED))
            .unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), exp_text, "{tag:02x}");
    }
}

/// The prefix of an organization name's text before its value.
const ORGANIZATION_PREFIX: &str = "/O=";

#[test]
fn organization_values() {
    for (tag, value, exp_text) in ORGANIZATION_TEXTS {
        let der = RawTlv::from_tag_and_contents(tag, value);
        let encoded = der.as_bytes();
        let tlv = Reader::new(encoded).read().unwrap();
        let exp_value = exp_text.strip_prefix(ORGANIZATION_PREFIX).unwrap();
        assert_eq!(tlv.oneline_value().unwrap(), exp_value, "{tag:02x}");
    }
}

/// Attribute positions in an RDN and the separator before each.
const SEPARATORS: [(usize, Separator); 3] = [
    (0, Separator::Rdn),
    (1, Separator::MultiValue),
    (2, Separator::MultiValue),
];

#[test]
fn separators() {
    for (index, exp_separator) in SEPARATORS {
        assert_eq!(Separator::at(index), exp_separator, "{index}");
    }
    for separator in Separator::ALL {
        let c = char::from(separator);
        let byte = u8::try_from(c).unwrap();
        assert!(Separator::is_separator(byte), "{c}");
    }
    assert!(!Separator::is_separator(b'='));
}

/// Values OpenSSL's name decoding refuses, by type: a VisibleString, a
/// GeneralString, an INTEGER, a BMPString or UniversalString of the wrong
/// length or holding a surrogate or a value above U+10FFFF, a UTF8String
/// that is not UTF-8.
const REFUSED_ORGANIZATIONS: [(u8, &[u8]); 9] = [
    (tag::VISIBLE_STRING, b"v/s"),
    (GENERAL_STRING, b"abcd"),
    (tag::INTEGER, b"\x05"),
    (tag::BMP_STRING, b"abc"),
    (tag::BMP_STRING, b"\xd8\x00"),
    (tag::UNIVERSAL_STRING, b"abc"),
    (tag::UNIVERSAL_STRING, b"\x00\x11\x00\x00"),
    (tag::UTF8_STRING, b"\xed\xa0\x80"),
    (tag::UTF8_STRING, b"caf\xe9"),
];

/// The refusal of an attribute value of ASN.1 type `tag`: a type
/// OpenSSL does not print as text, or a string it cannot convert to UTF-8.
fn refusal(tag: u8) -> Option<Error> {
    let reason = match tag {
        tag::BMP_STRING | tag::UNIVERSAL_STRING | tag::UTF8_STRING => {
            "DirName attribute value OpenSSL cannot convert to UTF-8".into()
        }
        other => format!("DirName attribute value of ASN.1 type 0x{other:02x}"),
    };
    Some(Error::Core(baldssl_core::Error::unsupported(reason)))
}

#[test]
fn refusals() {
    for (tag, value) in REFUSED_ORGANIZATIONS {
        let rdns = [rdn(&[attribute(O, tag, value)])];
        let text = Name::from_contents(&rdns.concat())
            .and_then(|name| name.to_text(SLASHED));
        assert_eq!(text.err(), refusal(tag), "{tag:02x} {value:02x?}");
    }
    // A refused value past the cut is still refused.
    let past_the_cut = [
        utf8_rdn(O, &[b'a'; 250]),
        rdn(&[attribute(CN, tag::VISIBLE_STRING, b"b")]),
    ];
    let text = Name::from_contents(&past_the_cut.concat())
        .and_then(|name| name.to_text(SLASHED));
    assert_eq!(text.err(), refusal(tag::VISIBLE_STRING));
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
        let text = Name::from_contents(&rdns.concat())
            .and_then(|name| name.to_text(SLASHED))
            .unwrap();
        let text = String::from_utf8(text).unwrap();
        let kept = (0..=entries.len())
            .rfind(|&k| entries[..k].concat() == text)
            .unwrap();
        prop_assert!(text.len() < ONELINE_BUFFER);
        if let Some(next) = entries.get(kept) {
            prop_assert!(text.len() + next.len() >= ONELINE_BUFFER);
        }
    }
}
