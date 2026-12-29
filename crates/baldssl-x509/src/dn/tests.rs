//! Distinguished names: the string type of each value, the lookup of
//! attribute names, and the canonical encoding. Reading `-subj` is tested
//! in `baldssl-cli`, against OpenSSL's answers.

use baldssl_core::encoding::Encodable;

use baldssl_core::der::{
    DerError,
    syntax::{decode, encode, laws::canonical},
};

use super::{
    AttributeName, AttributeTypeAndValue, DistinguishedName, NAME, StringType,
    StringTypes, UTF8_ONLY, ValueError,
};
use crate::{Name, objects::ObjectNames};

/// Every attribute of the string-type table is an object OpenSSL knows.
#[test]
fn rules_name_known_attributes() {
    for rule in super::RULES {
        assert!(
            ObjectNames::TABLE
                .find_by_name_opt(rule.short_name)
                .is_some(),
            "{}",
            rule.short_name
        );
    }
}

/// The minimal type: digits are a NumericString where allowed, Latin-1 a
/// T61String, and the global mask narrows the attributes that are not
/// fixed.
#[test]
fn string_types() {
    let typed = |name: &str, value: &str, mask: StringTypes| {
        let AttributeName::Known(oid) =
            AttributeName::lookup(name, ObjectNames::TABLE)
        else {
            panic!("{name}");
        };
        let chars: Vec<char> = value.chars().collect();
        AttributeTypeAndValue::new(oid, &chars, mask).map(|a| a.string_type)
    };
    let all = StringTypes::DIRECTORY;
    assert_eq!(typed("CN", "abc", all), Ok(StringType::Printable));
    assert_eq!(typed("O", "caf\u{e9}", all), Ok(StringType::T61));
    assert_eq!(typed("INN", "123", all), Ok(StringType::Numeric));
    assert_eq!(typed("CN", "abc", UTF8_ONLY), Ok(StringType::Utf8));
    assert_eq!(typed("C", "BE", UTF8_ONLY), Ok(StringType::Printable));
    assert_eq!(typed("C", "BEL", all), Err(ValueError::TooLong { max: 2 }));
    assert_eq!(typed("C", "B", all), Err(ValueError::TooShort { min: 2 }));
    assert_eq!(typed("C", "B@", all), Err(ValueError::IllegalCharacters));
}

/// `OBJ_txt2nid`'s three answers: a short name, a long name or a dotted
/// identifier in the table; a root of the tree, in it without an encoding;
/// anything else, case-sensitively.
#[test]
fn attribute_names() {
    let cn = ObjectNames::TABLE.find_by_name_opt("CN").unwrap();
    for text in ["CN", "commonName", "2.5.4.3"] {
        assert_eq!(
            AttributeName::lookup(text, ObjectNames::TABLE),
            AttributeName::Known(cn.clone())
        );
    }
    assert_eq!(
        AttributeName::lookup("ISO", ObjectNames::TABLE),
        AttributeName::Unencodable
    );
    for text in ["cn", "XX", ""] {
        assert_eq!(
            AttributeName::lookup(text, ObjectNames::TABLE),
            AttributeName::Unknown
        );
    }
}

/// `NAME` is canonical on the names written: decoding what it
/// writes and encoding again gives the same bytes; and the lenient reader
/// of names ([`Name`]) agrees with it on them.
#[test]
fn name_description_canonical() {
    let name = DistinguishedName::from_test_text("/C=BE/CN=b+O=a/OU=x");
    let der = name.encode();
    canonical(&NAME, &der);
    let value = decode(&NAME, &der).unwrap();
    assert_eq!(encode(&NAME, &value), der);
    let view = Name::from_contents(der.get(2..).unwrap()).unwrap();
    assert_eq!(view.rdns.len(), 3);
}

/// Where the lenient reader accepts more: a multi-valued RDN whose SET OF
/// is not in DER order, which OpenSSL reads and prints in encoding order.
/// DER sorts a SET OF ([X.690] 11.6), so `NAME` refuses it.
///
/// [X.690]: https://www.itu.int/rec/T-REC-X.690
#[test]
fn name_reader_accepts_unsorted_set() {
    // SEQUENCE { SET { SEQUENCE { OID cn, UTF8 "b" },
    //                  SEQUENCE { OID cn, UTF8 "a" } } }
    let atv = |c: u8| [0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, c];
    let mut set = vec![0x31, 0x14];
    set.extend(atv(b'b'));
    set.extend(atv(b'a'));
    let mut der = vec![0x30, 0x16];
    der.extend(&set);
    assert_eq!(decode(&NAME, &der), Err(DerError::UnsortedSet));
    let view = Name::from_contents(der.get(2..).unwrap()).unwrap();
    let firsts: Vec<&[u8]> =
        view.rdns[0].iter().map(|a| a.value.value()).collect();
    assert_eq!(firsts, [b"b", b"a"]);
    // An empty RDN is refused by both.
    let empty = [0x30, 0x02, 0x31, 0x00];
    assert_eq!(
        Name::from_contents(empty.get(2..).unwrap()).err(),
        Some(crate::error::Error::Core(baldssl_core::Error::invalid(
            "empty RelativeDistinguishedName"
        )))
    );
}
