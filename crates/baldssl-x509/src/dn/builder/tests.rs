//! The name builder against the names OpenSSL writes, its refusals, and its
//! attributes against OpenSSL's object table.

use baldssl_core::encoding::Encodable;
use baldssl_test_utils::hex;

use super::{Attribute, NameBuilder, NameError};
use crate::{DistinguishedName, ValueError, objects::ObjectNames};

/// Every attribute, through the builder, as OpenSSL's subject for the
/// `-subj` argument `/C=XX/ST=State/L=Locality/O=Example/OU=Unit
/// /CN=example.com/serialNumber=42/DC=org/emailAddress=admin@example.com`
/// (without the space; `XX` is a code ISO 3166 leaves to private use):
/// the DER subject of `openssl req -new -key k -subj ... -outform DER`,
/// identical in OpenSSL 3.0.22, 3.5.10, 3.6.5 and 4.1.1.
const EVERY_ATTRIBUTE: &str = "3081ab310b3009060355040613025858310e300c0603\
    5504080c0553746174653111300f06035504070c084c6f63616c6974793110300e060355\
    040a0c074578616d706c65310d300b060355040b0c04556e69743114301206035504030c\
    0b6578616d706c652e636f6d310b300906035504051302343231133011060a0992268993\
    f22c64011916036f72673120301e06092a864886f70d010901161161646d696e40657861\
    6d706c652e636f6d";

/// `/C=XX/O=Example/CN=example.com`, as above.
const SHORT: &str = "3035310b30090603550406130258583110300e060355040a0c07\
    4578616d706c653114301206035504030c0b6578616d706c652e636f6d";

/// `/O=Caf\u{e9}/CN=\u{e9}t\u{e9}` in UTF-8, with `req -utf8`, as above:
/// the values are UTF8Strings.
const NON_ASCII: &str = "3020310e300c060355040a0c05436166c3a9310e300c06\
    035504030c05c3a974c3a9";

/// The builder writes OpenSSL's bytes for each name.
#[test]
fn matches_openssl() -> Result<(), NameError> {
    let every = DistinguishedName::builder()
        .country("XX")?
        .state_or_province("State")?
        .locality("Locality")?
        .organization("Example")?
        .organizational_unit("Unit")?
        .common_name("example.com")?
        .serial_number("42")?
        .domain_component("org")?
        .email_address("admin@example.com")?
        .build();
    assert_eq!(every.encode(), hex(EVERY_ATTRIBUTE));
    let short = DistinguishedName::builder()
        .country("XX")?
        .organization("Example")?
        .common_name("example.com")?
        .build();
    assert_eq!(short.encode(), hex(SHORT));
    let non_ascii = DistinguishedName::builder()
        .organization("Caf\u{e9}")?
        .common_name("\u{e9}t\u{e9}")?
        .build();
    assert_eq!(non_ascii.encode(), hex(NON_ASCII));
    Ok(())
}

/// The builder and the tests' `-subj` reader agree on a name both write.
#[test]
fn agrees_with_test_text() -> Result<(), NameError> {
    let built = DistinguishedName::builder()
        .country("XX")?
        .organization("Example")?
        .common_name("example.com")?
        .build();
    assert_eq!(
        built,
        DistinguishedName::from_test_text("/C=XX/O=Example/CN=example.com")
    );
    Ok(())
}

/// No call is the empty name, an empty SEQUENCE.
#[test]
fn empty() {
    let name = DistinguishedName::builder().build();
    assert_eq!(name, DistinguishedName::default());
    assert_eq!(name.encode(), [0x30, 0x00]);
}

/// Each refusal of `ValueError`, through the builder, names its attribute;
/// the message is the attribute's long name and OpenSSL's reason.
#[test]
fn refusals() {
    let refused = |attribute: Attribute, value: &str| {
        DistinguishedName::builder()
            .attribute(attribute, value)
            .err()
    };
    let error = |attribute: Attribute, reason: ValueError| {
        Some(NameError { attribute, reason })
    };
    assert_eq!(
        refused(Attribute::Country, "XXX"),
        error(Attribute::Country, ValueError::TooLong { max: 2 })
    );
    assert_eq!(
        refused(Attribute::CommonName, ""),
        error(Attribute::CommonName, ValueError::TooShort { min: 1 })
    );
    assert_eq!(
        refused(Attribute::EmailAddress, "\u{e9}@example.com"),
        error(Attribute::EmailAddress, ValueError::IllegalCharacters)
    );
    let long = "x".repeat(65);
    let too_long = refused(Attribute::CommonName, &long).unwrap();
    assert_eq!(
        too_long.to_string(),
        "commonName: string too long (maxsize=64)"
    );
}

/// The method an attribute has, for comparing it with `attribute`.
fn named(
    builder: NameBuilder,
    attribute: Attribute,
    value: &str,
) -> Result<NameBuilder, NameError> {
    match attribute {
        Attribute::Country => builder.country(value),
        Attribute::StateOrProvince => builder.state_or_province(value),
        Attribute::Locality => builder.locality(value),
        Attribute::Organization => builder.organization(value),
        Attribute::OrganizationalUnit => builder.organizational_unit(value),
        Attribute::CommonName => builder.common_name(value),
        Attribute::SerialNumber => builder.serial_number(value),
        Attribute::DomainComponent => builder.domain_component(value),
        Attribute::EmailAddress => builder.email_address(value),
    }
}

/// Each named method is `attribute` with its attribute, on values each
/// attribute allows and on one each refuses.
#[test]
fn named_methods_are_attribute() {
    for attribute in Attribute::ALL {
        for value in ["XX", ""] {
            assert_eq!(
                named(DistinguishedName::builder(), attribute, value),
                DistinguishedName::builder().attribute(attribute, value),
                "{attribute:?} {value:?}"
            );
        }
    }
}

/// Each attribute's object identifier is the one OpenSSL's table gives its
/// long name, on every release line's table.
#[test]
fn attributes_match_the_object_table() {
    for attribute in Attribute::ALL {
        assert_eq!(
            ObjectNames::TABLE.find_by_name_opt(attribute.long_name()),
            Some(attribute.object_id()),
            "{attribute:?}"
        );
    }
}
