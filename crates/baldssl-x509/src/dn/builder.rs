//! Building a distinguished name from typed attributes, for a program that
//! has the values rather than a `-subj` string ([`NameBuilder`]).

use core::fmt;

use baldssl_core::der::syntax::ObjectId;

use super::{
    AttributeTypeAndValue, DistinguishedName, RelativeDistinguishedName,
    UTF8_ONLY, ValueError,
};
use crate::oid::{
    EMAIL_ADDRESS, ID_AT_COMMON_NAME, ID_AT_COUNTRY_NAME, ID_AT_LOCALITY_NAME,
    ID_AT_ORGANIZATION_NAME, ID_AT_ORGANIZATIONAL_UNIT_NAME,
    ID_AT_SERIAL_NUMBER, ID_AT_STATE_OR_PROVINCE_NAME, ID_DOMAIN_COMPONENT,
};

/// An attribute of a name the builder writes: the attribute types of [RFC
/// 5280 section 4.1.2.4] that certificates use, with `emailAddress`
/// ([RFC 2985 section 5.2.1]), which OpenSSL accepts in a subject.
///
/// [RFC 5280 section 4.1.2.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4
/// [RFC 2985 section 5.2.1]: https://www.rfc-editor.org/rfc/rfc2985#section-5
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribute {
    /// `countryName` (`C`): two letters, a PrintableString.
    Country,
    /// `stateOrProvinceName` (`ST`).
    StateOrProvince,
    /// `localityName` (`L`).
    Locality,
    /// `organizationName` (`O`).
    Organization,
    /// `organizationalUnitName` (`OU`).
    OrganizationalUnit,
    /// `commonName` (`CN`).
    CommonName,
    /// `serialNumber`: a PrintableString.
    SerialNumber,
    /// `domainComponent` (`DC`): one label of a domain name, an IA5String.
    DomainComponent,
    /// `emailAddress`: an IA5String.
    EmailAddress,
}

impl Attribute {
    /// Every attribute.
    pub const ALL: [Attribute; 9] = [
        Attribute::Country,
        Attribute::StateOrProvince,
        Attribute::Locality,
        Attribute::Organization,
        Attribute::OrganizationalUnit,
        Attribute::CommonName,
        Attribute::SerialNumber,
        Attribute::DomainComponent,
        Attribute::EmailAddress,
    ];

    /// The attribute type's object identifier.
    #[must_use]
    pub fn object_id(self) -> ObjectId {
        match self {
            Attribute::Country => ID_AT_COUNTRY_NAME,
            Attribute::StateOrProvince => ID_AT_STATE_OR_PROVINCE_NAME,
            Attribute::Locality => ID_AT_LOCALITY_NAME,
            Attribute::Organization => ID_AT_ORGANIZATION_NAME,
            Attribute::OrganizationalUnit => ID_AT_ORGANIZATIONAL_UNIT_NAME,
            Attribute::CommonName => ID_AT_COMMON_NAME,
            Attribute::SerialNumber => ID_AT_SERIAL_NUMBER,
            Attribute::DomainComponent => ID_DOMAIN_COMPONENT,
            Attribute::EmailAddress => EMAIL_ADDRESS,
        }
    }

    /// The attribute's long name in OpenSSL's object table
    /// (`crypto/objects/objects.txt`), as messages name it.
    #[must_use]
    pub fn long_name(self) -> &'static str {
        match self {
            Attribute::Country => "countryName",
            Attribute::StateOrProvince => "stateOrProvinceName",
            Attribute::Locality => "localityName",
            Attribute::Organization => "organizationName",
            Attribute::OrganizationalUnit => "organizationalUnitName",
            Attribute::CommonName => "commonName",
            Attribute::SerialNumber => "serialNumber",
            Attribute::DomainComponent => "domainComponent",
            Attribute::EmailAddress => "emailAddress",
        }
    }
}

/// A value its attribute does not allow: which attribute, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameError {
    /// The attribute the value was given for.
    pub attribute: Attribute,
    /// Why the attribute does not allow it.
    pub reason: ValueError,
}

/// The attribute's long name, then OpenSSL's reason
/// (`commonName: string too long (maxsize=64)`).
impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.attribute.long_name(), self.reason)
    }
}

impl core::error::Error for NameError {}

/// A distinguished name being built. [`DistinguishedName::builder`] starts
/// one, empty:
///
/// ```
/// use baldssl_x509::DistinguishedName;
///
/// # fn main() -> Result<(), baldssl_x509::NameError> {
/// let subject = DistinguishedName::builder()
///     .country("XX")?
///     .organization("Example")?
///     .common_name("example.com")?
///     .build();
/// # let _ = subject;
/// # Ok(())
/// # }
/// ```
///
/// Each call appends one RDN holding one attribute, so the name lists its
/// attributes in the order of the calls, as `-subj /C=XX/O=Example/CN=...`
/// lists them. Each value is typed as OpenSSL types it under its default
/// string mask, `utf8only` ([`UTF8_ONLY`]): `countryName` and
/// `serialNumber` are PrintableStrings, `domainComponent` and
/// `emailAddress` IA5Strings, the others UTF8Strings. The name above is the
/// one `openssl req -subj /C=XX/O=Example/CN=example.com` writes, byte for
/// byte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use]
pub struct NameBuilder {
    /// The RDNs so far, in the order of the calls.
    name: DistinguishedName,
}

impl DistinguishedName {
    /// An empty name, to build with [`NameBuilder`]'s methods.
    pub fn builder() -> NameBuilder {
        NameBuilder::default()
    }

    /// The name of one attribute, a common name: `/CN=value`.
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::common_name`]: 1 to 64 characters.
    pub fn from_common_name(value: &str) -> Result<Self, NameError> {
        Ok(DistinguishedName::builder().common_name(value)?.build())
    }
}

impl NameBuilder {
    /// Appends an RDN of one attribute, `attribute` with the characters of
    /// `value`, typed as OpenSSL types it under `utf8only`.
    ///
    /// # Errors
    ///
    /// [`NameError`] when the attribute does not allow the value: too short,
    /// too long, or with a character none of its string types holds.
    pub fn attribute(
        mut self,
        attribute: Attribute,
        value: &str,
    ) -> Result<Self, NameError> {
        let oid = attribute.object_id();
        let chars: Vec<char> = value.chars().collect();
        let atv = AttributeTypeAndValue::new(oid, &chars, UTF8_ONLY)
            .map_err(|reason| NameError { attribute, reason })?;
        self.name.0.push(RelativeDistinguishedName(vec![atv]));
        Ok(self)
    }

    /// Appends [`Attribute::Country`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: a country is two characters of the
    /// PrintableString alphabet.
    pub fn country(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::Country, value)
    }

    /// Appends [`Attribute::StateOrProvince`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: 1 to 128 characters.
    pub fn state_or_province(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::StateOrProvince, value)
    }

    /// Appends [`Attribute::Locality`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: 1 to 128 characters.
    pub fn locality(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::Locality, value)
    }

    /// Appends [`Attribute::Organization`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: 1 to 64 characters.
    pub fn organization(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::Organization, value)
    }

    /// Appends [`Attribute::OrganizationalUnit`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: 1 to 64 characters.
    pub fn organizational_unit(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::OrganizationalUnit, value)
    }

    /// Appends [`Attribute::CommonName`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: 1 to 64 characters.
    pub fn common_name(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::CommonName, value)
    }

    /// Appends [`Attribute::SerialNumber`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: 1 to 64 characters of the
    /// PrintableString alphabet.
    pub fn serial_number(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::SerialNumber, value)
    }

    /// Appends [`Attribute::DomainComponent`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: at least one ASCII character.
    pub fn domain_component(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::DomainComponent, value)
    }

    /// Appends [`Attribute::EmailAddress`].
    ///
    /// # Errors
    ///
    /// As [`NameBuilder::attribute`]: 1 to 128 ASCII characters.
    pub fn email_address(self, value: &str) -> Result<Self, NameError> {
        self.attribute(Attribute::EmailAddress, value)
    }

    /// The name.
    #[must_use]
    pub fn build(self) -> DistinguishedName {
        self.name
    }
}

#[cfg(test)]
mod tests;
