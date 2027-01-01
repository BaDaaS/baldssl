//! Certificate extensions baldssl writes ([RFC 5280 section 4.2]), as
//! values: what an extension says, its criticality, its DER, and how
//! OpenSSL's configuration syntax names it (`-addext`, `-extfile`).
//!
//! ```text
//! Extension ::= SEQUENCE {
//!     extnID      OBJECT IDENTIFIER,
//!     critical    BOOLEAN DEFAULT FALSE,
//!     extnValue   OCTET STRING }
//! ```
//!
//! Criticality belongs to an extension, not to its kind: OpenSSL's `v3_ca`
//! marks basic constraints critical, `-addext basicConstraints=CA:FALSE`
//! does not. The configuration syntax is OpenSSL's `X509V3_EXT_nconf`: a
//! short name and a value, optionally starting with exactly
//! `critical,`, whose list is read as `X509V3_parse_list` reads it (see
//! [`ConfList`]). Each parse is the standard trait: an extension is
//! `FromStr` its line, a key usage `FromStr` its name, an [`Ia5String`]
//! `FromStr` its text.
//!
//! [RFC 5280 section 4.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2

use std::{net::IpAddr, slice, str::FromStr};

use crate::error::{ConfigError, Error, ExtensionError, Result};
use baldssl_core::{
    der::{
        DerError, Oid, Tlv, parse_tlv,
        syntax::{
            Any, Boolean, Implicit, NamedBits, ObjectId, ObjectIdentifier,
            OctetString, Optional, RawTlv, Sequence, SequenceOf, Small,
            WithDefault, decode,
        },
    },
    encoding::{Decodable, Encodable},
};

use crate::{
    Profile, RepeatedFields,
    cert::Extension as ExtensionView,
    conf::{Config, replace_push},
    ext::{
        GN_DIRECTORY_NAME, GN_DNS_NAME, GN_EDI_PARTY_NAME, GN_IP_ADDRESS,
        GN_OTHER_NAME, GN_REGISTERED_ID, GN_RFC822_NAME, GN_URI,
        GN_X400_ADDRESS,
    },
    objects::ObjectNames,
    oid::{
        ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS,
        ID_CE_CERTIFICATE_POLICIES, ID_CE_CRL_DISTRIBUTION_POINTS,
        ID_CE_EXT_KEY_USAGE, ID_CE_INHIBIT_ANY_POLICY, ID_CE_ISSUER_ALT_NAME,
        ID_CE_KEY_USAGE, ID_CE_NAME_CONSTRAINTS, ID_CE_POLICY_CONSTRAINTS,
        ID_CE_POLICY_MAPPINGS, ID_CE_SUBJECT_ALT_NAME,
        ID_CE_SUBJECT_KEY_IDENTIFIER, ID_CT_CERT_SCTS, ID_CT_PRECERT_POISON,
        ID_CT_PRECERT_SCTS, ID_PE_AUTHORITY_INFO_ACCESS,
        ID_PE_SUBJECT_INFO_ACCESS, ID_PE_TLS_FEATURE, NETSCAPE_BASE_URL,
        NETSCAPE_CA_POLICY_URL, NETSCAPE_CA_REVOCATION_URL, NETSCAPE_CERT_TYPE,
        NETSCAPE_COMMENT, NETSCAPE_RENEWAL_URL, NETSCAPE_REVOCATION_URL,
        NETSCAPE_SSL_SERVER_NAME,
    },
};
use general_name_tag::{DNS_NAME, IP_ADDRESS, RFC822_NAME, URI};

pub use name_constraints::{IpRange, NameConstraints, SubtreeBase};

mod name_constraints;

/// The kinds of extension baldssl reads or writes by their meaning, each
/// named by its object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtensionKind {
    /// `subjectKeyIdentifier`.
    SubjectKeyIdentifier,
    /// `authorityKeyIdentifier`.
    AuthorityKeyIdentifier,
    /// `keyUsage`.
    KeyUsage,
    /// `subjectAltName`.
    SubjectAltName,
    /// `issuerAltName`.
    IssuerAltName,
    /// `basicConstraints`.
    BasicConstraints,
    /// `extKeyUsage`.
    ExtendedKeyUsage,
    /// `cRLDistributionPoints`.
    CrlDistributionPoints,
    /// `authorityInfoAccess`.
    AuthorityInfoAccess,
    /// `subjectInfoAccess`.
    SubjectInfoAccess,
    /// `certificatePolicies`.
    CertificatePolicies,
    /// `nameConstraints`.
    NameConstraints,
    /// `policyMappings`.
    PolicyMappings,
    /// `policyConstraints`.
    PolicyConstraints,
    /// `inhibitAnyPolicy`.
    InhibitAnyPolicy,
    /// `ct_precert_scts`.
    PrecertificateScts,
    /// `ct_precert_poison`.
    PrecertificatePoison,
    /// `ct_cert_scts`.
    CertificateScts,
    /// `tlsfeature`.
    TlsFeature,
    /// `nsCertType`.
    NetscapeCertType,
    /// `nsBaseUrl`.
    NetscapeBaseUrl,
    /// `nsRevocationUrl`.
    NetscapeRevocationUrl,
    /// `nsCaRevocationUrl`.
    NetscapeCaRevocationUrl,
    /// `nsRenewalUrl`.
    NetscapeRenewalUrl,
    /// `nsCaPolicyUrl`.
    NetscapeCaPolicyUrl,
    /// `nsSslServerName`.
    NetscapeSslServerName,
    /// `nsComment`.
    NetscapeComment,
}

impl ExtensionKind {
    /// Every kind.
    const ALL: [ExtensionKind; 27] = [
        ExtensionKind::SubjectKeyIdentifier,
        ExtensionKind::AuthorityKeyIdentifier,
        ExtensionKind::KeyUsage,
        ExtensionKind::SubjectAltName,
        ExtensionKind::IssuerAltName,
        ExtensionKind::BasicConstraints,
        ExtensionKind::ExtendedKeyUsage,
        ExtensionKind::CrlDistributionPoints,
        ExtensionKind::AuthorityInfoAccess,
        ExtensionKind::SubjectInfoAccess,
        ExtensionKind::CertificatePolicies,
        ExtensionKind::NameConstraints,
        ExtensionKind::PolicyMappings,
        ExtensionKind::PolicyConstraints,
        ExtensionKind::InhibitAnyPolicy,
        ExtensionKind::PrecertificateScts,
        ExtensionKind::PrecertificatePoison,
        ExtensionKind::CertificateScts,
        ExtensionKind::TlsFeature,
        ExtensionKind::NetscapeCertType,
        ExtensionKind::NetscapeBaseUrl,
        ExtensionKind::NetscapeRevocationUrl,
        ExtensionKind::NetscapeCaRevocationUrl,
        ExtensionKind::NetscapeRenewalUrl,
        ExtensionKind::NetscapeCaPolicyUrl,
        ExtensionKind::NetscapeSslServerName,
        ExtensionKind::NetscapeComment,
    ];

    /// The kind's object identifier.
    pub(crate) fn oid(self) -> ObjectId {
        match self {
            ExtensionKind::SubjectKeyIdentifier => ID_CE_SUBJECT_KEY_IDENTIFIER,
            ExtensionKind::AuthorityKeyIdentifier => {
                ID_CE_AUTHORITY_KEY_IDENTIFIER
            }
            ExtensionKind::KeyUsage => ID_CE_KEY_USAGE,
            ExtensionKind::SubjectAltName => ID_CE_SUBJECT_ALT_NAME,
            ExtensionKind::IssuerAltName => ID_CE_ISSUER_ALT_NAME,
            ExtensionKind::BasicConstraints => ID_CE_BASIC_CONSTRAINTS,
            ExtensionKind::ExtendedKeyUsage => ID_CE_EXT_KEY_USAGE,
            ExtensionKind::CrlDistributionPoints => {
                ID_CE_CRL_DISTRIBUTION_POINTS
            }
            ExtensionKind::AuthorityInfoAccess => ID_PE_AUTHORITY_INFO_ACCESS,
            ExtensionKind::SubjectInfoAccess => ID_PE_SUBJECT_INFO_ACCESS,
            ExtensionKind::CertificatePolicies => ID_CE_CERTIFICATE_POLICIES,
            ExtensionKind::NameConstraints => ID_CE_NAME_CONSTRAINTS,
            ExtensionKind::PolicyMappings => ID_CE_POLICY_MAPPINGS,
            ExtensionKind::PolicyConstraints => ID_CE_POLICY_CONSTRAINTS,
            ExtensionKind::InhibitAnyPolicy => ID_CE_INHIBIT_ANY_POLICY,
            ExtensionKind::PrecertificateScts => ID_CT_PRECERT_SCTS,
            ExtensionKind::PrecertificatePoison => ID_CT_PRECERT_POISON,
            ExtensionKind::CertificateScts => ID_CT_CERT_SCTS,
            ExtensionKind::TlsFeature => ID_PE_TLS_FEATURE,
            ExtensionKind::NetscapeCertType => NETSCAPE_CERT_TYPE,
            ExtensionKind::NetscapeBaseUrl => NETSCAPE_BASE_URL,
            ExtensionKind::NetscapeRevocationUrl => NETSCAPE_REVOCATION_URL,
            ExtensionKind::NetscapeCaRevocationUrl => {
                NETSCAPE_CA_REVOCATION_URL
            }
            ExtensionKind::NetscapeRenewalUrl => NETSCAPE_RENEWAL_URL,
            ExtensionKind::NetscapeCaPolicyUrl => NETSCAPE_CA_POLICY_URL,
            ExtensionKind::NetscapeSslServerName => NETSCAPE_SSL_SERVER_NAME,
            ExtensionKind::NetscapeComment => NETSCAPE_COMMENT,
        }
    }

    /// The kind an identifier names, if it is one of these: the inverse of
    /// [`ExtensionKind::oid`], by search, so the two cannot disagree.
    pub(crate) fn from_oid_opt(oid: &Oid<'_>) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| *oid == kind.oid())
    }
}

/// The context tag numbers of the alternatives of `GeneralName`
/// ([RFC 5280 section 4.2.1.6]), which the writer here and the `-text`
/// printer share.
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
pub(crate) mod general_name_tag {
    /// `otherName [0]`.
    pub(crate) const OTHER_NAME: u8 = 0;
    /// `rfc822Name [1]`.
    pub(crate) const RFC822_NAME: u8 = 1;
    /// `dNSName [2]`.
    pub(crate) const DNS_NAME: u8 = 2;
    /// `x400Address [3]`.
    pub(crate) const X400_ADDRESS: u8 = 3;
    /// `directoryName [4]`.
    pub(crate) const DIRECTORY_NAME: u8 = 4;
    /// `ediPartyName [5]`.
    pub(crate) const EDI_PARTY_NAME: u8 = 5;
    /// `uniformResourceIdentifier [6]`.
    pub(crate) const URI: u8 = 6;
    /// `iPAddress [7]`.
    pub(crate) const IP_ADDRESS: u8 = 7;
    /// `registeredID [8]`.
    pub(crate) const REGISTERED_ID: u8 = 8;
}

/// The named bits of key usage ([RFC 5280 section 4.2.1.3]), in bit order:
/// OpenSSL's short name, which the configuration takes, and its long name,
/// which `-text` prints and the configuration takes too.
///
/// [RFC 5280 section 4.2.1.3]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
pub(crate) const KEY_USAGE_BITS: [(&str, &str); 9] = [
    ("digitalSignature", "Digital Signature"),
    ("nonRepudiation", "Non Repudiation"),
    ("keyEncipherment", "Key Encipherment"),
    ("dataEncipherment", "Data Encipherment"),
    ("keyAgreement", "Key Agreement"),
    ("keyCertSign", "Certificate Sign"),
    ("cRLSign", "CRL Sign"),
    ("encipherOnly", "Encipher Only"),
    ("decipherOnly", "Decipher Only"),
];

/// The nine bits of key usage [RFC 5280 section 4.2.1.3] names
/// (`digitalSignature(0)` to `decipherOnly(8)`); any other bit names
/// nothing.
///
/// [RFC 5280 section 4.2.1.3]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
const NAMED_KEY_USAGE_BITS: u64 = 0x1ff;

/// A set of key usages: a subset of the nine named bits of
/// [RFC 5280 section 4.2.1.3], bit `i` for the `i`-th. Under
/// [`KeyUsage::union`] the sets form a join-semilattice with the empty set
/// (the `Default`) as identity: union is associative, commutative and
/// idempotent; [`KeyUsage::contains`] is its order (`a` contains `b`
/// exactly when `a` union `b` is `a`). DER writes each set one way (the
/// named bit list without trailing zeros).
///
/// [RFC 5280 section 4.2.1.3]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyUsage(u16);

impl KeyUsage {
    /// `digitalSignature(0)`.
    pub const DIGITAL_SIGNATURE: KeyUsage = KeyUsage(1);
    /// `keyEncipherment(2)`.
    pub const KEY_ENCIPHERMENT: KeyUsage = KeyUsage(1 << 2);
    /// `keyCertSign(5)`.
    pub const KEY_CERT_SIGN: KeyUsage = KeyUsage(1 << 5);
    /// `cRLSign(6)`.
    pub const CRL_SIGN: KeyUsage = KeyUsage(1 << 6);

    /// The union.
    #[must_use]
    pub const fn union(self, other: KeyUsage) -> KeyUsage {
        KeyUsage(self.0 | other.0)
    }

    /// Whether every usage of `other` is in this set.
    #[must_use]
    pub const fn contains(self, other: KeyUsage) -> bool {
        self.0 & other.0 == other.0
    }
}

/// The usage of one name, short (`digitalSignature`) or long (`Digital
/// Signature`), as OpenSSL reads it.
///
/// # Errors
///
/// [`ExtensionError::UnknownKeyUsage`] for any other name.
impl FromStr for KeyUsage {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        KEY_USAGE_BITS
            .iter()
            .position(|(short, long)| *short == name || *long == name)
            .and_then(|i| u32::try_from(i).ok())
            .map(|i| KeyUsage(1 << i))
            .ok_or_else(|| {
                Error::from(ExtensionError::UnknownKeyUsage {
                    name: name.to_owned(),
                })
            })
    }
}

/// An IA5String: ASCII, as `dNSName`, `rfc822Name` and
/// `uniformResourceIdentifier` require ([RFC 5280 section 4.2.1.6]).
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ia5String(String);

/// The string, when it is ASCII.
///
/// # Errors
///
/// [`ExtensionError::NotAscii`] for text that is not ASCII.
impl FromStr for Ia5String {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        if text.is_ascii() {
            Ok(Ia5String(text.to_string()))
        } else {
            Err(ExtensionError::NotAscii {
                text: text.to_owned(),
            }
            .into())
        }
    }
}

impl Ia5String {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A name in an alternative name extension, of the kinds OpenSSL's
/// configuration writes most ([RFC 5280 section 4.2.1.6]).
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeneralName {
    /// `rfc822Name [1]`, `email:` in the configuration.
    Email(Ia5String),
    /// `dNSName [2]`, `DNS:`.
    Dns(Ia5String),
    /// `uniformResourceIdentifier [6]`, `URI:`.
    Uri(Ia5String),
    /// `iPAddress [7]`, `IP:`: four octets for IPv4, sixteen for IPv6.
    Ip(IpAddr),
}

impl GeneralName {
    /// The DER `GeneralName`: the context tag of its kind, IMPLICIT.
    fn to_raw(&self) -> RawTlv {
        match self {
            GeneralName::Email(s) => RawTlv::encode(
                &Implicit::<RFC822_NAME, _>(OctetString),
                &s.0.as_bytes().to_vec(),
            ),
            GeneralName::Dns(s) => RawTlv::encode(
                &Implicit::<DNS_NAME, _>(OctetString),
                &s.0.as_bytes().to_vec(),
            ),
            GeneralName::Uri(s) => RawTlv::encode(
                &Implicit::<URI, _>(OctetString),
                &s.0.as_bytes().to_vec(),
            ),
            GeneralName::Ip(IpAddr::V4(a)) => RawTlv::encode(
                &Implicit::<IP_ADDRESS, _>(OctetString),
                &a.octets().to_vec(),
            ),
            GeneralName::Ip(IpAddr::V6(a)) => RawTlv::encode(
                &Implicit::<IP_ADDRESS, _>(OctetString),
                &a.octets().to_vec(),
            ),
        }
    }
}

/// The DER `GeneralName` ([RFC 5280 section 4.2.1.6]): the context tag of
/// its kind, IMPLICIT, around the name's octets: an IA5String's characters,
/// or an IP address's four (IPv4) or sixteen (IPv6) octets in network
/// order, big-endian.
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
impl Encodable for GeneralName {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.to_raw().as_bytes().to_vec()
    }
}

/// The inverse of [`GeneralName`]'s encoding on its image: one whole DER
/// TLV, read as its `TryFrom<&Tlv>` reads it. Canonical: what decodes re-encodes to the same bytes, as the
/// identifier is compared as one octet (so a constructed form is of no
/// kind) and the reader takes minimal lengths only.
///
/// # Errors
///
/// The DER error (a core error) for bytes that are not one TLV, or that are
/// followed by more; otherwise the refusals of `TryFrom<&Tlv>`.
impl Decodable for GeneralName {
    type Error = Error;

    fn decode(der: &[u8]) -> Result<Self> {
        let (tlv, used) = parse_tlv(der)?;
        if used != der.len() {
            return Err(DerError::TrailingData.into());
        }
        GeneralName::try_from(&tlv)
    }
}

/// One DER `GeneralName` of the four kinds [`GeneralName`] holds: the
/// inverse of its encoding on that image. The IA5String kinds must be
/// ASCII, and an IP address four or sixteen octets.
///
/// # Errors
///
/// Unsupported for the other kinds (`otherName`, `x400Address`,
/// `directoryName`, `ediPartyName`, `registeredID`); invalid for a value
/// that is not ASCII, an IP address of another length, and an identifier of
/// no kind.
impl TryFrom<&Tlv<'_>> for GeneralName {
    type Error = Error;

    fn try_from(tlv: &Tlv<'_>) -> Result<Self> {
        let ia5 = |kind: &str| -> Result<Ia5String> {
            core::str::from_utf8(tlv.value())
                .ok()
                .filter(|text| text.is_ascii())
                .map(|text| Ia5String(text.to_owned()))
                .ok_or_else(|| Error::invalid(kind))
        };
        match tlv.octet_opt() {
            Some(GN_RFC822_NAME) => Ok(GeneralName::Email(ia5("rfc822Name")?)),
            Some(GN_DNS_NAME) => Ok(GeneralName::Dns(ia5("dNSName")?)),
            Some(GN_URI) => {
                Ok(GeneralName::Uri(ia5("uniformResourceIdentifier")?))
            }
            Some(GN_IP_ADDRESS) => match tlv.value() {
                &[a, b, c, d] => {
                    Ok(GeneralName::Ip(IpAddr::from([a, b, c, d])))
                }
                octets => <[u8; 16]>::try_from(octets)
                    .map(|v6| GeneralName::Ip(IpAddr::from(v6)))
                    .map_err(|_| Error::invalid("iPAddress")),
            },
            Some(
                GN_OTHER_NAME | GN_X400_ADDRESS | GN_DIRECTORY_NAME
                | GN_EDI_PARTY_NAME | GN_REGISTERED_ID,
            ) => Err(Error::unsupported(
                "a GeneralName other than an email address, a DNS name, a URI \
                 or an IP address",
            )),
            Some(_) | None => {
                Err(Error::invalid("GeneralName of no known kind"))
            }
        }
    }
}

/// One `kind:value` item of a `subjectAltName` value.
///
/// # Errors
///
/// [`ExtensionError`] for an item without a value, a value that is not
/// ASCII or a bad IP address; [`baldssl_core::Error::Unsupported`] for another kind, and
/// for `email:copy` and `email:move`.
impl TryFrom<&ConfItem> for GeneralName {
    type Error = Error;

    fn try_from(item: &ConfItem) -> Result<Self> {
        // ossl_v3_name_cmp: "DNS" and "DNS.<anything>" both name DNS, which
        // is how a section lists several (DNS.1, DNS.2).
        let kind = item
            .name
            .split_once('.')
            .map_or(item.name.as_str(), |(k, _)| k);
        let value = item.value.as_deref().ok_or_else(|| {
            Error::from(ExtensionError::AltNameWithoutValue {
                kind: kind.to_owned(),
            })
        })?;
        let ia5 = || {
            value.parse::<Ia5String>().map_err(|_| {
                Error::from(ExtensionError::AltNameNotAscii {
                    value: value.to_owned(),
                })
            })
        };
        match kind {
            "DNS" => Ok(GeneralName::Dns(ia5()?)),
            "email" if value == "copy" || value == "move" => Err(
                Error::unsupported("subjectAltName email:copy and email:move"),
            ),
            "email" => Ok(GeneralName::Email(ia5()?)),
            "URI" => Ok(GeneralName::Uri(ia5()?)),
            "IP" => value.parse().map(GeneralName::Ip).map_err(|_| {
                Error::from(ExtensionError::AltNameBadIp {
                    value: value.to_owned(),
                })
            }),
            other => {
                Err(Error::unsupported(format!("subjectAltName {other}:")))
            }
        }
    }
}

/// What an extension says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionValue {
    /// The subject's key identifier ([RFC 5280 section 4.2.1.2]).
    ///
    /// [RFC 5280 section 4.2.1.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
    SubjectKeyIdentifier(Vec<u8>),
    /// The issuer's key identifier, alone ([RFC 5280 section 4.2.1.1]).
    ///
    /// [RFC 5280 section 4.2.1.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
    AuthorityKeyIdentifier(Vec<u8>),
    /// What the key may be used for ([RFC 5280 section 4.2.1.3]).
    ///
    /// [RFC 5280 section 4.2.1.3]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
    KeyUsage(KeyUsage),
    /// The other names of the subject ([RFC 5280 section 4.2.1.6]).
    ///
    /// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
    SubjectAltName(Vec<GeneralName>),
    /// Whether the subject is a CA, and how many CAs may follow it
    /// ([RFC 5280 section 4.2.1.9]).
    ///
    /// [RFC 5280 section 4.2.1.9]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
    BasicConstraints {
        /// `cA`.
        ca: bool,
        /// `pathLenConstraint`.
        path_length: Option<u64>,
    },
    /// The purposes of the key, as object identifiers
    /// ([RFC 5280 section 4.2.1.12]).
    ///
    /// [RFC 5280 section 4.2.1.12]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
    ExtendedKeyUsage(Vec<ObjectId>),
    /// The subtrees the names of the certificates a CA issues must be in,
    /// and must not be in ([RFC 5280 section 4.2.1.10]).
    ///
    /// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
    NameConstraints(NameConstraints),
    /// Any other extension, as its identifier and the DER of its value:
    /// what copying a request's extensions carries without reading it.
    Other {
        /// `extnID`.
        oid: ObjectId,
        /// The contents of `extnValue`: the DER of the value, one TLV.
        der: RawTlv,
    },
}

impl ExtensionValue {
    /// The extension's object identifier.
    fn oid(&self) -> ObjectId {
        let kind = match self {
            ExtensionValue::SubjectKeyIdentifier(_) => {
                ExtensionKind::SubjectKeyIdentifier
            }
            ExtensionValue::AuthorityKeyIdentifier(_) => {
                ExtensionKind::AuthorityKeyIdentifier
            }
            ExtensionValue::KeyUsage(_) => ExtensionKind::KeyUsage,
            ExtensionValue::SubjectAltName(_) => ExtensionKind::SubjectAltName,
            ExtensionValue::BasicConstraints { .. } => {
                ExtensionKind::BasicConstraints
            }
            ExtensionValue::ExtendedKeyUsage(_) => {
                ExtensionKind::ExtendedKeyUsage
            }
            ExtensionValue::NameConstraints(_) => {
                ExtensionKind::NameConstraints
            }
            ExtensionValue::Other { oid, .. } => return oid.clone(),
        };
        kind.oid()
    }

    /// The DER of the value, one TLV: the contents of `extnValue`.
    fn to_raw(&self) -> RawTlv {
        match self {
            ExtensionValue::SubjectKeyIdentifier(id) => {
                RawTlv::encode(&OctetString, id)
            }
            ExtensionValue::AuthorityKeyIdentifier(id) => RawTlv::encode(
                &Sequence((Implicit::<0, _>(OctetString), ())),
                &(id.clone(), ()),
            ),
            ExtensionValue::KeyUsage(usage) => {
                RawTlv::encode(&NamedBits, &u64::from(usage.0))
            }
            ExtensionValue::SubjectAltName(names) => RawTlv::encode(
                &SequenceOf(Any),
                &names.iter().map(GeneralName::to_raw).collect(),
            ),
            ExtensionValue::BasicConstraints { ca, path_length } => {
                let ca_field = WithDefault::new(Boolean, false);
                match path_length {
                    Some(n) => RawTlv::encode(
                        &Sequence((ca_field, (Small, ()))),
                        &(*ca, (*n, ())),
                    ),
                    None => {
                        RawTlv::encode(&Sequence((ca_field, ())), &(*ca, ()))
                    }
                }
            }
            ExtensionValue::ExtendedKeyUsage(purposes) => {
                RawTlv::encode(&SequenceOf(ObjectIdentifier), purposes)
            }
            ExtensionValue::NameConstraints(constraints) => {
                constraints.to_raw()
            }
            ExtensionValue::Other { der, .. } => der.clone(),
        }
    }

    /// `basicConstraints`: `CA:<bool>` and `pathlen:<n>`
    /// (`v2i_BASIC_CONSTRAINTS` in `crypto/x509/v3_bcons.c`). A field
    /// given twice is the last one up to OpenSSL 4.0, and refused from 4.1
    /// ([`Profile::REPEATED_FIELDS`]).
    fn basic_constraints<P>(items: &[ConfItem]) -> Result<Self>
    where
        P: Profile,
    {
        let mut ca = None;
        let mut path_length = None;
        for item in items {
            let bad = || {
                Error::from(ExtensionError::BadBasicConstraint {
                    name: item.name.clone(),
                    value: item.value.clone(),
                })
            };
            let repeated = |seen: bool| match P::REPEATED_FIELDS {
                RepeatedFields::Refused if seen => {
                    Err(Error::from(ExtensionError::RepeatedBasicConstraint {
                        name: item.name.clone(),
                    }))
                }
                RepeatedFields::Refused | RepeatedFields::LastWins => Ok(()),
            };
            match (item.name.as_str(), item.value.as_deref()) {
                ("CA", Some(v)) => {
                    repeated(ca.is_some())?;
                    ca = Some(conf_bool_opt(v).ok_or_else(bad)?);
                }
                ("pathlen", Some(v)) => {
                    repeated(path_length.is_some())?;
                    path_length = Some(v.parse().map_err(|_| bad())?);
                }
                _ => return Err(bad()),
            }
        }
        // No CA field is FALSE, the field's DEFAULT (RFC 5280, 4.2.1.9).
        let ca = ca.unwrap_or(false);
        Ok(ExtensionValue::BasicConstraints { ca, path_length })
    }
}

/// An extension: what it says, and whether it is critical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// `critical`.
    pub critical: bool,
    /// What it says.
    pub value: ExtensionValue,
}

/// `Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN
/// DEFAULT FALSE, extnValue OCTET STRING }` ([RFC 5280 section 4.1]).
///
/// [RFC 5280 section 4.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1
/// It writes `critical` only when TRUE, as DER requires, and reads it the
/// same way; [`crate::cert::ExtensionViews`] is the lenient reader of
/// extensions read from certificates and requests.
type ExtensionSyntax =
    Sequence<(ObjectIdentifier, (WithDefault<Boolean>, (OctetString, ())))>;

/// The description of [`ExtensionSyntax`].
fn extension_syntax() -> ExtensionSyntax {
    Sequence((
        ObjectIdentifier,
        (WithDefault::new(Boolean, false), (OctetString, ())),
    ))
}

impl Extension {
    /// A non-critical extension.
    #[must_use]
    pub fn new(value: ExtensionValue) -> Self {
        Extension {
            critical: false,
            value,
        }
    }

    /// A critical extension.
    #[must_use]
    pub fn critical(value: ExtensionValue) -> Self {
        Extension {
            critical: true,
            value,
        }
    }

    /// The extension `name = value`, as [`Extension::from_line`] reads a
    /// line; a value `@section` lists the values of that section of
    /// `config` instead of its own items, as OpenSSL's `X509V3_EXT_nconf`
    /// reads them.
    ///
    /// # Errors
    ///
    /// As [`Extension::from_line`], and [`ConfigError::NoValueSection`] for an `@section`
    /// without a configuration or with no such section.
    pub(crate) fn from_name_value<P>(
        name: &str,
        value: &str,
        config: Option<&Config>,
    ) -> Result<Self>
    where
        P: Profile,
    {
        // v3_check_critical: exactly "critical,", then spaces.
        let (critical, value) = match value.strip_prefix("critical,") {
            Some(rest) => (true, rest.trim_start()),
            None => (false, value),
        };
        let items = match value.strip_prefix('@') {
            Some(section) => config
                .and_then(|c| c.section_opt(section))
                .ok_or_else(|| {
                    Error::from(ConfigError::NoValueSection {
                        extension: name.to_owned(),
                        section: section.to_owned(),
                    })
                })?
                .iter()
                .map(|v| ConfItem {
                    name: v.name.clone(),
                    value: Some(v.value.clone()),
                })
                .collect::<Vec<_>>(),
            None => value.parse::<ConfList>()?.0,
        };
        let names = || items.iter().map(|item| item.name.as_str());
        let objects = ObjectNames::of::<P>();
        // OpenSSL looks the name up with OBJ_sn2nid: short names only.
        let oid = objects.find_by_short_name_opt(name).ok_or_else(|| {
            Error::from(ExtensionError::UnknownName {
                name: name.to_owned(),
            })
        })?;
        let unsupported = || Error::unsupported(format!("extension {name}"));
        let kind = ExtensionKind::from_oid_opt(&oid.as_oid())
            .ok_or_else(unsupported)?;
        let value = match kind {
            ExtensionKind::SubjectAltName => ExtensionValue::SubjectAltName(
                items
                    .iter()
                    .map(GeneralName::try_from)
                    .collect::<Result<_>>()?,
            ),
            ExtensionKind::KeyUsage => ExtensionValue::KeyUsage(
                names().try_fold(KeyUsage::default(), |set, name| {
                    Ok::<_, Error>(set.union(name.parse()?))
                })?,
            ),
            ExtensionKind::ExtendedKeyUsage => {
                ExtensionValue::ExtendedKeyUsage(
                    // v2i_EXTENDED_KEY_USAGE reads each purpose with
                    // OBJ_txt2obj(.., 0) (crypto/x509/v3_extku.c): a name of
                    // the line's table, or any dotted identifier.
                    names()
                        .map(|i| {
                            objects
                                .find_by_name_opt(i)
                                .or_else(|| ObjectId::from_dotted_opt(i))
                                .ok_or_else(|| {
                                    Error::from(
                                        ExtensionError::UnknownPurpose {
                                            name: i.to_owned(),
                                        },
                                    )
                                })
                        })
                        .collect::<Result<_>>()?,
                )
            }
            ExtensionKind::BasicConstraints => {
                ExtensionValue::basic_constraints::<P>(&items)?
            }
            ExtensionKind::SubjectKeyIdentifier
            | ExtensionKind::AuthorityKeyIdentifier
            | ExtensionKind::IssuerAltName
            | ExtensionKind::CrlDistributionPoints
            | ExtensionKind::AuthorityInfoAccess
            | ExtensionKind::SubjectInfoAccess
            | ExtensionKind::CertificatePolicies
            | ExtensionKind::NameConstraints
            | ExtensionKind::PolicyMappings
            | ExtensionKind::PolicyConstraints
            | ExtensionKind::InhibitAnyPolicy
            | ExtensionKind::PrecertificateScts
            | ExtensionKind::PrecertificatePoison
            | ExtensionKind::CertificateScts
            | ExtensionKind::TlsFeature
            | ExtensionKind::NetscapeCertType
            | ExtensionKind::NetscapeBaseUrl
            | ExtensionKind::NetscapeRevocationUrl
            | ExtensionKind::NetscapeCaRevocationUrl
            | ExtensionKind::NetscapeRenewalUrl
            | ExtensionKind::NetscapeCaPolicyUrl
            | ExtensionKind::NetscapeSslServerName
            | ExtensionKind::NetscapeComment => return Err(unsupported()),
        };
        Ok(Extension { critical, value })
    }

    /// The DER `Extension`.
    pub(crate) fn to_raw(&self) -> RawTlv {
        RawTlv::encode(
            &extension_syntax(),
            &(
                self.value.oid(),
                (self.critical, (self.value.to_raw().as_bytes().to_vec(), ())),
            ),
        )
    }
}

/// An extension as read from a certificate or a request, kept opaque
/// ([`ExtensionValue::Other`]): what copying needs, since a typed value
/// would re-encode, and a copy must keep the original bytes even where
/// they are not the canonical encoding.
///
/// # Errors
///
/// An `extnValue` whose contents are not one DER TLV.
impl TryFrom<&ExtensionView<'_>> for Extension {
    type Error = Error;

    fn try_from(view: &ExtensionView<'_>) -> Result<Self> {
        Ok(Extension {
            critical: view.critical,
            value: ExtensionValue::Other {
                oid: view.oid.into(),
                der: RawTlv::parse(view.value)?,
            },
        })
    }
}

/// What an extension read from a certificate says, for the kinds baldssl
/// reads (subject key identifier, basic constraints, key usage and extended
/// key usage, in DER), and opaque for the others. The `-text` printer reads
/// subject key identifiers and extended key usages through it; it reads
/// basic constraints and key usage itself, as OpenSSL prints the malformed
/// values of those two that this refuses (an explicit `cA FALSE`, a
/// negative or large path length, a key usage with trailing zero bits).
///
/// # Errors
///
/// A value of one of those kinds that is not its DER, a path length beyond
/// 64 bits, and an other value that is not one DER TLV.
impl TryFrom<&ExtensionView<'_>> for ExtensionValue {
    type Error = Error;

    fn try_from(view: &ExtensionView<'_>) -> Result<Self> {
        if view.oid == ID_CE_SUBJECT_KEY_IDENTIFIER {
            return Ok(ExtensionValue::SubjectKeyIdentifier(decode(
                &OctetString,
                view.value,
            )?));
        }
        if view.oid == ID_CE_EXT_KEY_USAGE {
            return Ok(ExtensionValue::ExtendedKeyUsage(decode(
                &SequenceOf(ObjectIdentifier),
                view.value,
            )?));
        }
        if view.oid == ID_CE_BASIC_CONSTRAINTS {
            let syntax = Sequence((
                WithDefault::new(Boolean, false),
                (Optional(Small), ()),
            ));
            let (ca, (path_length, ())) = decode(&syntax, view.value)?;
            return Ok(ExtensionValue::BasicConstraints { ca, path_length });
        }
        if view.oid == ID_CE_KEY_USAGE {
            let bits = decode(&NamedBits, view.value)?;
            let named = u16::try_from(bits & NAMED_KEY_USAGE_BITS)
                .map_err(|_| Error::invalid("keyUsage"))?;
            return Ok(ExtensionValue::KeyUsage(KeyUsage(named)));
        }
        Ok(ExtensionValue::Other {
            oid: view.oid.into(),
            der: RawTlv::parse(view.value)?,
        })
    }
}

impl Extension {
    /// The extension of a `name=value` line, as `openssl req -addext` and
    /// the extension sections of a configuration file write it, as the
    /// release line `P` reads it: `subjectAltName`, `keyUsage`,
    /// `extendedKeyUsage` and `basicConstraints`, by short name only
    /// (`OBJ_sn2nid`); the names of usages and purposes may be short or
    /// long. It is not the `FromStr` of [`Extension`] because the reading
    /// depends on the release line.
    ///
    /// # Errors
    ///
    /// [`ExtensionError::NotNameValue`] for a malformed line, [`baldssl_core::Error::Unsupported`] for
    /// another extension or value kind.
    pub fn from_line<P>(line: &str) -> Result<Self>
    where
        P: Profile,
    {
        let (name, value) = line.split_once('=').ok_or_else(|| {
            Error::from(ExtensionError::NotNameValue {
                line: line.to_owned(),
            })
        })?;
        Self::from_name_value::<P>(name.trim(), value.trim(), None)
    }
}

/// The extensions of a certificate or a request: at most one of each
/// kind, in order.
///
/// [`Extensions::override_with`] is how OpenSSL combines extension
/// sources (the configuration's section, then `-addext`, or a request's
/// extensions, then `-extfile`): it adds the right side's in "replace"
/// mode (`X509V3_CTX_REPLACE`), which deletes an extension of the same
/// kind and appends the new one, so `a` overridden with `b` is `a` without
/// `b`'s kinds, then `b`. The operation is associative and idempotent (a
/// band), with the empty set as identity, and not commutative: the right
/// side wins both the value and the place, and is always a suffix.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extensions(Vec<Extension>);

impl Extensions {
    /// No extension.
    #[must_use]
    pub fn new() -> Self {
        Extensions(Vec::new())
    }

    /// Adds an extension of a kind not there yet.
    ///
    /// # Errors
    ///
    /// [`ExtensionError::Duplicate`] when one of that kind is there already.
    pub fn push_new(&mut self, extension: Extension) -> Result<()> {
        let oid = extension.value.oid();
        if self.0.iter().any(|e| e.value.oid() == oid) {
            return Err(ExtensionError::Duplicate {
                oid: oid.to_dotted()?,
            }
            .into());
        }
        self.0.push(extension);
        Ok(())
    }

    /// These extensions, overridden with `other` (see the type).
    #[must_use]
    pub fn override_with(&self, other: &Extensions) -> Extensions {
        let mut out = self.0.clone();
        for extension in &other.0 {
            replace_push(&mut out, extension.clone(), |a, b| {
                a.value.oid() == b.value.oid()
            });
        }
        Extensions(out)
    }

    /// Whether there is an extension of the kind of `value`.
    #[must_use]
    pub fn contains_kind(&self, value: &ExtensionValue) -> bool {
        let oid = value.oid();
        self.0.iter().any(|e| e.value.oid() == oid)
    }

    /// The extensions, in order.
    #[must_use]
    pub fn as_slice(&self) -> &[Extension] {
        &self.0
    }

    /// The extensions, in order.
    pub fn iter(&self) -> slice::Iter<'_, Extension> {
        self.0.iter()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> IntoIterator for &'a Extensions {
    type Item = &'a Extension;
    type IntoIter = slice::Iter<'a, Extension>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl FromIterator<Extension> for Extensions {
    /// The extensions, a later one replacing an earlier one of its kind
    /// (which leaves its place: see [`Extensions::override_with`]).
    fn from_iter<I>(iter: I) -> Self
    where
        I: IntoIterator<Item = Extension>,
    {
        iter.into_iter().fold(Extensions::new(), |set, e| {
            set.override_with(&Extensions(vec![e]))
        })
    }
}

/// A boolean as OpenSSL's `X509V3_get_value_bool` reads it.
fn conf_bool_opt(text: &str) -> Option<bool> {
    match text {
        "TRUE" | "true" | "Y" | "y" | "YES" | "yes" => Some(true),
        "FALSE" | "false" | "N" | "n" | "NO" | "no" => Some(false),
        _ => None,
    }
}

/// OpenSSL's `strip_spaces`: leading spaces go, and trailing ones too,
/// except after a single character, where OpenSSL's loop stops on that
/// character and leaves them (`"a "` stays `"a "`, `"ab "` becomes `"ab"`).
/// `None` for an item of spaces only.
fn strip_spaces_opt(item: &str) -> Option<&str> {
    let start = item.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let end = start.trim_end_matches(|c: char| c.is_ascii_whitespace());
    match end.chars().count() {
        0 => None,
        1 => Some(start),
        _ => Some(end),
    }
}

/// One item of a configuration value's list: `name`, or `name:value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfItem {
    /// The name, before the first `:`.
    pub(crate) name: String,
    /// The value, after it, if there is a `:`.
    pub(crate) value: Option<String>,
}

/// A value's list as OpenSSL's `X509V3_parse_list` reads it: items
/// separated by `,`, each `name` or `name:value` (split at the first `:`),
/// with [`strip_spaces_opt`] applied to names and values. Reading stops at
/// a line break, as OpenSSL's does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfList(pub(crate) Vec<ConfItem>);

/// # Errors
///
/// [`ExtensionError::EmptyItem`] for an empty name or value, as OpenSSL refuses them.
impl FromStr for ConfList {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let line = value.split_once(['\r', '\n']).map_or(value, |(l, _)| l);
        let empty = || {
            Error::from(ExtensionError::EmptyItem {
                value: value.to_owned(),
            })
        };
        let item = |text: &str| {
            strip_spaces_opt(text).map(str::to_string).ok_or_else(empty)
        };
        let mut out = Vec::new();
        let mut rest = line;
        loop {
            // A name runs to the first ':' or ','; after a ':', the value
            // runs to the next ','.
            let Some(stop) = rest.find([':', ',']) else {
                out.push(ConfItem {
                    name: item(rest)?,
                    value: None,
                });
                return Ok(ConfList(out));
            };
            let (name, tail) = rest.split_at(stop);
            let mut chars = tail.chars();
            let separator = chars.next();
            let after = chars.as_str();
            if separator == Some(':') {
                let (value, next) = after
                    .split_once(',')
                    .map_or((after, None), |(v, n)| (v, Some(n)));
                out.push(ConfItem {
                    name: item(name)?,
                    value: Some(item(value)?),
                });
                match next {
                    Some(next) => rest = next,
                    None => return Ok(ConfList(out)),
                }
            } else {
                // The separator `find` stopped at is a ','.
                out.push(ConfItem {
                    name: item(name)?,
                    value: None,
                });
                rest = after;
            }
        }
    }
}

#[cfg(test)]
mod tests;
