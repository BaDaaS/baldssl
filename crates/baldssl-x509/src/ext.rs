//! X.509 v3 extensions, printed as `X509V3_EXT_print` does.
//!
//! # Policy: never print something OpenSSL would print differently
//!
//! * An extension implemented here is decoded and printed byte for byte.
//! * An extension OpenSSL does not know is printed the way OpenSSL prints
//!   unknown extensions: its dotted OID and the raw contents through
//!   `ASN1_STRING_print`.
//! * An extension OpenSSL knows and baldssl does not print returns
//!   [`Error::Unsupported`], because OpenSSL would decode it and any output
//!   of ours would differ.
//!
//! Printed here: subject and authority key identifiers, basic
//! constraints, key usage, extended key usage, subject and issuer
//! alternative names, Authority and Subject Information Access
//! ([RFC 5280 section 4.2.2.1], [section 4.2.2.2]), CRL Distribution
//! Points ([RFC 5280 section 4.2.1.13]), Certificate Policies
//! ([RFC 5280 section 4.2.1.4], in [`policies`]), Name Constraints
//! ([RFC 5280 section 4.2.1.10], in [`name_constraints`]), and Policy
//! Mappings, Policy Constraints and Inhibit anyPolicy (in
//! [`policy_processing`]), and Certificate Transparency's timestamps and
//! precertificate poison (in [`ct`]), TLS Feature (in [`tls_feature`]),
//! and Netscape's extensions (in [`netscape`]). OpenSSL prints
//! the names of CRL Distribution Points and Name Constraints with
//! `GENERAL_NAME_print` (except an IP address constraint, which Name
//! Constraints prints with its mask), those of the other extensions with
//! `i2v_GENERAL_NAME`, which differ in their
//! directory names (`XN_FLAG_ONELINE` against `X509_NAME_oneline`, whose
//! escaping and 255-character cut the `name` module documents) and in a
//! name with a NUL byte (a `.` against a refusal), and in an `otherName`
//! (in [`other_name`]).
//!
//! [RFC 5280 section 4.2.2.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1
//! [section 4.2.2.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
//! [RFC 5280 section 4.2.1.13]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
//! [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
//! [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
//!
//! Where OpenSSL cannot decode an extension it knows, it prints the
//! contents raw; baldssl refuses instead ([`Error::Unsupported`]) where
//! its lenient reading would otherwise print a decoded value, as for an
//! `ediPartyName` without its `partyName`.
//!
//! The printer reads subject key identifiers and extended key usages
//! through [`ExtensionValue`], whose decoding is the one baldssl verifies
//! with; it reads the other kinds itself, leniently, because OpenSSL
//! prints values the typed decoding refuses (an explicit `cA FALSE` or a
//! negative path length in basic constraints, a key usage with trailing
//! zero bits, the name kinds of `GeneralName` baldssl does not write, an IP
//! address of any length).

mod ct;
mod name_constraints;
mod netscape;
mod other_name;
mod policies;
mod policy_processing;
mod tls_feature;

use baldssl_core::{
    Error, Result,
    der::{
        BitString, Integer, Oid, Reader, Tlv, parse_bool, syntax::RawTlv, tag,
    },
    hex::{self, Case},
};

use crate::{
    FullNameEnd, OtherNameLabel, TextLayout,
    cert::{Extension, ExtensionViews},
    extension::{
        ExtensionKind, ExtensionValue, KEY_USAGE_BITS,
        general_name_tag::{
            DIRECTORY_NAME, DNS_NAME, EDI_PARTY_NAME, IP_ADDRESS, OTHER_NAME,
            REGISTERED_ID, RFC822_NAME, URI, X400_ADDRESS,
        },
    },
    name::{Name, NameStyle},
    objects,
};

/// Where a list of extensions is printed: `X509V3_extensions_print`
/// writes each name at this indentation and its value four further in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtensionIndent {
    /// Under a certificate's `X509v3 extensions:`, at 12 spaces.
    Certificate,
    /// Under a request's `Requested Extensions:`, at 16 spaces.
    Request,
}

impl ExtensionIndent {
    /// The spaces before each extension's name.
    fn spaces(self) -> usize {
        match self {
            ExtensionIndent::Certificate => 12,
            ExtensionIndent::Request => 16,
        }
    }
}

/// How much further in than its name an extension's value is printed.
const VALUE_STEP: usize = 4;

/// What `i2v_GENERAL_NAME` prints for the name kinds it does not decode
/// (`x400Address`, `ediPartyName`).
const UNSUPPORTED_NAME: &str = "<unsupported>";

/// The identifier octets of the alternatives of `GeneralName`, all
/// IMPLICIT: primitive for the strings, the IP address and the registered
/// ID, constructed for the others.
const GN_OTHER_NAME: u8 = tag::context_constructed(OTHER_NAME);
/// `rfc822Name`.
const GN_RFC822_NAME: u8 = tag::context(RFC822_NAME);
/// `dNSName`.
const GN_DNS_NAME: u8 = tag::context(DNS_NAME);
/// `x400Address`.
const GN_X400_ADDRESS: u8 = tag::context_constructed(X400_ADDRESS);
/// `directoryName`, EXPLICIT since `Name` is a CHOICE.
const GN_DIRECTORY_NAME: u8 = tag::context_constructed(DIRECTORY_NAME);
/// `ediPartyName`.
const GN_EDI_PARTY_NAME: u8 = tag::context_constructed(EDI_PARTY_NAME);
/// `uniformResourceIdentifier`.
const GN_URI: u8 = tag::context(URI);
/// `iPAddress`.
const GN_IP_ADDRESS: u8 = tag::context(IP_ADDRESS);
/// `registeredID`.
const GN_REGISTERED_ID: u8 = tag::context(REGISTERED_ID);

/// The octets of an IPv6 address in `iPAddress` ([RFC 5280 section
/// 4.2.1.6]); an IPv4 address takes four.
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
const IPV6_OCTETS: usize = 16;

/// `authorityKeyIdentifier`'s fields ([RFC 5280 section 4.2.1.1]):
/// `keyIdentifier [0]`, `authorityCertIssuer [1]` (constructed, a
/// `GeneralNames`), `authorityCertSerialNumber [2]`.
///
/// [RFC 5280 section 4.2.1.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
const AKI_KEY_IDENTIFIER: u8 = tag::context(0);
/// `authorityCertIssuer [1]`.
const AKI_CERT_ISSUER: u8 = tag::context_constructed(1);
/// `authorityCertSerialNumber [2]`.
const AKI_CERT_SERIAL: u8 = tag::context(2);

/// How `X509V3_EXT_val_prn` lays out a value list: on one line, separated
/// by `", "`, or one value per line (`X509V3_EXT_MULTILINE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueLayout {
    /// One line.
    OneLine,
    /// One value per line.
    MultiLine,
}

/// `CONF_VALUE`: what an `i2v` method returns. The value is bytes, not
/// text: OpenSSL copies a string's contents into it unchecked (a DNS name
/// may hold the byte `0xFF`), and `X509V3_EXT_val_prn` prints them as
/// they are.
struct Value {
    name: Option<String>,
    value: Option<Vec<u8>>,
}

fn named(name: &str, value: impl Into<Vec<u8>>) -> Value {
    Value {
        name: Some(name.to_string()),
        value: Some(value.into()),
    }
}

fn bare(value: impl Into<Vec<u8>>) -> Value {
    Value {
        name: None,
        value: Some(value.into()),
    }
}

/// `X509V3_EXT_val_prn`.
fn val_prn(
    out: &mut Vec<u8>,
    values: &[Value],
    indent: usize,
    layout: ValueLayout,
) {
    let pad = " ".repeat(indent);
    let pad_first = match layout {
        ValueLayout::OneLine => true,
        ValueLayout::MultiLine => values.is_empty(),
    };
    if pad_first {
        out.extend_from_slice(pad.as_bytes());
        if values.is_empty() {
            out.extend_from_slice(b"<EMPTY>\n");
        }
    }
    for (i, v) in values.iter().enumerate() {
        match layout {
            ValueLayout::MultiLine => {
                if i > 0 {
                    out.push(b'\n');
                }
                out.extend_from_slice(pad.as_bytes());
            }
            ValueLayout::OneLine if i > 0 => out.extend_from_slice(b", "),
            ValueLayout::OneLine => {}
        }
        match (&v.name, &v.value) {
            (None, Some(val)) => out.extend_from_slice(val),
            (Some(n), None) => out.extend_from_slice(n.as_bytes()),
            (Some(n), Some(val)) => {
                out.extend_from_slice(n.as_bytes());
                out.push(b':');
                out.extend_from_slice(val);
            }
            (None, None) => {}
        }
    }
}

/// `ASN1_STRING_print`: printable ASCII, CR and LF as is, the rest as `.`.
fn asn1_string_print(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(bytes.iter().map(|&b| {
        if b > b'~' || (b < b' ' && b != b'\n' && b != b'\r') {
            b'.'
        } else {
            b
        }
    }));
}

/// `bignum_to_string`, as used by `i2s_ASN1_INTEGER`: decimal below 128
/// bits, `0x`-prefixed upper-case hex otherwise.
pub(crate) fn integer_to_string(int: &Integer) -> String {
    let sign = if int.is_negative() { "-" } else { "" };
    match int
        .magnitude_u128_opt()
        .filter(|_| int.bits() < DECIMAL_BITS)
    {
        Some(v) => format!("{sign}{v}"),
        None => {
            format!("{sign}0x{}", hex::plain(int.magnitude(), Case::Upper))
        }
    }
}

/// The bits below which `bignum_to_string` prints in decimal
/// (`crypto/x509/v3_utl.c`).
const DECIMAL_BITS: usize = 128;

/// Text OpenSSL accepts in a `CONF_VALUE`: no embedded NUL
/// (`x509v3_add_len_value`).
fn ia5_value(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.contains(&0) {
        return Err(Error::unsupported("GeneralName containing a NUL byte"));
    }
    Ok(bytes.to_vec())
}

/// `ossl_ipaddr_to_asc`.
fn ip_to_string(bytes: &[u8]) -> String {
    match bytes {
        [a, b, c, d] => format!("{a}.{b}.{c}.{d}"),
        _ if bytes.len() == IPV6_OCTETS => bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| format!("{:X}", u16::from_be_bytes(*p)))
            .collect::<Vec<_>>()
            .join(":"),
        _ => format!("<invalid length={}>", bytes.len()),
    }
}

/// `i2v_GENERAL_NAME` for one `GeneralName`: its kind and its text, a
/// `CONF_VALUE` with both.
fn general_name(gn: &Tlv<'_>, label: OtherNameLabel) -> Result<Value> {
    let value = match gn.octet_opt() {
        Some(GN_OTHER_NAME) => other_name::value(gn.value(), label)?,
        Some(GN_RFC822_NAME) => named("email", ia5_value(gn.value())?),
        Some(GN_DNS_NAME) => named("DNS", ia5_value(gn.value())?),
        Some(GN_X400_ADDRESS) => named("X400Name", UNSUPPORTED_NAME),
        Some(GN_DIRECTORY_NAME) => {
            let mut r = Reader::new(gn.value());
            let name = Name::read(&mut r)?;
            r.finish()?;
            named("DirName", name.oneline()?)
        }
        Some(GN_EDI_PARTY_NAME) => {
            edi_party_name(gn.value())?;
            named("EdiPartyName", UNSUPPORTED_NAME)
        }
        Some(GN_URI) => named("URI", ia5_value(gn.value())?),
        Some(GN_IP_ADDRESS) => named("IP Address", ip_to_string(gn.value())),
        Some(GN_REGISTERED_ID) => {
            let oid = Oid::parse(gn.value())?;
            named("Registered ID", objects::long_name(&oid)?)
        }
        Some(other) => {
            return Err(Error::invalid(format!(
                "GeneralName with tag 0x{other:02x}"
            )));
        }
        None => {
            return Err(Error::invalid("GeneralName with a high tag number"));
        }
    };
    Ok(value)
}

fn general_names(
    contents: &[u8],
    out: &mut Vec<Value>,
    label: OtherNameLabel,
) -> Result<()> {
    let mut r = Reader::new(contents);
    while !r.is_empty() {
        out.push(general_name(&r.read()?, label)?);
    }
    Ok(())
}

/// Opens the single SEQUENCE an extension value consists of.
fn single_sequence(value: &[u8]) -> Result<Reader<'_>> {
    let mut r = Reader::new(value);
    let seq = r.sequence()?;
    r.finish()?;
    Ok(seq)
}

/// What to print for one extension: either an `i2s` string or an `i2v`
/// value list.
enum Printed {
    /// An `i2s` string, its bytes as `%s` prints them.
    Line(Vec<u8>),
    /// An `i2v` value list, laid out.
    Values {
        /// The values.
        values: Vec<Value>,
        /// Their layout.
        layout: ValueLayout,
    },
    /// The contents, through `ASN1_STRING_print`: an extension OpenSSL
    /// does not know.
    Raw,
    /// What an `i2r` method writes, indented by itself.
    Written(Vec<u8>),
}

/// A one-line list an `i2v` method returns, or, where it returns no value,
/// the raw contents: `X509V3_EXT_print` fails on an empty list, and
/// `X509V3_extensions_print` then prints the contents through
/// `ASN1_STRING_print`, without an error.
fn values_or_raw(values: Vec<Value>) -> Printed {
    if values.is_empty() {
        Printed::Raw
    } else {
        Printed::Values {
            values,
            layout: ValueLayout::OneLine,
        }
    }
}

/// Subject Key Identifier: `i2s_ASN1_OCTET_STRING`.
fn subject_key_identifier(ext: &Extension<'_>) -> Result<Printed> {
    match ExtensionValue::try_from(ext)? {
        ExtensionValue::SubjectKeyIdentifier(id) => {
            Ok(Printed::Line(hex::colon(&id, Case::Upper).into_bytes()))
        }
        // The decoding of a subjectKeyIdentifier value gives no other kind.
        ExtensionValue::AuthorityKeyIdentifier(_)
        | ExtensionValue::KeyUsage(_)
        | ExtensionValue::SubjectAltName(_)
        | ExtensionValue::BasicConstraints { .. }
        | ExtensionValue::ExtendedKeyUsage(_)
        | ExtensionValue::Other { .. } => {
            Err(Error::invalid("subjectKeyIdentifier"))
        }
    }
}

/// Authority Key Identifier (multi-line).
fn authority_key_identifier(
    ext: &Extension<'_>,
    label: OtherNameLabel,
) -> Result<Printed> {
    let mut seq = single_sequence(ext.value)?;
    let keyid = seq.optional(AKI_KEY_IDENTIFIER)?;
    let issuer = seq.optional(AKI_CERT_ISSUER)?;
    let serial = seq.optional(AKI_CERT_SERIAL)?;
    seq.finish()?;
    let qualified = issuer.is_some() || serial.is_some();
    let mut values = Vec::new();
    if let Some(k) = keyid {
        let h = hex::colon(k.value(), Case::Upper);
        values.push(if qualified {
            named("keyid", h)
        } else {
            bare(h)
        });
    }
    if let Some(i) = issuer {
        general_names(i.value(), &mut values, label)?;
    }
    if let Some(s) = serial {
        let int = Integer::parse(s.value())?;
        if int.is_negative() {
            return Err(Error::unsupported("negative AKI serial"));
        }
        values.push(named("serial", hex::colon(int.magnitude(), Case::Upper)));
    }
    Ok(Printed::Values {
        values,
        layout: ValueLayout::MultiLine,
    })
}

/// Basic Constraints.
fn basic_constraints(ext: &Extension<'_>) -> Result<Printed> {
    let mut seq = single_sequence(ext.value)?;
    let ca = match seq.optional(tag::BOOLEAN)? {
        Some(b) => parse_bool(b.value())?,
        None => false,
    };
    let pathlen = seq.optional(tag::INTEGER)?;
    seq.finish()?;
    let mut values = vec![named("CA", if ca { "TRUE" } else { "FALSE" })];
    if let Some(p) = pathlen {
        values.push(named(
            "pathlen",
            integer_to_string(&Integer::parse(p.value())?),
        ));
    }
    Ok(Printed::Values {
        values,
        layout: ValueLayout::OneLine,
    })
}

/// The largest count of unused bits a BIT STRING's first content octet
/// may give ([X.690] 8.6.2.2).
///
/// [X.690]: https://www.itu.int/rec/T-REC-X.690
const MAX_UNUSED_BITS: u8 = 7;

/// `i2v_ASN1_BIT_STRING` (`crypto/x509/v3_bitst.c`): the long name of each
/// bit of `names` set in the BIT STRING `value`, in bit order.
///
/// This is a second decoder of BIT STRINGs beside [`BitString::parse`],
/// which refuses non-zero unused bits as DER requires: OpenSSL's
/// (`ossl_c2i_ASN1_BIT_STRING`, `crypto/asn1/a_bitstr.c`) clears them and
/// prints the rest, and so does this one. It refuses what OpenSSL fails
/// to decode: no content octet, or more than seven unused bits.
fn named_bits(value: &[u8], names: &[(&str, &str)]) -> Result<Vec<Value>> {
    let mut r = Reader::new(value);
    let contents = r.expect(tag::BIT_STRING)?.value();
    r.finish()?;
    let Some((&unused, bytes)) = contents.split_first() else {
        return Err(Error::unsupported("BIT STRING without contents"));
    };
    if unused > MAX_UNUSED_BITS {
        return Err(Error::unsupported("BIT STRING with over 7 unused bits"));
    }
    let mut bytes = bytes.to_vec();
    if let Some(last) = bytes.last_mut() {
        *last &= u8::MAX << unused;
    }
    let bits = BitString::from_bytes(&bytes);
    Ok(names
        .iter()
        .enumerate()
        .filter(|(i, _)| bits.bit(*i))
        .map(|(_, (_, long))| Value {
            name: Some((*long).to_string()),
            value: None,
        })
        .collect())
}

/// Key Usage: `i2v_ASN1_BIT_STRING` over the named bits.
///
/// With no bit set, `i2v_ASN1_BIT_STRING` gives no value and OpenSSL
/// prints the extension raw; OpenSSL 4.1 also reports the certificate
/// invalid on standard error (`ossl_x509v3_cache_extensions`,
/// `crypto/x509/v3_purp.c`), so this printer refuses it.
fn key_usage(ext: &Extension<'_>) -> Result<Printed> {
    let values = named_bits(ext.value, &KEY_USAGE_BITS)?;
    if values.is_empty() {
        return Err(Error::unsupported("Key Usage with no bit set"));
    }
    Ok(Printed::Values {
        values,
        layout: ValueLayout::OneLine,
    })
}

/// Extended Key Usage: one long name per purpose.
fn extended_key_usage(ext: &Extension<'_>) -> Result<Printed> {
    let purposes = match ExtensionValue::try_from(ext)? {
        ExtensionValue::ExtendedKeyUsage(purposes) => purposes,
        // The decoding of an extKeyUsage value gives no other kind.
        ExtensionValue::SubjectKeyIdentifier(_)
        | ExtensionValue::AuthorityKeyIdentifier(_)
        | ExtensionValue::KeyUsage(_)
        | ExtensionValue::SubjectAltName(_)
        | ExtensionValue::BasicConstraints { .. }
        | ExtensionValue::Other { .. } => {
            return Err(Error::invalid("extKeyUsage"));
        }
    };
    let values = purposes
        .iter()
        .map(|oid| Ok(bare(objects::long_name(&oid.as_oid())?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(Printed::Values {
        values,
        layout: ValueLayout::OneLine,
    })
}

/// Subject / Issuer Alternative Name.
fn alternative_name(
    ext: &Extension<'_>,
    label: OtherNameLabel,
) -> Result<Printed> {
    let seq = single_sequence(ext.value)?;
    let mut r = seq;
    let mut values = Vec::new();
    while !r.is_empty() {
        values.push(general_name(&r.read()?, label)?);
    }
    Ok(Printed::Values {
        values,
        layout: ValueLayout::OneLine,
    })
}

/// The size of the buffer `i2v_AUTHORITY_INFO_ACCESS` gives
/// `i2t_ASN1_OBJECT` for the access method (`char objtmp[80]`,
/// `crypto/x509/v3_info.c`): the method's text is cut to one byte less,
/// for the NUL.
const ACCESS_METHOD_BUFFER: usize = 80;

/// Authority and Subject Information Access ([RFC 5280 section 4.2.2.1]):
/// `i2v_AUTHORITY_INFO_ACCESS` (`crypto/x509/v3_info.c`), one value a
/// line, each an `AccessDescription`'s location as `i2v_GENERAL_NAME`
/// gives it, its name prefixed by the access method's long name (or its
/// dotted form) and `" - "`.
///
/// [RFC 5280 section 4.2.2.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1
fn information_access(
    ext: &Extension<'_>,
    label: OtherNameLabel,
) -> Result<Printed> {
    let mut r = single_sequence(ext.value)?;
    let mut values = Vec::new();
    while !r.is_empty() {
        let mut description = r.sequence()?;
        let method = Oid::parse(description.expect(tag::OID)?.value())?;
        let location = general_name(&description.read()?, label)?;
        description.finish()?;
        let mut method = objects::long_name(&method)?;
        method.truncate(ACCESS_METHOD_BUFFER.saturating_sub(1));
        // `general_name` names every value it gives.
        let kind = location.name.unwrap_or_default();
        values.push(Value {
            name: Some(format!("{method} - {kind}")),
            value: location.value,
        });
    }
    Ok(Printed::Values {
        values,
        layout: ValueLayout::MultiLine,
    })
}

/// `DistributionPoint`'s fields ([RFC 5280 section 4.2.1.13]), all
/// IMPLICIT but the first: `distributionPoint [0]` (EXPLICIT, as its type
/// is a CHOICE), `reasons [1]` (a BIT STRING), `cRLIssuer [2]` (a
/// `GeneralNames`).
///
/// [RFC 5280 section 4.2.1.13]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
const DP_NAME: u8 = tag::context_constructed(0);
/// `reasons [1]`.
const DP_REASONS: u8 = tag::context(1);
/// `cRLIssuer [2]`.
const DP_CRL_ISSUER: u8 = tag::context_constructed(2);
/// `DistributionPointName`'s alternatives, IMPLICIT: `fullName [0]` (a
/// `GeneralNames`).
const DPN_FULL_NAME: u8 = tag::context_constructed(0);
/// `nameRelativeToCRLIssuer [1]` (a `RelativeDistinguishedName`).
const DPN_RELATIVE_NAME: u8 = tag::context_constructed(1);

/// `reason_flags` (`crypto/x509/v3_crld.c`): the long name of each bit of
/// `ReasonFlags`, by bit number ([RFC 5280 section 4.2.1.13]).
///
/// [RFC 5280 section 4.2.1.13]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
const REASON_FLAGS: [&str; 9] = [
    "Unused",
    "Key Compromise",
    "CA Compromise",
    "Affiliation Changed",
    "Superseded",
    "Cessation Of Operation",
    "Certificate Hold",
    "Privilege Withdrawn",
    "AA Compromise",
];

/// `GENERAL_NAME_print` (`crypto/x509/v3_san.c`), which the CRL
/// Distribution Points printer uses, where the other extensions use
/// `i2v_GENERAL_NAME`: the strings through `ASN1_STRING_print` (so a NUL
/// is a `.`), and a directory name in `XN_FLAG_ONELINE`.
fn print_general_name(out: &mut Vec<u8>, gn: &Tlv<'_>) -> Result<()> {
    let (kind, text) = match gn.octet_opt() {
        Some(GN_OTHER_NAME) => ("", Some(other_name::print(gn.value())?)),
        Some(GN_RFC822_NAME) => ("email:", None),
        Some(GN_DNS_NAME) => ("DNS:", None),
        Some(GN_URI) => ("URI:", None),
        Some(GN_X400_ADDRESS) => ("X400Name:<unsupported>", Some(Vec::new())),
        Some(GN_EDI_PARTY_NAME) => {
            edi_party_name(gn.value())?;
            ("EdiPartyName:<unsupported>", Some(Vec::new()))
        }
        Some(GN_DIRECTORY_NAME) => {
            let mut r = Reader::new(gn.value());
            let name = Name::read(&mut r)?;
            r.finish()?;
            ("DirName:", Some(name.to_openssl(NameStyle::Oneline)?))
        }
        Some(GN_IP_ADDRESS) => {
            ("IP Address:", Some(ip_to_string(gn.value()).into_bytes()))
        }
        Some(GN_REGISTERED_ID) => {
            let oid = Oid::parse(gn.value())?;
            (
                "Registered ID:",
                Some(objects::long_name(&oid)?.into_bytes()),
            )
        }
        Some(other) => {
            return Err(Error::invalid(format!(
                "GeneralName with tag 0x{other:02x}"
            )));
        }
        None => {
            return Err(Error::invalid("GeneralName with a high tag number"));
        }
    };
    out.extend_from_slice(kind.as_bytes());
    match text {
        Some(text) => out.extend_from_slice(&text),
        None => asn1_string_print(out, gn.value()),
    }
    Ok(())
}

/// `EDIPartyName`'s fields ([RFC 5280 section 4.2.1.6]), EXPLICIT since
/// `DirectoryString` is a CHOICE: `nameAssigner [0]` OPTIONAL, and
/// `partyName [1]`.
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
const EDI_NAME_ASSIGNER: u8 = tag::context_constructed(0);
/// `partyName [1]`.
const EDI_PARTY: u8 = tag::context_constructed(1);

/// The alternatives of `DirectoryString` ([RFC 5280 section 4.1.2.4]),
/// as OpenSSL's `DIRECTORYSTRING` template takes them
/// (`crypto/asn1/tasn_typ.c`).
///
/// [RFC 5280 section 4.1.2.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4
const DIRECTORY_STRINGS: [u8; 5] = [
    tag::T61_STRING,
    tag::PRINTABLE_STRING,
    tag::UNIVERSAL_STRING,
    tag::UTF8_STRING,
    tag::BMP_STRING,
];

/// The octets of a BMPString character (UCS-2, big-endian).
const BMP_CHAR_OCTETS: usize = 2;
/// The octets of a UniversalString character (UCS-4, big-endian).
const UNIVERSAL_CHAR_OCTETS: usize = 4;

/// Checks the contents of an `ediPartyName` as OpenSSL's `EDIPARTYNAME`
/// template decodes it (`crypto/x509/v3_genn.c`), with the lengths
/// `ossl_asn1_ex_c2i` requires of a BMPString (even) and a
/// UniversalString (a multiple of four, `crypto/asn1/tasn_dec.c`): both
/// printers show the
/// name as `<unsupported>`, but OpenSSL decodes it first, and where that
/// fails it prints the whole extension raw, which baldssl does not
/// reproduce.
///
/// # Errors
///
/// [`Error::Unsupported`] where OpenSSL's decoding fails.
fn edi_party_name(contents: &[u8]) -> Result<()> {
    let malformed = || Error::unsupported("malformed EDIPartyName");
    let mut r = Reader::new(contents);
    let assigner = r.optional(EDI_NAME_ASSIGNER).map_err(|_| malformed())?;
    let party = r.optional(EDI_PARTY).map_err(|_| malformed())?;
    r.finish().map_err(|_| malformed())?;
    let party = party.ok_or_else(malformed)?;
    for field in assigner.iter().chain(Some(&party)) {
        let mut inner = Reader::new(field.value());
        let string = inner.read().map_err(|_| malformed())?;
        inner.finish().map_err(|_| malformed())?;
        let width = match string.octet_opt() {
            Some(tag::BMP_STRING) => BMP_CHAR_OCTETS,
            Some(tag::UNIVERSAL_STRING) => UNIVERSAL_CHAR_OCTETS,
            Some(octet) if DIRECTORY_STRINGS.contains(&octet) => 1,
            Some(_) | None => return Err(malformed()),
        };
        if !string.value().len().is_multiple_of(width) {
            return Err(malformed());
        }
    }
    Ok(())
}

/// `OSSL_GENERAL_NAMES_print` (`crypto/x509/v3_utl.c`): each name two
/// spaces further in than `indent`, the names separated by newlines, none
/// after the last.
fn print_general_names(
    out: &mut Vec<u8>,
    contents: &[u8],
    indent: usize,
) -> Result<()> {
    let pad = " ".repeat(indent.saturating_add(2));
    let mut r = Reader::new(contents);
    let mut first = true;
    while !r.is_empty() {
        if !first {
            out.push(b'\n');
        }
        first = false;
        out.extend_from_slice(pad.as_bytes());
        print_general_name(out, &r.read()?)?;
    }
    Ok(())
}

/// CRL Distribution Points ([RFC 5280 section 4.2.1.13]): `i2r_crldp`
/// (`crypto/x509/v3_crld.c`), which writes the value itself: for each
/// point, separated by a newline, its name (`Full Name:` and the names,
/// then a newline; or `Relative Name:` and the RDN in `XN_FLAG_ONELINE`,
/// then a newline), its reasons (`Reasons:` and the names of the bits
/// set, or `<EMPTY>`, then a newline) and its CRL issuer (`CRL Issuer:`
/// and the names, without a newline after them).
///
/// [RFC 5280 section 4.2.1.13]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
fn crl_distribution_points(
    ext: &Extension<'_>,
    indent: usize,
    full_name_end: FullNameEnd,
) -> Result<Printed> {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent.saturating_add(2));
    let mut points = single_sequence(ext.value)?;
    let mut out = Vec::new();
    let mut first = true;
    while !points.is_empty() {
        if !first {
            out.push(b'\n');
        }
        first = false;
        let mut point = points.sequence()?;
        let name = point.optional(DP_NAME)?;
        let reasons = point.optional(DP_REASONS)?;
        let issuer = point.optional(DP_CRL_ISSUER)?;
        point.finish()?;
        if let Some(name) = name {
            let mut r = Reader::new(name.value());
            let choice = r.read()?;
            r.finish()?;
            out.extend_from_slice(pad.as_bytes());
            match choice.octet_opt() {
                Some(DPN_FULL_NAME) => {
                    out.extend_from_slice(b"Full Name:\n");
                    print_general_names(&mut out, choice.value(), indent)?;
                    match full_name_end {
                        FullNameEnd::Newline => out.push(b'\n'),
                        FullNameEnd::Unterminated => {}
                    }
                }
                Some(DPN_RELATIVE_NAME) => {
                    out.extend_from_slice(b"Relative Name:\n");
                    out.extend_from_slice(inner.as_bytes());
                    out.extend_from_slice(&relative_name(choice.value())?);
                    out.push(b'\n');
                }
                Some(_) | None => {
                    return Err(Error::invalid("DistributionPointName"));
                }
            }
        }
        if let Some(reasons) = reasons {
            let bits = BitString::parse(reasons.value())?;
            out.extend_from_slice(pad.as_bytes());
            out.extend_from_slice(b"Reasons:\n");
            out.extend_from_slice(inner.as_bytes());
            let set = REASON_FLAGS
                .iter()
                .enumerate()
                .filter(|(i, _)| bits.bit(*i))
                .map(|(_, name)| *name)
                .collect::<Vec<_>>();
            if set.is_empty() {
                out.extend_from_slice(b"<EMPTY>");
            } else {
                out.extend_from_slice(set.join(", ").as_bytes());
            }
            out.push(b'\n');
        }
        if let Some(issuer) = issuer {
            out.extend_from_slice(pad.as_bytes());
            out.extend_from_slice(b"CRL Issuer:\n");
            print_general_names(&mut out, issuer.value(), indent)?;
        }
    }
    Ok(Printed::Written(out))
}

/// A `RelativeDistinguishedName`, from the contents of its SET, as
/// `X509_NAME_print_ex` prints a name made of its entries with
/// `XN_FLAG_ONELINE`: the attributes joined by `" + "`, nothing for none.
fn relative_name(contents: &[u8]) -> Result<Vec<u8>> {
    if contents.is_empty() {
        return Ok(Vec::new());
    }
    let set = RawTlv::from_tag_and_contents(tag::SET, contents);
    let name = Name::from_contents(set.as_bytes())?;
    name.to_openssl(NameStyle::Oneline)
}

/// What to print for one extension, by its kind, its value at `indent`.
fn printed(
    ext: &Extension<'_>,
    indent: usize,
    layout: TextLayout,
) -> Result<Printed> {
    let Some(kind) = ExtensionKind::from_oid_opt(&ext.oid) else {
        if objects::is_known(&ext.oid) {
            return Err(Error::unsupported(format!(
                "printing extension {} ({})",
                ext.oid.to_dotted()?,
                objects::long_name(&ext.oid)?
            )));
        }
        return Ok(Printed::Raw);
    };
    match kind {
        ExtensionKind::SubjectKeyIdentifier => subject_key_identifier(ext),
        ExtensionKind::AuthorityKeyIdentifier => {
            authority_key_identifier(ext, layout.other_name_label)
        }
        ExtensionKind::BasicConstraints => basic_constraints(ext),
        ExtensionKind::KeyUsage => key_usage(ext),
        ExtensionKind::ExtendedKeyUsage => extended_key_usage(ext),
        ExtensionKind::SubjectAltName | ExtensionKind::IssuerAltName => {
            alternative_name(ext, layout.other_name_label)
        }
        ExtensionKind::AuthorityInfoAccess
        | ExtensionKind::SubjectInfoAccess => {
            information_access(ext, layout.other_name_label)
        }
        ExtensionKind::CrlDistributionPoints => {
            crl_distribution_points(ext, indent, layout.full_name_end)
        }
        ExtensionKind::CertificatePolicies => {
            policies::certificate_policies(ext, indent)
        }
        ExtensionKind::NameConstraints => {
            name_constraints::name_constraints(ext, indent)
        }
        ExtensionKind::PolicyMappings => {
            policy_processing::policy_mappings(ext)
        }
        ExtensionKind::PolicyConstraints => {
            policy_processing::policy_constraints(ext)
        }
        ExtensionKind::InhibitAnyPolicy => {
            policy_processing::inhibit_any_policy(ext)
        }
        ExtensionKind::PrecertificateScts | ExtensionKind::CertificateScts => {
            ct::sct_list(ext, indent)
        }
        ExtensionKind::PrecertificatePoison => ct::precertificate_poison(ext),
        ExtensionKind::TlsFeature => tls_feature::tls_feature(ext),
        ExtensionKind::NetscapeCertType => netscape::cert_type(ext),
        ExtensionKind::NetscapeBaseUrl
        | ExtensionKind::NetscapeRevocationUrl
        | ExtensionKind::NetscapeCaRevocationUrl
        | ExtensionKind::NetscapeRenewalUrl
        | ExtensionKind::NetscapeCaPolicyUrl
        | ExtensionKind::NetscapeSslServerName
        | ExtensionKind::NetscapeComment => netscape::ia5_string(ext),
    }
}

/// One extension as `X509V3_extensions_print` writes it: its name and
/// criticality at the indentation of `indent`, then its value four further
/// in, then a newline.
fn print_extension(
    out: &mut Vec<u8>,
    ext: &Extension<'_>,
    indent: ExtensionIndent,
    layout: TextLayout,
) -> Result<()> {
    let name_pad = " ".repeat(indent.spaces());
    let value_indent = indent.spaces().saturating_add(VALUE_STEP);
    let value_pad = " ".repeat(value_indent);
    out.extend_from_slice(name_pad.as_bytes());
    out.extend_from_slice(objects::long_name(&ext.oid)?.as_bytes());
    out.extend_from_slice(b": ");
    if ext.critical {
        out.extend_from_slice(b"critical");
    }
    out.push(b'\n');
    match printed(ext, value_indent, layout)? {
        Printed::Line(s) => {
            out.extend_from_slice(value_pad.as_bytes());
            out.extend_from_slice(&s);
        }
        Printed::Values { values, layout } => {
            val_prn(out, &values, value_indent, layout);
        }
        Printed::Written(bytes) => out.extend_from_slice(&bytes),
        Printed::Raw => {
            out.extend_from_slice(value_pad.as_bytes());
            asn1_string_print(out, ext.value);
        }
    }
    out.push(b'\n');
    Ok(())
}

impl ExtensionViews<'_> {
    /// `X509V3_extensions_print(bp, "X509v3 extensions", exts, 0, 8)`: a
    /// certificate's extensions under their header, nothing without any.
    ///
    /// # Errors
    ///
    /// On a malformed extension, or [`Error::Unsupported`] (see the module
    /// documentation).
    pub(crate) fn print_certificate_block(
        &self,
        out: &mut Vec<u8>,
        layout: TextLayout,
    ) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        out.extend_from_slice(b"        X509v3 extensions:\n");
        self.print_list(out, ExtensionIndent::Certificate, layout)
    }

    /// Each extension as `X509V3_extensions_print` writes it: its name at
    /// the indentation of `indent`, its value four further in.
    ///
    /// # Errors
    ///
    /// As [`ExtensionViews::print_certificate_block`].
    pub(crate) fn print_list(
        &self,
        out: &mut Vec<u8>,
        indent: ExtensionIndent,
        layout: TextLayout,
    ) -> Result<()> {
        for ext in self {
            print_extension(out, ext, indent, layout)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use baldssl_core::der::syntax::ObjectId;

    use super::*;
    use crate::{
        Compat,
        oid::{
            ID_CE_CRL_DISTRIBUTION_POINTS, ID_CE_KEY_USAGE,
            ID_CE_SUBJECT_ALT_NAME, ID_PE_AUTHORITY_INFO_ACCESS,
            ID_PE_SUBJECT_INFO_ACCESS,
        },
        profile::AnyProfile,
    };

    #[test]
    fn ip_formats() {
        assert_eq!(ip_to_string(&[127, 0, 0, 1]), "127.0.0.1");
        let mut v6 = [0u8; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        v6[2] = 0x0d;
        v6[3] = 0xb8;
        v6[15] = 1;
        assert_eq!(ip_to_string(&v6), "2001:DB8:0:0:0:0:0:1");
        assert_eq!(ip_to_string(&[1, 2]), "<invalid length=2>");
    }

    #[test]
    fn val_prn_shapes() {
        let vals = [named("CA", "TRUE"), named("pathlen", "3")];
        let mut out = Vec::new();
        val_prn(&mut out, &vals, 4, ValueLayout::OneLine);
        assert_eq!(out, b"    CA:TRUE, pathlen:3");
        let mut out = Vec::new();
        val_prn(&mut out, &vals, 2, ValueLayout::MultiLine);
        assert_eq!(out, b"  CA:TRUE\n  pathlen:3");
        let mut out = Vec::new();
        val_prn(&mut out, &[], 2, ValueLayout::MultiLine);
        assert_eq!(out, b"  <EMPTY>\n");
    }

    #[test]
    fn integers_and_raw() {
        let small = Integer::parse(&[0x03]).unwrap();
        assert_eq!(integer_to_string(&small), "3");
        let mut big = vec![0x01];
        big.extend([0u8; 16]);
        let big = Integer::parse(&big).unwrap();
        assert_eq!(
            integer_to_string(&big),
            "0x0100000000000000000000000000000000"
        );
        let neg = Integer::parse(&[0xfd]).unwrap();
        assert_eq!(integer_to_string(&neg), "-3");
        let mut out = Vec::new();
        asn1_string_print(&mut out, &[0x0c, b'h', 0x7f, 0x80, b'\n']);
        assert_eq!(out, b".h..\n");
    }

    /// The text of one extension under a certificate, in the layout of
    /// [`AnyProfile`].
    fn printed_text(oid: &ObjectId, value: &[u8]) -> Result<String> {
        printed_text_in(TextLayout::of::<AnyProfile>(), oid, value)
    }

    /// The layout of the oldest release line compiled in whose full names
    /// end as `end`, `None` when no such line is compiled in.
    fn layout_ending_opt(end: FullNameEnd) -> Option<TextLayout> {
        Compat::ALL
            .into_iter()
            .filter_map(|compat| TextLayout::try_from(compat).ok())
            .find(|layout| layout.full_name_end == end)
    }

    /// The text of one extension under a certificate, in `layout`.
    fn printed_text_in(
        layout: TextLayout,
        oid: &ObjectId,
        value: &[u8],
    ) -> Result<String> {
        let out = printed_bytes_in(layout, oid, value)?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// The bytes of one extension under a certificate, in `layout`.
    fn printed_bytes_in(
        layout: TextLayout,
        oid: &ObjectId,
        value: &[u8],
    ) -> Result<Vec<u8>> {
        let ext = Extension {
            oid: oid.as_oid(),
            critical: false,
            value,
        };
        let mut out = Vec::new();
        print_extension(&mut out, &ext, ExtensionIndent::Certificate, layout)?;
        Ok(out)
    }

    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16)
                    .unwrap()
            })
            .collect()
    }

    /// The CRL distribution points of `scripts/gen/certs.sh`'s
    /// `p256-crldp`, as OpenSSL 3.5.10 and 4.1.1 print them: the newline
    /// after a name and after reasons, none after a CRL issuer, and one
    /// between points.
    /// A CRL Distribution Points value with every field: a full name of
    /// four names and all reasons, a relative name with empty reasons, and
    /// a CRL issuer alone.
    const CRLDP_EVERY_FIELD: &str = concat!(
        "3081f23081aca067a0658618687474703a2f2f63726c2e6578616d706c652f",
        "312e63726c86326c6461703a2f2f63726c2e6578616d706c652f636e3d4341",
        "3f63657274696669636174655265766f636174696f6e4c6973748710000000",
        "000000000000000000000000018203610062810307ff80a23ca43a3038310b",
        "300906035504061302424531143012060355040a0c0b4261446161532c2053",
        "524c3113301106035504030c0a43524c204973737565723020a01ba119300a",
        "06035504030c0363726c300b060355040b0c04556e6974810100301fa21d86",
        "16687474703a2f2f6973737565722e6578616d706c652f88032a0304",
    );

    /// OpenSSL 3.0's `print_gens` ends a full name without a newline, so the
    /// reasons continue on the line of its last name (`print_distpoint` in
    /// `crypto/x509/v3_crld.c` of 3.0.22).
    #[test]
    fn crl_distribution_points_as_openssl_3_0() {
        let Some(layout) = layout_ending_opt(FullNameEnd::Unterminated) else {
            return;
        };
        let der = unhex(CRLDP_EVERY_FIELD);
        let want = concat!(
            "            X509v3 CRL Distribution Points: \n",
            "                Full Name:\n",
            "                  URI:http://crl.example/1.crl\n",
            "                  URI:ldap://crl.example/cn=CA?certificateRevocationList\n",
            "                  IP Address:0:0:0:0:0:0:0:1\n",
            "                  DNS:a.b                Reasons:\n",
            "                  Unused, Key Compromise, CA Compromise, ",
            "Affiliation Changed, Superseded, Cessation Of Operation, ",
            "Certificate Hold, Privilege Withdrawn, AA Compromise\n",
            "                CRL Issuer:\n",
            "                  DirName:C = BE, O = \"BaDaaS, SRL\", CN = CRL Issuer\n",
            "                Relative Name:\n",
            "                  CN = crl + OU = Unit\n",
            "                Reasons:\n",
            "                  <EMPTY>\n",
            "\n",
            "                CRL Issuer:\n",
            "                  URI:http://issuer.example/\n",
            "                  Registered ID:1.2.3.4\n",
        );
        assert_eq!(
            printed_text_in(layout, &ID_CE_CRL_DISTRIBUTION_POINTS, &der)
                .unwrap(),
            want
        );
    }

    #[test]
    fn crl_distribution_points_as_openssl() {
        let Some(layout) = layout_ending_opt(FullNameEnd::Newline) else {
            return;
        };
        let der = unhex(CRLDP_EVERY_FIELD);
        let want = concat!(
            "            X509v3 CRL Distribution Points: \n",
            "                Full Name:\n",
            "                  URI:http://crl.example/1.crl\n",
            "                  URI:ldap://crl.example/cn=CA?certificateRevocationList\n",
            "                  IP Address:0:0:0:0:0:0:0:1\n",
            "                  DNS:a.b\n",
            "                Reasons:\n",
            "                  Unused, Key Compromise, CA Compromise, ",
            "Affiliation Changed, Superseded, Cessation Of Operation, ",
            "Certificate Hold, Privilege Withdrawn, AA Compromise\n",
            "                CRL Issuer:\n",
            "                  DirName:C = BE, O = \"BaDaaS, SRL\", CN = CRL Issuer\n",
            "                Relative Name:\n",
            "                  CN = crl + OU = Unit\n",
            "                Reasons:\n",
            "                  <EMPTY>\n",
            "\n",
            "                CRL Issuer:\n",
            "                  URI:http://issuer.example/\n",
            "                  Registered ID:1.2.3.4\n",
        );
        assert_eq!(
            printed_text_in(layout, &ID_CE_CRL_DISTRIBUTION_POINTS, &der)
                .unwrap(),
            want
        );
    }

    /// A single full name, the form of public web certificates: a blank
    /// line follows, as in OpenSSL.
    #[test]
    fn crl_distribution_point_uri() {
        let Some(layout) = layout_ending_opt(FullNameEnd::Newline) else {
            return;
        };
        let uri = b"http://crl.example/ca.crl";
        let mut der =
            vec![0x30, 0x21, 0x30, 0x1f, 0xa0, 0x1d, 0xa0, 0x1b, 0x86];
        der.push(u8::try_from(uri.len()).unwrap());
        der.extend_from_slice(uri);
        assert_eq!(
            printed_text_in(layout, &ID_CE_CRL_DISTRIBUTION_POINTS, &der)
                .unwrap(),
            concat!(
                "            X509v3 CRL Distribution Points: \n",
                "                Full Name:\n",
                "                  URI:http://crl.example/ca.crl\n",
                "\n",
            )
        );
    }

    /// The access descriptions of `scripts/gen/certs.sh`'s `p256-access`,
    /// as OpenSSL 3.5.10 and 4.1.1 print them: a directory name in
    /// `X509_NAME_oneline`'s form (where the CRL printer uses
    /// `XN_FLAG_ONELINE`), and a dotted method cut to 79 characters.
    #[test]
    fn information_access_as_openssl() {
        let der = unhex(concat!(
            "3081db301f06082b060105050730018613687474703a2f2f6f6373702e6578",
            "616d706c65302406082b060105050730028618687474703a2f2f63612e6578",
            "616d706c652f63612e637274301706042a030405820f756e6b6e6f776e2e65",
            "78616d706c65304606082b06010505073002a43a3038310b30090603550406",
            "1302424531143012060355040a0c0b4261446161532c2053524c3113301106",
            "035504030c0a43524c20497373756572303106292b06010401baef9a15baef",
            "9a16baef9a17baef9a18baef9a19baef9a1abaef9a1bbaef9a1cbaef9a1d87",
            "040a000001",
        ));
        let want = concat!(
            "            Authority Information Access: \n",
            "                OCSP - URI:http://ocsp.example\n",
            "                CA Issuers - URI:http://ca.example/ca.crt\n",
            "                1.2.3.4.5 - DNS:unknown.example\n",
            "                CA Issuers - DirName:/C=BE/O=BaDaaS, SRL/CN=CRL Issuer\n",
            "                1.3.6.1.4.1.123456789.123456790.123456791.123456792.",
            "123456793.123456794.1234567 - IP Address:10.0.0.1\n",
        );
        assert_eq!(
            printed_text(&ID_PE_AUTHORITY_INFO_ACCESS, &der).unwrap(),
            want
        );
        let sia = printed_text(&ID_PE_SUBJECT_INFO_ACCESS, &der).unwrap();
        assert!(sia.starts_with("            Subject Information Access: \n"));
        assert_eq!(
            sia.lines().skip(1).collect::<Vec<_>>(),
            want.lines().skip(1).collect::<Vec<_>>()
        );
    }

    /// Empty lists, as OpenSSL prints them: `<EMPTY>` for the access
    /// descriptions, nothing at all for the distribution points.
    #[test]
    fn empty_lists() {
        assert_eq!(
            printed_text(&ID_PE_AUTHORITY_INFO_ACCESS, &[0x30, 0x00]).unwrap(),
            "            Authority Information Access: \n                <EMPTY>\n\n"
        );
        assert_eq!(
            printed_text(&ID_CE_CRL_DISTRIBUTION_POINTS, &[0x30, 0x00])
                .unwrap(),
            "            X509v3 CRL Distribution Points: \n\n"
        );
    }

    /// An `ediPartyName` is shown as `<unsupported>` where OpenSSL decodes
    /// it, and refused where its decoding fails (OpenSSL then prints the
    /// extension raw): no `partyName`, a string type `DirectoryString`
    /// does not have, a BMPString of odd length, a UniversalString of a
    /// length not a multiple of four.
    #[test]
    fn edi_party_names() {
        let san = |edi: &[u8]| {
            let mut der =
                vec![0x30, u8::try_from(edi.len() + 2).unwrap(), 0xa5];
            der.push(u8::try_from(edi.len()).unwrap());
            der.extend_from_slice(edi);
            printed_text(&ID_CE_SUBJECT_ALT_NAME, &der)
        };
        assert!(
            san(&[0xa1, 0x03, 0x0c, 0x01, b'p'])
                .unwrap()
                .ends_with("EdiPartyName:<unsupported>\n")
        );
        assert!(
            san(&[
                0xa0, 0x03, 0x13, 0x01, b'a', 0xa1, 0x04, 0x1e, 0x02, 0, b'p'
            ])
            .is_ok()
        );
        for bad in [
            &[][..],
            &[0xa0, 0x03, 0x13, 0x01, b'a'],
            &[0xa1, 0x03, 0x16, 0x01, b'p'],
            &[0xa1, 0x03, 0x1e, 0x01, b'p'],
            &[0xa1, 0x05, 0x1c, 0x03, 0, 0, b'p'],
        ] {
            assert!(
                matches!(san(bad), Err(Error::Unsupported(_))),
                "{bad:02x?}"
            );
        }
    }

    /// A string of a `GeneralName` prints as its bytes, as OpenSSL 3.5.10
    /// and 4.1.1 print `30 05 82 03 61 ff 62`, a DNS name holding `0xFF`:
    /// `DNS:a`, the byte, `b`.
    #[test]
    fn general_name_strings_print_as_bytes() {
        let out = printed_bytes_in(
            TextLayout::of::<AnyProfile>(),
            &ID_CE_SUBJECT_ALT_NAME,
            &[0x30, 0x05, 0x82, 0x03, b'a', 0xff, b'b'],
        )
        .unwrap();
        assert!(out.ends_with(b" DNS:a\xffb\n"), "{out:02x?}");
    }

    /// Key Usage as OpenSSL 3.5.10 and 4.1.1 print it: unused bits that
    /// are set are cleared (`03 02 07 81` is Digital Signature alone); no
    /// bit set prints the extension raw, which 4.1 reports on standard
    /// error, so it is refused, as are a BIT STRING without contents and
    /// one with eight unused bits, which OpenSSL fails to decode.
    #[test]
    fn key_usage_bits_as_openssl_decodes_them() {
        let padded =
            printed_text(&ID_CE_KEY_USAGE, &[0x03, 0x02, 0x07, 0x81]).unwrap();
        let exp_padded = "            X509v3 Key Usage: \n                Digital Signature\n";
        assert_eq!(padded, exp_padded);
        for bad in [
            &[0x03, 0x01, 0x00][..],
            &[0x03, 0x02, 0x00, 0x00],
            &[0x03, 0x01, 0x03],
            &[0x03, 0x00],
            &[0x03, 0x02, 0x08, 0x00],
        ] {
            let refused = printed_text(&ID_CE_KEY_USAGE, bad);
            assert!(
                matches!(refused, Err(Error::Unsupported(_))),
                "{bad:02x?}"
            );
        }
    }
}
