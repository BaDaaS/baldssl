//! X.509 v3 extensions, printed as `X509V3_EXT_print` does.
//!
//! # Policy: never print something OpenSSL would print differently
//!
//! * An extension implemented here is decoded and printed byte for byte.
//! * An extension OpenSSL does not know is printed the way OpenSSL prints
//!   unknown extensions: its dotted OID and the raw contents through
//!   `ASN1_STRING_print`.
//! * An extension OpenSSL knows and baldssl does not print returns
//!   [`baldssl_core::Error::Unsupported`], because OpenSSL would decode it and any output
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
//! directory names (`XN_FLAG_ONELINE` against `X509_NAME_oneline`) and in
//! a name with a NUL byte (a `.` against a refusal), and in an `otherName`
//! (in [`other_name`]): the two styles of a [`GeneralName`]'s one text
//! form.
//!
//! Each object has one text form, its [`Text`] impl, whose layout carries
//! what OpenSSL varies: an extension and a list of extensions
//! ([`ExtensionLayout`]: the indentation and the release line), a
//! `GeneralName` ([`GeneralNameStyle`]) and a name ([`NameStyle`]). An
//! extension's text is its name line and the text of its value, which one
//! function per kind gives.
//!
//! [RFC 5280 section 4.2.2.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1
//! [section 4.2.2.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
//! [RFC 5280 section 4.2.1.13]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
//! [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
//! [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
//!
//! Where OpenSSL cannot decode an extension it knows, it prints the
//! contents raw; baldssl refuses instead ([`baldssl_core::Error::Unsupported`]) where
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
pub(crate) mod name_constraints;
mod netscape;
mod other_name;
mod policies;
mod policy_processing;
mod tls_feature;

use crate::error::{Error, Result};
use baldssl_core::{
    der::{
        BitString, Class, Form, Integer, Oid, Reader, Tlv, parse_bool,
        syntax::RawTlv, tag,
    },
    hex::{self, Case},
    text::Text,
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
    name::{
        BMP_CHAR_OCTETS, Name, NameLayout, NameStyle, UNIVERSAL_CHAR_OCTETS,
    },
    objects::{ObjectNames, ObjectText},
};

/// A value of type ANY, as OpenSSL's template decoding sees it.
pub(crate) trait AnyValue {
    /// Whether a value of type ANY decodes as `ossl_asn1_ex_c2i` decodes it
    /// (`crypto/asn1/tasn_dec.c`): a tag of another class, a SEQUENCE or a SET
    /// is kept whole; an OBJECT IDENTIFIER, a NULL, a BOOLEAN, a BIT STRING,
    /// an INTEGER, an ENUMERATED, a BMPString and a UniversalString have their
    /// contents checked; the other primitive types are copied.
    ///
    /// Refused besides what OpenSSL refuses: a high tag number, a constructed
    /// universal type other than SEQUENCE and SET (which OpenSSL reassembles
    /// from its segments), and the times, whose minimum lengths OpenSSL 3.2
    /// added.
    fn decodes_as_any(&self) -> bool;
}

/// The most unused bits the first contents octet of a BIT STRING may
/// count (`ossl_c2i_ASN1_BIT_STRING`, `crypto/asn1/a_bitstr.c`).
const MAX_UNUSED_BITS: u8 = 7;

impl AnyValue for Tlv<'_> {
    fn decodes_as_any(&self) -> bool {
        let Some(octet) = self.octet_opt() else {
            return false;
        };
        match self.class() {
            Class::Universal => {}
            Class::Application | Class::ContextSpecific | Class::Private => {
                return true;
            }
        }
        let contents = self.value();
        match octet {
            tag::SEQUENCE | tag::SET => true,
            tag::OID => Oid::parse(contents).is_ok(),
            tag::NULL => contents.is_empty(),
            tag::BOOLEAN => contents.len() == 1,
            tag::BIT_STRING => ClearedBits::try_from(self).is_ok(),
            tag::INTEGER | tag::ENUMERATED => Integer::parse(contents).is_ok(),
            tag::BMP_STRING => contents.len().is_multiple_of(BMP_CHAR_OCTETS),
            tag::UNIVERSAL_STRING => {
                contents.len().is_multiple_of(UNIVERSAL_CHAR_OCTETS)
            }
            tag::UTC_TIME | tag::GENERALIZED_TIME | tag::END_OF_CONTENTS => {
                false
            }
            _ => match self.form() {
                Form::Primitive => true,
                Form::Constructed => false,
            },
        }
    }
}

/// Where a list of extensions stands: `X509V3_extensions_print` writes
/// each name at this indentation and its value four further in.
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

/// How much further in than its name an extension's value stands.
const VALUE_STEP: usize = 4;

/// The layout of the text of an extension, or of a list of extensions:
/// where the list stands, and the release line's layout.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExtensionLayout {
    /// Where the list stands.
    pub(crate) indent: ExtensionIndent,
    /// The release line's layout.
    pub(crate) text: TextLayout,
}

/// The layout of a printer whose layout is otherwise its indentation:
/// where it stands, and the release line's object names.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Indented {
    /// The indentation, in spaces.
    pub(crate) indent: usize,
    /// The release line's object names.
    pub(crate) objects: ObjectNames,
}

/// The layout of a `GeneralName`'s text: its printer, and the release
/// line's object names (for a registered ID and a directory name).
#[derive(Debug, Clone, Copy)]
pub(crate) struct GeneralNameLayout {
    /// Which of OpenSSL's printers.
    style: GeneralNameStyle,
    /// The release line's object names.
    objects: ObjectNames,
}

impl GeneralNameLayout {
    /// The layout of `i2v_GENERAL_NAME` in a release line: its `otherName`
    /// label and its object names.
    fn conf_value(layout: TextLayout) -> Self {
        GeneralNameLayout {
            style: GeneralNameStyle::ConfValue(layout.other_name_label),
            objects: layout.objects(),
        }
    }
}

#[cfg(test)]
impl GeneralNameLayout {
    /// A printer in the table's names, for tests whose identifiers have one
    /// form on every release line.
    const fn table(style: GeneralNameStyle) -> Self {
        GeneralNameLayout {
            style,
            objects: ObjectNames::TABLE,
        }
    }
}

/// What `i2v_GENERAL_NAME` prints for the name kinds it does not decode
/// (`x400Address`, `ediPartyName`).
const UNSUPPORTED_NAME: &str = "<unsupported>";

/// The identifier octets of the alternatives of `GeneralName`, all
/// IMPLICIT: primitive for the strings, the IP address and the registered
/// ID, constructed for the others.
pub(crate) const GN_OTHER_NAME: u8 = tag::context_constructed(OTHER_NAME);
/// `rfc822Name`.
pub(crate) const GN_RFC822_NAME: u8 = tag::context(RFC822_NAME);
/// `dNSName`.
pub(crate) const GN_DNS_NAME: u8 = tag::context(DNS_NAME);
/// `x400Address`.
pub(crate) const GN_X400_ADDRESS: u8 = tag::context_constructed(X400_ADDRESS);
/// `directoryName`, EXPLICIT since `Name` is a CHOICE.
pub(crate) const GN_DIRECTORY_NAME: u8 =
    tag::context_constructed(DIRECTORY_NAME);
/// `ediPartyName`.
pub(crate) const GN_EDI_PARTY_NAME: u8 =
    tag::context_constructed(EDI_PARTY_NAME);
/// `uniformResourceIdentifier`.
pub(crate) const GN_URI: u8 = tag::context(URI);
/// `iPAddress`.
pub(crate) const GN_IP_ADDRESS: u8 = tag::context(IP_ADDRESS);
/// `registeredID`.
pub(crate) const GN_REGISTERED_ID: u8 = tag::context(REGISTERED_ID);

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

/// `CONF_VALUE`: what an `i2v` method returns. Its value is bytes, as a
/// `GeneralName`'s text is.
struct Value {
    /// The name, written before a `:` when there is a value.
    name: Option<String>,
    /// The value, written alone when there is no name.
    value: Option<Vec<u8>>,
}

/// A value with a name, written `name:value`.
fn named(name: &str, value: impl Into<Vec<u8>>) -> Value {
    Value {
        name: Some(name.to_string()),
        value: Some(value.into()),
    }
}

/// A value written alone.
fn bare(value: impl Into<Vec<u8>>) -> Value {
    Value {
        name: None,
        value: Some(value.into()),
    }
}

/// The text of a value list at `indent`, as `X509V3_EXT_val_prn` lays it
/// out.
fn value_list_text(
    values: &[Value],
    indent: usize,
    layout: ValueLayout,
) -> Vec<u8> {
    let mut out = Vec::new();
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
    out
}

/// The text of a string's contents as `ASN1_STRING_print` writes them:
/// printable ASCII, CR and LF as they are, the rest as `.`.
fn asn1_string_text(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&b| {
            if b > b'~' || (b < b' ' && b != b'\n' && b != b'\r') {
                b'.'
            } else {
                b
            }
        })
        .collect()
}

/// The raw text of an extension's contents at `indent`, as
/// `X509V3_EXT_print` falls back to when it has no method for the
/// extension or the method gives no value: the contents through
/// `ASN1_STRING_print`.
fn raw_text(value: &[u8], indent: usize) -> Vec<u8> {
    let mut out = " ".repeat(indent).into_bytes();
    out.extend(asn1_string_text(value));
    out
}

/// The text at `indent` of a list an `i2v` method returns, on one line, or,
/// where it returns no value, of the raw contents `value`:
/// `X509V3_EXT_print` fails on an empty list, and `X509V3_extensions_print`
/// then prints the contents through `ASN1_STRING_print`, without an error.
fn values_or_raw(value: &[u8], values: &[Value], indent: usize) -> Vec<u8> {
    if values.is_empty() {
        raw_text(value, indent)
    } else {
        value_list_text(values, indent, ValueLayout::OneLine)
    }
}

/// A line at `indent`, as an `i2s` method's string is written: with `%s`,
/// so the string is bytes, as the values of an `i2v` method are.
fn line_text(indent: usize, line: &[u8]) -> Vec<u8> {
    let mut out = " ".repeat(indent).into_bytes();
    out.extend_from_slice(line);
    out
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

/// A string OpenSSL accepts in a `CONF_VALUE`: no embedded NUL
/// (`x509v3_add_len_value`). The value is its bytes, not text: OpenSSL
/// copies a string's contents unchecked (a DNS name may hold the byte
/// `0xFF`), and `X509V3_EXT_val_prn` prints them as they are.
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

/// A `GeneralName` ([RFC 5280 section 4.2.1.6]), as the extension
/// printers read it: the view of its TLV.
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
struct GeneralName<'a>(Tlv<'a>);

impl<'a> GeneralName<'a> {
    /// The address of an `rfc822Name`; `None` for a name of another kind.
    ///
    /// # Errors
    ///
    /// A name of no kind RFC 5280 knows, or a constructed one whose fields
    /// do not decode, as `d2i_GENERAL_NAMES` refuses them: the whole
    /// `GeneralNames` then has no names.
    fn rfc822_address(&self) -> Result<Option<&'a [u8]>> {
        match self.0.octet_opt() {
            Some(GN_RFC822_NAME) => Ok(Some(self.0.value())),
            Some(
                GN_OTHER_NAME | GN_X400_ADDRESS | GN_DIRECTORY_NAME
                | GN_EDI_PARTY_NAME,
            ) => {
                let mut fields = Reader::new(self.0.value());
                while !fields.is_empty() {
                    fields.read()?;
                }
                Ok(None)
            }
            Some(GN_DNS_NAME | GN_URI | GN_IP_ADDRESS | GN_REGISTERED_ID) => {
                Ok(None)
            }
            Some(_) | None => {
                Err(Error::invalid("GeneralName of no known kind"))
            }
        }
    }
}

/// OpenSSL's two printers of a `GeneralName`, which give the same
/// `kind:value` but differ in some values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeneralNameStyle {
    /// `i2v_GENERAL_NAME` (`crypto/x509/v3_san.c`), the `CONF_VALUE` most
    /// extensions print: a string with a NUL byte refused
    /// (`x509v3_add_len_value`), a directory name in `X509_NAME_oneline`'s
    /// form, an `otherName` labelled as the release line labels it.
    ConfValue(OtherNameLabel),
    /// `GENERAL_NAME_print` (`crypto/x509/v3_san.c`), which the CRL
    /// Distribution Points printer uses: the strings through
    /// `ASN1_STRING_print` (so a NUL is a `.`), a directory name in
    /// `XN_FLAG_ONELINE`.
    Print,
}

/// The text of a `GeneralName`: its kind, a `:`, and its value in the
/// style's form; `<unsupported>` for the kinds OpenSSL does not decode
/// (`x400Address`, `ediPartyName`).
impl Text for GeneralName<'_> {
    type Layout = GeneralNameLayout;
    type Error = Error;

    fn to_text(&self, layout: GeneralNameLayout) -> Result<Vec<u8>> {
        let GeneralNameLayout { style, objects } = layout;
        let gn = &self.0;
        let string = |bytes: &[u8]| match style {
            GeneralNameStyle::ConfValue(_) => ia5_value(bytes),
            GeneralNameStyle::Print => Ok(asn1_string_text(bytes)),
        };
        let (kind, value) = match gn.octet_opt() {
            Some(GN_OTHER_NAME) => {
                return other_name::OtherName::try_from(gn.value())?
                    .to_text(layout);
            }
            Some(GN_RFC822_NAME) => ("email", string(gn.value())?),
            Some(GN_DNS_NAME) => ("DNS", string(gn.value())?),
            Some(GN_X400_ADDRESS) => ("X400Name", UNSUPPORTED_NAME.into()),
            Some(GN_DIRECTORY_NAME) => {
                let mut r = Reader::new(gn.value());
                let name = Name::read(&mut r)?;
                r.finish()?;
                let name_style = match style {
                    GeneralNameStyle::ConfValue(_) => NameStyle::Slashed,
                    GeneralNameStyle::Print => NameStyle::Oneline,
                };
                (
                    "DirName",
                    name.to_text(NameLayout {
                        style: name_style,
                        objects,
                    })?,
                )
            }
            Some(GN_EDI_PARTY_NAME) => {
                edi_party_name(gn.value())?;
                ("EdiPartyName", UNSUPPORTED_NAME.into())
            }
            Some(GN_URI) => ("URI", string(gn.value())?),
            Some(GN_IP_ADDRESS) => {
                ("IP Address", ip_to_string(gn.value()).into_bytes())
            }
            Some(GN_REGISTERED_ID) => {
                let oid = Oid::parse(gn.value())?;
                ("Registered ID", objects.long_name(&oid)?.into_bytes())
            }
            Some(other) => {
                return Err(Error::invalid(format!(
                    "GeneralName with tag 0x{other:02x}"
                )));
            }
            None => {
                return Err(Error::invalid(
                    "GeneralName with a high tag number",
                ));
            }
        };
        let mut out = kind.as_bytes().to_vec();
        out.push(b':');
        out.extend_from_slice(&value);
        Ok(out)
    }
}

/// Appends the `i2v_GENERAL_NAME` value of each `GeneralName` a reader
/// holds: the names of a `GeneralNames`.
fn general_names(
    mut r: Reader<'_>,
    out: &mut Vec<Value>,
    names: GeneralNameLayout,
) -> Result<()> {
    while !r.is_empty() {
        let name = GeneralName(r.read()?);
        out.push(bare(name.to_text(names)?));
    }
    Ok(())
}

/// The `rfc822Name`s of a `subjectAltName` value, in order, as they are.
///
/// # Errors
///
/// A value that is not a `GeneralNames`: OpenSSL then has no names at all,
/// whatever precedes the fault.
pub(crate) fn rfc822_names(value: &[u8]) -> Result<Vec<&[u8]>> {
    let mut names = single_sequence(value)?;
    let mut out = Vec::new();
    while !names.is_empty() {
        if let Some(address) = GeneralName(names.read()?).rfc822_address()? {
            out.push(address);
        }
    }
    Ok(out)
}

/// Opens the single SEQUENCE an extension value consists of.
fn single_sequence(value: &[u8]) -> Result<Reader<'_>> {
    let mut r = Reader::new(value);
    let seq = r.sequence()?;
    r.finish()?;
    Ok(seq)
}

/// Subject Key Identifier: `i2s_ASN1_OCTET_STRING`.
fn subject_key_identifier(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Vec<u8>> {
    match ExtensionValue::try_from(ext)? {
        ExtensionValue::SubjectKeyIdentifier(id) => {
            Ok(line_text(indent, hex::colon(&id, Case::Upper).as_bytes()))
        }
        // The decoding of a subjectKeyIdentifier value gives no other kind.
        ExtensionValue::AuthorityKeyIdentifier(_)
        | ExtensionValue::KeyUsage(_)
        | ExtensionValue::SubjectAltName(_)
        | ExtensionValue::BasicConstraints { .. }
        | ExtensionValue::ExtendedKeyUsage(_)
        | ExtensionValue::NameConstraints(_)
        | ExtensionValue::Other { .. } => {
            Err(Error::invalid("subjectKeyIdentifier"))
        }
    }
}

/// Authority Key Identifier (multi-line).
fn authority_key_identifier(
    ext: &Extension<'_>,
    indent: usize,
    names: GeneralNameLayout,
) -> Result<Vec<u8>> {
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
        general_names(Reader::new(i.value()), &mut values, names)?;
    }
    if let Some(s) = serial {
        let int = Integer::parse(s.value())?;
        if int.is_negative() {
            return Err(Error::unsupported("negative AKI serial"));
        }
        values.push(named("serial", hex::colon(int.magnitude(), Case::Upper)));
    }
    Ok(value_list_text(&values, indent, ValueLayout::MultiLine))
}

/// Basic Constraints.
fn basic_constraints(ext: &Extension<'_>, indent: usize) -> Result<Vec<u8>> {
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
    Ok(value_list_text(&values, indent, ValueLayout::OneLine))
}

/// A BIT STRING as OpenSSL decodes it (`ossl_c2i_ASN1_BIT_STRING`,
/// `crypto/asn1/a_bitstr.c`): its octets, with the unused bits cleared.
///
/// This is a second decoder of BIT STRINGs beside [`BitString::parse`],
/// which refuses non-zero unused bits as DER requires: OpenSSL clears them
/// and prints the rest, and so does this one. It refuses what OpenSSL fails
/// to decode: no content octet, or more than seven unused bits.
struct ClearedBits(Vec<u8>);

impl TryFrom<&Tlv<'_>> for ClearedBits {
    type Error = Error;

    /// Decodes a BIT STRING element.
    fn try_from(tlv: &Tlv<'_>) -> Result<Self> {
        if tlv.octet_opt() != Some(tag::BIT_STRING) {
            return Err(Error::unsupported("value that is not a BIT STRING"));
        }
        let contents = tlv.value();
        let Some((&unused, bytes)) = contents.split_first() else {
            return Err(Error::unsupported("BIT STRING without contents"));
        };
        if unused > MAX_UNUSED_BITS {
            return Err(Error::unsupported(
                "BIT STRING with over 7 unused bits",
            ));
        }
        let mut bytes = bytes.to_vec();
        if let Some(last) = bytes.last_mut() {
            *last &= u8::MAX << unused;
        }
        Ok(ClearedBits(bytes))
    }
}

impl ClearedBits {
    /// `i2v_ASN1_BIT_STRING` (`crypto/x509/v3_bitst.c`): the long name of
    /// each bit of `names` that is set, in bit order.
    fn named(&self, names: &[(&str, &str)]) -> Vec<Value> {
        let bits = BitString::from_bytes(&self.0);
        names
            .iter()
            .enumerate()
            .filter(|(i, _)| bits.bit(*i))
            .map(|(_, (_, long))| Value {
                name: Some((*long).to_string()),
                value: None,
            })
            .collect()
    }
}

/// Key Usage ([RFC 5280 section 4.2.1.3]), with at least one named bit set.
///
/// [RFC 5280 section 4.2.1.3]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
struct KeyUsage(Vec<Value>);

impl TryFrom<&[u8]> for KeyUsage {
    type Error = Error;

    /// Decodes the value, refusing one with no bit set: there
    /// `i2v_ASN1_BIT_STRING` gives no value and OpenSSL prints the
    /// extension raw, and OpenSSL 4.1 also reports the certificate invalid
    /// on standard error (`ossl_x509v3_cache_extensions`,
    /// `crypto/x509/v3_purp.c`).
    fn try_from(value: &[u8]) -> Result<Self> {
        let mut r = Reader::new(value);
        let bits = r.expect(tag::BIT_STRING)?;
        r.finish()?;
        let named = ClearedBits::try_from(&bits)?.named(&KEY_USAGE_BITS);
        if named.is_empty() {
            return Err(Error::unsupported("Key Usage with no bit set"));
        }
        Ok(KeyUsage(named))
    }
}

/// The text `i2v_ASN1_BIT_STRING` gives at `indent`: the names of the set
/// bits, on one line.
impl Text for KeyUsage {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        Ok(value_list_text(&self.0, indent, ValueLayout::OneLine))
    }
}

/// Extended Key Usage: one long name per purpose.
fn extended_key_usage(
    ext: &Extension<'_>,
    indent: usize,
    objects: ObjectNames,
) -> Result<Vec<u8>> {
    let purposes = match ExtensionValue::try_from(ext)? {
        ExtensionValue::ExtendedKeyUsage(purposes) => purposes,
        // The decoding of an extKeyUsage value gives no other kind.
        ExtensionValue::SubjectKeyIdentifier(_)
        | ExtensionValue::AuthorityKeyIdentifier(_)
        | ExtensionValue::KeyUsage(_)
        | ExtensionValue::SubjectAltName(_)
        | ExtensionValue::BasicConstraints { .. }
        | ExtensionValue::NameConstraints(_)
        | ExtensionValue::Other { .. } => {
            return Err(Error::invalid("extKeyUsage"));
        }
    };
    let values = purposes
        .iter()
        .map(|oid| Ok(bare(objects.long_name(&oid.as_oid())?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(value_list_text(&values, indent, ValueLayout::OneLine))
}

/// Subject / Issuer Alternative Name.
fn alternative_name(
    ext: &Extension<'_>,
    indent: usize,
    names: GeneralNameLayout,
) -> Result<Vec<u8>> {
    let mut values = Vec::new();
    general_names(single_sequence(ext.value)?, &mut values, names)?;
    Ok(value_list_text(&values, indent, ValueLayout::OneLine))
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
    indent: usize,
    names: GeneralNameLayout,
) -> Result<Vec<u8>> {
    let mut r = single_sequence(ext.value)?;
    let mut values = Vec::new();
    while !r.is_empty() {
        let mut description = r.sequence()?;
        let method = Oid::parse(description.expect(tag::OID)?.value())?;
        let location = GeneralName(description.read()?);
        description.finish()?;
        let method =
            method.long_name_in(names.objects, ACCESS_METHOD_BUFFER)?;
        let mut value = format!("{method} - ").into_bytes();
        value.extend(location.to_text(names)?);
        values.push(bare(value));
    }
    Ok(value_list_text(&values, indent, ValueLayout::MultiLine))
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
/// [`baldssl_core::Error::Unsupported`] where OpenSSL's decoding fails.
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

/// The text of a `GeneralNames`, from its contents, as
/// `OSSL_GENERAL_NAMES_print` (`crypto/x509/v3_utl.c`) writes it: each
/// name in the [`GeneralNameStyle::Print`] style, two spaces further in
/// than `indent`, the names separated by newlines, none after the last.
fn general_names_text(contents: &[u8], at: Indented) -> Result<Vec<u8>> {
    let Indented { indent, objects } = at;
    let layout = GeneralNameLayout {
        style: GeneralNameStyle::Print,
        objects,
    };
    let pad = " ".repeat(indent.saturating_add(2));
    let mut out = Vec::new();
    let mut r = Reader::new(contents);
    let mut first = true;
    while !r.is_empty() {
        if !first {
            out.push(b'\n');
        }
        first = false;
        out.extend_from_slice(pad.as_bytes());
        out.extend(GeneralName(r.read()?).to_text(layout)?);
    }
    Ok(out)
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
    at: Indented,
    full_name_end: FullNameEnd,
) -> Result<Vec<u8>> {
    let Indented { indent, objects } = at;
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
                    out.extend(general_names_text(choice.value(), at)?);
                    match full_name_end {
                        FullNameEnd::Newline => out.push(b'\n'),
                        FullNameEnd::Unterminated => {}
                    }
                }
                Some(DPN_RELATIVE_NAME) => {
                    out.extend_from_slice(b"Relative Name:\n");
                    out.extend_from_slice(inner.as_bytes());
                    out.extend_from_slice(&relative_name(
                        choice.value(),
                        objects,
                    )?);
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
            out.extend(general_names_text(issuer.value(), at)?);
        }
    }
    Ok(out)
}

/// A `RelativeDistinguishedName`, from the contents of its SET, as
/// `X509_NAME_print_ex` prints a name made of its entries with
/// `XN_FLAG_ONELINE`: the attributes joined by `" + "`, nothing for none.
fn relative_name(contents: &[u8], objects: ObjectNames) -> Result<Vec<u8>> {
    if contents.is_empty() {
        return Ok(Vec::new());
    }
    let set = RawTlv::from_tag_and_contents(tag::SET, contents);
    let name = Name::from_contents(set.as_bytes())?;
    name.to_text(NameLayout {
        style: NameStyle::Oneline,
        objects,
    })
}

/// The text of an extension's value at `indent`, by its kind: what its
/// `i2s`, `i2v` or `i2r` method gives, or its contents through
/// `ASN1_STRING_print` for an extension OpenSSL does not know.
fn value_text(
    ext: &Extension<'_>,
    indent: usize,
    layout: TextLayout,
) -> Result<Vec<u8>> {
    let objects = layout.objects();
    let at = Indented { indent, objects };
    let names = GeneralNameLayout::conf_value(layout);
    let Some(kind) = ExtensionKind::from_oid_opt(&ext.oid) else {
        if objects.is_known(&ext.oid) {
            return Err(Error::unsupported(format!(
                "printing extension {} ({})",
                ext.oid.to_dotted()?,
                objects.long_name(&ext.oid)?
            )));
        }
        return Ok(raw_text(ext.value, indent));
    };
    match kind {
        ExtensionKind::SubjectKeyIdentifier => {
            subject_key_identifier(ext, indent)
        }
        ExtensionKind::AuthorityKeyIdentifier => {
            authority_key_identifier(ext, indent, names)
        }
        ExtensionKind::BasicConstraints => basic_constraints(ext, indent),
        ExtensionKind::KeyUsage => {
            KeyUsage::try_from(ext.value)?.to_text(indent)
        }
        ExtensionKind::ExtendedKeyUsage => {
            extended_key_usage(ext, indent, objects)
        }
        ExtensionKind::SubjectAltName | ExtensionKind::IssuerAltName => {
            alternative_name(ext, indent, names)
        }
        ExtensionKind::AuthorityInfoAccess
        | ExtensionKind::SubjectInfoAccess => {
            information_access(ext, indent, names)
        }
        ExtensionKind::CrlDistributionPoints => {
            crl_distribution_points(ext, at, layout.full_name_end)
        }
        ExtensionKind::CertificatePolicies => {
            policies::certificate_policies(ext, at)
        }
        ExtensionKind::NameConstraints => {
            name_constraints::name_constraints(ext, at)
        }
        ExtensionKind::PolicyMappings => {
            policy_processing::policy_mappings(ext, at)
        }
        ExtensionKind::PolicyConstraints => {
            policy_processing::policy_constraints(ext, indent)
        }
        ExtensionKind::InhibitAnyPolicy => {
            policy_processing::inhibit_any_policy(ext, indent)
        }
        ExtensionKind::PrecertificateScts | ExtensionKind::CertificateScts => {
            ct::sct_list(ext, indent)
        }
        ExtensionKind::PrecertificatePoison => {
            ct::precertificate_poison(ext, indent)
        }
        ExtensionKind::TlsFeature => tls_feature::tls_feature(ext, indent),
        ExtensionKind::NetscapeCertType => {
            netscape::NetscapeCertType::try_from(ext.value)?.to_text(indent)
        }
        ExtensionKind::NetscapeBaseUrl
        | ExtensionKind::NetscapeRevocationUrl
        | ExtensionKind::NetscapeCaRevocationUrl
        | ExtensionKind::NetscapeRenewalUrl
        | ExtensionKind::NetscapeCaPolicyUrl
        | ExtensionKind::NetscapeSslServerName
        | ExtensionKind::NetscapeComment => {
            netscape::NetscapeString::try_from(ext.value)?.to_text(indent)
        }
    }
}

/// The text of one extension as `X509V3_extensions_print` writes it: its
/// name and criticality at the list's indentation, then its value four
/// further in, then a newline.
///
/// # Errors
///
/// On a malformed extension, or [`baldssl_core::Error::Unsupported`] (see
/// the module documentation).
impl Text for Extension<'_> {
    type Layout = ExtensionLayout;
    type Error = Error;

    fn to_text(&self, layout: ExtensionLayout) -> Result<Vec<u8>> {
        let value_indent = layout.indent.spaces().saturating_add(VALUE_STEP);
        let mut out = " ".repeat(layout.indent.spaces()).into_bytes();
        let objects = layout.text.objects();
        out.extend_from_slice(objects.long_name(&self.oid)?.as_bytes());
        out.extend_from_slice(b": ");
        if self.critical {
            out.extend_from_slice(b"critical");
        }
        out.push(b'\n');
        out.extend(value_text(self, value_indent, layout.text)?);
        out.push(b'\n');
        Ok(out)
    }
}

/// The text of a list of extensions: each extension's, in order.
///
/// # Errors
///
/// As an [`Extension`]'s.
impl Text for ExtensionViews<'_> {
    type Layout = ExtensionLayout;
    type Error = Error;

    fn to_text(&self, layout: ExtensionLayout) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for ext in self {
            out.extend(ext.to_text(layout)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use baldssl_core::der::syntax::ObjectId;

    use super::*;
    use crate::{
        Compat,
        oid::{
            ID_CE_CRL_DISTRIBUTION_POINTS, ID_CE_SUBJECT_ALT_NAME,
            ID_PE_AUTHORITY_INFO_ACCESS, ID_PE_SUBJECT_INFO_ACCESS,
        },
        profile::AnyProfile,
    };

    /// `ossl_ipaddr_to_asc`: an address and its text.
    const IP_ADDRESSES: [(&[u8], &str); 3] = [
        (&[127, 0, 0, 1], "127.0.0.1"),
        (
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            "2001:DB8:0:0:0:0:0:1",
        ),
        (&[1, 2], "<invalid length=2>"),
    ];

    /// Values of type ANY, and whether `ossl_asn1_ex_c2i` decodes them
    /// ([`AnyValue::decodes_as_any`]); `false` also where the release
    /// lines decode a value differently.
    const ANY_VALUES: [(&[u8], bool); 18] = [
        (&[0x30, 0x00], true),
        (&[0x31, 0x00], true),
        (&[0x05, 0x00], true),
        (&[0x01, 0x01, 0xff], true),
        (&[0x03, 0x01, 0x07], true),
        (&[0x02, 0x01, 0x05], true),
        (&[0x0c, 0x01, b'x'], true),
        (&[0x80, 0x00], true),
        (&[0xa1, 0x02, 0x05, 0x00], true),
        (&[0x05, 0x01, 0x00], false),
        (&[0x01, 0x00], false),
        (&[0x03, 0x01, 0x08], false),
        (&[0x03, 0x00], false),
        (&[0x02, 0x02, 0x00, 0x05], false),
        (&[0x1e, 0x01, 0x00], false),
        (&[0x1c, 0x02, 0x00, 0x00], false),
        (&[0x17, 0x01, b'0'], false),
        (&[0x24, 0x00], false),
    ];

    #[test]
    fn any_values() {
        for (bytes, exp_decodes) in ANY_VALUES {
            let tlv = Reader::new(bytes).read().unwrap();
            assert_eq!(tlv.decodes_as_any(), exp_decodes, "{bytes:02x?}");
        }
    }

    #[test]
    fn ip_addresses() {
        for (address, text) in IP_ADDRESSES {
            assert_eq!(ip_to_string(address), text);
        }
    }

    /// A value list, as `X509V3_EXT_val_prn` lays it out.
    struct ValueList {
        /// The values, name and value.
        values: &'static [(&'static str, &'static str)],
        /// The indentation.
        indent: usize,
        /// The layout.
        layout: ValueLayout,
        /// The text.
        text: &'static [u8],
    }

    /// The value lists: on one line, one value a line, and empty.
    const VALUE_LISTS: [ValueList; 3] = [
        ValueList {
            values: &[("CA", "TRUE"), ("pathlen", "3")],
            indent: 4,
            layout: ValueLayout::OneLine,
            text: b"    CA:TRUE, pathlen:3",
        },
        ValueList {
            values: &[("CA", "TRUE"), ("pathlen", "3")],
            indent: 2,
            layout: ValueLayout::MultiLine,
            text: b"  CA:TRUE\n  pathlen:3",
        },
        ValueList {
            values: &[],
            indent: 2,
            layout: ValueLayout::MultiLine,
            text: b"  <EMPTY>\n",
        },
    ];

    #[test]
    fn value_lists() {
        for list in &VALUE_LISTS {
            let values = list
                .values
                .iter()
                .map(|(name, value)| named(name, *value))
                .collect::<Vec<_>>();
            assert_eq!(
                value_list_text(&values, list.indent, list.layout),
                list.text
            );
        }
    }

    /// `bignum_to_string`: an INTEGER's contents and their text, decimal
    /// below 128 bits and hexadecimal from there.
    const INTEGERS: [(&[u8], &str); 3] = [
        (&[0x03], "3"),
        (
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "0x0100000000000000000000000000000000",
        ),
        (&[0xfd], "-3"),
    ];

    #[test]
    fn integers() {
        for (contents, text) in INTEGERS {
            assert_eq!(
                integer_to_string(&Integer::parse(contents).unwrap()),
                text
            );
        }
    }

    /// `ASN1_STRING_print`: contents and their text.
    const STRINGS: [(&[u8], &[u8]); 2] = [
        (&[0x0c, b'h', 0x7f, 0x80, b'\n'], b".h..\n"),
        (b"a\rb\0", b"a\rb."),
    ];

    #[test]
    fn strings() {
        for (contents, text) in STRINGS {
            assert_eq!(asn1_string_text(contents), text);
        }
    }

    /// `GeneralName`s and their text as `i2v_GENERAL_NAME` gives it, from
    /// OpenSSL 3.5.10 and 4.1.1: a string prints as its bytes, so a DNS
    /// name holding `0xFF` prints that byte.
    const CONF_VALUE_NAMES: [(&[u8], &[u8]); 2] = [
        (&[0x82, 0x03, b'a', b'.', b'b'], b"DNS:a.b"),
        (&[0x82, 0x03, b'a', 0xff, b'b'], b"DNS:a\xffb"),
    ];

    /// Key Usage values and their text, from OpenSSL 3.5.10 and 4.1.1:
    /// unused bits that are set are cleared (`03 02 07 81` is Digital
    /// Signature alone).
    const KEY_USAGE_TEXTS: [(&[u8], &str); 2] = [
        (
            &[0x03, 0x02, 0x07, 0x81],
            "                Digital Signature",
        ),
        (
            &[0x03, 0x02, 0x05, 0xa0],
            "                Digital Signature, Key Encipherment",
        ),
    ];

    #[test]
    fn key_usages() {
        for (value, exp_text) in KEY_USAGE_TEXTS {
            let text = KeyUsage::try_from(value)
                .and_then(|usage| usage.to_text(16))
                .unwrap();
            assert_eq!(String::from_utf8(text).unwrap(), exp_text);
        }
    }

    /// Key Usage values refused: no bit set, where OpenSSL prints the
    /// extension raw and 4.1 reports it on standard error; a BIT STRING
    /// without contents, and one with eight unused bits, which OpenSSL
    /// fails to decode.
    const REFUSED_KEY_USAGES: [&[u8]; 5] = [
        &[0x03, 0x01, 0x00],
        &[0x03, 0x02, 0x00, 0x00],
        &[0x03, 0x01, 0x03],
        &[0x03, 0x00],
        &[0x03, 0x02, 0x08, 0x00],
    ];

    #[test]
    fn refused_key_usages() {
        for value in REFUSED_KEY_USAGES {
            let text =
                KeyUsage::try_from(value).and_then(|usage| usage.to_text(16));
            assert!(
                matches!(
                    text,
                    Err(Error::Core(baldssl_core::Error::Unsupported(_)))
                ),
                "{value:02x?}"
            );
        }
    }

    #[test]
    fn conf_value_names() {
        for (der, exp_text) in CONF_VALUE_NAMES {
            let tlv = Reader::new(der).read().unwrap();
            let text = GeneralName(tlv)
                .to_text(GeneralNameLayout::table(GeneralNameStyle::ConfValue(
                    OtherNameLabel::Bare,
                )))
                .unwrap();
            assert_eq!(text, exp_text, "{der:02x?}");
        }
    }

    /// The release lines an extension text holds for.
    #[derive(Clone, Copy)]
    enum Lines {
        /// Every line ([`AnyProfile`]).
        All,
        /// The lines whose full names end so.
        FullNameEnding(FullNameEnd),
    }

    impl Lines {
        /// The layout of the oldest line compiled in among these, `None`
        /// when none is.
        fn layout_opt(self) -> Option<TextLayout> {
            match self {
                Lines::All => Some(TextLayout::of::<AnyProfile>()),
                Lines::FullNameEnding(end) => Compat::ALL
                    .into_iter()
                    .filter_map(|compat| TextLayout::try_from(compat).ok())
                    .find(|layout| layout.full_name_end == end),
            }
        }
    }

    /// An extension, not critical, and its text under a certificate.
    struct ExtensionText {
        /// The lines the text holds for.
        lines: Lines,
        /// `extnID`.
        oid: ObjectId,
        /// The contents of `extnValue`, in hexadecimal.
        value: &'static str,
        /// The text.
        text: &'static str,
    }

    /// The text of `value` under `oid`, as an extension under a
    /// certificate in `layout`.
    fn extension_text(
        layout: TextLayout,
        oid: &ObjectId,
        value: &[u8],
    ) -> Result<Vec<u8>> {
        let ext = Extension {
            oid: oid.as_oid(),
            critical: false,
            value,
        };
        ext.to_text(ExtensionLayout {
            indent: ExtensionIndent::Certificate,
            text: layout,
        })
    }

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

    /// The access descriptions of the generated certificate `p256-access`
    /// (`scripts/interop/certificates.py`).
    const ACCESS_DESCRIPTIONS: &str = concat!(
        "3081db301f06082b060105050730018613687474703a2f2f6f6373702e6578",
        "616d706c65302406082b060105050730028618687474703a2f2f63612e6578",
        "616d706c652f63612e637274301706042a030405820f756e6b6e6f776e2e65",
        "78616d706c65304606082b06010505073002a43a3038310b30090603550406",
        "1302424531143012060355040a0c0b4261446161532c2053524c3113301106",
        "035504030c0a43524c20497373756572303106292b06010401baef9a15baef",
        "9a16baef9a17baef9a18baef9a19baef9a1abaef9a1bbaef9a1cbaef9a1d87",
        "040a000001",
    );

    /// The extension texts, as OpenSSL 3.0.22, 3.5.10 and 4.1.1 print
    /// them:
    ///
    /// - every field of the CRL Distribution Points: OpenSSL 3.0's
    ///   `print_gens` ends a full name without a newline, so the reasons
    ///   continue on the line of its last name (`print_distpoint` in
    ///   `crypto/x509/v3_crld.c` of 3.0.22); the later lines end it, and
    ///   none ends a CRL issuer;
    /// - a single full name, the form of public web certificates, which a
    ///   blank line follows;
    /// - the access descriptions: a directory name in `X509_NAME_oneline`'s
    ///   form (where the CRL printer uses `XN_FLAG_ONELINE`), and a dotted
    ///   method cut to 79 characters, under either name;
    /// - empty lists: `<EMPTY>` for the access descriptions, nothing at all
    ///   for the distribution points.
    const EXTENSION_TEXTS: [ExtensionText; 7] = [
        ExtensionText {
            lines: Lines::FullNameEnding(FullNameEnd::Unterminated),
            oid: ID_CE_CRL_DISTRIBUTION_POINTS,
            value: CRLDP_EVERY_FIELD,
            text: concat!(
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
            ),
        },
        ExtensionText {
            lines: Lines::FullNameEnding(FullNameEnd::Newline),
            oid: ID_CE_CRL_DISTRIBUTION_POINTS,
            value: CRLDP_EVERY_FIELD,
            text: concat!(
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
            ),
        },
        ExtensionText {
            lines: Lines::FullNameEnding(FullNameEnd::Newline),
            oid: ID_CE_CRL_DISTRIBUTION_POINTS,
            value: concat!(
                "3021301fa01da01b8619",
                "687474703a2f2f63726c2e6578616d706c652f63612e63726c"
            ),
            text: concat!(
                "            X509v3 CRL Distribution Points: \n",
                "                Full Name:\n",
                "                  URI:http://crl.example/ca.crl\n",
                "\n",
            ),
        },
        ExtensionText {
            lines: Lines::All,
            oid: ID_PE_AUTHORITY_INFO_ACCESS,
            value: ACCESS_DESCRIPTIONS,
            text: concat!(
                "            Authority Information Access: \n",
                "                OCSP - URI:http://ocsp.example\n",
                "                CA Issuers - URI:http://ca.example/ca.crt\n",
                "                1.2.3.4.5 - DNS:unknown.example\n",
                "                CA Issuers - DirName:/C=BE/O=BaDaaS, SRL/CN=CRL Issuer\n",
                "                1.3.6.1.4.1.123456789.123456790.123456791.123456792.",
                "123456793.123456794.1234567 - IP Address:10.0.0.1\n",
            ),
        },
        ExtensionText {
            lines: Lines::All,
            oid: ID_PE_SUBJECT_INFO_ACCESS,
            value: ACCESS_DESCRIPTIONS,
            text: concat!(
                "            Subject Information Access: \n",
                "                OCSP - URI:http://ocsp.example\n",
                "                CA Issuers - URI:http://ca.example/ca.crt\n",
                "                1.2.3.4.5 - DNS:unknown.example\n",
                "                CA Issuers - DirName:/C=BE/O=BaDaaS, SRL/CN=CRL Issuer\n",
                "                1.3.6.1.4.1.123456789.123456790.123456791.123456792.",
                "123456793.123456794.1234567 - IP Address:10.0.0.1\n",
            ),
        },
        ExtensionText {
            lines: Lines::All,
            oid: ID_PE_AUTHORITY_INFO_ACCESS,
            value: "3000",
            text: "            Authority Information Access: \n                <EMPTY>\n\n",
        },
        ExtensionText {
            lines: Lines::All,
            oid: ID_CE_CRL_DISTRIBUTION_POINTS,
            value: "3000",
            text: "            X509v3 CRL Distribution Points: \n\n",
        },
    ];

    #[test]
    fn extension_texts() {
        for vector in &EXTENSION_TEXTS {
            let Some(layout) = vector.lines.layout_opt() else {
                continue;
            };
            let text = extension_text(
                layout,
                &vector.oid,
                &baldssl_test_utils::hex(vector.value),
            );
            assert_eq!(
                String::from_utf8_lossy(&text.unwrap()),
                vector.text,
                "{}",
                vector.value
            );
        }
    }

    /// What OpenSSL does with an `ediPartyName`.
    #[derive(Debug)]
    enum Edi {
        /// Shows it as `<unsupported>`: it decodes.
        Shown,
        /// Prints the extension raw, which baldssl refuses: its decoding
        /// fails.
        Refused,
    }

    /// `ediPartyName` contents in a subject alternative name, and what
    /// OpenSSL does with them: a `partyName`; a `nameAssigner` and a
    /// BMPString `partyName`; none; no `partyName`; a string type
    /// `DirectoryString` does not have; a BMPString of odd length; a
    /// UniversalString of a length not a multiple of four.
    const EDI_PARTY_NAMES: [(&[u8], Edi); 7] = [
        (&[0xa1, 0x03, 0x0c, 0x01, b'p'], Edi::Shown),
        (
            &[
                0xa0, 0x03, 0x13, 0x01, b'a', 0xa1, 0x04, 0x1e, 0x02, 0, b'p',
            ],
            Edi::Shown,
        ),
        (&[], Edi::Refused),
        (&[0xa0, 0x03, 0x13, 0x01, b'a'], Edi::Refused),
        (&[0xa1, 0x03, 0x16, 0x01, b'p'], Edi::Refused),
        (&[0xa1, 0x03, 0x1e, 0x01, b'p'], Edi::Refused),
        (&[0xa1, 0x05, 0x1c, 0x03, 0, 0, b'p'], Edi::Refused),
    ];

    /// The text of a subject alternative name whose one name is an
    /// `ediPartyName` OpenSSL decodes.
    const EDI_SHOWN: &str = concat!(
        "            X509v3 Subject Alternative Name: \n",
        "                EdiPartyName:<unsupported>\n",
    );

    #[test]
    fn edi_party_names() {
        for (edi, expected) in EDI_PARTY_NAMES {
            let mut der =
                vec![0x30, u8::try_from(edi.len() + 2).unwrap(), 0xa5];
            der.push(u8::try_from(edi.len()).unwrap());
            der.extend_from_slice(edi);
            let text = extension_text(
                TextLayout::of::<AnyProfile>(),
                &ID_CE_SUBJECT_ALT_NAME,
                &der,
            );
            match expected {
                Edi::Shown => assert_eq!(text.unwrap(), EDI_SHOWN.as_bytes()),
                Edi::Refused => assert!(
                    matches!(
                        text,
                        Err(Error::Core(baldssl_core::Error::Unsupported(_)))
                    ),
                    "{edi:02x?}"
                ),
            }
        }
    }
}
