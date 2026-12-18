//! A `GeneralName`'s `otherName` ([RFC 5280 section 4.2.1.6]): a type
//! identifier and a value of any type, `[0] EXPLICIT`.
//!
//! OpenSSL prints one in two ways, the same on every release line but for
//! the label (see [`OtherNameLabel`]):
//!
//! * `i2v_GENERAL_NAME` (`crypto/x509/v3_san.c`), for the alternative
//!   names, the Authority Key Identifier's issuer and the Information
//!   Access extensions: [`value()`]. The five types it names ([`Known`])
//!   print as `othername: <label>` and their string. A value of another
//!   string type, or holding a NUL byte, makes the whole extension fail
//!   (OpenSSL then prints it raw); this printer refuses it. Any other type
//!   prints as `othername: <long name or dotted form>` (cut to 255
//!   characters, the buffer `OBJ_obj2txt` writes into), with its value if
//!   that is an IA5String or a UTF8String without a NUL byte, and
//!   `<unsupported>` otherwise.
//! * `GENERAL_NAME_print`, for CRL Distribution Points and Name
//!   Constraints: [`print()`]. The five types print as
//!   `othername:<label>:` and their string up to its first NUL byte
//!   (`%.*s`), and everything else, a named type with the wrong string
//!   type included, as `othername:<unsupported>`.
//!
//! The value is printed as its bytes, whether or not they are UTF-8.
//!
//! OpenSSL decodes the value as an `ASN1_ANY` before it prints it, which
//! checks the contents of some types (an INTEGER must be minimal, a NULL
//! empty, a BMPString of even length) and copies the others. This printer
//! accepts the types whose decoding it reproduces exactly (the string
//! types, the OCTET STRING, a minimal INTEGER, a SEQUENCE or SET, and any
//! tag outside the universal class, which OpenSSL copies whole) and
//! refuses the rest ([`Error::Unsupported`]), where OpenSSL may print the
//! extension raw with errors on standard error.
//!
//! [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6

use baldssl_core::{
    Error, Result,
    der::{Integer, Oid, Reader, Tlv, syntax::ObjectId, tag},
};

use super::{UNSUPPORTED_NAME, Value};
use crate::{
    OtherNameLabel, objects,
    oid::{
        ID_ON_DNS_SRV, ID_ON_NAI_REALM, ID_ON_SMTP_UTF8_MAILBOX,
        ID_ON_XMPP_ADDR, MS_UPN,
    },
};

/// `value [0] EXPLICIT ANY`.
const OTHER_NAME_VALUE: u8 = tag::context_constructed(0);

/// The size of the buffer `i2v_GENERAL_NAME` gives `OBJ_obj2txt` for the
/// type of an `otherName` it does not name (`char oline[256]`), its
/// terminating NUL included.
const TYPE_TEXT_BUFFER: usize = 256;

/// The class bits of an identifier octet ([X.690] 8.1.2.2): zero for the
/// universal class.
///
/// [X.690]: https://www.itu.int/rec/T-REC-X.690
const CLASS_BITS: u8 = 0xc0;

/// The length a BMPString's contents are a multiple of: two octets per
/// character ([X.680] 41).
///
/// [X.680]: https://www.itu.int/rec/T-REC-X.680
const BMP_UNIT: usize = 2;

/// The length a UniversalString's contents are a multiple of: four octets
/// per character ([X.680] 41).
///
/// [X.680]: https://www.itu.int/rec/T-REC-X.680
const UNIVERSAL_UNIT: usize = 4;

/// The `otherName` types OpenSSL prints by name (`i2v_GENERAL_NAME` and
/// `GENERAL_NAME_print`, `crypto/x509/v3_san.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    /// An internationalized mailbox, a UTF8String.
    SmtpUtf8Mailbox,
    /// A Jabber identifier, a UTF8String.
    XmppAddr,
    /// An SRV service name, an IA5String.
    SrvName,
    /// A Windows User Principal Name, a UTF8String.
    Upn,
    /// A Network Access Identifier realm, a UTF8String.
    NaiRealm,
}

impl Known {
    /// Every named type.
    const ALL: [Known; 5] = [
        Known::SmtpUtf8Mailbox,
        Known::XmppAddr,
        Known::SrvName,
        Known::Upn,
        Known::NaiRealm,
    ];

    /// The type identifier.
    const fn oid(self) -> ObjectId {
        match self {
            Known::SmtpUtf8Mailbox => ID_ON_SMTP_UTF8_MAILBOX,
            Known::XmppAddr => ID_ON_XMPP_ADDR,
            Known::SrvName => ID_ON_DNS_SRV,
            Known::Upn => MS_UPN,
            Known::NaiRealm => ID_ON_NAI_REALM,
        }
    }

    /// The label OpenSSL prints, written into `v3_san.c` rather than taken
    /// from the object table (which calls the UPN `msUPN`).
    const fn label(self) -> &'static str {
        match self {
            Known::SmtpUtf8Mailbox => "SmtpUTF8Mailbox",
            Known::XmppAddr => "XmppAddr",
            Known::SrvName => "SRVName",
            Known::Upn => "UPN",
            Known::NaiRealm => "NAIRealm",
        }
    }

    /// The string type the value must have.
    const fn string_tag(self) -> u8 {
        match self {
            Known::SrvName => tag::IA5_STRING,
            Known::SmtpUtf8Mailbox
            | Known::XmppAddr
            | Known::Upn
            | Known::NaiRealm => tag::UTF8_STRING,
        }
    }

    /// The named type `oid` identifies, `None` for any other.
    fn from_oid_opt(oid: &Oid<'_>) -> Option<Self> {
        Known::ALL.into_iter().find(|known| *oid == known.oid())
    }
}

/// An `otherName`, decoded as OpenSSL decodes it.
struct OtherName<'a> {
    /// `type-id`.
    type_id: Oid<'a>,
    /// The value inside `[0] EXPLICIT`.
    value: Tlv<'a>,
}

impl<'a> OtherName<'a> {
    /// Decodes the contents of a `GeneralName`'s `[0]`.
    fn parse(contents: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(contents);
        let type_id = Oid::parse(r.expect(tag::OID)?.value())?;
        let explicit = r.expect(OTHER_NAME_VALUE)?;
        r.finish()?;
        let mut inner = Reader::new(explicit.value());
        let value = inner.read()?;
        inner.finish()?;
        decodes(&value)?;
        Ok(OtherName { type_id, value })
    }

    /// The value's contents when it has the string type `string`.
    fn string_opt(&self, string: u8) -> Option<&'a [u8]> {
        (self.value.octet_opt() == Some(string)).then(|| self.value.value())
    }
}

/// Whether `ASN1_ANY` decodes `value` the way this printer models it.
fn decodes(value: &Tlv<'_>) -> Result<()> {
    let len = value.value().len();
    let ok = match value.octet_opt() {
        Some(octet) if octet & CLASS_BITS != 0 => true,
        Some(
            tag::OCTET_STRING
            | tag::UTF8_STRING
            | tag::NUMERIC_STRING
            | tag::PRINTABLE_STRING
            | tag::T61_STRING
            | tag::IA5_STRING
            | tag::VISIBLE_STRING
            | tag::SEQUENCE
            | tag::SET,
        ) => true,
        // `c2i_ibuf`'s padding rule (`crypto/asn1/a_int.c`) is DER's
        // minimal encoding, which `Integer::parse` checks.
        Some(tag::INTEGER) => Integer::parse(value.value()).is_ok(),
        Some(tag::BMP_STRING) => len.is_multiple_of(BMP_UNIT),
        Some(tag::UNIVERSAL_STRING) => len.is_multiple_of(UNIVERSAL_UNIT),
        Some(_) | None => false,
    };
    if ok {
        Ok(())
    } else {
        Err(Error::unsupported(
            "otherName value of a type whose decoding OpenSSL may refuse",
        ))
    }
}

/// `othername: <text>`, with the colon of the lines that add one.
fn labelled(text: &str, label: OtherNameLabel) -> String {
    match label {
        OtherNameLabel::Bare => format!("othername: {text}"),
        OtherNameLabel::TrailingColon => format!("othername: {text}:"),
    }
}

/// The `CONF_VALUE` `i2v_GENERAL_NAME` gives for an `otherName` with the
/// contents `contents`.
///
/// # Errors
///
/// [`Error::Unsupported`] where OpenSSL's decoding may fail, and for a
/// named type with the wrong string type or a NUL byte, where
/// `i2v_GENERAL_NAME` fails; DER errors for a malformed `otherName`.
pub(super) fn value(contents: &[u8], label: OtherNameLabel) -> Result<Value> {
    let other = OtherName::parse(contents)?;
    if let Some(known) = Known::from_oid_opt(&other.type_id) {
        let Some(bytes) = other.string_opt(known.string_tag()) else {
            return Err(Error::unsupported(format!(
                "otherName {} of an unexpected string type",
                known.label()
            )));
        };
        if bytes.contains(&0) {
            return Err(Error::unsupported(format!(
                "otherName {} containing a NUL byte",
                known.label()
            )));
        }
        return Ok(Value {
            name: Some(labelled(known.label(), label)),
            value: Some(bytes.to_vec()),
        });
    }
    let text = objects::long_name(&other.type_id)?;
    let max = TYPE_TEXT_BUFFER.saturating_sub(1);
    // The text is ASCII, so `get` fails only when it is no longer than
    // `max`, and is then printed whole.
    let text = text.get(..max).unwrap_or(&text);
    let printed = [tag::IA5_STRING, tag::UTF8_STRING]
        .into_iter()
        .find_map(|string| other.string_opt(string))
        .filter(|bytes| !bytes.contains(&0))
        .map_or_else(|| UNSUPPORTED_NAME.as_bytes().to_vec(), <[u8]>::to_vec);
    Ok(Value {
        name: Some(labelled(text, label)),
        value: Some(printed),
    })
}

/// What `GENERAL_NAME_print` writes for an `otherName` with the contents
/// `contents`.
///
/// # Errors
///
/// [`Error::Unsupported`] where OpenSSL's decoding may fail; DER errors for
/// a malformed `otherName`.
pub(super) fn print(contents: &[u8]) -> Result<Vec<u8>> {
    let other = OtherName::parse(contents)?;
    let named = Known::from_oid_opt(&other.type_id).and_then(|known| {
        other
            .string_opt(known.string_tag())
            .map(|bytes| (known, bytes))
    });
    let mut out = b"othername:".to_vec();
    match named {
        Some((known, bytes)) => {
            out.extend_from_slice(known.label().as_bytes());
            out.push(b':');
            out.extend(bytes.iter().take_while(|&&b| b != 0));
        }
        None => out.extend_from_slice(UNSUPPORTED_NAME.as_bytes()),
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
