//! A `GeneralName`'s `otherName` ([RFC 5280 section 4.2.1.6]): a type
//! identifier and a value of any type, `[0] EXPLICIT`.
//!
//! OpenSSL prints one in two ways, the same on every release line but for
//! the label (see [`OtherNameLabel`]):
//!
//! * `i2v_GENERAL_NAME` (`crypto/x509/v3_san.c`), for the alternative
//!   names, the Authority Key Identifier's issuer and the Information
//!   Access extensions: the [`GeneralNameStyle::ConfValue`] style. The five types it names ([`Known`])
//!   print as `othername: <label>` and their string. A value of another
//!   string type, or holding a NUL byte, makes the whole extension fail
//!   (OpenSSL then prints it raw); this printer refuses it. Any other type
//!   prints as `othername: <long name or dotted form>` (cut to 255
//!   characters, the buffer `OBJ_obj2txt` writes into), with its value if
//!   that is an IA5String or a UTF8String without a NUL byte, and
//!   `<unsupported>` otherwise.
//! * `GENERAL_NAME_print`, for CRL Distribution Points and Name
//!   Constraints: the [`GeneralNameStyle::Print`] style. The five types print as
//!   `othername:<label>:` and their string up to its first NUL byte
//!   (`%.*s`), and everything else, a named type with the wrong string
//!   type included, as `othername:<unsupported>`.
//!
//! The value is printed as its bytes, whether or not they are UTF-8.
//!
//! OpenSSL decodes the value as an `ASN1_ANY` before it prints it, which
//! checks the contents of some types (an INTEGER must be minimal, a NULL
//! empty, a BMPString of even length) and copies the others. This printer
//! decodes it the same way ([`AnyValue`], shared with the policy
//! qualifiers), and refuses what that decoding refuses
//! ([`baldssl_core::Error::Unsupported`]), where OpenSSL prints the
//! extension raw.
//!
//! [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6

use baldssl_core::{
    der::{Oid, Reader, Tlv, syntax::ObjectId, tag},
    text::Text,
};

use super::{AnyValue, GeneralNameLayout, GeneralNameStyle, UNSUPPORTED_NAME};
use crate::{
    OtherNameLabel,
    error::{Error, Result},
    objects::{ObjectNames, ObjectText},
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

/// An `otherName` ([RFC 5280 section 4.2.1.6]), decoded as OpenSSL
/// decodes it.
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
pub(super) struct OtherName<'a> {
    /// `type-id`.
    type_id: Oid<'a>,
    /// The value inside `[0] EXPLICIT`.
    value: Tlv<'a>,
}

impl<'a> TryFrom<&'a [u8]> for OtherName<'a> {
    type Error = Error;

    /// Decodes the contents of a `GeneralName`'s `[0]`.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] where OpenSSL's decoding may
    /// fail; DER errors for a malformed `otherName`.
    fn try_from(contents: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(contents);
        let type_id = r.expect(tag::OID)?;
        let type_id = Oid::parse(type_id.value())?;
        let explicit = r.expect(OTHER_NAME_VALUE)?;
        r.finish()?;
        let explicit_contents = explicit.value();
        let mut inner = Reader::new(explicit_contents);
        let value = inner.read()?;
        inner.finish()?;
        if !value.decodes_as_any() {
            return Err(Error::unsupported(
                "otherName value OpenSSL's decoding refuses",
            ));
        }
        Ok(OtherName { type_id, value })
    }
}

impl<'a> OtherName<'a> {
    /// The value's contents when it has the string type `string`.
    fn string_opt(&self, string: u8) -> Option<&'a [u8]> {
        (self.value.octet_opt() == Some(string)).then(|| self.value.value())
    }
}

impl OtherNameLabel {
    /// `othername: <text>`, with the colon of the lines that add one.
    fn label(self, text: &str) -> String {
        match self {
            OtherNameLabel::Bare => format!("othername: {text}"),
            OtherNameLabel::TrailingColon => format!("othername: {text}:"),
        }
    }
}

/// The text of an `otherName` in a style: `i2v_GENERAL_NAME`'s
/// `CONF_VALUE`, its name and value joined by `:` as `X509V3_EXT_val_prn`
/// joins them; or what `GENERAL_NAME_print` writes.
///
/// # Errors
///
/// In the [`GeneralNameStyle::ConfValue`] style,
/// [`baldssl_core::Error::Unsupported`] for a named type with the wrong
/// string type or a NUL byte, where `i2v_GENERAL_NAME` fails.
impl Text for OtherName<'_> {
    type Layout = GeneralNameLayout;
    type Error = Error;

    fn to_text(&self, layout: GeneralNameLayout) -> Result<Vec<u8>> {
        match layout.style {
            GeneralNameStyle::ConfValue(label) => {
                self.conf_value_text(label, layout.objects)
            }
            GeneralNameStyle::Print => Ok(self.print_text()),
        }
    }
}

impl OtherName<'_> {
    /// The text of the `CONF_VALUE` `i2v_GENERAL_NAME` gives.
    fn conf_value_text(
        &self,
        label: OtherNameLabel,
        objects: ObjectNames,
    ) -> Result<Vec<u8>> {
        let (name, value) =
            if let Some(known) = Known::from_oid_opt(&self.type_id) {
                (known.label().to_owned(), self.named_value(known)?)
            } else {
                self.unnamed_value(objects)?
            };
        let mut out = label.label(&name).into_bytes();
        out.push(b':');
        out.extend(value);
        Ok(out)
    }

    /// The string of a named type, refused where `i2v_GENERAL_NAME` fails:
    /// of another string type, or holding a NUL byte.
    fn named_value(&self, known: Known) -> Result<Vec<u8>> {
        let Some(bytes) = self.string_opt(known.string_tag()) else {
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
        Ok(bytes.to_vec())
    }

    /// The type's long name, cut to `OBJ_obj2txt`'s buffer, and the value:
    /// a UTF8String or IA5String without a NUL byte, else `<unsupported>`.
    fn unnamed_value(&self, objects: ObjectNames) -> Result<(String, Vec<u8>)> {
        let text = self.type_id.long_name_in(objects, TYPE_TEXT_BUFFER)?;
        let printed = [tag::IA5_STRING, tag::UTF8_STRING]
            .into_iter()
            .find_map(|string| self.string_opt(string))
            .filter(|bytes| !bytes.contains(&0))
            .map_or_else(
                || UNSUPPORTED_NAME.as_bytes().to_vec(),
                <[u8]>::to_vec,
            );
        Ok((text, printed))
    }

    /// What `GENERAL_NAME_print` writes.
    fn print_text(&self) -> Vec<u8> {
        let named = Known::from_oid_opt(&self.type_id).and_then(|known| {
            self.string_opt(known.string_tag())
                .map(|bytes| (known, bytes))
        });
        let mut out = b"othername:".to_vec();
        if let Some((known, bytes)) = named {
            out.extend_from_slice(known.label().as_bytes());
            out.push(b':');
            out.extend(bytes.iter().take_while(|&&b| b != 0));
        } else {
            out.extend_from_slice(UNSUPPORTED_NAME.as_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests;
