//! `GeneralName` ([RFC 5280 section 4.2.1.6]) as the checks of a
//! certificate's names read it: the identity checks
//! ([`Certificate::check_host`] and the others) and the name constraints of
//! path validation. One decoder for both, which accepts what
//! `d2i_GENERAL_NAME` accepts: a name of a kind RFC 5280 knows, a
//! constructed one's fields decoding.
//!
//! [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6

use baldssl_core::der::{Oid, Reader, Tlv, tag};

use crate::{
    Certificate,
    error::{Error, Result},
    ext::{
        GN_DIRECTORY_NAME, GN_DNS_NAME, GN_EDI_PARTY_NAME, GN_IP_ADDRESS,
        GN_OTHER_NAME, GN_REGISTERED_ID, GN_RFC822_NAME, GN_URI,
        GN_X400_ADDRESS,
    },
    oid::{ID_CE_SUBJECT_ALT_NAME, ID_ON_SMTP_UTF8_MAILBOX},
};

/// The identifier octet of an `otherName`'s value, `[0] EXPLICIT`
/// ([RFC 5280 section 4.2.1.6]).
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
const OTHER_NAME_VALUE: u8 = tag::context_constructed(0);

/// One `GeneralName`, borrowing the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AltName<'a> {
    /// A name of a primitive kind (`rfc822Name`, `dNSName`,
    /// `uniformResourceIdentifier`, `iPAddress`, `registeredID`): its
    /// identifier octet and contents.
    Primitive(u8, &'a [u8]),
    /// An `otherName`: its type and the value inside `[0] EXPLICIT`.
    OtherName {
        /// `type-id`.
        type_id: Oid<'a>,
        /// `value`, any ASN.1 type.
        value: Tlv<'a>,
    },
    /// A `directoryName`: the `Name` inside `[4] EXPLICIT`, whose fields
    /// are read as TLVs only.
    Directory(Tlv<'a>),
    /// An `x400Address` or an `ediPartyName`: its identifier octet.
    Constructed(u8),
}

impl<'a> AltName<'a> {
    /// The contents of an `SmtpUTF8Mailbox` name ([RFC 8398 section 3])
    /// whose value is a UTF8String, as the identity checks read it; `None`
    /// for any other name.
    ///
    /// [RFC 8398 section 3]: https://www.rfc-editor.org/rfc/rfc8398#section-3
    pub(crate) fn mailbox_opt(&self) -> Option<&'a [u8]> {
        match self {
            AltName::OtherName { type_id, value }
                if *type_id == ID_ON_SMTP_UTF8_MAILBOX
                    && value.octet_opt() == Some(tag::UTF8_STRING) =>
            {
                Some(value.value())
            }
            AltName::OtherName { .. }
            | AltName::Primitive(..)
            | AltName::Directory(_)
            | AltName::Constructed(_) => None,
        }
    }
}

impl<'a> TryFrom<&Tlv<'a>> for AltName<'a> {
    type Error = Error;

    /// One `GeneralName`, as `d2i_GENERAL_NAMES` accepts it.
    fn try_from(tlv: &Tlv<'a>) -> Result<Self> {
        match tlv.octet_opt() {
            Some(
                octet @ (GN_RFC822_NAME | GN_DNS_NAME | GN_URI | GN_IP_ADDRESS
                | GN_REGISTERED_ID),
            ) => Ok(AltName::Primitive(octet, tlv.value())),
            Some(GN_OTHER_NAME) => {
                let mut fields = Reader::new(tlv.value());
                let type_id = Oid::parse(fields.expect(tag::OID)?.value())?;
                // `value [0] EXPLICIT ANY DEFINED BY type-id`.
                let explicit = fields.expect(OTHER_NAME_VALUE)?;
                fields.finish()?;
                let mut inner = Reader::new(explicit.value());
                let value = inner.read()?;
                inner.finish()?;
                Ok(AltName::OtherName { type_id, value })
            }
            Some(GN_DIRECTORY_NAME) => {
                let mut inner = Reader::new(tlv.value());
                let name = inner.expect(tag::SEQUENCE)?;
                inner.finish()?;
                let mut rdns = Reader::new(name.value());
                while !rdns.is_empty() {
                    rdns.read()?;
                }
                Ok(AltName::Directory(name))
            }
            Some(octet @ (GN_X400_ADDRESS | GN_EDI_PARTY_NAME)) => {
                let mut fields = Reader::new(tlv.value());
                while !fields.is_empty() {
                    fields.read()?;
                }
                Ok(AltName::Constructed(octet))
            }
            Some(_) | None => {
                Err(Error::invalid("GeneralName of no known kind"))
            }
        }
    }
}

/// The names of a DER `GeneralNames`, in order.
///
/// # Errors
///
/// A value that is not a SEQUENCE of names [`AltName`] reads.
pub(crate) fn general_names(value: &[u8]) -> Result<Vec<AltName<'_>>> {
    let mut outer = Reader::new(value);
    let mut names = outer.sequence()?;
    outer.finish()?;
    let mut out = Vec::new();
    while !names.is_empty() {
        out.push(AltName::try_from(&names.read()?)?);
    }
    Ok(out)
}

impl<'a> Certificate<'a> {
    /// The alternative names, as `X509_get_ext_d2i` gives them: none when
    /// the certificate has no `subjectAltName`, has two, or has one that
    /// does not decode.
    pub(crate) fn alt_names_opt(&self) -> Option<Vec<AltName<'a>>> {
        let mut found = self
            .extensions
            .iter()
            .filter(|e| e.oid == ID_CE_SUBJECT_ALT_NAME);
        let (Some(extension), None) = (found.next(), found.next()) else {
            return None;
        };
        general_names(extension.value).ok()
    }
}
