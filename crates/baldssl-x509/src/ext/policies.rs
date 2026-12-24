//! Certificate Policies ([RFC 5280 section 4.2.1.4]), printed as
//! `i2r_certpol` (`crypto/x509/v3_cpols.c`) writes them.
//!
//! OpenSSL decodes the value with its `CERTIFICATEPOLICIES` template
//! before printing it, and prints the contents raw where that fails. Here
//! the value is decoded once into its types, each checking what the
//! template checks, and refusing
//! ([`baldssl_core::Error::Unsupported`]) where it would fail, so that it never prints a
//! decoded value OpenSSL would not. Each type has one text form, its
//! [`Text`] impl, whose layout is the indentation; the text is the same in
//! every release line baldssl supports.
//!
//! [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4

use baldssl_core::{
    der::{Class, Form, Integer, Oid, Reader, Tlv, tag},
    text::Text,
    utils::c_string,
};

use super::{
    BMP_CHAR_OCTETS, UNIVERSAL_CHAR_OCTETS, integer_to_string, single_sequence,
};
use crate::{
    cert::Extension,
    error::{Error, Result},
    objects,
    oid::{ID_QT_CPS, ID_QT_UNOTICE},
};

/// The spaces `i2r_certpol` adds to the indentation of a policy for its
/// qualifiers, and `print_qualifiers` to that of a user notice for its
/// fields and to that of a qualifier it does not know.
const QUALIFIER_STEP: usize = 2;

/// The alternatives of `DisplayText` ([RFC 5280 section 4.2.1.4]), as
/// OpenSSL's `DISPLAYTEXT` takes them (`B_ASN1_DISPLAYTEXT`,
/// `include/openssl/asn1.h.in`): IA5String, VisibleString, BMPString and
/// UTF8String.
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
const DISPLAY_TEXTS: [u8; 4] = [
    tag::IA5_STRING,
    tag::VISIBLE_STRING,
    tag::BMP_STRING,
    tag::UTF8_STRING,
];

/// The most unused bits the first contents octet of a BIT STRING may
/// count (`ossl_c2i_ASN1_BIT_STRING`, `crypto/asn1/a_bitstr.c`).
const MAX_UNUSED_BITS: u8 = 7;

/// The refusal for a value OpenSSL's template does not decode, which
/// OpenSSL prints raw.
fn malformed() -> Error {
    Error::unsupported("malformed certificatePolicies")
}

/// `indent` spaces.
fn pad(indent: usize) -> Vec<u8> {
    " ".repeat(indent).into_bytes()
}

/// A `DisplayText` ([RFC 5280 section 4.2.1.4]): its contents, checked as
/// `ossl_asn1_ex_c2i` decodes it (`crypto/asn1/tasn_dec.c`): one of
/// [`DISPLAY_TEXTS`], and a BMPString of an even length.
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
struct DisplayText<'a>(&'a [u8]);

impl<'a> TryFrom<&Tlv<'a>> for DisplayText<'a> {
    type Error = Error;

    fn try_from(text: &Tlv<'a>) -> Result<Self> {
        let octet = text.octet_opt().ok_or_else(malformed)?;
        if !DISPLAY_TEXTS.contains(&octet) {
            return Err(malformed());
        }
        if octet == tag::BMP_STRING
            && !text.value().len().is_multiple_of(BMP_CHAR_OCTETS)
        {
            return Err(malformed());
        }
        Ok(DisplayText(text.value()))
    }
}

/// The text `print_notice` writes for a `DisplayText`: its contents raw, up
/// to the first NUL, as `%.*s` writes them.
impl Text for DisplayText<'_> {
    type Layout = ();
    type Error = Error;

    fn to_text(&self, (): ()) -> Result<Vec<u8>> {
        Ok(c_string(self.0).to_vec())
    }
}

/// A `NoticeReference` ([RFC 5280 section 4.2.1.4]): the organization and
/// the notice numbers, each a minimal INTEGER.
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
struct NoticeReference<'a> {
    /// `organization`.
    organization: DisplayText<'a>,
    /// `noticeNumbers`.
    numbers: Vec<Integer>,
}

impl<'a> TryFrom<&Tlv<'a>> for NoticeReference<'a> {
    type Error = Error;

    fn try_from(reference: &Tlv<'a>) -> Result<Self> {
        let mut r = Reader::new(reference.value());
        let organization =
            DisplayText::try_from(&r.read().map_err(|_| malformed())?)?;
        let numbers = r.expect(tag::SEQUENCE).map_err(|_| malformed())?;
        r.finish().map_err(|_| malformed())?;
        let mut numbers = Reader::new(numbers.value());
        let mut parsed = Vec::new();
        while !numbers.is_empty() {
            let number =
                numbers.expect(tag::INTEGER).map_err(|_| malformed())?;
            parsed
                .push(Integer::parse(number.value()).map_err(|_| malformed())?);
        }
        Ok(NoticeReference {
            organization,
            numbers: parsed,
        })
    }
}

/// The text of a notice reference at `indent`, as `print_notice` writes
/// it: `Organization: ` and the organization, a newline, then `Number: `
/// (or `Numbers: ` for more than one) and the numbers as
/// `i2s_ASN1_INTEGER` writes them, separated by `", "`, without a newline
/// after them.
impl Text for NoticeReference<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let mut out = pad(indent);
        out.extend_from_slice(b"Organization: ");
        out.extend(self.organization.to_text(())?);
        out.push(b'\n');
        out.extend(pad(indent));
        out.extend_from_slice(if self.numbers.len() > 1 {
            b"Numbers: "
        } else {
            b"Number: "
        });
        let numbers: Vec<String> =
            self.numbers.iter().map(integer_to_string).collect();
        out.extend_from_slice(numbers.join(", ").as_bytes());
        Ok(out)
    }
}

/// A `UserNotice` ([RFC 5280 section 4.2.1.4]): an optional notice
/// reference and an optional explicit text, in that order.
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
struct UserNotice<'a> {
    /// `noticeRef`.
    reference: Option<NoticeReference<'a>>,
    /// `explicitText`.
    explicit: Option<DisplayText<'a>>,
}

impl<'a> TryFrom<&Tlv<'a>> for UserNotice<'a> {
    type Error = Error;

    fn try_from(qualifier: &Tlv<'a>) -> Result<Self> {
        if qualifier.octet_opt() != Some(tag::SEQUENCE) {
            return Err(malformed());
        }
        let mut notice = Reader::new(qualifier.value());
        let reference = notice
            .optional(tag::SEQUENCE)?
            .map(|r| NoticeReference::try_from(&r))
            .transpose()?;
        let explicit = if notice.is_empty() {
            None
        } else {
            Some(DisplayText::try_from(&notice.read()?)?)
        };
        notice.finish().map_err(|_| malformed())?;
        Ok(UserNotice {
            reference,
            explicit,
        })
    }
}

/// The text of a user notice at `indent`, as `print_notice` writes it: the
/// notice reference, then, when both are present, a newline, then
/// `Explicit Text: ` and the text. Nothing ends with a newline.
impl Text for UserNotice<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(reference) = &self.reference {
            out.extend(reference.to_text(indent)?);
            if self.explicit.is_some() {
                out.push(b'\n');
            }
        }
        if let Some(explicit) = &self.explicit {
            out.extend(pad(indent));
            out.extend_from_slice(b"Explicit Text: ");
            out.extend(explicit.to_text(())?);
        }
        Ok(out)
    }
}

/// A `PolicyQualifierInfo` ([RFC 5280 section 4.2.1.4]), by its
/// identifier.
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
enum PolicyQualifier<'a> {
    /// `id-qt-cps`: the IA5String's contents.
    Cps(&'a [u8]),
    /// `id-qt-unotice`.
    UserNotice(UserNotice<'a>),
    /// Another identifier, whose value of type ANY decodes as OpenSSL
    /// decodes it.
    Unknown(Oid<'a>),
}

impl<'a> TryFrom<&Tlv<'a>> for PolicyQualifier<'a> {
    type Error = Error;

    fn try_from(info: &Tlv<'a>) -> Result<Self> {
        let mut info = Reader::new(info.value());
        let id = Oid::parse(info.expect(tag::OID)?.value())?;
        // The qualifier is required whatever its identifier: OpenSSL's
        // `ASN1_ADB` gives each a template without `ASN1_TFLG_OPTIONAL`.
        let qualifier = info.read().map_err(|_| malformed())?;
        info.finish()?;
        if id == ID_QT_CPS {
            if qualifier.octet_opt() != Some(tag::IA5_STRING) {
                return Err(malformed());
            }
            Ok(PolicyQualifier::Cps(qualifier.value()))
        } else if id == ID_QT_UNOTICE {
            Ok(PolicyQualifier::UserNotice(UserNotice::try_from(
                &qualifier,
            )?))
        } else {
            check_any(&qualifier)?;
            Ok(PolicyQualifier::Unknown(id))
        }
    }
}

/// The text of a qualifier at `indent`, as `print_qualifiers` writes it:
/// `CPS: ` and the IA5String up to its first NUL; `User Notice:`, a newline
/// and the notice two spaces further in; for another identifier,
/// `Unknown Qualifier: ` and its long name, two spaces further in.
impl Text for PolicyQualifier<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let further = indent.saturating_add(QUALIFIER_STEP);
        match self {
            PolicyQualifier::Cps(cps) => {
                let mut out = pad(indent);
                out.extend_from_slice(b"CPS: ");
                out.extend_from_slice(c_string(cps));
                Ok(out)
            }
            PolicyQualifier::UserNotice(notice) => {
                let mut out = pad(indent);
                out.extend_from_slice(b"User Notice:\n");
                out.extend(notice.to_text(further)?);
                Ok(out)
            }
            PolicyQualifier::Unknown(id) => {
                let mut out = pad(further);
                out.extend_from_slice(b"Unknown Qualifier: ");
                out.extend_from_slice(objects::long_name(id)?.as_bytes());
                Ok(out)
            }
        }
    }
}

/// A `PolicyInformation` ([RFC 5280 section 4.2.1.4]): the policy
/// identifier and its qualifiers, which may be present and empty.
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
struct PolicyInformation<'a> {
    /// `policyIdentifier`.
    id: Oid<'a>,
    /// `policyQualifiers`.
    qualifiers: Option<Vec<PolicyQualifier<'a>>>,
}

impl<'a> TryFrom<&Tlv<'a>> for PolicyInformation<'a> {
    type Error = Error;

    fn try_from(info: &Tlv<'a>) -> Result<Self> {
        let mut info = Reader::new(info.value());
        let id = Oid::parse(info.expect(tag::OID)?.value())?;
        let qualifiers = info.optional(tag::SEQUENCE)?;
        info.finish()?;
        let qualifiers = qualifiers
            .map(|q| {
                let mut r = Reader::new(q.value());
                let mut parsed = Vec::new();
                while !r.is_empty() {
                    let info = r.expect(tag::SEQUENCE)?;
                    parsed.push(PolicyQualifier::try_from(&info)?);
                }
                Ok::<_, Error>(parsed)
            })
            .transpose()?;
        Ok(PolicyInformation { id, qualifiers })
    }
}

/// The text of a policy at `indent`, as `i2r_certpol` writes it:
/// `Policy: ` and the identifier's long name (or dotted form, never cut),
/// then, when the qualifiers are present (even empty), a newline and the
/// qualifiers two spaces further in, separated by newlines.
impl Text for PolicyInformation<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let mut out = pad(indent);
        out.extend_from_slice(b"Policy: ");
        out.extend_from_slice(objects::long_name(&self.id)?.as_bytes());
        if let Some(qualifiers) = &self.qualifiers {
            out.push(b'\n');
            let further = indent.saturating_add(QUALIFIER_STEP);
            for (i, qualifier) in qualifiers.iter().enumerate() {
                if i > 0 {
                    out.push(b'\n');
                }
                out.extend(qualifier.to_text(further)?);
            }
        }
        Ok(out)
    }
}

/// A Certificate Policies value: its policies, in order.
struct CertificatePolicies<'a>(Vec<PolicyInformation<'a>>);

impl<'a> TryFrom<&'a [u8]> for CertificatePolicies<'a> {
    type Error = Error;

    fn try_from(value: &'a [u8]) -> Result<Self> {
        let mut policies = single_sequence(value)?;
        let mut parsed = Vec::new();
        while !policies.is_empty() {
            let info = policies.expect(tag::SEQUENCE)?;
            parsed.push(PolicyInformation::try_from(&info)?);
        }
        Ok(CertificatePolicies(parsed))
    }
}

/// The text of the policies at `indent`, separated by newlines.
impl Text for CertificatePolicies<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (i, policy) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(b'\n');
            }
            out.extend(policy.to_text(indent)?);
        }
        Ok(out)
    }
}

/// Checks a value of type ANY as `ossl_asn1_ex_c2i` decodes it
/// (`crypto/asn1/tasn_dec.c`): a tag of another class, a SEQUENCE or a SET
/// is kept whole; an OBJECT IDENTIFIER, a NULL, a BOOLEAN, a BIT STRING,
/// an INTEGER, an ENUMERATED, a BMPString and a UniversalString have their
/// contents checked; the other primitive types are copied.
///
/// Refused besides what OpenSSL refuses: a high tag number, a constructed
/// universal type other than SEQUENCE and SET (which OpenSSL reassembles
/// from its segments), and the times, whose minimum lengths OpenSSL 3.2
/// added.
fn check_any(value: &Tlv<'_>) -> Result<()> {
    let octet = value.octet_opt().ok_or_else(malformed)?;
    match value.class() {
        Class::Universal => {}
        Class::Application | Class::ContextSpecific | Class::Private => {
            return Ok(());
        }
    }
    let contents = value.value();
    let decoded = match octet {
        tag::SEQUENCE | tag::SET => true,
        tag::OID => Oid::parse(contents).is_ok(),
        tag::NULL => contents.is_empty(),
        tag::BOOLEAN => contents.len() == 1,
        tag::BIT_STRING => contents
            .first()
            .is_some_and(|&unused| unused <= MAX_UNUSED_BITS),
        tag::INTEGER | tag::ENUMERATED => Integer::parse(contents).is_ok(),
        tag::BMP_STRING => contents.len().is_multiple_of(BMP_CHAR_OCTETS),
        tag::UNIVERSAL_STRING => {
            contents.len().is_multiple_of(UNIVERSAL_CHAR_OCTETS)
        }
        tag::UTC_TIME | tag::GENERALIZED_TIME | tag::END_OF_CONTENTS => false,
        _ => match value.form() {
            Form::Primitive => true,
            Form::Constructed => false,
        },
    };
    if decoded { Ok(()) } else { Err(malformed()) }
}

/// The text of Certificate Policies at `indent`: the value decoded into
/// its types, then their text (`i2r_certpol`).
pub(super) fn certificate_policies(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Vec<u8>> {
    CertificatePolicies::try_from(ext.value)?.to_text(indent)
}

#[cfg(test)]
mod tests;
