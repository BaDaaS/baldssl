//! Certificate Policies ([RFC 5280 section 4.2.1.4]), printed as
//! `i2r_certpol` (`crypto/x509/v3_cpols.c`) writes them.
//!
//! OpenSSL decodes the value with its `CERTIFICATEPOLICIES` template
//! before printing it, and prints the contents raw where that fails; the
//! printer here checks what the template checks and refuses
//! ([`Error::Unsupported`]) where it would fail, so that it never prints a
//! decoded value OpenSSL would not. The text is the same in every release
//! line baldssl supports.
//!
//! [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4

use baldssl_core::{
    Error, Result,
    der::{Integer, Oid, Reader, Tlv, tag},
};

use super::{
    BMP_CHAR_OCTETS, Printed, UNIVERSAL_CHAR_OCTETS, integer_to_string,
    single_sequence,
};
use crate::{
    cert::Extension,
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

/// The class bits of an identifier octet ([X.690 section 8.1.2.2]); zero
/// for the universal class.
///
/// [X.690 section 8.1.2.2]: https://www.itu.int/rec/T-REC-X.690
const CLASS_BITS: u8 = 0xc0;

/// The universal class, in [`CLASS_BITS`].
const UNIVERSAL_CLASS: u8 = 0x00;

/// The constructed bit of an identifier octet ([X.690 section 8.1.2.5]).
///
/// [X.690 section 8.1.2.5]: https://www.itu.int/rec/T-REC-X.690
const CONSTRUCTED: u8 = 0x20;

/// The universal tag 0, reserved for the end-of-contents octets of an
/// indefinite length ([X.690 section 8.1.5]), never a value.
///
/// [X.690 section 8.1.5]: https://www.itu.int/rec/T-REC-X.690
const END_OF_CONTENTS: u8 = 0x00;

/// ENUMERATED ([X.680 section 8.4], universal tag 10).
///
/// [X.680 section 8.4]: https://www.itu.int/rec/T-REC-X.680
const ENUMERATED: u8 = 0x0a;

/// The most unused bits the first contents octet of a BIT STRING may
/// count (`ossl_c2i_ASN1_BIT_STRING`, `crypto/asn1/a_bitstr.c`).
const MAX_UNUSED_BITS: u8 = 7;

/// The refusal for a value OpenSSL's template does not decode, which
/// OpenSSL prints raw.
fn malformed() -> Error {
    Error::unsupported("malformed certificatePolicies")
}

/// The bytes `BIO_printf` writes for `%.*s` given a string's data and
/// length: those before the first NUL.
fn c_string(bytes: &[u8]) -> &[u8] {
    // Without a NUL, the whole string.
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes.split_at(end).0
}

/// A `DisplayText`'s bytes as `print_notice` writes them (raw, up to the
/// first NUL), after the checks `ossl_asn1_ex_c2i` makes of it
/// (`crypto/asn1/tasn_dec.c`): one of [`DISPLAY_TEXTS`], and a BMPString of
/// an even length.
fn display_text<'a>(text: &Tlv<'a>) -> Result<&'a [u8]> {
    let octet = text.octet_opt().ok_or_else(malformed)?;
    if !DISPLAY_TEXTS.contains(&octet) {
        return Err(malformed());
    }
    if octet == tag::BMP_STRING
        && !text.value().len().is_multiple_of(BMP_CHAR_OCTETS)
    {
        return Err(malformed());
    }
    Ok(c_string(text.value()))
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
    if octet & CLASS_BITS != UNIVERSAL_CLASS {
        return Ok(());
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
        tag::INTEGER | ENUMERATED => Integer::parse(contents).is_ok(),
        tag::BMP_STRING => contents.len().is_multiple_of(BMP_CHAR_OCTETS),
        tag::UNIVERSAL_STRING => {
            contents.len().is_multiple_of(UNIVERSAL_CHAR_OCTETS)
        }
        tag::UTC_TIME | tag::GENERALIZED_TIME | END_OF_CONTENTS => false,
        other => other & CONSTRUCTED == 0,
    };
    if decoded { Ok(()) } else { Err(malformed()) }
}

/// Certificate Policies: `i2r_certpol`, which writes each `PolicyInformation`
/// at `indent`, separated by newlines: `Policy: ` and the identifier's long
/// name (or dotted form, never cut), then, when the qualifiers are present
/// (even empty), a newline and the qualifiers two spaces further in.
pub(super) fn certificate_policies(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Printed> {
    let pad = " ".repeat(indent);
    let mut policies = single_sequence(ext.value)?;
    let mut out = Vec::new();
    let mut first = true;
    while !policies.is_empty() {
        if !first {
            out.push(b'\n');
        }
        first = false;
        let mut info = policies.sequence()?;
        let id = Oid::parse(info.expect(tag::OID)?.value())?;
        let qualifiers = info.optional(tag::SEQUENCE)?;
        info.finish()?;
        out.extend_from_slice(pad.as_bytes());
        out.extend_from_slice(b"Policy: ");
        out.extend_from_slice(objects::long_name(&id)?.as_bytes());
        if let Some(qualifiers) = qualifiers {
            out.push(b'\n');
            print_qualifiers(
                &mut out,
                qualifiers.value(),
                indent.saturating_add(QUALIFIER_STEP),
            )?;
        }
    }
    Ok(Printed::Written(out))
}

/// `print_qualifiers`: each `PolicyQualifierInfo`, separated by newlines,
/// by its identifier: `CPS: ` and the IA5String; `User Notice:`, a newline
/// and the notice two spaces further in; for another identifier,
/// `Unknown Qualifier: ` and its long name, two spaces further in.
fn print_qualifiers(
    out: &mut Vec<u8>,
    contents: &[u8],
    indent: usize,
) -> Result<()> {
    let pad = " ".repeat(indent);
    let further = indent.saturating_add(QUALIFIER_STEP);
    let mut qualifiers = Reader::new(contents);
    let mut first = true;
    while !qualifiers.is_empty() {
        if !first {
            out.push(b'\n');
        }
        first = false;
        let mut info = qualifiers.sequence()?;
        let id = Oid::parse(info.expect(tag::OID)?.value())?;
        // The qualifier is required whatever its identifier: OpenSSL's
        // `ASN1_ADB` gives each a template without `ASN1_TFLG_OPTIONAL`.
        let qualifier = info.read().map_err(|_| malformed())?;
        info.finish()?;
        if id == ID_QT_CPS {
            if qualifier.octet_opt() != Some(tag::IA5_STRING) {
                return Err(malformed());
            }
            out.extend_from_slice(pad.as_bytes());
            out.extend_from_slice(b"CPS: ");
            out.extend_from_slice(c_string(qualifier.value()));
        } else if id == ID_QT_UNOTICE {
            if qualifier.octet_opt() != Some(tag::SEQUENCE) {
                return Err(malformed());
            }
            out.extend_from_slice(pad.as_bytes());
            out.extend_from_slice(b"User Notice:\n");
            print_notice(out, qualifier.value(), further)?;
        } else {
            check_any(&qualifier)?;
            out.extend_from_slice(" ".repeat(further).as_bytes());
            out.extend_from_slice(b"Unknown Qualifier: ");
            out.extend_from_slice(objects::long_name(&id)?.as_bytes());
        }
    }
    Ok(())
}

/// `print_notice`: a `UserNotice` at `indent`. Its `noticeRef` as
/// `Organization: ` and the organization, a newline, then `Number: ` (or
/// `Numbers: ` for more than one) and the numbers as `i2s_ASN1_INTEGER`
/// writes them, separated by `", "`; then, when both are present, a
/// newline; then its `explicitText` as `Explicit Text: ` and the text.
/// Nothing ends with a newline.
fn print_notice(
    out: &mut Vec<u8>,
    contents: &[u8],
    indent: usize,
) -> Result<()> {
    let pad = " ".repeat(indent);
    let mut notice = Reader::new(contents);
    let reference = notice.optional(tag::SEQUENCE)?;
    let explicit = if notice.is_empty() {
        None
    } else {
        Some(display_text(&notice.read()?)?)
    };
    notice.finish().map_err(|_| malformed())?;
    if let Some(reference) = reference {
        let mut r = Reader::new(reference.value());
        let organization = display_text(&r.read().map_err(|_| malformed())?)?;
        let numbers = r.expect(tag::SEQUENCE).map_err(|_| malformed())?;
        r.finish().map_err(|_| malformed())?;
        let mut numbers = Reader::new(numbers.value());
        let mut text = Vec::new();
        while !numbers.is_empty() {
            let number =
                numbers.expect(tag::INTEGER).map_err(|_| malformed())?;
            let number =
                Integer::parse(number.value()).map_err(|_| malformed())?;
            text.push(integer_to_string(&number));
        }
        out.extend_from_slice(pad.as_bytes());
        out.extend_from_slice(b"Organization: ");
        out.extend_from_slice(organization);
        out.push(b'\n');
        out.extend_from_slice(pad.as_bytes());
        out.extend_from_slice(if text.len() > 1 {
            b"Numbers: "
        } else {
            b"Number: "
        });
        out.extend_from_slice(text.join(", ").as_bytes());
        if explicit.is_some() {
            out.push(b'\n');
        }
    }
    if let Some(explicit) = explicit {
        out.extend_from_slice(pad.as_bytes());
        out.extend_from_slice(b"Explicit Text: ");
        out.extend_from_slice(explicit);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
