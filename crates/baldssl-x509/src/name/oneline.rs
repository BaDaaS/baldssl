//! `X509_NAME_oneline` (`crypto/x509/x509_obj.c`), the slash-separated form
//! `i2v_GENERAL_NAME` (`crypto/x509/v3_san.c`) gives a directory name:
//! `/C=BE/O=x+CN=y`, the same on every OpenSSL release line.
//!
//! Each attribute prints as its short name (or its dotted form, cut to the
//! 79 characters of OpenSSL's 80-byte buffer), `=`, and the bytes of its
//! value as they are encoded, whatever the string type: a BMPString or
//! UniversalString shows its zero bytes. A byte outside `0x20..=0x7E`
//! prints as `\xHH`, and `/` and `+` get a backslash. The text goes into
//! the 256-byte buffer `i2v_GENERAL_NAME` passes, so an attribute that
//! would take the text past 255 characters ends it, with every attribute
//! after it.
//!
//! OpenSSL decodes the name before it prints it, and the decoding
//! (`x509_name_ex_d2i`, `crypto/x509/x_name.c`) refuses some values: types
//! outside `ASN1_PRINTABLE`, which leaves out the VisibleString and the
//! GeneralString, and the strings its canonicalization cannot convert to
//! UTF-8 (`ASN1_mbstring_ncopy`, `crypto/asn1/a_mbstr.c`): a UTF8String
//! that is not UTF-8 ([RFC 3629 section 4]), and a BMPString or
//! UniversalString of the wrong length or holding a surrogate or a value
//! above U+10FFFF. OpenSSL then prints the extension raw, and 4.1 writes
//! errors to standard error; [`Name::oneline`] refuses instead. It also
//! refuses the other types `ASN1_PRINTABLE` admits (a VideotexString, a
//! BIT STRING, a SEQUENCE), which no certificate puts in a name.
//!
//! [RFC 3629 section 4]: https://www.rfc-editor.org/rfc/rfc3629#section-4

use core::{fmt::Write, ops::RangeInclusive};

use baldssl_core::{
    Error, Result,
    der::{Oid, Tlv, tag},
};

use super::Name;
use crate::objects;

/// The size of the buffer `i2v_GENERAL_NAME` gives `X509_NAME_oneline`
/// (`char oline[256]`, `crypto/x509/v3_san.c`), its terminating NUL
/// included.
const ONELINE_BUFFER: usize = 256;

/// The size of the buffer `X509_NAME_oneline` writes an attribute type
/// without a short name into (`char tmp_buf[80]`, `i2t_ASN1_OBJECT`), its
/// terminating NUL included.
const OBJECT_TEXT_BUFFER: usize = 80;

/// The bytes `X509_NAME_oneline` copies as they are; every other byte
/// becomes `\xHH`.
const PRINTED_AS_IS: RangeInclusive<u8> = b' '..=b'~';

/// The bytes `X509_NAME_oneline` escapes with a backslash: its two
/// separators.
const ESCAPED: [u8; 2] = [RDN_SEPARATOR, MULTI_VALUE_SEPARATOR];

/// What starts each RDN's first attribute.
const RDN_SEPARATOR: u8 = b'/';

/// What starts each further attribute of a multi-valued RDN.
const MULTI_VALUE_SEPARATOR: u8 = b'+';

impl Name<'_> {
    /// The name as `X509_NAME_oneline` writes it into the buffer of
    /// `i2v_GENERAL_NAME` (see the module documentation).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a value OpenSSL's decoding refuses (see
    /// the module documentation), whether or not it would be printed.
    pub(crate) fn oneline(&self) -> Result<String> {
        let entries = self
            .rdns
            .iter()
            .flat_map(|rdn| {
                rdn.iter().enumerate().map(|(i, attribute)| {
                    let separator = if i == 0 {
                        RDN_SEPARATOR
                    } else {
                        MULTI_VALUE_SEPARATOR
                    };
                    entry(separator, &attribute.oid, &attribute.value)
                })
            })
            .collect::<Result<Vec<String>>>()?;
        let capacity = ONELINE_BUFFER.saturating_sub(1);
        let mut out = String::new();
        for entry in entries {
            // Saturating: a sum past `usize::MAX` is past the capacity too.
            if out.len().saturating_add(entry.len()) > capacity {
                break;
            }
            out.push_str(&entry);
        }
        Ok(out)
    }
}

/// One attribute: its separator, its type, `=` and its escaped value.
fn entry(separator: u8, oid: &Oid<'_>, value: &Tlv<'_>) -> Result<String> {
    let bytes = decodable_bytes(value)?;
    let mut out = String::from(char::from(separator));
    out.push_str(&object_text(oid)?);
    out.push('=');
    for &b in bytes {
        if PRINTED_AS_IS.contains(&b) {
            if ESCAPED.contains(&b) {
                out.push('\\');
            }
            out.push(char::from(b));
        } else {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "\\x{b:02X}");
        }
    }
    Ok(out)
}

/// The attribute type as `X509_NAME_oneline` prints it: the short name,
/// or the dotted form cut to fit `tmp_buf`.
fn object_text(oid: &Oid<'_>) -> Result<String> {
    let text = objects::short_name(oid)?;
    let max = OBJECT_TEXT_BUFFER.saturating_sub(1);
    // The text is ASCII, so `get` fails only when it is no longer than
    // `max`, and is then printed whole.
    Ok(match text.get(..max) {
        Some(head) => head.to_owned(),
        None => text,
    })
}

/// The contents of a value `x509_name_ex_d2i` decodes, the bytes
/// `X509_NAME_oneline` prints.
fn decodable_bytes<'a>(value: &Tlv<'a>) -> Result<&'a [u8]> {
    let bytes = value.value();
    let decodes = match value.octet_opt() {
        // Copied, or converted one byte per character: never refused.
        Some(
            tag::NUMERIC_STRING
            | tag::PRINTABLE_STRING
            | tag::T61_STRING
            | tag::IA5_STRING,
        ) => true,
        Some(tag::UTF8_STRING) => core::str::from_utf8(bytes).is_ok(),
        Some(tag::BMP_STRING) => {
            let (units, rest) = bytes.as_chunks::<2>();
            rest.is_empty()
                && units.iter().all(|u| {
                    char::from_u32(u32::from(u16::from_be_bytes(*u))).is_some()
                })
        }
        Some(tag::UNIVERSAL_STRING) => {
            let (chars, rest) = bytes.as_chunks::<4>();
            rest.is_empty()
                && chars
                    .iter()
                    .all(|c| char::from_u32(u32::from_be_bytes(*c)).is_some())
        }
        Some(other) => {
            return Err(Error::unsupported(format!(
                "DirName attribute value of ASN.1 type 0x{other:02x}"
            )));
        }
        None => {
            return Err(Error::unsupported(
                "DirName attribute value with a high tag number",
            ));
        }
    };
    if decodes {
        Ok(bytes)
    } else {
        Err(Error::unsupported(
            "DirName attribute value OpenSSL cannot convert to UTF-8",
        ))
    }
}

#[cfg(test)]
mod tests;
