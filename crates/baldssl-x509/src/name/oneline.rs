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
//! errors to standard error; the text refuses instead. It also
//! refuses the other types `ASN1_PRINTABLE` admits (a VideotexString, a
//! BIT STRING, a SEQUENCE), which no certificate puts in a name.
//!
//! [RFC 3629 section 4]: https://www.rfc-editor.org/rfc/rfc3629#section-4

use core::{fmt::Write, ops::RangeInclusive};

use baldssl_core::der::{Tlv, tag};

use super::{Attribute, BMP_CHAR_OCTETS, Name, UNIVERSAL_CHAR_OCTETS};
use crate::{
    error::{Error, Result},
    objects::{ObjectNames, ObjectText},
};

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

/// What starts an attribute in `X509_NAME_oneline`'s text. A value byte
/// equal to a separator gets a backslash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Separator {
    /// `/`, before the first attribute of each RDN.
    Rdn,
    /// `+`, before each further attribute of a multi-valued RDN.
    MultiValue,
}

impl Separator {
    /// Every separator.
    const ALL: [Separator; 2] = [Separator::Rdn, Separator::MultiValue];

    /// The separator before the attribute at `index` in its RDN.
    const fn at(index: usize) -> Self {
        if index == 0 {
            Separator::Rdn
        } else {
            Separator::MultiValue
        }
    }

    /// Whether `b` is a separator's character, which a value escapes.
    fn is_separator(b: u8) -> bool {
        let c = char::from(b);
        Separator::ALL
            .into_iter()
            .any(|separator| char::from(separator) == c)
    }
}

/// The separator's character.
impl From<Separator> for char {
    fn from(separator: Separator) -> char {
        match separator {
            Separator::Rdn => '/',
            Separator::MultiValue => '+',
        }
    }
}

impl Name<'_> {
    /// The name as `X509_NAME_oneline` writes it into the buffer of
    /// `i2v_GENERAL_NAME` (see the module documentation).
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] for a value OpenSSL's decoding refuses (see
    /// the module documentation), whether or not it would be printed.
    pub(super) fn oneline(&self, objects: ObjectNames) -> Result<Vec<u8>> {
        let entries = self
            .rdns
            .iter()
            .flat_map(|rdn| {
                rdn.iter().enumerate().map(|(i, attribute)| {
                    attribute.oneline_entry(Separator::at(i), objects)
                })
            })
            .collect::<Result<Vec<String>>>()?;
        let capacity = ONELINE_BUFFER.saturating_sub(1);
        let mut out = String::new();
        for entry in entries {
            let entry_len = entry.len();
            // Saturating: a sum past `usize::MAX` is past the capacity too.
            if out.len().saturating_add(entry_len) > capacity {
                break;
            }
            out.push_str(&entry);
        }
        Ok(out.into_bytes())
    }
}

impl Attribute<'_> {
    /// The attribute as `X509_NAME_oneline` writes it: its separator, its
    /// type (the short name in `objects`, or the dotted form cut to
    /// `tmp_buf`), `=` and its escaped value.
    fn oneline_entry(
        &self,
        separator: Separator,
        objects: ObjectNames,
    ) -> Result<String> {
        let value = self.value.oneline_value()?;
        let separator = char::from(separator);
        let name = self.oid.short_name_in(objects, OBJECT_TEXT_BUFFER)?;
        Ok(format!("{separator}{name}={value}"))
    }
}

/// An attribute value as `x509_name_ex_d2i` decodes it.
trait DecodedValue<'a> {
    /// The contents of a value the decoding accepts: the bytes
    /// `X509_NAME_oneline` prints.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] for a value the decoding refuses
    /// (see the module documentation).
    fn decoded_bytes(&self) -> Result<&'a [u8]>;

    /// The value as `X509_NAME_oneline` writes it: its decoded bytes, a
    /// byte outside `0x20..=0x7E` as `\xHH` and each separator after a
    /// backslash.
    ///
    /// # Errors
    ///
    /// Those of [`DecodedValue::decoded_bytes`].
    fn oneline_value(&self) -> Result<String> {
        let bytes = self.decoded_bytes()?;
        let mut out = String::new();
        for &b in bytes {
            if PRINTED_AS_IS.contains(&b) {
                if Separator::is_separator(b) {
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
}

impl<'a> DecodedValue<'a> for Tlv<'a> {
    fn decoded_bytes(&self) -> Result<&'a [u8]> {
        let bytes = self.value();
        let decodes = match self.octet_opt() {
            // Copied, or converted one byte per character: never refused.
            Some(
                tag::NUMERIC_STRING
                | tag::PRINTABLE_STRING
                | tag::T61_STRING
                | tag::IA5_STRING,
            ) => true,
            Some(tag::UTF8_STRING) => core::str::from_utf8(bytes).is_ok(),
            Some(tag::BMP_STRING) => {
                let (units, rest) = bytes.as_chunks::<BMP_CHAR_OCTETS>();
                rest.is_empty()
                    && units.iter().all(|u| {
                        let unit = u16::from_be_bytes(*u);
                        let code_point = u32::from(unit);
                        char::from_u32(code_point).is_some()
                    })
            }
            Some(tag::UNIVERSAL_STRING) => {
                let (chars, rest) = bytes.as_chunks::<UNIVERSAL_CHAR_OCTETS>();
                rest.is_empty()
                    && chars.iter().all(|c| {
                        let code_point = u32::from_be_bytes(*c);
                        char::from_u32(code_point).is_some()
                    })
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
}

#[cfg(test)]
mod tests;
