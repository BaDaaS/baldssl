//! Netscape's certificate extensions, as OpenSSL prints them, the same on
//! every release line.
//!
//! * Netscape Cert Type, a BIT STRING: `i2v_ASN1_BIT_STRING` over
//!   `ns_cert_type_table` (`crypto/x509/v3_bitst.c`), the names of the set
//!   bits on one line. With no bit set the list is empty and OpenSSL
//!   prints the extension raw.
//! * The seven IA5String extensions (Base, Revocation, CA Revocation,
//!   Renewal and CA Policy URLs, SSL Server Name, Comment):
//!   `i2s_ASN1_IA5STRING` (`crypto/x509/v3_ia5.c`), the string's bytes,
//!   printed with `%s`, so up to its first NUL byte. An empty string gives
//!   no text and OpenSSL prints the extension raw.
//!
//! A value of another type fails OpenSSL's decoding, and OpenSSL prints the
//! extension raw with errors on standard error; this printer refuses it
//! ([`baldssl_core::Error::Unsupported`]).

use baldssl_core::{
    der::{Reader, tag},
    text::Text,
    utils::c_string,
};

use super::{ClearedBits, Value, line_text, raw_text, values_or_raw};
use crate::error::{Error, Result};

/// `ns_cert_type_table`: each bit's configuration name and the name
/// `-text` prints, by bit number.
const NS_CERT_TYPE_BITS: [(&str, &str); 8] = [
    ("client", "SSL Client"),
    ("server", "SSL Server"),
    ("email", "S/MIME"),
    ("objsign", "Object Signing"),
    ("reserved", "Unused"),
    ("sslCA", "SSL CA"),
    ("emailCA", "S/MIME CA"),
    ("objCA", "Object Signing CA"),
];

/// Netscape Cert Type: the names of its set bits, with the contents for
/// the raw fallback.
pub(super) struct NetscapeCertType<'a> {
    /// The extension's contents.
    value: &'a [u8],
    /// The names of the set bits, in bit order.
    types: Vec<Value>,
}

impl<'a> TryFrom<&'a [u8]> for NetscapeCertType<'a> {
    type Error = Error;

    /// Decodes the BIT STRING as OpenSSL does ([`ClearedBits`]).
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] for a BIT STRING OpenSSL fails
    /// to decode, DER errors for another type or trailing data.
    fn try_from(value: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(value);
        let bits = r.expect(tag::BIT_STRING)?;
        r.finish()?;
        let types = ClearedBits::try_from(&bits)?.named(&NS_CERT_TYPE_BITS);
        Ok(NetscapeCertType { value, types })
    }
}

/// The text `i2v_ASN1_BIT_STRING` gives at `indent`, on one line; the raw
/// contents with no bit set, where it gives no value.
impl Text for NetscapeCertType<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        Ok(values_or_raw(self.value, &self.types, indent))
    }
}

/// One of the IA5String extensions, with its contents for the raw
/// fallback.
pub(super) struct NetscapeString<'a> {
    /// The extension's contents.
    value: &'a [u8],
    /// The IA5String's contents.
    string: &'a [u8],
}

impl<'a> TryFrom<&'a [u8]> for NetscapeString<'a> {
    type Error = Error;

    /// Decodes the IA5String.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] for a value that is not an
    /// IA5String, DER errors for trailing data.
    fn try_from(value: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(value);
        let string = r.read()?;
        r.finish()?;
        if string.octet_opt() != Some(tag::IA5_STRING) {
            return Err(Error::unsupported(
                "Netscape extension that is not an IA5String",
            ));
        }
        Ok(NetscapeString {
            value,
            string: string.value(),
        })
    }
}

/// The text `i2s_ASN1_IA5STRING` gives at `indent`: the bytes up to the
/// first NUL, as `%s` prints them; the raw contents for an empty string.
impl Text for NetscapeString<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        if self.string.is_empty() {
            return Ok(raw_text(self.value, indent));
        }
        let printed = c_string(self.string);
        Ok(line_text(indent, printed))
    }
}

#[cfg(test)]
mod tests;
