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
//! ([`Error::Unsupported`]).

use baldssl_core::{
    Error, Result,
    der::{Reader, tag},
};

use super::{Printed, named_bits, values_or_raw};
use crate::cert::Extension;

/// `ns_cert_type_table`: each bit's configuration name and the name
/// `-text` prints, by bit number.
pub(crate) const NS_CERT_TYPE_BITS: [(&str, &str); 8] = [
    ("client", "SSL Client"),
    ("server", "SSL Server"),
    ("email", "S/MIME"),
    ("objsign", "Object Signing"),
    ("reserved", "Unused"),
    ("sslCA", "SSL CA"),
    ("emailCA", "S/MIME CA"),
    ("objCA", "Object Signing CA"),
];

/// Netscape Cert Type.
///
/// # Errors
///
/// [`Error::Unsupported`] for a BIT STRING OpenSSL fails to decode, DER
/// errors for another type or trailing data.
pub(super) fn cert_type(ext: &Extension<'_>) -> Result<Printed> {
    let types = named_bits(ext.value, &NS_CERT_TYPE_BITS)?;
    Ok(values_or_raw(types))
}

/// One of the IA5String extensions.
///
/// # Errors
///
/// [`Error::Unsupported`] for a value that is not an IA5String, DER errors
/// for trailing data.
pub(super) fn ia5_string(ext: &Extension<'_>) -> Result<Printed> {
    let mut r = Reader::new(ext.value);
    let string = r.read()?;
    r.finish()?;
    if string.octet_opt() != Some(tag::IA5_STRING) {
        return Err(Error::unsupported(
            "Netscape extension that is not an IA5String",
        ));
    }
    let text: Vec<u8> = string
        .value()
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect();
    Ok(if string.value().is_empty() {
        Printed::Raw
    } else {
        Printed::Line(text)
    })
}

#[cfg(test)]
mod tests;
