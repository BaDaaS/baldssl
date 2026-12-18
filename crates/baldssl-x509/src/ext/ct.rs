//! Certificate Transparency ([RFC 6962]): the Signed Certificate Timestamp
//! (SCT) lists of a certificate and of an OCSP response, printed as
//! `i2r_SCT_LIST` writes them (`SCT_LIST_print`, `crypto/ct/ct_prn.c`),
//! and the precertificate poison, printed as `i2s_poison` writes it
//! (`crypto/ct/ct_x509v3.c`).
//!
//! An SCT list is an OCTET STRING holding a TLS-encoded
//! `SignedCertificateTimestampList` ([RFC 6962 section 3.3]): big-endian
//! lengths of two octets, before the list and before each SCT. A version 1
//! SCT is its version (one octet), its log's ID (32 octets), its timestamp
//! (milliseconds since the Unix epoch, eight octets, big-endian), its
//! extensions (two octets of length, then the octets) and its
//! `digitally-signed` signature: a hash and a signature algorithm (one
//! octet each, [RFC 5246 section 7.4.1.4.1]), then two octets of length
//! and the signature.
//!
//! OpenSSL decodes the list with `o2i_SCT_LIST` (`crypto/ct/ct_oct.c`)
//! before printing it. It keeps an SCT of another version whole, and of a
//! version 1 SCT it ignores what follows the signature. Where the decoding
//! fails, OpenSSL prints the contents raw and writes the errors to
//! standard error; the printer here refuses ([`Error::Unsupported`]).
//!
//! `timestamp_print` converts the timestamp with
//! `ASN1_GENERALIZEDTIME_adj`, passing the day count as an `int`, so a
//! count from 2^31 days on wraps modulo 2^32: a timestamp 2^32 + 20000 days
//! after the epoch prints as 2024-10-04. The printer reproduces that. Where
//! the conversion fails, after the end of 9999, OpenSSL prints no time at
//! all, which the printer reproduces too. Where the wrapped count is
//! negative, a time before 1970, the printer refuses: the release lines
//! differ there (`OPENSSL_gmtime_adj`, `crypto/o_time.c`, converts only
//! the years 1900 to 9999 in OpenSSL 3.0 and 3.5; 4.1 converts from the
//! year 0), and baldssl's
//! [`Time`] starts at the epoch. The text is otherwise the same in every
//! release line.
//!
//! [RFC 6962]: https://www.rfc-editor.org/rfc/rfc6962
//! [RFC 6962 section 3.3]: https://www.rfc-editor.org/rfc/rfc6962#section-3.3
//! [RFC 5246 section 7.4.1.4.1]: https://www.rfc-editor.org/rfc/rfc5246#section-7.4.1.4.1

use baldssl_core::{
    Error, Result,
    der::{Reader, Time, tag},
};

use super::Printed;
use crate::{
    cert::Extension,
    objects,
    oid::{ECDSA_WITH_SHA256, SHA256_WITH_RSA_ENCRYPTION},
    text::time_rfc822_with_fraction,
};

/// `SCT_VERSION_V1`, the only version OpenSSL decodes ([RFC 6962 section
/// 3.2]).
///
/// [RFC 6962 section 3.2]: https://www.rfc-editor.org/rfc/rfc6962#section-3.2
const SCT_VERSION_V1: u8 = 0;

/// `CT_V1_HASHLEN`: the octets of a log's ID, a SHA-256 hash of its key.
const LOG_ID_OCTETS: usize = 32;

/// `MAX_SCT_LIST_SIZE` (`crypto/ct/ct_local.h`): the longest list, with its
/// length, `o2i_SCT_LIST` decodes.
const MAX_SCT_LIST_SIZE: usize = 65_535;

/// `TLSEXT_hash_sha256` ([RFC 5246 section 7.4.1.4.1]), the only hash
/// `SCT_get_signature_nid` knows.
///
/// [RFC 5246 section 7.4.1.4.1]: https://www.rfc-editor.org/rfc/rfc5246#section-7.4.1.4.1
const HASH_SHA256: u8 = 4;
/// `TLSEXT_signature_rsa`.
const SIGNATURE_RSA: u8 = 1;
/// `TLSEXT_signature_ecdsa`.
const SIGNATURE_ECDSA: u8 = 3;

/// The octets `o2i_SCT_signature` requires more than of a signature: its
/// two algorithm octets and its two octets of length (an empty signature
/// is refused, `len <= 4`).
const SIGNATURE_HEADER_OCTETS: usize = 4;

/// Milliseconds in a day: `timestamp_print` divides by it for the days it
/// passes `ASN1_GENERALIZEDTIME_adj`.
const MS_PER_DAY: u64 = 86_400_000;
/// Milliseconds in a second.
const MS_PER_SECOND: u64 = 1_000;
/// Seconds in a day.
const SECONDS_PER_DAY: u64 = 86_400;

/// The octets `BIO_hex_string` writes on each line, as `SCT_print` calls
/// it.
const HEX_WIDTH: usize = 16;
/// The spaces `SCT_print` adds to an SCT's indentation for its fields.
const FIELD_STEP: usize = 4;
/// The spaces `SCT_print` adds to an SCT's indentation for the lines a hex
/// dump continues on, under the field's value.
const HEX_STEP: usize = 16;

/// What `i2s_poison` writes for the precertificate poison.
const POISON_TEXT: &str = "NULL";

/// The refusal where OpenSSL's decoding fails and it prints the contents
/// raw.
fn malformed() -> Error {
    Error::unsupported("malformed SCT list")
}

/// The signature algorithms `SCT_get_signature_nid` knows, the only ones
/// `o2i_SCT_signature` accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SctSignature {
    /// SHA-256 and ECDSA.
    EcdsaSha256,
    /// SHA-256 and RSA (PKCS #1 v1.5).
    RsaSha256,
}

impl SctSignature {
    /// The algorithm of a hash octet and a signature octet, `None` for
    /// those `SCT_get_signature_nid` does not know.
    fn from_octets_opt(hash: u8, signature: u8) -> Option<Self> {
        match (hash, signature) {
            (HASH_SHA256, SIGNATURE_ECDSA) => Some(SctSignature::EcdsaSha256),
            (HASH_SHA256, SIGNATURE_RSA) => Some(SctSignature::RsaSha256),
            _ => None,
        }
    }

    /// `OBJ_nid2ln` of the algorithm's NID.
    fn long_name(self) -> Result<String> {
        let oid = match self {
            SctSignature::EcdsaSha256 => ECDSA_WITH_SHA256,
            SctSignature::RsaSha256 => SHA256_WITH_RSA_ENCRYPTION,
        };
        objects::long_name(&oid.as_oid())
    }
}

/// Splits a big-endian length of two octets from the front of `bytes`.
fn length_prefix_opt(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    Some((usize::from(u16::from_be_bytes(*length)), rest))
}

/// `BIO_hex_string(out, indent, 16, data, len)`: the octets as upper-case
/// hex separated by `:`, a `:` and a newline after each sixteenth, each
/// line after the first at `indent`; nothing for none.
fn hex_string(out: &mut Vec<u8>, indent: usize, data: &[u8]) {
    let pad = " ".repeat(indent);
    let Some((last, init)) = data.split_last() else {
        return;
    };
    let mut column: usize = 0;
    for (i, octet) in init.iter().enumerate() {
        if i > 0 && column == 0 {
            out.extend_from_slice(pad.as_bytes());
        }
        out.extend_from_slice(format!("{octet:02X}:").as_bytes());
        column = column.saturating_add(1);
        if column >= HEX_WIDTH {
            column = 0;
            out.push(b'\n');
        }
    }
    if !init.is_empty() && column == 0 {
        out.extend_from_slice(pad.as_bytes());
    }
    out.extend_from_slice(format!("{last:02X}").as_bytes());
}

/// `timestamp_print`: the time `timestamp` milliseconds after the epoch,
/// through `ASN1_GENERALIZEDTIME_adj` with the day count cast to an `int`
/// (kept to its low 32 bits, as two's complement), with three digits of
/// milliseconds; nothing after the end of 9999, where the conversion
/// fails.
///
/// # Errors
///
/// [`Error::Unsupported`] where the wrapped day count is negative.
fn timestamp_text(timestamp: u64) -> Result<String> {
    let low_bits = (timestamp / MS_PER_DAY).to_be_bytes();
    // The last four octets of eight: the split always succeeds.
    let (_, low) = low_bits.split_last_chunk::<4>().unwrap_or((&[], &[0; 4]));
    let days = u64::try_from(i32::from_be_bytes(*low)).map_err(|_| {
        Error::unsupported("SCT timestamp whose day count wraps below 1970")
    })?;
    let seconds = days
        .saturating_mul(SECONDS_PER_DAY)
        .saturating_add(timestamp % MS_PER_DAY / MS_PER_SECOND);
    if seconds > Time::LAST_UNIX_SECOND {
        return Ok(String::new());
    }
    let millis = timestamp % MS_PER_SECOND;
    let time = Time::from_unix_seconds(seconds);
    Ok(time_rfc822_with_fraction(&time, &format!(".{millis:03}")))
}

/// `SCT_print` of one SCT, from its TLS encoding, at `indent`.
fn print_sct(out: &mut Vec<u8>, sct: &[u8], indent: usize) -> Result<()> {
    let pad = " ".repeat(indent);
    let field = " ".repeat(indent.saturating_add(FIELD_STEP));
    let hex_indent = indent.saturating_add(HEX_STEP);
    let (&version, body) = sct.split_first().ok_or_else(malformed)?;
    out.extend_from_slice(pad.as_bytes());
    out.extend_from_slice(b"Signed Certificate Timestamp:\n");
    out.extend_from_slice(field.as_bytes());
    out.extend_from_slice(b"Version   : ");
    if version != SCT_VERSION_V1 {
        out.extend_from_slice(b"unknown\n");
        out.extend_from_slice(" ".repeat(hex_indent).as_bytes());
        hex_string(out, hex_indent, sct);
        return Ok(());
    }
    let (log_id, rest) = body
        .split_first_chunk::<LOG_ID_OCTETS>()
        .ok_or_else(malformed)?;
    let (timestamp, rest) =
        rest.split_first_chunk::<8>().ok_or_else(malformed)?;
    let (extensions_len, rest) =
        length_prefix_opt(rest).ok_or_else(malformed)?;
    let (extensions, rest) = rest
        .split_at_checked(extensions_len)
        .ok_or_else(malformed)?;
    if rest.len() <= SIGNATURE_HEADER_OCTETS {
        return Err(malformed());
    }
    let (&[hash, signature], rest) =
        rest.split_first_chunk::<2>().ok_or_else(malformed)?;
    let algorithm =
        SctSignature::from_octets_opt(hash, signature).ok_or_else(malformed)?;
    let (signature_len, rest) =
        length_prefix_opt(rest).ok_or_else(malformed)?;
    // What follows the signature is ignored, as `o2i_SCT` skips it.
    let (signature, _) =
        rest.split_at_checked(signature_len).ok_or_else(malformed)?;
    let timestamp = timestamp_text(u64::from_be_bytes(*timestamp))?;
    out.extend_from_slice(b"v1 (0x0)\n");
    out.extend_from_slice(field.as_bytes());
    out.extend_from_slice(b"Log ID    : ");
    hex_string(out, hex_indent, log_id);
    out.push(b'\n');
    out.extend_from_slice(field.as_bytes());
    out.extend_from_slice(b"Timestamp : ");
    out.extend_from_slice(timestamp.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(field.as_bytes());
    out.extend_from_slice(b"Extensions: ");
    if extensions.is_empty() {
        out.extend_from_slice(b"none");
    } else {
        hex_string(out, hex_indent, extensions);
    }
    out.push(b'\n');
    out.extend_from_slice(field.as_bytes());
    out.extend_from_slice(b"Signature : ");
    out.extend_from_slice(algorithm.long_name()?.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(field.as_bytes());
    out.extend_from_slice(b"            ");
    hex_string(out, hex_indent, signature);
    Ok(())
}

/// An SCT list: `i2r_SCT_LIST`, each SCT at `indent`, separated by
/// newlines; nothing for none.
pub(super) fn sct_list(ext: &Extension<'_>, indent: usize) -> Result<Printed> {
    let mut r = Reader::new(ext.value);
    let octets = r.expect(tag::OCTET_STRING).map_err(|_| malformed())?;
    r.finish()?;
    let list = octets.value();
    if list.len() > MAX_SCT_LIST_SIZE {
        return Err(malformed());
    }
    let (list_len, mut rest) = length_prefix_opt(list).ok_or_else(malformed)?;
    if list_len != rest.len() {
        return Err(malformed());
    }
    let mut out = Vec::new();
    let mut first = true;
    while !rest.is_empty() {
        let (sct_len, tail) = length_prefix_opt(rest).ok_or_else(malformed)?;
        if sct_len == 0 {
            return Err(malformed());
        }
        let (sct, tail) =
            tail.split_at_checked(sct_len).ok_or_else(malformed)?;
        if !first {
            out.push(b'\n');
        }
        first = false;
        print_sct(&mut out, sct, indent)?;
        rest = tail;
    }
    Ok(Printed::Written(out))
}

/// The precertificate poison: a NULL, which `i2s_poison` prints as `NULL`.
pub(super) fn precertificate_poison(ext: &Extension<'_>) -> Result<Printed> {
    let mut r = Reader::new(ext.value);
    let null = r.expect(tag::NULL).map_err(|_| malformed())?;
    r.finish()?;
    if !null.value().is_empty() {
        return Err(Error::unsupported("malformed precertificate poison"));
    }
    Ok(Printed::Line(POISON_TEXT.as_bytes().to_vec()))
}

#[cfg(test)]
mod tests;
