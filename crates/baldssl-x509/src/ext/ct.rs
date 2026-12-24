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
//! standard error; the decoding here refuses
//! ([`baldssl_core::Error::Unsupported`]). Each object (the list, an SCT,
//! its timestamp, the poison) is decoded once into its type, with one
//! [`Text`] impl.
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
    der::{Reader, Time, tag},
    hex::bio_hex_string,
    text::Text,
};

use super::line_text;
use crate::{
    cert::Extension,
    error::{Error, Result},
    objects::ObjectNames,
    oid::{ECDSA_WITH_SHA256, SHA256_WITH_RSA_ENCRYPTION},
    text::{DateFormat, print_time},
};

/// `SCT_VERSION_V1`, the only version OpenSSL decodes ([RFC 6962 section
/// 3.2]).
///
/// [RFC 6962 section 3.2]: https://www.rfc-editor.org/rfc/rfc6962#section-3.2
const SCT_VERSION_V1: u8 = 0;

/// `CT_V1_HASHLEN`: the octets of a log's ID, a SHA-256 hash of its key.
const LOG_ID_OCTETS: usize = 32;

/// The octets of an SCT's timestamp, a big-endian count of milliseconds.
const TIMESTAMP_OCTETS: usize = 8;

/// The octets of a TLS length prefix, a big-endian `uint16`.
const LENGTH_OCTETS: usize = 2;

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
        // Both algorithms have the same identifier on every release line.
        ObjectNames::TABLE.long_name(&oid.as_oid())
    }
}

/// Splits a big-endian length of two octets from the front of `bytes`.
fn length_prefix_opt(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<LENGTH_OCTETS>()?;
    Some((usize::from(u16::from_be_bytes(*length)), rest))
}

/// `BIO_hex_string` of `data` as `SCT_print` calls it: 16 octets a line,
/// each line after the first at `indent`.
fn hex_text(data: &[u8], indent: usize) -> Vec<u8> {
    bio_hex_string(data, indent, HEX_WIDTH).into_bytes()
}

/// An SCT's timestamp: milliseconds after the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SctTimestamp(u64);

/// The text `timestamp_print` writes: the time through
/// `ASN1_GENERALIZEDTIME_adj` with the day count cast to an `int` (kept to
/// its low 32 bits, as two's complement), with three digits of
/// milliseconds; nothing after the end of 9999, where the conversion fails.
///
/// # Errors
///
/// [`baldssl_core::Error::Unsupported`] where the wrapped day count is
/// negative.
impl Text for SctTimestamp {
    type Layout = ();
    type Error = Error;

    fn to_text(&self, (): ()) -> Result<Vec<u8>> {
        let timestamp = self.0;
        let low_bits = (timestamp / MS_PER_DAY).to_be_bytes();
        // The last four octets of eight: the split always succeeds.
        let (_, low) =
            low_bits.split_last_chunk::<4>().unwrap_or((&[], &[0; 4]));
        let days = u64::try_from(i32::from_be_bytes(*low)).map_err(|_| {
            Error::unsupported("SCT timestamp whose day count wraps below 1970")
        })?;
        let seconds = days
            .saturating_mul(SECONDS_PER_DAY)
            .saturating_add(timestamp % MS_PER_DAY / MS_PER_SECOND);
        // After 9999 OpenSSL's ASN1_TIME_adj fails and nothing is printed.
        let Some(time) = Time::from_unix_seconds_opt(seconds) else {
            return Ok(Vec::new());
        };
        let millis = timestamp % MS_PER_SECOND;
        Ok(
            print_time(&time, DateFormat::Rfc822, &format!(".{millis:03}"))
                .into_bytes(),
        )
    }
}

/// A version 1 SCT's fields ([RFC 6962 section 3.2]), as `o2i_SCT` decodes
/// them.
///
/// [RFC 6962 section 3.2]: https://www.rfc-editor.org/rfc/rfc6962#section-3.2
struct SctV1<'a> {
    /// `LogID`.
    log_id: &'a [u8; LOG_ID_OCTETS],
    /// The timestamp.
    timestamp: SctTimestamp,
    /// `CtExtensions`.
    extensions: &'a [u8],
    /// The signature's algorithm.
    algorithm: SctSignature,
    /// The signature.
    signature: &'a [u8],
}

/// A Signed Certificate Timestamp, by its version: OpenSSL decodes version
/// 1 and keeps another whole.
enum Sct<'a> {
    /// Version 1.
    V1(SctV1<'a>),
    /// Another version: the SCT's octets.
    Unknown(&'a [u8]),
}

impl<'a> TryFrom<&'a [u8]> for Sct<'a> {
    type Error = Error;

    fn try_from(sct: &'a [u8]) -> Result<Self> {
        let (&version, body) = sct.split_first().ok_or_else(malformed)?;
        if version != SCT_VERSION_V1 {
            return Ok(Sct::Unknown(sct));
        }
        let (log_id, rest) = body
            .split_first_chunk::<LOG_ID_OCTETS>()
            .ok_or_else(malformed)?;
        let (timestamp, rest) = rest
            .split_first_chunk::<TIMESTAMP_OCTETS>()
            .ok_or_else(malformed)?;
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
        let algorithm = SctSignature::from_octets_opt(hash, signature)
            .ok_or_else(malformed)?;
        let (signature_len, rest) =
            length_prefix_opt(rest).ok_or_else(malformed)?;
        // What follows the signature is ignored, as `o2i_SCT` skips it.
        let (signature, _) =
            rest.split_at_checked(signature_len).ok_or_else(malformed)?;
        Ok(Sct::V1(SctV1 {
            log_id,
            timestamp: SctTimestamp(u64::from_be_bytes(*timestamp)),
            extensions,
            algorithm,
            signature,
        }))
    }
}

/// The text `SCT_print` writes for an SCT at `indent`: its heading, then
/// its fields four spaces further in, their hex dumps continuing sixteen
/// spaces further in; for another version, `unknown` and the SCT's octets.
impl Text for Sct<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let field = " ".repeat(indent.saturating_add(FIELD_STEP));
        let hex_indent = indent.saturating_add(HEX_STEP);
        let mut out = " ".repeat(indent).into_bytes();
        out.extend_from_slice(b"Signed Certificate Timestamp:\n");
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(b"Version   : ");
        let sct = match self {
            Sct::Unknown(octets) => {
                out.extend_from_slice(b"unknown\n");
                out.extend_from_slice(" ".repeat(hex_indent).as_bytes());
                out.extend(hex_text(octets, hex_indent));
                return Ok(out);
            }
            Sct::V1(sct) => sct,
        };
        let timestamp = sct.timestamp.to_text(())?;
        out.extend_from_slice(b"v1 (0x0)\n");
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(b"Log ID    : ");
        out.extend(hex_text(sct.log_id, hex_indent));
        out.push(b'\n');
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(b"Timestamp : ");
        out.extend(timestamp);
        out.push(b'\n');
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(b"Extensions: ");
        if sct.extensions.is_empty() {
            out.extend_from_slice(b"none");
        } else {
            out.extend(hex_text(sct.extensions, hex_indent));
        }
        out.push(b'\n');
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(b"Signature : ");
        out.extend_from_slice(sct.algorithm.long_name()?.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(b"            ");
        out.extend(hex_text(sct.signature, hex_indent));
        Ok(out)
    }
}

/// A `SignedCertificateTimestampList` ([RFC 6962 section 3.3]), from the
/// contents of the extension: an OCTET STRING holding the TLS encoding.
///
/// [RFC 6962 section 3.3]: https://www.rfc-editor.org/rfc/rfc6962#section-3.3
struct SctList<'a>(Vec<Sct<'a>>);

impl<'a> TryFrom<&'a [u8]> for SctList<'a> {
    type Error = Error;

    fn try_from(value: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(value);
        let octets = r.expect(tag::OCTET_STRING).map_err(|_| malformed())?;
        r.finish()?;
        let list = octets.value();
        if list.len() > MAX_SCT_LIST_SIZE {
            return Err(malformed());
        }
        let (list_len, mut rest) =
            length_prefix_opt(list).ok_or_else(malformed)?;
        if list_len != rest.len() {
            return Err(malformed());
        }
        let mut scts = Vec::new();
        while !rest.is_empty() {
            let (sct_len, tail) =
                length_prefix_opt(rest).ok_or_else(malformed)?;
            if sct_len == 0 {
                return Err(malformed());
            }
            let (sct, tail) =
                tail.split_at_checked(sct_len).ok_or_else(malformed)?;
            scts.push(Sct::try_from(sct)?);
            rest = tail;
        }
        Ok(SctList(scts))
    }
}

/// The text `i2r_SCT_LIST` writes: each SCT at `indent`, separated by
/// newlines; nothing for none.
impl Text for SctList<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (i, sct) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(b'\n');
            }
            out.extend(sct.to_text(indent)?);
        }
        Ok(out)
    }
}

/// The precertificate poison ([RFC 6962 section 3.1]): a NULL.
///
/// [RFC 6962 section 3.1]: https://www.rfc-editor.org/rfc/rfc6962#section-3.1
struct PrecertificatePoison;

impl TryFrom<&[u8]> for PrecertificatePoison {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self> {
        let mut r = Reader::new(value);
        let null = r.expect(tag::NULL).map_err(|_| malformed())?;
        r.finish()?;
        if !null.value().is_empty() {
            return Err(Error::unsupported("malformed precertificate poison"));
        }
        Ok(PrecertificatePoison)
    }
}

/// The text `i2s_poison` writes at `indent`: `NULL`.
impl Text for PrecertificatePoison {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        Ok(line_text(indent, POISON_TEXT.as_bytes()))
    }
}

/// The text of an SCT list at `indent`: the value decoded, then its text.
pub(super) fn sct_list(ext: &Extension<'_>, indent: usize) -> Result<Vec<u8>> {
    SctList::try_from(ext.value)?.to_text(indent)
}

/// The text of the precertificate poison at `indent`: the value decoded,
/// then its text.
pub(super) fn precertificate_poison(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Vec<u8>> {
    PrecertificatePoison::try_from(ext.value)?.to_text(indent)
}

#[cfg(test)]
mod tests;
