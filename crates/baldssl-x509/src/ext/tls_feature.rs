//! TLS Feature ([RFC 7633]), printed as `i2v_TLS_FEATURE`
//! (`crypto/x509/v3_tlsf.c`) prints it: on one line, each feature by its
//! name where OpenSSL knows it, by its number otherwise.
//!
//! OpenSSL decodes the value, a SEQUENCE OF INTEGER, before printing it,
//! and prints the contents raw where that fails; the printer here refuses
//! ([`baldssl_core::Error::Unsupported`]) instead. An empty list gives no value, and
//! OpenSSL prints the contents raw, which the printer reproduces. A number
//! outside a `long`, which `ASN1_INTEGER_get` fails on, prints the same
//! text, but OpenSSL 4.1 writes the failure to standard error, so the
//! printer refuses it. The text is the same in every release line.
//!
//! [RFC 7633]: https://www.rfc-editor.org/rfc/rfc7633

use baldssl_core::{
    der::{Integer, Reader, tag},
    text::Text,
};

use super::{Value, bare, integer_to_string, single_sequence, values_or_raw};
use crate::{
    cert::Extension,
    error::{Error, Result},
};

/// `TLSEXT_TYPE_status_request`, 5 in the TLS ExtensionType registry
/// ([RFC 6066 section 8]).
///
/// [RFC 6066 section 8]: https://www.rfc-editor.org/rfc/rfc6066#section-8
const STATUS_REQUEST: i64 = 5;
/// `TLSEXT_TYPE_status_request_v2`, 17 ([RFC 6961 section 2.2]).
///
/// [RFC 6961 section 2.2]: https://www.rfc-editor.org/rfc/rfc6961#section-2.2
const STATUS_REQUEST_V2: i64 = 17;

/// `tls_feature_tbl` (`crypto/x509/v3_tlsf.c`): the TLS extensions
/// `i2v_TLS_FEATURE` names, by their number.
const FEATURE_NAMES: [(i64, &str); 2] = [
    (STATUS_REQUEST, "status_request"),
    (STATUS_REQUEST_V2, "status_request_v2"),
];

/// The refusal where OpenSSL's decoding fails, or where 4.1 writes an
/// error.
fn malformed() -> Error {
    Error::unsupported("malformed TLS Feature")
}

/// A TLS feature: the number of a TLS extension, within a `long`.
struct Feature(Integer);

impl TryFrom<&mut Reader<'_>> for Feature {
    type Error = Error;

    /// The next feature of the list: an INTEGER `c2i_ASN1_INTEGER` accepts,
    /// whose value fits a `long` (OpenSSL 4.1 writes `ASN1_INTEGER_get`'s
    /// error on another).
    fn try_from(features: &mut Reader<'_>) -> Result<Self> {
        let feature = features.expect(tag::INTEGER).map_err(|_| malformed())?;
        let number =
            Integer::parse(feature.value()).map_err(|_| malformed())?;
        number.to_i64_opt().ok_or_else(malformed)?;
        Ok(Feature(number))
    }
}

impl Feature {
    /// The value `i2v_TLS_FEATURE` gives: the name from [`FEATURE_NAMES`],
    /// or `i2s_ASN1_INTEGER` of the number.
    fn value(&self) -> Value {
        // `try_from` checked that the number fits: the fallback names no
        // feature and is never taken.
        let id = self.0.to_i64_opt().unwrap_or(i64::MIN);
        let text = FEATURE_NAMES
            .iter()
            .find(|(known, _)| *known == id)
            .map_or_else(
                || integer_to_string(&self.0),
                |(_, name)| (*name).to_string(),
            );
        bare(text)
    }
}

/// TLS Feature (`TLSFeatures ::= SEQUENCE OF INTEGER`, [RFC 7633 section
/// 6]), with its contents for the raw fallback.
///
/// [RFC 7633 section 6]: https://www.rfc-editor.org/rfc/rfc7633#section-6
struct TlsFeature<'a> {
    /// The extension's contents.
    value: &'a [u8],
    /// The features.
    features: Vec<Feature>,
}

impl<'a> TryFrom<&'a [u8]> for TlsFeature<'a> {
    type Error = Error;

    fn try_from(value: &'a [u8]) -> Result<Self> {
        let mut reader = single_sequence(value)?;
        let mut features = Vec::new();
        while !reader.is_empty() {
            features.push(Feature::try_from(&mut reader)?);
        }
        Ok(TlsFeature { value, features })
    }
}

/// The text `i2v_TLS_FEATURE` gives at `indent`, on one line; the raw
/// contents for an empty list.
impl Text for TlsFeature<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let values: Vec<Value> =
            self.features.iter().map(Feature::value).collect();
        Ok(values_or_raw(self.value, &values, indent))
    }
}

/// The text of TLS Feature at `indent`: the value decoded, then its text.
pub(super) fn tls_feature(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Vec<u8>> {
    TlsFeature::try_from(ext.value)?.to_text(indent)
}

#[cfg(test)]
mod tests;
