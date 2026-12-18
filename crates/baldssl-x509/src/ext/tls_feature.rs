//! TLS Feature ([RFC 7633]), printed as `i2v_TLS_FEATURE`
//! (`crypto/x509/v3_tlsf.c`) prints it: on one line, each feature by its
//! name where OpenSSL knows it, by its number otherwise.
//!
//! OpenSSL decodes the value, a SEQUENCE OF INTEGER, before printing it,
//! and prints the contents raw where that fails; the printer here refuses
//! ([`Error::Unsupported`]) instead. An empty list gives no value, and
//! OpenSSL prints the contents raw, which the printer reproduces. A number
//! outside a `long`, which `ASN1_INTEGER_get` fails on, prints the same
//! text, but OpenSSL 4.1 writes the failure to standard error, so the
//! printer refuses it. The text is the same in every release line.
//!
//! [RFC 7633]: https://www.rfc-editor.org/rfc/rfc7633

use baldssl_core::{
    Error, Result,
    der::{Integer, tag},
};

use super::{
    Printed, Value, integer_to_string, single_sequence, values_or_raw,
};
use crate::cert::Extension;

/// `tls_feature_tbl` (`crypto/x509/v3_tlsf.c`): the TLS extensions
/// `i2v_TLS_FEATURE` names, by their number in the TLS ExtensionType
/// registry: `status_request` ([RFC 6066 section 8]) and
/// `status_request_v2` ([RFC 6961 section 2.2]).
///
/// [RFC 6066 section 8]: https://www.rfc-editor.org/rfc/rfc6066#section-8
/// [RFC 6961 section 2.2]: https://www.rfc-editor.org/rfc/rfc6961#section-2.2
const FEATURE_NAMES: [(i64, &str); 2] =
    [(5, "status_request"), (17, "status_request_v2")];

/// The refusal where OpenSSL's decoding fails, or where 4.1 writes an
/// error.
fn malformed() -> Error {
    Error::unsupported("malformed TLS Feature")
}

/// TLS Feature: `i2v_TLS_FEATURE`, each feature's name from
/// [`FEATURE_NAMES`], or `i2s_ASN1_INTEGER` of its number.
pub(super) fn tls_feature(ext: &Extension<'_>) -> Result<Printed> {
    let mut features = single_sequence(ext.value)?;
    let mut values = Vec::new();
    while !features.is_empty() {
        let feature = features.expect(tag::INTEGER).map_err(|_| malformed())?;
        let number =
            Integer::parse(feature.value()).map_err(|_| malformed())?;
        let id = number.to_i64_opt().ok_or_else(malformed)?;
        let text = FEATURE_NAMES
            .iter()
            .find(|(known, _)| *known == id)
            .map_or_else(
                || integer_to_string(&number),
                |(_, name)| (*name).to_string(),
            );
        values.push(Value {
            name: None,
            value: Some(text.into_bytes()),
        });
    }
    Ok(values_or_raw(values))
}

#[cfg(test)]
mod tests;
