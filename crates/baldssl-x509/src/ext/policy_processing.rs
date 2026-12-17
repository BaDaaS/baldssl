//! The extensions that steer certificate policy processing ([RFC 5280
//! section 6.1]): Policy Mappings ([section 4.2.1.5]), Policy Constraints
//! ([section 4.2.1.11]) and Inhibit anyPolicy ([section 4.2.1.14]),
//! printed as OpenSSL prints them (`crypto/x509/v3_pmaps.c`,
//! `v3_pcons.c` and `v3_int.c`).
//!
//! OpenSSL decodes each value with its template before printing it. Where
//! that fails it prints the contents raw and writes the decoding errors to
//! standard error; the printer here refuses ([`Error::Unsupported`])
//! instead. Where the decoding succeeds but the `i2v` method returns no
//! value (an empty Policy Mappings or Policy Constraints, which RFC 5280
//! forbids), `X509V3_EXT_print` fails without an error and OpenSSL prints
//! the contents raw, which the printer reproduces ([`Printed::Raw`]). The
//! text is the same in every release line baldssl supports.
//!
//! [RFC 5280 section 6.1]: https://www.rfc-editor.org/rfc/rfc5280#section-6.1
//! [section 4.2.1.5]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
//! [section 4.2.1.11]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
//! [section 4.2.1.14]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14

use baldssl_core::{
    Error, Result,
    der::{Integer, Oid, Reader, Tlv, tag},
};

use super::{Printed, Value, ValueLayout, integer_to_string, single_sequence};
use crate::{cert::Extension, objects};

/// `PolicyConstraints`' fields, IMPLICIT INTEGERs: `requireExplicitPolicy
/// [0]`.
const REQUIRE_EXPLICIT_POLICY: u8 = tag::context(0);
/// `inhibitPolicyMapping [1]`.
const INHIBIT_POLICY_MAPPING: u8 = tag::context(1);

/// The size of the buffers `i2v_POLICY_MAPPINGS` gives `i2t_ASN1_OBJECT`
/// for each policy (`char obj_tmp1[80]`, `crypto/x509/v3_pmaps.c`): a
/// policy's text is cut to one byte less, for the NUL.
const MAPPING_POLICY_BUFFER: usize = 80;

/// The refusal where OpenSSL's decoding fails and it prints the contents
/// raw.
fn malformed() -> Error {
    Error::unsupported("malformed policy extension")
}

/// The text of an INTEGER's contents as `i2s_ASN1_INTEGER` writes it,
/// where `c2i_ASN1_INTEGER` accepts them (not empty, minimal).
fn integer_text(contents: &[u8]) -> Result<String> {
    let int = Integer::parse(contents).map_err(|_| malformed())?;
    Ok(integer_to_string(&int))
}

/// A list `i2v` returns, or the raw contents where it returns none.
fn values_or_raw(values: Vec<Value>) -> Printed {
    if values.is_empty() {
        Printed::Raw
    } else {
        Printed::Values {
            values,
            layout: ValueLayout::OneLine,
        }
    }
}

/// `i2t_ASN1_OBJECT` into `i2v_POLICY_MAPPINGS`' buffer: the long name or
/// the dotted form, cut to 79 characters.
fn mapping_policy(policy: &Tlv<'_>) -> Result<String> {
    if policy.octet_opt() != Some(tag::OID) {
        return Err(malformed());
    }
    let oid = Oid::parse(policy.value()).map_err(|_| malformed())?;
    let mut text = objects::long_name(&oid)?;
    text.truncate(MAPPING_POLICY_BUFFER.saturating_sub(1));
    Ok(text)
}

/// Policy Mappings: `i2v_POLICY_MAPPINGS`, on one line, each mapping as
/// `issuerDomainPolicy:subjectDomainPolicy`.
pub(super) fn policy_mappings(ext: &Extension<'_>) -> Result<Printed> {
    let mut mappings = single_sequence(ext.value)?;
    let mut values = Vec::new();
    while !mappings.is_empty() {
        let mut mapping = mappings.sequence().map_err(|_| malformed())?;
        let issuer = mapping_policy(&mapping.read().map_err(|_| malformed())?)?;
        let subject =
            mapping_policy(&mapping.read().map_err(|_| malformed())?)?;
        mapping.finish().map_err(|_| malformed())?;
        values.push(Value {
            name: Some(issuer),
            value: Some(subject),
        });
    }
    Ok(values_or_raw(values))
}

/// Policy Constraints: `i2v_POLICY_CONSTRAINTS`, on one line,
/// `Require Explicit Policy:` and `Inhibit Policy Mapping:` each with its
/// number where the field is present.
pub(super) fn policy_constraints(ext: &Extension<'_>) -> Result<Printed> {
    let mut constraints = single_sequence(ext.value)?;
    let mut values = Vec::new();
    for (field, name) in [
        (REQUIRE_EXPLICIT_POLICY, "Require Explicit Policy"),
        (INHIBIT_POLICY_MAPPING, "Inhibit Policy Mapping"),
    ] {
        if let Some(skip) =
            constraints.optional(field).map_err(|_| malformed())?
        {
            values.push(Value {
                name: Some(name.to_string()),
                value: Some(integer_text(skip.value())?),
            });
        }
    }
    constraints.finish().map_err(|_| malformed())?;
    Ok(values_or_raw(values))
}

/// Inhibit anyPolicy: `i2s_ASN1_INTEGER` of its `SkipCerts`.
pub(super) fn inhibit_any_policy(ext: &Extension<'_>) -> Result<Printed> {
    let mut r = Reader::new(ext.value);
    let skip = r.expect(tag::INTEGER).map_err(|_| malformed())?;
    r.finish()?;
    Ok(Printed::Line(integer_text(skip.value())?))
}

#[cfg(test)]
mod tests;
