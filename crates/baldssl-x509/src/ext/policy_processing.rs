//! The extensions that steer certificate policy processing ([RFC 5280
//! section 6.1]): Policy Mappings ([section 4.2.1.5]), Policy Constraints
//! ([section 4.2.1.11]) and Inhibit anyPolicy ([section 4.2.1.14]),
//! printed as OpenSSL prints them (`crypto/x509/v3_pmaps.c`,
//! `v3_pcons.c` and `v3_int.c`).
//!
//! OpenSSL decodes each value with its template before printing it. Where
//! that fails it prints the contents raw and writes the decoding errors to
//! standard error; the printer here refuses
//! ([`baldssl_core::Error::Unsupported`]) instead. Where the decoding
//! succeeds but the `i2v` method returns no value (an empty Policy
//! Mappings or Policy Constraints, which RFC 5280 forbids),
//! `X509V3_EXT_print` fails without an error and OpenSSL prints the
//! contents raw, which the printer reproduces. The
//! text is the same in every release line baldssl supports.
//!
//! [RFC 5280 section 6.1]: https://www.rfc-editor.org/rfc/rfc5280#section-6.1
//! [section 4.2.1.5]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
//! [section 4.2.1.11]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
//! [section 4.2.1.14]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14

use baldssl_core::{
    der::{Integer, Oid, Reader, Tlv, tag},
    text::Text,
};

use super::{
    Value, ValueLayout, bare, integer_to_string, line_text, named, raw_text,
    single_sequence, value_list_text,
};
use crate::{
    cert::Extension,
    error::{Error, Result},
    objects,
};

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

/// An INTEGER's contents where `c2i_ASN1_INTEGER` accepts them (not
/// empty, minimal).
fn integer(contents: &[u8]) -> Result<Integer> {
    Integer::parse(contents).map_err(|_| malformed())
}

/// The text at `indent` of a list `i2v` returns, on one line, or of the
/// raw contents `value` where it returns none.
fn values_or_raw(value: &[u8], values: &[Value], indent: usize) -> Vec<u8> {
    if values.is_empty() {
        raw_text(value, indent)
    } else {
        value_list_text(values, indent, ValueLayout::OneLine)
    }
}

/// A policy of a mapping: an OBJECT IDENTIFIER.
struct MappingPolicy<'a>(Oid<'a>);

impl<'a> TryFrom<&Tlv<'a>> for MappingPolicy<'a> {
    type Error = Error;

    fn try_from(policy: &Tlv<'a>) -> Result<Self> {
        if policy.octet_opt() != Some(tag::OID) {
            return Err(malformed());
        }
        Ok(MappingPolicy(
            Oid::parse(policy.value()).map_err(|_| malformed())?,
        ))
    }
}

/// The text of a mapping's policy: `i2t_ASN1_OBJECT` into
/// `i2v_POLICY_MAPPINGS`' buffer, the long name or the dotted form, cut to
/// 79 characters.
impl Text for MappingPolicy<'_> {
    type Layout = ();
    type Error = Error;

    fn to_text(&self, (): ()) -> Result<Vec<u8>> {
        let mut text = objects::long_name(&self.0)?;
        text.truncate(MAPPING_POLICY_BUFFER.saturating_sub(1));
        Ok(text.into_bytes())
    }
}

/// A `PolicyMapping` ([RFC 5280 section 4.2.1.5]): exactly two policies.
///
/// [RFC 5280 section 4.2.1.5]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
struct PolicyMapping<'a> {
    /// `issuerDomainPolicy`.
    issuer: MappingPolicy<'a>,
    /// `subjectDomainPolicy`.
    subject: MappingPolicy<'a>,
}

impl<'a> TryFrom<&Tlv<'a>> for PolicyMapping<'a> {
    type Error = Error;

    fn try_from(mapping: &Tlv<'a>) -> Result<Self> {
        if mapping.octet_opt() != Some(tag::SEQUENCE) {
            return Err(malformed());
        }
        let mut mapping = Reader::new(mapping.value());
        let issuer =
            MappingPolicy::try_from(&mapping.read().map_err(|_| malformed())?)?;
        let subject =
            MappingPolicy::try_from(&mapping.read().map_err(|_| malformed())?)?;
        mapping.finish().map_err(|_| malformed())?;
        Ok(PolicyMapping { issuer, subject })
    }
}

/// The text of a mapping, as `i2v_POLICY_MAPPINGS` gives it:
/// `issuerDomainPolicy:subjectDomainPolicy`, each cut to 79 characters.
impl Text for PolicyMapping<'_> {
    type Layout = ();
    type Error = Error;

    fn to_text(&self, (): ()) -> Result<Vec<u8>> {
        let mut out = self.issuer.to_text(())?;
        out.push(b':');
        out.extend(self.subject.to_text(())?);
        Ok(out)
    }
}

/// A Policy Mappings value: its mappings, and its contents for the raw
/// text OpenSSL falls back to when there is none.
struct PolicyMappings<'a> {
    /// The contents of `extnValue`.
    value: &'a [u8],
    /// The mappings.
    mappings: Vec<PolicyMapping<'a>>,
}

impl<'a> TryFrom<&'a [u8]> for PolicyMappings<'a> {
    type Error = Error;

    fn try_from(value: &'a [u8]) -> Result<Self> {
        let mut r = single_sequence(value)?;
        let mut mappings = Vec::new();
        while !r.is_empty() {
            mappings.push(PolicyMapping::try_from(
                &r.read().map_err(|_| malformed())?,
            )?);
        }
        Ok(PolicyMappings { value, mappings })
    }
}

/// The text of Policy Mappings at `indent`: `i2v_POLICY_MAPPINGS`, the
/// mappings on one line; the contents raw where there is none.
impl Text for PolicyMappings<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let values = self
            .mappings
            .iter()
            .map(|m| Ok(bare(m.to_text(())?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(values_or_raw(self.value, &values, indent))
    }
}

/// A `PolicyConstraints` value ([RFC 5280 section 4.2.1.11]): its two
/// optional numbers, and its contents for the raw text OpenSSL falls back
/// to when there is none.
///
/// [RFC 5280 section 4.2.1.11]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
struct PolicyConstraints<'a> {
    /// The contents of `extnValue`.
    value: &'a [u8],
    /// `requireExplicitPolicy`.
    require_explicit: Option<Integer>,
    /// `inhibitPolicyMapping`.
    inhibit_mapping: Option<Integer>,
}

impl<'a> TryFrom<&'a [u8]> for PolicyConstraints<'a> {
    type Error = Error;

    fn try_from(value: &'a [u8]) -> Result<Self> {
        let mut constraints = single_sequence(value)?;
        let mut field = |tag| {
            constraints
                .optional(tag)
                .map_err(|_| malformed())?
                .map(|skip| integer(skip.value()))
                .transpose()
        };
        let require_explicit = field(REQUIRE_EXPLICIT_POLICY)?;
        let inhibit_mapping = field(INHIBIT_POLICY_MAPPING)?;
        constraints.finish().map_err(|_| malformed())?;
        Ok(PolicyConstraints {
            value,
            require_explicit,
            inhibit_mapping,
        })
    }
}

/// The text of Policy Constraints at `indent`: `i2v_POLICY_CONSTRAINTS`,
/// on one line, `Require Explicit Policy:` and `Inhibit Policy Mapping:`
/// each with its number where the field is present; the contents raw where
/// neither is.
impl Text for PolicyConstraints<'_> {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let values: Vec<Value> = [
            ("Require Explicit Policy", &self.require_explicit),
            ("Inhibit Policy Mapping", &self.inhibit_mapping),
        ]
        .into_iter()
        .filter_map(|(name, number)| {
            number.as_ref().map(|n| named(name, integer_to_string(n)))
        })
        .collect();
        Ok(values_or_raw(self.value, &values, indent))
    }
}

/// An Inhibit anyPolicy value ([RFC 5280 section 4.2.1.14]): its
/// `SkipCerts`.
///
/// [RFC 5280 section 4.2.1.14]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14
struct SkipCerts(Integer);

impl TryFrom<&[u8]> for SkipCerts {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self> {
        let mut r = Reader::new(value);
        let skip = r.expect(tag::INTEGER).map_err(|_| malformed())?;
        r.finish()?;
        Ok(SkipCerts(integer(skip.value())?))
    }
}

/// The text of Inhibit anyPolicy at `indent`: `i2s_ASN1_INTEGER` of the
/// number.
impl Text for SkipCerts {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        Ok(line_text(indent, &integer_to_string(&self.0)))
    }
}

/// The text of Policy Mappings at `indent`: the value decoded, then its
/// text.
pub(super) fn policy_mappings(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Vec<u8>> {
    PolicyMappings::try_from(ext.value)?.to_text(indent)
}

/// The text of Policy Constraints at `indent`: the value decoded, then its
/// text.
pub(super) fn policy_constraints(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Vec<u8>> {
    PolicyConstraints::try_from(ext.value)?.to_text(indent)
}

/// The text of Inhibit anyPolicy at `indent`: the value decoded, then its
/// text.
pub(super) fn inhibit_any_policy(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Vec<u8>> {
    SkipCerts::try_from(ext.value)?.to_text(indent)
}

#[cfg(test)]
mod tests;
