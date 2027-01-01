//! Name Constraints ([RFC 5280 section 4.2.1.10]), printed as
//! `i2r_NAME_CONSTRAINTS` (`crypto/x509/v3_ncons.c`) writes them.
//!
//! OpenSSL decodes the value with its `NAME_CONSTRAINTS` template before
//! printing it, and prints the contents raw where that fails; the printer
//! here checks what the template checks (the order of the fields, a base
//! name in every subtree, `minimum` and `maximum` as minimal INTEGERs,
//! which are never printed) and refuses
//! ([`baldssl_core::Error::Unsupported`]) where it
//! would fail. The text is the same in every release line baldssl
//! supports.
//!
//! [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10

use baldssl_core::{
    der::{Integer, Reader, Tlv, tag},
    text::Text,
};

use super::{
    GN_IP_ADDRESS, GeneralName, GeneralNameLayout, GeneralNameStyle,
    IPV6_OCTETS, Indented, ip_to_string, single_sequence,
};
use crate::{
    cert::Extension,
    error::{Error, Result},
};

/// `NameConstraints`' fields, IMPLICIT and constructed since each is a
/// `GeneralSubtrees` SEQUENCE OF: `permittedSubtrees [0]`.
const PERMITTED_SUBTREES: u8 = tag::context_constructed(0);
/// `excludedSubtrees [1]`.
const EXCLUDED_SUBTREES: u8 = tag::context_constructed(1);

/// `GeneralSubtree`'s fields after its `base`, IMPLICIT INTEGERs:
/// `minimum [0]` DEFAULT 0.
const SUBTREE_MINIMUM: u8 = tag::context(0);
/// `maximum [1]` OPTIONAL.
const SUBTREE_MAXIMUM: u8 = tag::context(1);

/// The octets of an IPv4 address in `iPAddress`.
const IPV4_OCTETS: usize = 4;

/// The spaces `do_i2r_name_constraints` adds to the indentation of its
/// heading for each subtree.
const SUBTREE_STEP: usize = 2;

/// The refusal where OpenSSL's decoding fails and it prints the contents
/// raw.
fn malformed() -> Error {
    Error::unsupported("malformed nameConstraints")
}

/// `print_nc_ipadd`: `IP:`, then the address and the mask, split after
/// the first 16 octets if there are that many, else after the first 4 if
/// there are that many, else after all of them, each half through
/// `ossl_ipaddr_to_asc` (so an IPv4 constraint of 8 octets and an IPv6 one
/// of 32 print as an address and a mask, and other lengths as
/// `<invalid length=N>` for the half that is neither 4 nor 16 octets).
fn nc_ip_to_string(bytes: &[u8]) -> String {
    let split = [IPV6_OCTETS, IPV4_OCTETS]
        .into_iter()
        .find(|&n| n <= bytes.len())
        .unwrap_or(bytes.len());
    // `split` is at most the length, so the split succeeds and the
    // fallback is never taken.
    let (address, mask) = bytes.split_at_checked(split).unwrap_or((bytes, &[]));
    format!("IP:{}/{}", ip_to_string(address), ip_to_string(mask))
}

/// Whether a subtree's `minimum` and `maximum` are what OpenSSL's path
/// validation supports (`nc_minmax_valid`, `crypto/x509/v3_ncons.c`):
/// `minimum` absent or 0, and `maximum` absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bounds {
    /// The whole subtree: no `maximum`, and `minimum` absent or 0.
    Whole,
    /// A `maximum`, or a `minimum` other than 0.
    Limited,
}

/// A `GeneralSubtree` ([RFC 5280 section 4.2.1.10]): its base name, and
/// whether `minimum` and `maximum`, checked as minimal INTEGERs, limit it.
/// OpenSSL never prints them.
///
/// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
pub(crate) struct GeneralSubtree<'a> {
    /// `base`, a `GeneralName`.
    pub(crate) base: Tlv<'a>,
    /// What `minimum` and `maximum` say.
    pub(crate) bounds: Bounds,
}

impl<'a> TryFrom<&Tlv<'a>> for GeneralSubtree<'a> {
    type Error = Error;

    fn try_from(subtree: &Tlv<'a>) -> Result<Self> {
        let mut subtree = Reader::new(subtree.value());
        let base = subtree.read().map_err(|_| malformed())?;
        let mut bounds = Bounds::Whole;
        for field in [SUBTREE_MINIMUM, SUBTREE_MAXIMUM] {
            if let Some(bound) =
                subtree.optional(field).map_err(|_| malformed())?
            {
                let value =
                    Integer::parse(bound.value()).map_err(|_| malformed())?;
                if field == SUBTREE_MAXIMUM || value.to_u64_opt() != Some(0) {
                    bounds = Bounds::Limited;
                }
            }
        }
        subtree.finish().map_err(|_| malformed())?;
        Ok(GeneralSubtree { base, bounds })
    }
}

/// The text of a subtree at `indent`: its base name in the
/// [`GeneralNameStyle::Print`] style, but an IP address, which
/// `print_nc_ipadd` writes with its mask.
impl Text for GeneralSubtree<'_> {
    type Layout = Indented;
    type Error = Error;

    fn to_text(&self, at: Indented) -> Result<Vec<u8>> {
        let Indented { indent, objects } = at;
        let mut out = " ".repeat(indent).into_bytes();
        if self.base.octet_opt() == Some(GN_IP_ADDRESS) {
            out.extend_from_slice(
                nc_ip_to_string(self.base.value()).as_bytes(),
            );
        } else {
            out.extend(GeneralName(self.base).to_text(GeneralNameLayout {
                style: GeneralNameStyle::Print,
                objects,
            })?);
        }
        Ok(out)
    }
}

/// A field of `NameConstraints` ([RFC 5280 section 4.2.1.10]), which
/// names a list of subtrees.
///
/// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubtreesField {
    /// `permittedSubtrees`.
    Permitted,
    /// `excludedSubtrees`.
    Excluded,
}

impl SubtreesField {
    /// Both fields, in their order in the value.
    const ALL: [SubtreesField; 2] =
        [SubtreesField::Permitted, SubtreesField::Excluded];

    /// The field's identifier octet.
    const fn tag(self) -> u8 {
        match self {
            SubtreesField::Permitted => PERMITTED_SUBTREES,
            SubtreesField::Excluded => EXCLUDED_SUBTREES,
        }
    }

    /// The heading `do_i2r_name_constraints` writes above the field's
    /// subtrees.
    const fn heading(self) -> &'static str {
        match self {
            SubtreesField::Permitted => "Permitted",
            SubtreesField::Excluded => "Excluded",
        }
    }
}

/// A `GeneralSubtrees` field: which field it is, and its subtrees, possibly
/// none.
pub(crate) struct GeneralSubtrees<'a> {
    /// The field.
    pub(crate) field: SubtreesField,
    /// The subtrees.
    pub(crate) subtrees: Vec<GeneralSubtree<'a>>,
}

impl<'a> GeneralSubtrees<'a> {
    /// The field `field` from its contents.
    fn from_contents(field: SubtreesField, contents: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(contents);
        let mut subtrees = Vec::new();
        while !r.is_empty() {
            let subtree = r.expect(tag::SEQUENCE).map_err(|_| malformed())?;
            subtrees.push(GeneralSubtree::try_from(&subtree)?);
        }
        Ok(GeneralSubtrees { field, subtrees })
    }
}

/// The text of a field at `indent`, as `do_i2r_name_constraints` writes it:
/// for subtrees present and not empty, the field's heading, `:` and a
/// newline at `indent`, then each subtree two spaces further in, separated
/// by newlines, none after the last; nothing for no subtrees.
impl Text for GeneralSubtrees<'_> {
    type Layout = Indented;
    type Error = Error;

    fn to_text(&self, at: Indented) -> Result<Vec<u8>> {
        let Indented { indent, objects } = at;
        let mut out = Vec::new();
        for (i, subtree) in self.subtrees.iter().enumerate() {
            if i == 0 {
                out.extend_from_slice(" ".repeat(indent).as_bytes());
                out.extend_from_slice(self.field.heading().as_bytes());
                out.extend_from_slice(b":\n");
            } else {
                out.push(b'\n');
            }
            out.extend(subtree.to_text(Indented {
                indent: indent.saturating_add(SUBTREE_STEP),
                objects,
            })?);
        }
        Ok(out)
    }
}

/// A `NameConstraints` value ([RFC 5280 section 4.2.1.10]), decoded as
/// OpenSSL's `NAME_CONSTRAINTS` template decodes it: its fields, in order,
/// each optional and possibly empty. The printer and path validation read
/// it.
///
/// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
pub(crate) struct NameConstraintsView<'a>(Vec<GeneralSubtrees<'a>>);

impl<'a> NameConstraintsView<'a> {
    /// The subtrees of `field`, none when the field is absent.
    pub(crate) fn subtrees(
        &self,
        field: SubtreesField,
    ) -> impl Iterator<Item = &GeneralSubtree<'a>> {
        self.0
            .iter()
            .filter(move |f| f.field == field)
            .flat_map(|f| f.subtrees.iter())
    }
}

impl<'a> TryFrom<&'a [u8]> for NameConstraintsView<'a> {
    type Error = Error;

    fn try_from(value: &'a [u8]) -> Result<Self> {
        let mut constraints = single_sequence(value)?;
        let mut fields = Vec::new();
        for field in SubtreesField::ALL {
            if let Some(contents) =
                constraints.optional(field.tag()).map_err(|_| malformed())?
            {
                fields.push(GeneralSubtrees::from_contents(
                    field,
                    contents.value(),
                )?);
            }
        }
        constraints.finish().map_err(|_| malformed())?;
        Ok(NameConstraintsView(fields))
    }
}

/// The text of Name Constraints at `indent`, as `i2r_NAME_CONSTRAINTS`
/// writes it: each field present (even empty), separated by a newline, so
/// that both fields give one between them even when either is empty.
impl Text for NameConstraintsView<'_> {
    type Layout = Indented;
    type Error = Error;

    fn to_text(&self, at: Indented) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (i, field) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(b'\n');
            }
            out.extend(field.to_text(at)?);
        }
        Ok(out)
    }
}

/// The text of Name Constraints at `indent`: the value decoded into its
/// types, then their text.
pub(super) fn name_constraints(
    ext: &Extension<'_>,
    at: Indented,
) -> Result<Vec<u8>> {
    NameConstraintsView::try_from(ext.value)?.to_text(at)
}

#[cfg(test)]
mod tests;
