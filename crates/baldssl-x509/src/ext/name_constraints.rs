//! Name Constraints ([RFC 5280 section 4.2.1.10]), printed as
//! `i2r_NAME_CONSTRAINTS` (`crypto/x509/v3_ncons.c`) writes them.
//!
//! OpenSSL decodes the value with its `NAME_CONSTRAINTS` template before
//! printing it, and prints the contents raw where that fails; the printer
//! here checks what the template checks (the order of the fields, a base
//! name in every subtree, `minimum` and `maximum` as minimal INTEGERs,
//! which are never printed) and refuses ([`Error::Unsupported`]) where it
//! would fail. The text is the same in every release line baldssl
//! supports.
//!
//! [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10

use baldssl_core::{
    Error, Result,
    der::{Integer, Reader, tag},
};

use super::{
    GN_IP_ADDRESS, IPV6_OCTETS, Printed, ip_to_string, print_general_name,
    single_sequence,
};
use crate::cert::Extension;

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

/// Name Constraints: `i2r_NAME_CONSTRAINTS`, which writes the permitted
/// subtrees under `Permitted:`, then a newline if both fields are present
/// (even empty), then the excluded subtrees under `Excluded:`.
pub(super) fn name_constraints(
    ext: &Extension<'_>,
    indent: usize,
) -> Result<Printed> {
    let mut constraints = single_sequence(ext.value)?;
    let permitted = constraints
        .optional(PERMITTED_SUBTREES)
        .map_err(|_| malformed())?;
    let excluded = constraints
        .optional(EXCLUDED_SUBTREES)
        .map_err(|_| malformed())?;
    constraints.finish().map_err(|_| malformed())?;
    let mut out = Vec::new();
    if let Some(permitted) = &permitted {
        print_subtrees(&mut out, permitted.value(), indent, "Permitted")?;
    }
    if permitted.is_some() && excluded.is_some() {
        out.push(b'\n');
    }
    if let Some(excluded) = &excluded {
        print_subtrees(&mut out, excluded.value(), indent, "Excluded")?;
    }
    Ok(Printed::Written(out))
}

/// `do_i2r_name_constraints`: for subtrees present and not empty, `name:`
/// and a newline at `indent`, then each subtree's base name two spaces
/// further in, separated by newlines, none after the last; nothing for no
/// subtrees.
fn print_subtrees(
    out: &mut Vec<u8>,
    contents: &[u8],
    indent: usize,
    name: &str,
) -> Result<()> {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent.saturating_add(SUBTREE_STEP));
    let mut subtrees = Reader::new(contents);
    let mut first = true;
    while !subtrees.is_empty() {
        if first {
            out.extend_from_slice(pad.as_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b":\n");
        } else {
            out.push(b'\n');
        }
        first = false;
        let mut subtree = subtrees.sequence().map_err(|_| malformed())?;
        let base = subtree.read().map_err(|_| malformed())?;
        for field in [SUBTREE_MINIMUM, SUBTREE_MAXIMUM] {
            if let Some(bound) =
                subtree.optional(field).map_err(|_| malformed())?
            {
                Integer::parse(bound.value()).map_err(|_| malformed())?;
            }
        }
        subtree.finish().map_err(|_| malformed())?;
        out.extend_from_slice(inner.as_bytes());
        if base.octet_opt() == Some(GN_IP_ADDRESS) {
            out.extend_from_slice(nc_ip_to_string(base.value()).as_bytes());
        } else {
            print_general_name(out, &base)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
