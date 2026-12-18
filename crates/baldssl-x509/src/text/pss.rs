//! RSASSA-PSS parameters ([RFC 8017 appendix A.2.3]) as `rsa_pss_param_print`
//! (`crypto/rsa/rsa_ameth.c`) prints them for a signature, the same on
//! every OpenSSL release line.
//!
//! After the algorithm's name, OpenSSL indents and then writes either
//! `(INVALID PSS PARAMETERS)` or a newline and four lines: the hash, the
//! mask generation function with its hash, the salt length and the trailer
//! field, each with its default when absent (SHA-1, MGF1 with SHA-1, 20,
//! 1). The numbers are in `i2a_ASN1_INTEGER`'s hex, after `0x`.
//!
//! The parameters are decoded by [`PssDecoding::decode`], whose
//! documentation says which OpenSSL prints as invalid and which it refuses.
//!
//! [RFC 8017 appendix A.2.3]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3

use baldssl_core::{Result, der::syntax::RawTlv};
use baldssl_pkey::{ID_MGF1, PssDecoding};

use super::i2a_integer;
use crate::objects;

/// What OpenSSL prints in place of parameters it cannot use.
const INVALID: &str = "(INVALID PSS PARAMETERS)";
/// The hash line without a hash: SHA-1, RFC 8017's default.
const DEFAULT_HASH: &str = "sha1 (default)";
/// The mask line without a mask generation function.
const DEFAULT_MASK: &str = "mgf1 with sha1 (default)";
/// The salt length line without a salt length: 20, in hex.
const DEFAULT_SALT: &str = "14 (default)";
/// The trailer field line without a trailer field: 1, in hex.
const DEFAULT_TRAILER: &str = "01 (default)";

/// What `rsa_sig_print` writes for RSASSA-PSS parameters after the
/// algorithm's name (or after `Signature Value:`), at `indent`.
///
/// # Errors
///
/// As [`PssDecoding::decode`], for parameters OpenSSL fails to decode with
/// errors on standard error.
pub(super) fn print_signature_parameters(
    out: &mut Vec<u8>,
    parameters: Option<&RawTlv>,
    indent: usize,
) -> Result<()> {
    let decoded = PssDecoding::decode(parameters)?;
    let pad = " ".repeat(indent);
    out.extend_from_slice(pad.as_bytes());
    let fields = match decoded {
        PssDecoding::Invalid => {
            out.extend_from_slice(INVALID.as_bytes());
            out.push(b'\n');
            return Ok(());
        }
        PssDecoding::Valid(fields) => fields,
    };
    let hash = match fields.hash_opt() {
        Some(oid) => objects::long_name(oid)?,
        None => DEFAULT_HASH.to_string(),
    };
    let mask = match fields.mask_hash_opt() {
        Some(oid) => {
            let mgf1 = objects::long_name(&ID_MGF1.as_oid())?;
            let mask_hash = objects::long_name(oid)?;
            format!("{mgf1} with {mask_hash}")
        }
        None => DEFAULT_MASK.to_string(),
    };
    let salt = fields
        .salt_opt()
        .map_or_else(|| DEFAULT_SALT.to_string(), i2a_integer);
    let trailer = fields
        .trailer_opt()
        .map_or_else(|| DEFAULT_TRAILER.to_string(), i2a_integer);
    let lines = format!(
        "\n{pad}Hash Algorithm: {hash}\n{pad}Mask Algorithm: {mask}\n\
         {pad} Salt Length: 0x{salt}\n{pad}Trailer Field: 0x{trailer}\n"
    );
    out.extend_from_slice(lines.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests;
