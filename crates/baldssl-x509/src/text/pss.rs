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
//! The parameters are decoded by [`PssParameters`]' `TryFrom`, whose
//! documentation says which OpenSSL prints as invalid and which it refuses.
//!
//! [RFC 8017 appendix A.2.3]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3

use baldssl_core::{der::syntax::RawTlv, text::Text};
use baldssl_pkey::{ID_MGF1, PssParameters};

use super::I2aText;
use crate::{
    error::{Error, Result},
    ext::Indented,
};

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

/// RSASSA-PSS parameters in a signature's `AlgorithmIdentifier`.
pub(super) struct PssSignature(PssParameters);

impl TryFrom<Option<&RawTlv>> for PssSignature {
    type Error = Error;

    /// Decodes the parameters ([`PssParameters`]).
    fn try_from(parameters: Option<&RawTlv>) -> Result<Self> {
        Ok(PssSignature(PssParameters::try_from(parameters)?))
    }
}

/// The text `rsa_sig_print` writes for RSASSA-PSS parameters after the
/// algorithm's name (or after `Signature Value:`), at `indent`: the hash,
/// the mask generation function, the salt length and the trailer field,
/// with their defaults; or [`INVALID`]. The hashes are named in the
/// release line's object names, as `i2a_ASN1_OBJECT` names any identifier.
impl Text for PssSignature {
    type Layout = Indented;
    type Error = Error;

    fn to_text(&self, at: Indented) -> Result<Vec<u8>> {
        let Indented { indent, objects } = at;
        let pad = " ".repeat(indent);
        let fields = match &self.0 {
            PssParameters::Invalid => {
                return Ok(format!("{pad}{INVALID}\n").into_bytes());
            }
            PssParameters::Valid(fields) => fields,
        };
        let hash = match fields.hash_opt() {
            Some(oid) => objects.long_name(&oid.as_oid())?,
            None => DEFAULT_HASH.to_string(),
        };
        let mask = match fields.mask_hash_opt() {
            Some(oid) => {
                let mgf1 = objects.long_name(&ID_MGF1.as_oid())?;
                let mask_hash = objects.long_name(&oid.as_oid())?;
                format!("{mgf1} with {mask_hash}")
            }
            None => DEFAULT_MASK.to_string(),
        };
        let salt = fields
            .salt_opt()
            .map_or_else(|| DEFAULT_SALT.to_string(), I2aText::i2a_text);
        let trailer = fields
            .trailer_opt()
            .map_or_else(|| DEFAULT_TRAILER.to_string(), I2aText::i2a_text);
        let lines = format!(
            "{pad}\n{pad}Hash Algorithm: {hash}\n{pad}Mask Algorithm: \
             {mask}\n{pad} Salt Length: 0x{salt}\n{pad}Trailer Field: \
             0x{trailer}\n"
        );
        Ok(lines.into_bytes())
    }
}

#[cfg(test)]
mod tests;
