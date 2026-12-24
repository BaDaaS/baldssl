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
//! The parameters are invalid, without any error, when they are absent or
//! not a SEQUENCE, or when the mask generation function is not MGF1 or has
//! no SEQUENCE of parameters (`ossl_rsa_pss_decode`,
//! `crypto/rsa/rsa_backend.c`). A SEQUENCE that does not decode (a padded
//! INTEGER, a field out of order, trailing data) is invalid too, but
//! OpenSSL 4.1 then writes the decoding errors to standard error; this
//! printer refuses it. It also refuses parameters of a hash other than
//! none or NULL, which OpenSSL decodes as an `ASN1_ANY` that may fail.
//!
//! [RFC 8017 appendix A.2.3]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3

use baldssl_core::{
    der::{
        Integer, parse_tlv,
        syntax::{ObjectId, RawTlv, Signed, decode},
        tag,
    },
    text::Text,
};

use super::I2aText;
use crate::{
    algorithm::{
        AlgorithmIdentifier, ID_MGF1, algorithm_identifier, pss_params,
    },
    error::{Error, Result},
    objects,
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

/// The fields of `RSASSA-PSS-params`, decoded as OpenSSL decodes them.
pub(super) struct Fields {
    /// The hash's identifier.
    hash: Option<ObjectId>,
    /// MGF1's hash; `None` when the mask generation function is absent.
    mask_hash: Option<ObjectId>,
    /// The salt length.
    salt: Option<Integer>,
    /// The trailer field.
    trailer: Option<Integer>,
}

/// `RSASSA-PSS-params` ([RFC 8017 appendix A.2.3]) as
/// `ossl_rsa_pss_decode` gives them: fields, or nothing it can use.
///
/// [RFC 8017 appendix A.2.3]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3
pub(super) enum PssParameters {
    /// Parameters OpenSSL prints.
    Valid(Fields),
    /// Parameters OpenSSL prints as [`INVALID`], without an error.
    Invalid,
}

/// A TLV whose identifier octet may be SEQUENCE's.
trait MaybeSequence {
    /// Whether the TLV is a SEQUENCE.
    fn is_sequence(&self) -> bool;
}

impl MaybeSequence for RawTlv {
    fn is_sequence(&self) -> bool {
        let bytes = self.as_bytes();
        // A `RawTlv` is one TLV, so it parses.
        parse_tlv(bytes)
            .is_ok_and(|(tlv, _)| tlv.octet_opt() == Some(tag::SEQUENCE))
    }
}

impl AlgorithmIdentifier {
    /// The identifier of a hash, as `rsa_pss_param_print` prints it.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] for parameters other than none
    /// or NULL, which OpenSSL decodes as an `ASN1_ANY` that may fail.
    fn pss_hash(self) -> Result<ObjectId> {
        if self.has_null_or_no_parameters() {
            Ok(self.oid)
        } else {
            Err(Error::unsupported("PSS hash with parameters"))
        }
    }
}

impl TryFrom<Option<&RawTlv>> for PssParameters {
    type Error = Error;

    /// `ossl_rsa_pss_decode` on an `AlgorithmIdentifier`'s parameters,
    /// through the description of `RSASSA-PSS-params` signing uses
    /// ([`pss_params`]), its numbers read as any INTEGER.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] or a DER error for parameters
    /// OpenSSL fails to decode with errors on standard error (see the
    /// module documentation).
    fn try_from(parameters: Option<&RawTlv>) -> Result<Self> {
        let Some(raw) = parameters.filter(|raw| raw.is_sequence()) else {
            return Ok(PssParameters::Invalid);
        };
        let bytes = raw.as_bytes();
        let (hash, (mask, (salt, (trailer, ())))) =
            decode(&pss_params(Signed), bytes)?;
        let hash = hash.map(AlgorithmIdentifier::pss_hash).transpose()?;
        let mask_hash = match mask {
            None => None,
            Some(AlgorithmIdentifier { oid, parameters }) => {
                let mgf1 = oid == ID_MGF1;
                let Some(inner) =
                    parameters.filter(|inner| mgf1 && inner.is_sequence())
                else {
                    return Ok(PssParameters::Invalid);
                };
                let inner_bytes = inner.as_bytes();
                let inner = decode(&algorithm_identifier(), inner_bytes)?;
                Some(inner.pss_hash()?)
            }
        };
        Ok(PssParameters::Valid(Fields {
            hash,
            mask_hash,
            salt,
            trailer,
        }))
    }
}

/// The text `rsa_sig_print` writes for RSASSA-PSS parameters after the
/// algorithm's name (or after `Signature Value:`), at `indent`: the hash,
/// the mask generation function, the salt length and the trailer field,
/// with their defaults; or [`INVALID`].
impl Text for PssParameters {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let pad = " ".repeat(indent);
        let fields = match self {
            PssParameters::Invalid => {
                return Ok(format!("{pad}{INVALID}\n").into_bytes());
            }
            PssParameters::Valid(fields) => fields,
        };
        let hash = match &fields.hash {
            Some(oid) => objects::long_name(&oid.as_oid())?,
            None => DEFAULT_HASH.to_string(),
        };
        let mask = match &fields.mask_hash {
            Some(oid) => {
                let mgf1 = objects::long_name(&ID_MGF1.as_oid())?;
                let mask_hash = objects::long_name(&oid.as_oid())?;
                format!("{mgf1} with {mask_hash}")
            }
            None => DEFAULT_MASK.to_string(),
        };
        let salt = fields
            .salt
            .as_ref()
            .map_or_else(|| DEFAULT_SALT.to_string(), I2aText::i2a_text);
        let trailer = fields
            .trailer
            .as_ref()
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
