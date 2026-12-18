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
    Error, Result,
    der::{Integer, Oid, Reader, Tlv, parse_tlv, syntax::RawTlv, tag},
};

use super::i2a_integer;
use crate::{objects, oid::ID_MGF1};

/// `hashAlgorithm [0]`, EXPLICIT.
const HASH_ALGORITHM: u8 = tag::context_constructed(0);
/// `maskGenAlgorithm [1]`, EXPLICIT.
const MASK_GEN_ALGORITHM: u8 = tag::context_constructed(1);
/// `saltLength [2]`, EXPLICIT.
const SALT_LENGTH: u8 = tag::context_constructed(2);
/// `trailerField [3]`, EXPLICIT.
const TRAILER_FIELD: u8 = tag::context_constructed(3);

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
struct Fields<'a> {
    /// The hash's identifier.
    hash: Option<Oid<'a>>,
    /// MGF1's hash; `None` when the mask generation function is absent.
    mask_hash: Option<Oid<'a>>,
    /// The salt length.
    salt: Option<Integer>,
    /// The trailer field.
    trailer: Option<Integer>,
}

/// What `ossl_rsa_pss_decode` gives: fields, or nothing it can use.
enum Decoded<'a> {
    /// Parameters OpenSSL prints.
    Valid(Fields<'a>),
    /// Parameters OpenSSL prints as [`INVALID`], without an error.
    Invalid,
}

/// The one element inside an EXPLICIT tag.
fn explicit<'a>(tagged: &Tlv<'a>) -> Result<Tlv<'a>> {
    let mut r = Reader::new(tagged.value());
    let inner = r.read()?;
    r.finish()?;
    Ok(inner)
}

/// An `AlgorithmIdentifier`'s identifier and parameters.
fn algorithm<'a>(alg: &Tlv<'a>) -> Result<(Oid<'a>, Option<Tlv<'a>>)> {
    if alg.octet_opt() != Some(tag::SEQUENCE) {
        return Err(Error::unsupported("PSS algorithm that is not a SEQUENCE"));
    }
    let mut r = Reader::new(alg.value());
    let oid = Oid::parse(r.expect(tag::OID)?.value())?;
    let parameters = if r.is_empty() { None } else { Some(r.read()?) };
    r.finish()?;
    Ok((oid, parameters))
}

/// A hash's identifier, refusing parameters other than none or an empty
/// NULL.
fn hash_identifier<'a>(alg: &Tlv<'a>) -> Result<Oid<'a>> {
    let (oid, parameters) = algorithm(alg)?;
    let plain = parameters.is_none_or(|p| {
        p.octet_opt() == Some(tag::NULL) && p.value().is_empty()
    });
    if plain {
        Ok(oid)
    } else {
        Err(Error::unsupported("PSS hash with parameters"))
    }
}

/// An INTEGER inside an EXPLICIT tag.
fn integer(tagged: &Tlv<'_>) -> Result<Integer> {
    let inner = explicit(tagged)?;
    if inner.octet_opt() != Some(tag::INTEGER) {
        return Err(Error::unsupported("PSS number that is not an INTEGER"));
    }
    Ok(Integer::parse(inner.value())?)
}

/// `ossl_rsa_pss_decode` on an `AlgorithmIdentifier`'s parameters.
fn decode(parameters: Option<&RawTlv>) -> Result<Decoded<'_>> {
    let Some(raw) = parameters else {
        return Ok(Decoded::Invalid);
    };
    let (params, _) = parse_tlv(raw.as_bytes())?;
    if params.octet_opt() != Some(tag::SEQUENCE) {
        return Ok(Decoded::Invalid);
    }
    let mut r = Reader::new(params.value());
    let hash_alg = r.optional(HASH_ALGORITHM)?;
    let mask_alg = r.optional(MASK_GEN_ALGORITHM)?;
    let salt_field = r.optional(SALT_LENGTH)?;
    let trailer_field = r.optional(TRAILER_FIELD)?;
    r.finish()?;
    let hash_algorithm = hash_alg.map(|t| explicit(&t)).transpose()?;
    let hash = hash_algorithm
        .map(|alg| hash_identifier(&alg))
        .transpose()?;
    let salt = salt_field.map(|t| integer(&t)).transpose()?;
    let trailer = trailer_field.map(|t| integer(&t)).transpose()?;
    let mask = mask_alg.map(|t| explicit(&t)).transpose()?;
    let mask_hash = match mask {
        None => None,
        Some(mask) => {
            let (oid, mgf_parameters) = algorithm(&mask)?;
            let Some(mgf_parameters) = mgf_parameters else {
                return Ok(Decoded::Invalid);
            };
            let mgf1 = oid == ID_MGF1;
            let sequence = mgf_parameters.octet_opt() == Some(tag::SEQUENCE);
            if !mgf1 || !sequence {
                return Ok(Decoded::Invalid);
            }
            Some(hash_identifier(&mgf_parameters)?)
        }
    };
    Ok(Decoded::Valid(Fields {
        hash,
        mask_hash,
        salt,
        trailer,
    }))
}

/// What `rsa_sig_print` writes for RSASSA-PSS parameters after the
/// algorithm's name (or after `Signature Value:`), at `indent`.
///
/// # Errors
///
/// [`Error::Unsupported`] or a DER error for parameters OpenSSL fails to
/// decode with errors on standard error (see the module documentation).
pub(super) fn print_signature_parameters(
    out: &mut Vec<u8>,
    parameters: Option<&RawTlv>,
    indent: usize,
) -> Result<()> {
    let decoded = decode(parameters)?;
    let pad = " ".repeat(indent);
    out.extend_from_slice(pad.as_bytes());
    let fields = match decoded {
        Decoded::Invalid => {
            out.extend_from_slice(INVALID.as_bytes());
            out.push(b'\n');
            return Ok(());
        }
        Decoded::Valid(fields) => fields,
    };
    let hash = match &fields.hash {
        Some(oid) => objects::long_name(oid)?,
        None => DEFAULT_HASH.to_string(),
    };
    let mask = match &fields.mask_hash {
        Some(oid) => {
            let mgf1 = objects::long_name(&ID_MGF1.as_oid())?;
            let mask_hash = objects::long_name(oid)?;
            format!("{mgf1} with {mask_hash}")
        }
        None => DEFAULT_MASK.to_string(),
    };
    let salt = fields
        .salt
        .as_ref()
        .map_or_else(|| DEFAULT_SALT.to_string(), i2a_integer);
    let trailer = fields
        .trailer
        .as_ref()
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
