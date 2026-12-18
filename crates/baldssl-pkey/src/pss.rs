//! RSASSA-PSS parameters ([RFC 8017 appendix A.2.3]), decoded as
//! OpenSSL's `ossl_rsa_pss_decode` (`crypto/rsa/rsa_backend.c`) decodes
//! them, for the printers of a signature's and of a key's parameters.
//!
//! The parameters are [`PssDecoding::Invalid`], without any error, when
//! they are absent or not a SEQUENCE, or when the mask generation function
//! is not MGF1 or has no SEQUENCE of parameters. A SEQUENCE that does not
//! decode (a padded INTEGER, a field out of order, trailing data) is
//! invalid too, but OpenSSL 4.1 then writes the decoding errors to standard
//! error; [`PssDecoding::decode`] refuses it. It also refuses parameters of
//! a hash other than none or NULL, which OpenSSL decodes as an `ASN1_ANY`
//! that may fail.
//!
//! [RFC 8017 appendix A.2.3]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3

use baldssl_core::{
    Error, Result,
    der::{Integer, Oid, Reader, Tlv, parse_tlv, syntax::RawTlv, tag},
};

use crate::asn1::ID_MGF1;

/// `hashAlgorithm [0]`, EXPLICIT.
const HASH_ALGORITHM: u8 = tag::context_constructed(0);
/// `maskGenAlgorithm [1]`, EXPLICIT.
const MASK_GEN_ALGORITHM: u8 = tag::context_constructed(1);
/// `saltLength [2]`, EXPLICIT.
const SALT_LENGTH: u8 = tag::context_constructed(2);
/// `trailerField [3]`, EXPLICIT.
const TRAILER_FIELD: u8 = tag::context_constructed(3);

/// The fields of `RSASSA-PSS-params` that OpenSSL can use; each absent
/// field takes RFC 8017's default where it is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PssParameters<'a> {
    /// The hash's identifier.
    hash: Option<Oid<'a>>,
    /// MGF1's hash; `None` when the mask generation function is absent.
    mask_hash: Option<Oid<'a>>,
    /// The salt length.
    salt: Option<Integer>,
    /// The trailer field.
    trailer: Option<Integer>,
}

impl<'a> PssParameters<'a> {
    /// The hash, `None` for the default (SHA-1).
    #[must_use]
    pub fn hash_opt(&self) -> Option<&Oid<'a>> {
        self.hash.as_ref()
    }

    /// MGF1's hash, `None` without a mask generation function (MGF1 with
    /// SHA-1).
    #[must_use]
    pub fn mask_hash_opt(&self) -> Option<&Oid<'a>> {
        self.mask_hash.as_ref()
    }

    /// The salt length, `None` for the default (20).
    #[must_use]
    pub fn salt_opt(&self) -> Option<&Integer> {
        self.salt.as_ref()
    }

    /// The trailer field, `None` for the default (1).
    #[must_use]
    pub fn trailer_opt(&self) -> Option<&Integer> {
        self.trailer.as_ref()
    }
}

/// What `ossl_rsa_pss_decode` gives: parameters, or nothing it can use.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum PssDecoding<'a> {
    /// Parameters OpenSSL uses.
    Valid(PssParameters<'a>),
    /// Parameters OpenSSL cannot use, without an error.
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

impl PssDecoding<'_> {
    /// `ossl_rsa_pss_decode` on an `AlgorithmIdentifier`'s parameters.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] or a DER error for parameters OpenSSL fails
    /// to decode with errors on standard error (see the module
    /// documentation).
    pub fn decode(parameters: Option<&RawTlv>) -> Result<PssDecoding<'_>> {
        decode(parameters)
    }
}

/// [`PssDecoding::decode`].
fn decode(parameters: Option<&RawTlv>) -> Result<PssDecoding<'_>> {
    let Some(raw) = parameters else {
        return Ok(PssDecoding::Invalid);
    };
    let (params, _) = parse_tlv(raw.as_bytes())?;
    if params.octet_opt() != Some(tag::SEQUENCE) {
        return Ok(PssDecoding::Invalid);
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
                return Ok(PssDecoding::Invalid);
            };
            let mgf1 = oid == ID_MGF1;
            let sequence = mgf_parameters.octet_opt() == Some(tag::SEQUENCE);
            if !mgf1 || !sequence {
                return Ok(PssDecoding::Invalid);
            }
            Some(hash_identifier(&mgf_parameters)?)
        }
    };
    Ok(PssDecoding::Valid(PssParameters {
        hash,
        mask_hash,
        salt,
        trailer,
    }))
}

#[cfg(test)]
mod tests;
