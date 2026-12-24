//! RSASSA-PSS parameters ([RFC 8017 appendix A.2.3]): their one
//! description ([`pss_params`]), and their decoding as OpenSSL's
//! `ossl_rsa_pss_decode` (`crypto/rsa/rsa_backend.c`) decodes them, for the
//! printers of a signature's and of a key's parameters.
//!
//! The parameters are [`PssParameters::Invalid`], without any error, when
//! they are absent or not a SEQUENCE, or when the mask generation function
//! is not MGF1 or has no SEQUENCE of parameters. A SEQUENCE that does not
//! decode (a padded INTEGER, a field out of order, trailing data) is
//! invalid too, but OpenSSL 4.1 then writes the decoding errors to standard
//! error; the decoding ([`PssParameters`]' `TryFrom`) refuses it. It also
//! refuses parameters of a hash other than none or NULL, which OpenSSL
//! decodes as an `ASN1_ANY` that may fail.
//!
//! [RFC 8017 appendix A.2.3]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3

use baldssl_core::{
    Error, Result,
    der::{
        Integer, parse_tlv,
        syntax::{
            Explicit, Null, ObjectId, Optional, RawTlv, Sequence, Signed,
            Syntax, decode,
        },
        tag,
    },
};

use crate::asn1::{
    ALGORITHM_IDENTIFIER, AlgorithmIdentifier, AlgorithmIdentifierValue,
    ID_MGF1,
};

/// `RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] HashAlgorithm
/// DEFAULT sha1, maskGenAlgorithm [1] MaskGenAlgorithm DEFAULT mgf1SHA1,
/// saltLength [2] INTEGER DEFAULT 20, trailerField [3] TrailerField
/// DEFAULT trailerFieldBC }` ([RFC 8017 appendix A.2.3]), explicitly
/// tagged, with its two numbers read as `N`: `Small` to sign and verify,
/// which takes only the values baldssl uses, and [`Signed`] to print, which
/// takes every INTEGER OpenSSL prints.
///
/// [RFC 8017 appendix A.2.3]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3
pub type PssParams<N> = Sequence<(
    Optional<Explicit<0, AlgorithmIdentifier>>,
    (
        Optional<Explicit<1, AlgorithmIdentifier>>,
        (Optional<Explicit<2, N>>, (Optional<Explicit<3, N>>, ())),
    ),
)>;

/// The description of `RSASSA-PSS-params`, its numbers read as `number`.
pub fn pss_params<N>(number: N) -> PssParams<N>
where
    N: Syntax + Copy,
{
    Sequence((
        Optional(Explicit(ALGORITHM_IDENTIFIER)),
        (
            Optional(Explicit(ALGORITHM_IDENTIFIER)),
            (Optional(Explicit(number)), (Optional(Explicit(number)), ())),
        ),
    ))
}

/// An `AlgorithmIdentifier`'s parameters, one TLV when present.
pub trait AlgorithmParameters {
    /// Whether the parameters are NULL or absent, the two ways a structure
    /// says that the algorithm has none.
    fn is_null_or_absent(&self) -> bool;
}

impl AlgorithmParameters for Option<RawTlv> {
    fn is_null_or_absent(&self) -> bool {
        let null = RawTlv::encode(&Null, &());
        self.as_ref().is_none_or(|parameters| *parameters == null)
    }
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

/// The identifier of a hash, as `rsa_pss_param_print` prints it.
///
/// # Errors
///
/// [`baldssl_core::Error::Unsupported`] for parameters other than none or
/// NULL, which OpenSSL decodes as an `ASN1_ANY` that may fail.
trait PssHash {
    /// The hash's identifier.
    fn pss_hash(self) -> Result<ObjectId>;
}

impl PssHash for AlgorithmIdentifierValue {
    fn pss_hash(self) -> Result<ObjectId> {
        let (oid, (parameters, ())) = self;
        if parameters.is_null_or_absent() {
            Ok(oid)
        } else {
            Err(Error::unsupported("PSS hash with parameters"))
        }
    }
}

/// The fields of `RSASSA-PSS-params` that OpenSSL can use; each absent
/// field takes RFC 8017's default where it is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PssFields {
    /// The hash's identifier.
    hash: Option<ObjectId>,
    /// MGF1's hash; `None` when the mask generation function is absent.
    mask_hash: Option<ObjectId>,
    /// The salt length.
    salt: Option<Integer>,
    /// The trailer field.
    trailer: Option<Integer>,
}

impl PssFields {
    /// The hash, `None` for the default (SHA-1).
    #[must_use]
    pub fn hash_opt(&self) -> Option<&ObjectId> {
        self.hash.as_ref()
    }

    /// MGF1's hash, `None` without a mask generation function (MGF1 with
    /// SHA-1).
    #[must_use]
    pub fn mask_hash_opt(&self) -> Option<&ObjectId> {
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
pub enum PssParameters {
    /// Parameters OpenSSL uses.
    Valid(PssFields),
    /// Parameters OpenSSL cannot use, without an error.
    Invalid,
}

impl TryFrom<Option<&RawTlv>> for PssParameters {
    type Error = Error;

    /// `ossl_rsa_pss_decode` on an `AlgorithmIdentifier`'s parameters,
    /// through [`pss_params`], its numbers read as any INTEGER.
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
        let hash = hash.map(PssHash::pss_hash).transpose()?;
        let mask_hash = match mask {
            None => None,
            Some((oid, (parameters, ()))) => {
                let mgf1 = oid == ID_MGF1;
                let Some(inner) =
                    parameters.filter(|inner| mgf1 && inner.is_sequence())
                else {
                    return Ok(PssParameters::Invalid);
                };
                let inner_bytes = inner.as_bytes();
                let inner = decode(&ALGORITHM_IDENTIFIER, inner_bytes)?;
                Some(inner.pss_hash()?)
            }
        };
        Ok(PssParameters::Valid(PssFields {
            hash,
            mask_hash,
            salt,
            trailer,
        }))
    }
}

#[cfg(test)]
mod tests;
