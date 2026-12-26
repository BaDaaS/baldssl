//! RSA-PSS public keys: RSA keys restricted to RSASSA-PSS ([RFC 4055
//! section 3.1]), whose algorithm is `id-RSASSA-PSS` and whose parameters,
//! when present, restrict the signatures they verify.
//!
//! OpenSSL loads such a key as `ossl_rsa_param_decode` does
//! (`crypto/rsa/rsa_backend.c`): no parameters is an unrestricted key, and
//! parameters it cannot use fail the load. Verifying with a restricted key,
//! its provider (`rsa_pss_init`, `rsa_setup_md` and
//! `rsa_check_parameters` in `providers/implementations/signature/rsa_sig.c`)
//! takes only signatures with the key's hash and MGF1 hash, and a salt of
//! at least the key's minimum.
//!
//! [RFC 4055 section 3.1]: https://www.rfc-editor.org/rfc/rfc4055#section-3.1

use baldssl_core::{
    Error, Result,
    der::{
        Integer,
        syntax::{Null, ObjectId, RawTlv, Signed},
    },
    encoding::Encodable,
    num::BITS_PER_BYTE,
    pem::Pem,
    text::Text,
};
use baldssl_crypto::{
    hash::Algorithm as Hash,
    signature::rsa::{
        PublicKey as RsaVerifyingKey,
        pss::{PssParameters as SignatureParameters, SaltLength},
    },
};
use baldssl_math::{
    algebra::natural::NaturalVartime as _, numeral::BigEndianBytes as _,
};

use crate::{
    KeyLayout, PssParameters, PublicKey,
    asn1::{
        ALGORITHM_IDENTIFIER, AlgorithmIdentifierValue, ID_MGF1, ID_RSASSA_PSS,
        SubjectPublicKeyInfo,
    },
    pss::pss_params,
    text::SubjectPublicKeyView,
};

/// The remainder of a modulus's bit length, modulo a byte, for which
/// `rsa_check_parameters` takes one byte off the largest salt.
const ONE_BIT_IN_TOP_BYTE: usize = 1;

/// An RSA-PSS public key: an RSA key, and the restrictions of its
/// algorithm's parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPssPublicKey {
    /// The modulus and the exponent.
    key: RsaVerifyingKey,
    /// The algorithm's parameters as OpenSSL writes the restrictions
    /// ([`PssRestrictions::parameters`]), which can differ from the bytes
    /// read.
    parameters: Option<RawTlv>,
    /// What the parameters restrict.
    restrictions: PssRestrictions,
}

impl RsaPssPublicKey {
    /// The key.
    #[must_use]
    pub fn key(&self) -> &RsaVerifyingKey {
        &self.key
    }

    /// Whether the key verifies a signature with `parameters`, as OpenSSL's
    /// provider decides before it verifies: any for an unrestricted key;
    /// for a restricted one, the key's hash and MGF1 hash, a minimum salt
    /// that fits the key (`rsa_check_parameters`), and a salt of at least
    /// that minimum. An automatic or maximal salt is taken, as OpenSSL
    /// takes it on verification.
    #[must_use]
    pub(crate) fn allows(&self, parameters: &SignatureParameters) -> bool {
        match &self.restrictions {
            PssRestrictions::None => true,
            PssRestrictions::Restricted {
                hash,
                mask_hash,
                salt,
                trailer: _,
            } => {
                // A negative minimum fails `rsa_check_parameters`.
                let Ok(minimum) = usize::try_from(salt.0) else {
                    return false;
                };
                parameters.hash == hash.0
                    && parameters.mgf1 == mask_hash.0
                    && minimum <= self.largest_minimum_salt(hash.0)
                    && match parameters.salt_length {
                        SaltLength::Exact(length) => length >= minimum,
                        SaltLength::Digest => minimum <= hash.0.output_len(),
                        SaltLength::Auto
                        | SaltLength::Max
                        | SaltLength::AutoDigestMax => true,
                    }
            }
        }
    }

    /// The largest minimum salt `rsa_check_parameters` takes with `hash`:
    /// the modulus's bytes less the hash's, one less again when the top
    /// byte holds one bit. As written there, without the two bytes PSS's
    /// encoding takes; 0 when the hash is longer than the modulus, which
    /// no key of OpenSSL's sizes reaches.
    fn largest_minimum_salt(&self, hash: Hash) -> usize {
        let n = self.key.n();
        let top = usize::from(n.bits() % BITS_PER_BYTE == ONE_BIT_IN_TOP_BYTE);
        n.byte_len()
            .saturating_sub(hash.output_len())
            .saturating_sub(top)
    }
}

/// The key of a `SubjectPublicKeyInfo` of `id-RSASSA-PSS`.
///
/// # Errors
///
/// [`Error::Invalid`] for another algorithm, [`Error::Unsupported`] for
/// parameters OpenSSL cannot load (not an `RSASSA-PSS-params` it can use, a
/// digest it does not name, a number past an `int`) or cannot write back (a
/// negative salt length, a trailer field other than 1), and the errors of
/// the RSA key.
impl TryFrom<&SubjectPublicKeyInfo> for RsaPssPublicKey {
    type Error = Error;

    fn try_from(spki: &SubjectPublicKeyInfo) -> Result<Self> {
        let (algorithm, (parameters, ())) = &spki.algorithm;
        if *algorithm != ID_RSASSA_PSS {
            return Err(Error::invalid("not an id-RSASSA-PSS key"));
        }
        let restrictions = PssRestrictions::try_from(parameters.as_ref())?;
        Ok(RsaPssPublicKey {
            key: spki.rsa_key()?,
            parameters: restrictions.parameters()?,
            restrictions,
        })
    }
}

/// The record the key is written as, as OpenSSL writes it
/// (`prepare_rsa_params`,
/// `providers/implementations/encode_decode/encode_key2any.c`):
/// `id-RSASSA-PSS` with the restrictions' parameters, around its
/// `RSAPublicKey`.
impl From<&RsaPssPublicKey> for SubjectPublicKeyInfo {
    fn from(key: &RsaPssPublicKey) -> Self {
        let algorithm = (ID_RSASSA_PSS, (key.parameters.clone(), ()));
        SubjectPublicKeyInfo::rsa(algorithm, &key.key)
    }
}

/// The `SubjectPublicKeyInfo`.
impl Encodable for RsaPssPublicKey {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        SubjectPublicKeyInfo::from(self).encode()
    }
}

/// `PUBLIC KEY`, as OpenSSL writes it.
impl Pem for RsaPssPublicKey {
    const LABEL: &'static str = PublicKey::LABEL;
}

/// `openssl pkey -pubin -text`: the modulus, the exponent and the
/// restrictions.
///
/// # Errors
///
/// As for a [`SubjectPublicKeyView`].
impl Text for RsaPssPublicKey {
    type Layout = KeyLayout;
    type Error = Error;

    fn to_text(&self, layout: KeyLayout) -> Result<Vec<u8>> {
        let spki = SubjectPublicKeyInfo::from(self);
        SubjectPublicKeyView::from(&spki).to_text(layout)
    }
}

/// The digests `ossl_rsa_oaeppss_nid2name` names (`oaeppss_name_nid_map`,
/// `crypto/rsa/rsa_schemes.c`); OpenSSL prints any other as a null
/// string, which differs between release lines.
const PSS_DIGESTS: [Hash; 7] = [
    Hash::Sha1,
    Hash::Sha224,
    Hash::Sha256,
    Hash::Sha384,
    Hash::Sha512,
    Hash::Sha512_224,
    Hash::Sha512_256,
];

/// RFC 8017's default hash and MGF1 hash.
const DEFAULT_PSS_DIGEST: Hash = Hash::Sha1;
/// RFC 8017's default salt length.
const DEFAULT_SALT_LENGTH: i32 = 20;
/// RFC 8017's default trailer field.
const DEFAULT_TRAILER_FIELD: i32 = 1;
/// What OpenSSL appends to a restriction equal to its default.
const DEFAULT_MARK: &str = " (default)";
/// `SN_mgf1`, the name `ossl_rsa_mgf_nid2name` gives MGF1.
const MGF1_NAME: &str = "MGF1";

/// A digest an RSA-PSS key is restricted to: one of [`PSS_DIGESTS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PssDigest(Hash);

impl TryFrom<Option<&ObjectId>> for PssDigest {
    type Error = Error;

    /// The digest `oid` names among [`PSS_DIGESTS`], RFC 8017's default for
    /// none.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a digest OpenSSL does not name.
    fn try_from(oid: Option<&ObjectId>) -> Result<Self> {
        let Some(oid) = oid else {
            return Ok(PssDigest(DEFAULT_PSS_DIGEST));
        };
        Hash::from_oid_opt(oid)
            .filter(|hash| PSS_DIGESTS.contains(hash))
            .map(PssDigest)
            .ok_or_else(|| {
                Error::unsupported(
                    "RSA-PSS key restricted to a digest OpenSSL does not name",
                )
            })
    }
}

/// A salt length or trailer field as `ASN1_INTEGER_get` gives it to an
/// `int`, `DEFAULT` when absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PssNumber<const DEFAULT: i32>(i32);

/// The minimum salt length.
pub(crate) type MinimumSaltLength = PssNumber<DEFAULT_SALT_LENGTH>;
/// The trailer field.
pub(crate) type TrailerField = PssNumber<DEFAULT_TRAILER_FIELD>;

impl<const DEFAULT: i32> TryFrom<Option<&Integer>> for PssNumber<DEFAULT> {
    type Error = Error;

    /// The number, `DEFAULT` for none.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a number past an `int`.
    fn try_from(int: Option<&Integer>) -> Result<Self> {
        let Some(int) = int else {
            return Ok(PssNumber(DEFAULT));
        };
        int.to_i64_opt()
            .and_then(|n| i32::try_from(n).ok())
            .map(PssNumber)
            .ok_or_else(|| {
                Error::unsupported("RSA-PSS key restriction past an int")
            })
    }
}

/// A restriction OpenSSL marks when it equals RFC 8017's default.
trait Restriction {
    /// Whether the restriction is the default.
    fn is_default(&self) -> bool;

    /// The suffix of the restriction: [`DEFAULT_MARK`] for the default.
    fn default_mark(&self) -> &'static str {
        if self.is_default() { DEFAULT_MARK } else { "" }
    }
}

impl Restriction for PssDigest {
    fn is_default(&self) -> bool {
        self.0 == DEFAULT_PSS_DIGEST
    }
}

impl<const DEFAULT: i32> Restriction for PssNumber<DEFAULT> {
    fn is_default(&self) -> bool {
        self.0 == DEFAULT
    }
}

/// The restrictions of an RSA-PSS key, from the parameters of its
/// algorithm: none without parameters, or each restriction with its
/// default filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PssRestrictions {
    /// No parameters.
    None,
    /// The restrictions.
    Restricted {
        /// The hash.
        hash: PssDigest,
        /// MGF1's hash.
        mask_hash: PssDigest,
        /// The minimum salt length.
        salt: MinimumSaltLength,
        /// The trailer field.
        trailer: TrailerField,
    },
}

impl TryFrom<Option<&RawTlv>> for PssRestrictions {
    type Error = Error;

    /// Decodes the parameters as OpenSSL loads a key's ([`PssParameters`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for parameters OpenSSL cannot load, a digest
    /// it does not name, a number past an `int`, or a negative trailer
    /// field.
    fn try_from(parameters: Option<&RawTlv>) -> Result<Self> {
        if parameters.is_none() {
            return Ok(PssRestrictions::None);
        }
        let fields = match PssParameters::try_from(parameters)? {
            PssParameters::Valid(fields) => fields,
            PssParameters::Invalid => {
                return Err(Error::unsupported(
                    "RSA-PSS key parameters OpenSSL cannot load",
                ));
            }
        };
        let trailer = TrailerField::try_from(fields.trailer_opt())?;
        if trailer.0 < 0 {
            return Err(Error::unsupported(
                "RSA-PSS key with a negative trailer field",
            ));
        }
        Ok(PssRestrictions::Restricted {
            hash: PssDigest::try_from(fields.hash_opt())?,
            mask_hash: PssDigest::try_from(fields.mask_hash_opt())?,
            salt: MinimumSaltLength::try_from(fields.salt_opt())?,
            trailer,
        })
    }
}

impl PssRestrictions {
    /// The parameters OpenSSL writes for the restrictions
    /// (`ossl_DER_w_RSASSA_PSS_params`, `providers/common/der/der_rsa_key.c`):
    /// none for an unrestricted key; otherwise an `RSASSA-PSS-params` of the
    /// fields that differ from RFC 8017's defaults, each hash with NULL
    /// parameters (RFC 8017 appendix A.2.1).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a negative salt length or a trailer field
    /// other than 1, which OpenSSL does not write.
    pub(crate) fn parameters(&self) -> Result<Option<RawTlv>> {
        let PssRestrictions::Restricted {
            hash,
            mask_hash,
            salt,
            trailer,
        } = self
        else {
            return Ok(None);
        };
        if salt.0 < 0 {
            return Err(Error::unsupported(
                "RSA-PSS key with a negative salt length",
            ));
        }
        if !trailer.is_default() {
            return Err(Error::unsupported(
                "RSA-PSS key with a trailer field other than 1",
            ));
        }
        let hash_field = hash.identifier_opt()?;
        let mask_field = mask_hash.identifier_opt()?.map(|identifier| {
            let mgf1 = RawTlv::encode(&ALGORITHM_IDENTIFIER, &identifier);
            (ID_MGF1, (Some(mgf1), ()))
        });
        let salt_field =
            (!salt.is_default()).then(|| Integer::from(i64::from(salt.0)));
        let value = (hash_field, (mask_field, (salt_field, (None, ()))));
        Ok(Some(RawTlv::encode(&pss_params(Signed), &value)))
    }
}

impl PssDigest {
    /// The digest's `AlgorithmIdentifier`, with NULL parameters; `None` for
    /// RFC 8017's default, which the parameters leave out.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a digest without an object identifier,
    /// which no digest of [`PSS_DIGESTS`] is.
    fn identifier_opt(self) -> Result<Option<AlgorithmIdentifierValue>> {
        if self.is_default() {
            return Ok(None);
        }
        let oid = self.0.oid_opt().ok_or_else(|| {
            Error::unsupported("RSA-PSS digest without an identifier")
        })?;
        Ok(Some((oid, (Some(RawTlv::encode(&Null, &())), ()))))
    }
}

/// The lines `rsa_to_text` prints after an RSA-PSS key's exponent, at
/// `indent`: none of the restrictions, or each, named as the providers
/// name digests (`SHA2-256`), in decimal, marked when it is the default.
impl Text for PssRestrictions {
    type Layout = usize;
    type Error = Error;

    fn to_text(&self, indent: usize) -> Result<Vec<u8>> {
        let pad = " ".repeat(indent);
        let text = match *self {
            PssRestrictions::None => {
                format!("{pad}No PSS parameter restrictions\n")
            }
            PssRestrictions::Restricted {
                hash,
                mask_hash,
                salt,
                trailer,
            } => {
                let hash_name = hash.0.fetched_name();
                let hash_mark = hash.default_mark();
                let mask_name = mask_hash.0.fetched_name();
                let mask_mark = mask_hash.default_mark();
                let salt_length = salt.0;
                let salt_mark = salt.default_mark();
                let trailer_field = trailer.0;
                let trailer_mark = trailer.default_mark();
                format!(
                    "{pad}PSS parameter restrictions:\n\
                     {pad}  Hash Algorithm: {hash_name}{hash_mark}\n\
                     {pad}  Mask Algorithm: {MGF1_NAME} with \
                     {mask_name}{mask_mark}\n\
                     {pad}  Minimum Salt Length: {salt_length}{salt_mark}\n\
                     {pad}  Trailer Field: 0x{trailer_field:x}{trailer_mark}\n"
                )
            }
        };
        Ok(text.into_bytes())
    }
}

#[cfg(test)]
pub(crate) mod tests;
