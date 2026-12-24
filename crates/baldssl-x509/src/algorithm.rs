//! The X.509 names of the signature algorithms: the `AlgorithmIdentifier`
//! of each [`SignatureAlgorithm`]. ECDSA with a SHA hash ([RFC 3279 section
//! 2.2.3], [RFC 5758 section 3.2]), ECDSA with a SHA-3 hash (NIST's object
//! register) and Ed25519 ([RFC 8410 section 3]) have absent parameters;
//! RSASSA-PKCS1-v1_5 with a SHA hash ([RFC 8017 appendix
//! A.2.4][rfc8017-a.2.4]), a SHA-3 hash (NIST's object register) or
//! RIPEMD-160 (TeleTrusT's) has NULL parameters, as OpenSSL writes them, and
//! absent ones are read too; RSASSA-PSS has its `RSASSA-PSS-params` ([RFC
//! 4055 section 3.1][rfc4055-3.1]), read with their defaults and the checks
//! of OpenSSL's `ossl_rsa_pss_get_param_unverified`
//! (`crypto/rsa/rsa_backend.c`) and `rsa_pss_verify_param`
//! (`crypto/rsa/rsa_ameth.c`): a hash baldssl has, MGF1 with such a hash, a
//! salt length that is not negative, and a trailer field of 1. The
//! parameters of a hash's own identifier are NULL or absent; OpenSSL ignores
//! what they are.
//!
//! [`oid_opt`] is an exhaustive `match`, so every algorithm is decided by
//! construction: it has its name, or none (ECDSA with MD5, SHA-512/224 or
//! SHA-512/256, which RFC 3279 and RFC 5758 do not name). The `TryFrom` of
//! [`SignatureAlgorithm`] is its inverse, found by searching the finite set
//! of algorithms, so the two cannot disagree.
//!
//! [RFC 3279 section 2.2.3]: https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3
//! [RFC 5758 section 3.2]: https://www.rfc-editor.org/rfc/rfc5758#section-3.2
//! [RFC 8410 section 3]: https://www.rfc-editor.org/rfc/rfc8410#section-3
//! [rfc8017-a.2.4]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.4
//! [rfc4055-3.1]: https://www.rfc-editor.org/rfc/rfc4055#section-3.1

use crate::error::{Error, Result};
use baldssl_core::der::syntax::{
    Any, Explicit, Map, Null, ObjectId, ObjectIdentifier, Optional,
    OptionalLast, RawTlv, Sequence, Small, Syntax, decode,
};
use baldssl_crypto::{
    hash::Algorithm as Hash,
    signature::{
        SignatureAlgorithm,
        rsa::pss::{PssParameters, SaltLength},
    },
};

use crate::{
    oid::{ECDSA_WITH_SHA256, ID_ED25519, ID_RSASSA_PSS},
    profile::{AlgorithmPair, Profile},
};

/// `ecdsa-with-SHA1`, 1.2.840.10045.4.1.
const ECDSA_WITH_SHA1: ObjectId =
    ObjectId::from_static(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01]);
/// `ecdsa-with-SHA224`, 1.2.840.10045.4.3.1.
const ECDSA_WITH_SHA224: ObjectId =
    ObjectId::from_static(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x01]);
/// `ecdsa-with-SHA384`, 1.2.840.10045.4.3.3.
const ECDSA_WITH_SHA384: ObjectId =
    ObjectId::from_static(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);
/// `ecdsa-with-SHA512`, 1.2.840.10045.4.3.4.
const ECDSA_WITH_SHA512: ObjectId =
    ObjectId::from_static(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]);
/// `id-ecdsa-with-sha3-224`, 2.16.840.1.101.3.4.3.9, NIST's arc for
/// signature algorithms ([CSOR], "sigAlgs"); OpenSSL names it
/// `ecdsa_with_SHA3-224`.
///
/// [CSOR]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
const ECDSA_WITH_SHA3_224: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x09,
]);
/// `id-ecdsa-with-sha3-256`, 2.16.840.1.101.3.4.3.10 ([CSOR]).
///
/// [CSOR]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
const ECDSA_WITH_SHA3_256: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0a,
]);
/// `id-ecdsa-with-sha3-384`, 2.16.840.1.101.3.4.3.11 ([CSOR]).
///
/// [CSOR]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
const ECDSA_WITH_SHA3_384: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0b,
]);
/// `id-ecdsa-with-sha3-512`, 2.16.840.1.101.3.4.3.12 ([CSOR]).
///
/// [CSOR]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
const ECDSA_WITH_SHA3_512: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0c,
]);

/// The PKCS#1 arc, 1.2.840.113549.1.1, of the RSA identifiers below
/// ([RFC 8017] appendix C): each is it followed by one number.
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-C
const fn pkcs1(last: u8) -> [u8; 9] {
    [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, last]
}

/// `md5WithRSAEncryption`, 1.2.840.113549.1.1.4.
const MD5_WITH_RSA: ObjectId = ObjectId::from_static(&pkcs1(0x04));
/// `sha1WithRSAEncryption`, 1.2.840.113549.1.1.5.
const SHA1_WITH_RSA: ObjectId = ObjectId::from_static(&pkcs1(0x05));
/// `sha224WithRSAEncryption`, 1.2.840.113549.1.1.14.
const SHA224_WITH_RSA: ObjectId = ObjectId::from_static(&pkcs1(0x0e));
/// `sha256WithRSAEncryption`, 1.2.840.113549.1.1.11.
const SHA256_WITH_RSA: ObjectId = ObjectId::from_static(&pkcs1(0x0b));
/// `sha384WithRSAEncryption`, 1.2.840.113549.1.1.12.
const SHA384_WITH_RSA: ObjectId = ObjectId::from_static(&pkcs1(0x0c));
/// `sha512WithRSAEncryption`, 1.2.840.113549.1.1.13.
const SHA512_WITH_RSA: ObjectId = ObjectId::from_static(&pkcs1(0x0d));
/// `sha512-224WithRSAEncryption`, 1.2.840.113549.1.1.15.
const SHA512_224_WITH_RSA: ObjectId = ObjectId::from_static(&pkcs1(0x0f));
/// `sha512-256WithRSAEncryption`, 1.2.840.113549.1.1.16.
const SHA512_256_WITH_RSA: ObjectId = ObjectId::from_static(&pkcs1(0x10));
/// `id-rsassa-pkcs1-v1_5-with-sha3-224`, 2.16.840.1.101.3.4.3.13, in
/// NIST's arc for signature algorithms ([CSOR], "sigAlgs"); OpenSSL names it
/// `RSA-SHA3-224`.
///
/// [CSOR]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
const RSA_WITH_SHA3_224: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0d,
]);
/// `id-rsassa-pkcs1-v1_5-with-sha3-256`, 2.16.840.1.101.3.4.3.14, in
/// NIST's arc for signature algorithms ([CSOR], "sigAlgs"); OpenSSL names it
/// `RSA-SHA3-256`.
///
/// [CSOR]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
const RSA_WITH_SHA3_256: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0e,
]);
/// `id-rsassa-pkcs1-v1_5-with-sha3-384`, 2.16.840.1.101.3.4.3.15, in
/// NIST's arc for signature algorithms ([CSOR], "sigAlgs"); OpenSSL names it
/// `RSA-SHA3-384`.
///
/// [CSOR]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
const RSA_WITH_SHA3_384: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0f,
]);
/// `id-rsassa-pkcs1-v1_5-with-sha3-512`, 2.16.840.1.101.3.4.3.16, in
/// NIST's arc for signature algorithms ([CSOR], "sigAlgs"); OpenSSL names it
/// `RSA-SHA3-512`.
///
/// [CSOR]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
const RSA_WITH_SHA3_512: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x10,
]);
/// `ripemd160WithRSA`, 1.3.36.3.3.1.2, in TeleTrusT's arc
/// (`OBJ_ripemd160WithRSA`, `include/openssl/obj_mac.h`).
const RIPEMD160_WITH_RSA: ObjectId =
    ObjectId::from_static(&[0x2b, 0x24, 0x03, 0x03, 0x01, 0x02]);
/// `id-mgf1`, 1.2.840.113549.1.1.8 ([RFC 8017] appendix B.2.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.2.1
pub(crate) const ID_MGF1: ObjectId = ObjectId::from_static(&pkcs1(0x08));

/// RFC 4055's defaults for `RSASSA-PSS-params`: SHA-1 as the hash and as
/// MGF1's, a salt of 20 bytes, and the trailer field 1 (`0xBC`).
const PSS_DEFAULT_HASH: Hash = Hash::Sha1;
/// The default salt length, in bytes.
const PSS_DEFAULT_SALT: usize = 20;
/// The one trailer field RFC 8017 defines (`trailerFieldBC`).
const PSS_TRAILER_BC: u64 = 1;

/// `RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] HashAlgorithm
/// DEFAULT sha1, maskGenAlgorithm [1] MaskGenAlgorithm DEFAULT mgf1SHA1,
/// saltLength [2] INTEGER DEFAULT 20, trailerField [3] TrailerField
/// DEFAULT trailerFieldBC }` (RFC 4055 section 3.1), explicitly tagged,
/// with its two numbers read as `N`: [`Small`] to sign and verify, which
/// takes only the values baldssl uses, and [`Signed`](baldssl_core::der::syntax::Signed) to print, which takes
/// every INTEGER OpenSSL prints.
pub(crate) type PssParams<N> = Sequence<(
    Optional<Explicit<0, AlgorithmIdentifierSyntax>>,
    (
        Optional<Explicit<1, AlgorithmIdentifierSyntax>>,
        (Optional<Explicit<2, N>>, (Optional<Explicit<3, N>>, ())),
    ),
)>;

/// The description of `RSASSA-PSS-params`, its numbers read as `number`.
pub(crate) fn pss_params<N>(number: N) -> PssParams<N>
where
    N: Syntax + Copy,
{
    let hash = algorithm_identifier();
    let mask_generation = algorithm_identifier();
    Sequence((
        Optional(Explicit(hash)),
        (
            Optional(Explicit(mask_generation)),
            (Optional(Explicit(number)), (Optional(Explicit(number)), ())),
        ),
    ))
}

/// The hash an `AlgorithmIdentifier` names, with NULL or absent parameters.
///
/// # Errors
///
/// [`baldssl_core::Error::Invalid`] for other parameters, and [`baldssl_core::Error::Unsupported`] for
/// an identifier that is not one of baldssl's hashes'.
impl TryFrom<&AlgorithmIdentifier> for Hash {
    type Error = Error;

    fn try_from(id: &AlgorithmIdentifier) -> Result<Self> {
        if !id.has_null_or_no_parameters() {
            return Err(Error::invalid(
                "hash algorithm: unexpected parameters",
            ));
        }
        if let Some(hash) = Hash::from_oid_opt(&id.oid) {
            return Ok(hash);
        }
        let name = id.oid.to_dotted()?;
        Err(Error::unsupported(format!("hash algorithm {name}")))
    }
}

/// The parameters of an `id-RSASSA-PSS` identifier, as OpenSSL reads them.
fn pss_parameters(parameters: Option<&RawTlv>) -> Result<PssParameters> {
    let parameters = parameters
        .ok_or_else(|| Error::invalid("RSASSA-PSS: no parameters"))?;
    let (hash, (mask_generation, (salt, (trailer, ())))) =
        decode(&pss_params(Small), parameters.as_bytes())?;
    let hash = match hash {
        Some(id) => Hash::try_from(&id)?,
        None => PSS_DEFAULT_HASH,
    };
    let mgf1 = match mask_generation {
        Some(id) if id.oid == ID_MGF1 => {
            let inner = id
                .parameters
                .ok_or_else(|| Error::invalid("MGF1: no hash"))?;
            let inner = decode(&algorithm_identifier(), inner.as_bytes())?;
            Hash::try_from(&inner)?
        }
        Some(_) => {
            return Err(Error::unsupported(
                "RSASSA-PSS: a mask generation function other than MGF1",
            ));
        }
        None => PSS_DEFAULT_HASH,
    };
    match trailer {
        // Absent is the default, which is the same.
        None | Some(PSS_TRAILER_BC) => {}
        Some(_) => return Err(Error::invalid("RSASSA-PSS: invalid trailer")),
    }
    let salt_length = match salt {
        Some(salt) => usize::try_from(salt)
            .map_err(|_| Error::invalid("RSASSA-PSS: salt length"))?,
        None => PSS_DEFAULT_SALT,
    };
    Ok(PssParameters {
        hash,
        mgf1,
        salt_length: SaltLength::Exact(salt_length),
    })
}

/// `AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER,
/// parameters ANY OPTIONAL }` ([RFC 5280 section 4.1.1.2]): of a
/// signature, or of a public key. The one model of the structure, for
/// certificates, requests and keys alike.
///
/// [RFC 5280 section 4.1.1.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.2
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AlgorithmIdentifier {
    /// The algorithm.
    pub(crate) oid: ObjectId,
    /// The parameters, one TLV of any type, when present.
    pub(crate) parameters: Option<RawTlv>,
}

impl AlgorithmIdentifier {
    /// Whether the parameters are NULL or absent, the two ways a structure
    /// says that the algorithm has none.
    pub(crate) fn has_null_or_no_parameters(&self) -> bool {
        let null = RawTlv::encode(&Null, &());
        self.parameters.as_ref().is_none_or(|p| *p == null)
    }
}

/// The fields of [`AlgorithmIdentifier`], as the description reads them.
type Fields = (ObjectId, (Option<RawTlv>, ()));

/// The description of [`AlgorithmIdentifier`].
pub(crate) type AlgorithmIdentifierSyntax = Map<
    Sequence<(ObjectIdentifier, (OptionalLast<Any>, ()))>,
    AlgorithmIdentifier,
>;

/// The description of [`AlgorithmIdentifier`]: the SEQUENCE, seen as the
/// struct. Every pair of fields is an identifier, so the law holds.
pub(crate) fn algorithm_identifier() -> AlgorithmIdentifierSyntax {
    Map::new(
        Sequence((ObjectIdentifier, (OptionalLast(Any), ()))),
        |(oid, (parameters, ())): Fields| {
            Some(AlgorithmIdentifier { oid, parameters })
        },
        |id| (id.oid.clone(), (id.parameters.clone(), ())),
    )
}

/// Every signature algorithm named by its identifier alone: ECDSA and
/// RSASSA-PKCS1-v1_5 with each hash, and Ed25519. RSASSA-PSS has one
/// identifier for every choice of its parameters, which its parameters
/// tell apart. Not every one has an identifier ([`oid_opt`]).
fn all() -> impl Iterator<Item = SignatureAlgorithm> {
    Hash::ALL
        .into_iter()
        .map(SignatureAlgorithm::Ecdsa)
        .chain([SignatureAlgorithm::Ed25519])
        .chain(Hash::ALL.into_iter().map(SignatureAlgorithm::RsaPkcs1v15))
}

/// The object identifier of an algorithm, when it has one. ECDSA with MD5,
/// SHA-512/224, SHA-512/256, RIPEMD-160, SM3 or BLAKE2 has none (nor has OpenSSL a
/// row for it in `crypto/objects/obj_xref.txt`, which pairs SM3 with SM2
/// only): RFC 3279 section 2.2.3 and RFC 5758
/// section 3.2 name ECDSA with SHA-1 and SHA-224 to SHA-512 only, and
/// OpenSSL refuses to sign a certificate or a request with the others,
/// while `dgst` signs with them.
///
/// RSASSA-PKCS1-v1_5 with SM3 or BLAKE2 has none either: OpenSSL has no row
/// for them, and signs no certificate with them (`sm3WithRSAEncryption` has
/// an object identifier, which nothing pairs with a hash and a key type).
pub(crate) fn oid_opt(algorithm: SignatureAlgorithm) -> Option<ObjectId> {
    match algorithm {
        SignatureAlgorithm::Ecdsa(Hash::Sha1) => Some(ECDSA_WITH_SHA1),
        SignatureAlgorithm::Ecdsa(Hash::Sha224) => Some(ECDSA_WITH_SHA224),
        SignatureAlgorithm::Ecdsa(Hash::Sha256) => Some(ECDSA_WITH_SHA256),
        SignatureAlgorithm::Ecdsa(Hash::Sha384) => Some(ECDSA_WITH_SHA384),
        SignatureAlgorithm::Ecdsa(Hash::Sha512) => Some(ECDSA_WITH_SHA512),
        SignatureAlgorithm::Ecdsa(Hash::Sha3_224) => Some(ECDSA_WITH_SHA3_224),
        SignatureAlgorithm::Ecdsa(Hash::Sha3_256) => Some(ECDSA_WITH_SHA3_256),
        SignatureAlgorithm::Ecdsa(Hash::Sha3_384) => Some(ECDSA_WITH_SHA3_384),
        SignatureAlgorithm::Ecdsa(Hash::Sha3_512) => Some(ECDSA_WITH_SHA3_512),
        SignatureAlgorithm::Ecdsa(
            Hash::Md5
            | Hash::Sha512_224
            | Hash::Sha512_256
            | Hash::Ripemd160
            | Hash::Sm3
            | Hash::Blake2b512
            | Hash::Blake2s256,
        )
        | SignatureAlgorithm::RsaPkcs1v15(
            Hash::Sm3 | Hash::Blake2b512 | Hash::Blake2s256,
        ) => None,
        SignatureAlgorithm::Ed25519 => Some(ID_ED25519),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Md5) => Some(MD5_WITH_RSA),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha1) => Some(SHA1_WITH_RSA),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha224) => Some(SHA224_WITH_RSA),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256) => Some(SHA256_WITH_RSA),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha384) => Some(SHA384_WITH_RSA),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha512) => Some(SHA512_WITH_RSA),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha512_224) => {
            Some(SHA512_224_WITH_RSA)
        }
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha512_256) => {
            Some(SHA512_256_WITH_RSA)
        }
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha3_224) => {
            Some(RSA_WITH_SHA3_224)
        }
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha3_256) => {
            Some(RSA_WITH_SHA3_256)
        }
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha3_384) => {
            Some(RSA_WITH_SHA3_384)
        }
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha3_512) => {
            Some(RSA_WITH_SHA3_512)
        }
        SignatureAlgorithm::RsaPkcs1v15(Hash::Ripemd160) => {
            Some(RIPEMD160_WITH_RSA)
        }
        SignatureAlgorithm::RsaPss(_) => Some(ID_RSASSA_PSS),
    }
}

/// Whether the release line `P` pairs the algorithm with a hash and a key
/// type (see [`AlgorithmPair`]).
pub(crate) fn pair<P>(algorithm: SignatureAlgorithm) -> AlgorithmPair
where
    P: Profile,
{
    match algorithm {
        SignatureAlgorithm::Ecdsa(
            Hash::Sha3_224 | Hash::Sha3_256 | Hash::Sha3_384 | Hash::Sha3_512,
        ) => P::ECDSA_WITH_SHA3,
        SignatureAlgorithm::RsaPkcs1v15(
            Hash::Sha512_224 | Hash::Sha512_256,
        ) => P::RSA_WITH_TRUNCATED_SHA512,
        SignatureAlgorithm::Ecdsa(
            Hash::Sha1
            | Hash::Sha224
            | Hash::Sha256
            | Hash::Sha384
            | Hash::Sha512,
        )
        | SignatureAlgorithm::RsaPkcs1v15(
            Hash::Md5
            | Hash::Sha1
            | Hash::Sha224
            | Hash::Sha256
            | Hash::Sha384
            | Hash::Sha512
            | Hash::Sha3_224
            | Hash::Sha3_256
            | Hash::Sha3_384
            | Hash::Sha3_512
            | Hash::Ripemd160,
        )
        | SignatureAlgorithm::RsaPss(_)
        | SignatureAlgorithm::Ed25519 => AlgorithmPair::Listed,
        SignatureAlgorithm::Ecdsa(
            Hash::Md5
            | Hash::Sha512_224
            | Hash::Sha512_256
            | Hash::Ripemd160
            | Hash::Sm3
            | Hash::Blake2b512
            | Hash::Blake2s256,
        )
        | SignatureAlgorithm::RsaPkcs1v15(
            Hash::Sm3 | Hash::Blake2b512 | Hash::Blake2s256,
        ) => AlgorithmPair::Missing,
    }
}

/// The `AlgorithmIdentifier` of a signature algorithm: its OID, with NULL
/// parameters for RSASSA-PKCS1-v1_5 and none for ECDSA and Ed25519.
///
/// # Errors
///
/// [`baldssl_core::Error::Unsupported`] for an algorithm without one ([`oid_opt`]), and
/// for RSASSA-PSS, whose parameters are read and not written.
impl TryFrom<SignatureAlgorithm> for AlgorithmIdentifier {
    type Error = Error;

    fn try_from(algorithm: SignatureAlgorithm) -> Result<Self> {
        let oid = oid_opt(algorithm).ok_or_else(|| {
            Error::unsupported(format!(
                "signing a certificate or request with {algorithm:?}, which \
                 has no algorithm identifier"
            ))
        })?;
        let parameters = match algorithm {
            SignatureAlgorithm::RsaPkcs1v15(_) => {
                Some(RawTlv::encode(&Null, &()))
            }
            SignatureAlgorithm::RsaPss(_) => {
                return Err(Error::unsupported(
                    "signing a certificate or request with RSASSA-PSS",
                ));
            }
            SignatureAlgorithm::Ecdsa(_) | SignatureAlgorithm::Ed25519 => None,
        };
        Ok(AlgorithmIdentifier { oid, parameters })
    }
}

/// The signature algorithm an `AlgorithmIdentifier` names, with the
/// parameters the module documentation gives for each. For the algorithms
/// their identifier alone names, the inverse of the `TryFrom` above, found
/// by searching the finite set of them, so the two cannot disagree; it also
/// reads RSASSA-PKCS1-v1_5 without parameters.
///
/// # Errors
///
/// [`baldssl_core::Error::Invalid`] for other parameters, [`baldssl_core::Error::Unsupported`] for any
/// other algorithm.
impl TryFrom<&AlgorithmIdentifier> for SignatureAlgorithm {
    type Error = Error;

    fn try_from(id: &AlgorithmIdentifier) -> Result<Self> {
        if id.oid == ID_RSASSA_PSS {
            return Ok(SignatureAlgorithm::RsaPss(pss_parameters(
                id.parameters.as_ref(),
            )?));
        }
        let Some(algorithm) =
            all().find(|&a| oid_opt(a) == Some(id.oid.clone()))
        else {
            return Err(Error::unsupported(format!(
                "signature algorithm {}",
                id.oid.to_dotted()?
            )));
        };
        let allowed = match algorithm {
            // NULL as written, or absent as RFC 4055 section 5 also reads.
            SignatureAlgorithm::RsaPkcs1v15(_) => {
                id.has_null_or_no_parameters()
            }
            SignatureAlgorithm::Ecdsa(_)
            | SignatureAlgorithm::Ed25519
            | SignatureAlgorithm::RsaPss(_) => id.parameters.is_none(),
        };
        if !allowed {
            return Err(Error::invalid(
                "signature algorithm: unexpected parameters",
            ));
        }
        Ok(algorithm)
    }
}

#[cfg(test)]
mod tests {
    use baldssl_core::der::syntax::{
        Null, decode, encode,
        laws::{canonical, round_trip},
    };

    use super::*;
    use crate::{Compat, WithProfile};

    /// The pair of an algorithm, on a line chosen at run time.
    struct PairOf(SignatureAlgorithm);

    impl WithProfile for PairOf {
        type Output = AlgorithmPair;

        fn call<P>(self) -> AlgorithmPair
        where
            P: Profile,
        {
            pair::<P>(self.0)
        }
    }

    /// A pair has an identifier on every line, and the lines differ exactly
    /// as their `obj_xref.h` do: 3.0 has no ECDSA with SHA-3, and only 4.1
    /// has RSA with SHA-512/224 and SHA-512/256.
    #[test]
    fn pairs_by_line() {
        for compat in Compat::ALL {
            for a in all() {
                // A line this build leaves out.
                let Ok(pair) = compat.run(PairOf(a)) else {
                    continue;
                };
                let ecdsa_sha3 = matches!(
                    a,
                    SignatureAlgorithm::Ecdsa(
                        Hash::Sha3_224
                            | Hash::Sha3_256
                            | Hash::Sha3_384
                            | Hash::Sha3_512
                    )
                );
                let rsa_truncated = matches!(
                    a,
                    SignatureAlgorithm::RsaPkcs1v15(
                        Hash::Sha512_224 | Hash::Sha512_256
                    )
                );
                let missing_here = match compat {
                    Compat::V30 => ecdsa_sha3 || rsa_truncated,
                    Compat::V3 | Compat::V36 | Compat::V4 => rsa_truncated,
                    Compat::V41 => false,
                };
                let exp_pair = if missing_here || oid_opt(a).is_none() {
                    AlgorithmPair::Missing
                } else {
                    AlgorithmPair::Listed
                };
                assert_eq!(pair, exp_pair, "{a:?} on {compat:?}");
            }
        }
    }

    /// Reading an identifier inverts writing it, so the OIDs are distinct;
    /// the algorithms without one are exactly ECDSA with MD5, SHA-512/224
    /// SHA-512/256, RIPEMD-160, SM3 and BLAKE2, and RSASSA-PKCS1-v1_5 with
    /// SM3 and BLAKE2.
    #[test]
    fn identifiers_round_trip() {
        for a in all() {
            match AlgorithmIdentifier::try_from(a) {
                Ok(id) => {
                    assert_eq!(
                        SignatureAlgorithm::try_from(&id),
                        Ok(a),
                        "{a:?}"
                    );
                }
                Err(e) => {
                    assert!(
                        matches!(
                            e,
                            Error::Core(baldssl_core::Error::Unsupported(_))
                        ),
                        "{a:?}"
                    );
                    assert!(
                        matches!(
                            a,
                            SignatureAlgorithm::Ecdsa(
                                Hash::Md5
                                    | Hash::Sha512_224
                                    | Hash::Sha512_256
                                    | Hash::Ripemd160
                                    | Hash::Sm3
                                    | Hash::Blake2b512
                                    | Hash::Blake2s256
                            ) | SignatureAlgorithm::RsaPkcs1v15(
                                Hash::Sm3 | Hash::Blake2b512 | Hash::Blake2s256
                            )
                        ),
                        "{a:?}"
                    );
                }
            }
        }
    }

    /// The description is canonical: it reads what it writes, with and
    /// without parameters, and rejects what is not one identifier.
    #[test]
    fn description() {
        let syntax = algorithm_identifier();
        let with_null = AlgorithmIdentifier {
            oid: ID_ED25519,
            parameters: Some(RawTlv::encode(&Null, &())),
        };
        for id in [
            AlgorithmIdentifier::try_from(SignatureAlgorithm::Ed25519).unwrap(),
            with_null,
        ] {
            round_trip(&syntax, &id, b"");
            canonical(&syntax, &encode(&syntax, &id));
        }
        // SEQUENCE { OID 1.3.101.112 }, as RFC 8410 writes Ed25519.
        assert_eq!(
            decode(&syntax, &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]),
            Ok(AlgorithmIdentifier::try_from(SignatureAlgorithm::Ed25519)
                .unwrap())
        );
        for bad in [
            // No algorithm.
            &[0x30, 0x00][..],
            // Two parameters.
            &[
                0x30, 0x09, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00, 0x05,
                0x00,
            ],
            // A SET, not a SEQUENCE.
            &[0x31, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70],
        ] {
            assert!(decode(&syntax, bad).is_err(), "{bad:02x?}");
        }
        assert!(
            SignatureAlgorithm::try_from(&AlgorithmIdentifier {
                oid: ID_ED25519,
                parameters: Some(RawTlv::encode(&Null, &())),
            })
            .is_err()
        );
    }

    /// The dotted names, from RFC 3279, RFC 5758 and RFC 8410.
    #[test]
    fn dotted_names() {
        let dotted = |a| oid_opt(a).unwrap().to_dotted().unwrap();
        assert_eq!(
            dotted(SignatureAlgorithm::Ecdsa(Hash::Sha1)),
            "1.2.840.10045.4.1"
        );
        assert_eq!(
            dotted(SignatureAlgorithm::Ecdsa(Hash::Sha256)),
            "1.2.840.10045.4.3.2"
        );
        assert_eq!(dotted(SignatureAlgorithm::Ed25519), "1.3.101.112");
        for (hash, last) in [
            (Hash::Sha3_224, 9),
            (Hash::Sha3_256, 10),
            (Hash::Sha3_384, 11),
            (Hash::Sha3_512, 12),
        ] {
            assert_eq!(
                dotted(SignatureAlgorithm::Ecdsa(hash)),
                format!("2.16.840.1.101.3.4.3.{last}")
            );
        }
        // RFC 8017 appendix C.
        for (hash, name) in [
            (Hash::Md5, "1.2.840.113549.1.1.4"),
            (Hash::Sha1, "1.2.840.113549.1.1.5"),
            (Hash::Sha224, "1.2.840.113549.1.1.14"),
            (Hash::Sha256, "1.2.840.113549.1.1.11"),
            (Hash::Sha384, "1.2.840.113549.1.1.12"),
            (Hash::Sha512, "1.2.840.113549.1.1.13"),
            (Hash::Sha512_224, "1.2.840.113549.1.1.15"),
            (Hash::Sha512_256, "1.2.840.113549.1.1.16"),
            // NIST's register, as OpenSSL's obj_mac.h gives them.
            (Hash::Sha3_224, "2.16.840.1.101.3.4.3.13"),
            (Hash::Sha3_256, "2.16.840.1.101.3.4.3.14"),
            (Hash::Sha3_384, "2.16.840.1.101.3.4.3.15"),
            (Hash::Sha3_512, "2.16.840.1.101.3.4.3.16"),
            (Hash::Ripemd160, "1.3.36.3.3.1.2"),
        ] {
            assert_eq!(dotted(SignatureAlgorithm::RsaPkcs1v15(hash)), name);
        }
        assert_eq!(ID_MGF1.to_dotted().unwrap(), "1.2.840.113549.1.1.8");
    }

    fn pss(params: Option<&[u8]>) -> Result<SignatureAlgorithm> {
        SignatureAlgorithm::try_from(&AlgorithmIdentifier {
            oid: ID_RSASSA_PSS,
            parameters: params.map(|p| RawTlv::parse(p).unwrap()),
        })
    }

    /// RSASSA-PSS's parameters: RFC 4055's defaults when absent, OpenSSL's
    /// encoding of SHA-256, MGF1 with SHA-256 and a 32-byte salt, and what
    /// OpenSSL refuses.
    #[test]
    fn pss_parameters() {
        let p = |hash, mgf1, salt| {
            Ok(SignatureAlgorithm::RsaPss(PssParameters {
                hash,
                mgf1,
                salt_length: SaltLength::Exact(salt),
            }))
        };
        assert_eq!(pss(Some(&[0x30, 0x00])), p(Hash::Sha1, Hash::Sha1, 20));
        let sha256 = [
            0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
            0x02, 0x01, 0x05, 0x00,
        ];
        let mgf1_sha256 = [
            &[
                0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
                0x01, 0x01, 0x08,
            ][..],
            &sha256,
        ]
        .concat();
        let openssl = [
            &[0x30, 0x34, 0xa0, 0x0f][..],
            &sha256,
            &[0xa1, 0x1c],
            &mgf1_sha256,
            &[0xa2, 0x03, 0x02, 0x01, 0x20],
        ]
        .concat();
        assert_eq!(pss(Some(&openssl)), p(Hash::Sha256, Hash::Sha256, 32));
        // Trailer field 2.
        let trailer =
            [&[0x30, 0x05][..], &[0xa3, 0x03, 0x02, 0x01, 0x02]].concat();
        assert!(matches!(
            pss(Some(&trailer)),
            Err(Error::Core(baldssl_core::Error::Invalid(_)))
        ));
        // A mask generation function other than MGF1 (the hash's OID).
        let not_mgf1 = [&[0x30, 0x11, 0xa1, 0x0f][..], &sha256].concat();
        assert!(matches!(
            pss(Some(&not_mgf1)),
            Err(Error::Core(baldssl_core::Error::Unsupported(_)))
        ));
        // A hash baldssl does not have (1.2.3.4).
        let unknown = [
            0x30, 0x09, 0xa0, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04,
        ];
        assert!(matches!(
            pss(Some(&unknown)),
            Err(Error::Core(baldssl_core::Error::Unsupported(_)))
        ));
        // A negative salt length, -1.
        let negative = [0x30, 0x05, 0xa2, 0x03, 0x02, 0x01, 0xff];
        assert!(pss(Some(&negative)).is_err());
        // SHA-256 with a parameter other than NULL, an empty SEQUENCE.
        let mut parameter = sha256;
        parameter[13] = 0x30;
        let parameter = [&[0x30, 0x11, 0xa0, 0x0f][..], &parameter].concat();
        assert!(matches!(
            pss(Some(&parameter)),
            Err(Error::Core(baldssl_core::Error::Invalid(_)))
        ));
        assert!(pss(None).is_err());
    }

    /// RSASSA-PKCS1-v1_5 reads with NULL parameters, as written, and absent
    /// ones; not with others.
    #[test]
    fn pkcs1_parameters() {
        let id = |parameters| AlgorithmIdentifier {
            oid: SHA256_WITH_RSA,
            parameters,
        };
        let expected = Ok(SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256));
        assert_eq!(
            SignatureAlgorithm::try_from(&id(Some(RawTlv::encode(&Null, &())))),
            expected
        );
        assert_eq!(SignatureAlgorithm::try_from(&id(None)), expected);
        assert!(
            SignatureAlgorithm::try_from(&id(Some(
                RawTlv::parse(&[0x30, 0x00]).unwrap()
            )))
            .is_err()
        );
        assert!(
            AlgorithmIdentifier::try_from(SignatureAlgorithm::RsaPss(
                PssParameters {
                    hash: Hash::Sha256,
                    mgf1: Hash::Sha256,
                    salt_length: SaltLength::Digest,
                }
            ))
            .is_err()
        );
    }
}
