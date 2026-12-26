//! The decoding rules of `ossl_rsa_pss_decode`, from OpenSSL 3.5.10 and
//! 4.1.1: what both print as invalid, and what 4.1 fails to decode with
//! errors on standard error.

use baldssl_core::der::syntax::ObjectId;

use super::*;

/// `hashAlgorithm [0]`, EXPLICIT.
const HASH_ALGORITHM: u8 = tag::context_constructed(0);
/// `maskGenAlgorithm [1]`, EXPLICIT.
const MASK_GEN_ALGORITHM: u8 = tag::context_constructed(1);
/// `saltLength [2]`, EXPLICIT.
const SALT_LENGTH: u8 = tag::context_constructed(2);

/// A TLV.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    RawTlv::from_tag_and_contents(tag, contents)
        .as_bytes()
        .to_vec()
}

/// An `AlgorithmIdentifier` of `oid`, with `parameters` when given.
fn alg(oid: &ObjectId, parameters: Option<&[u8]>) -> Vec<u8> {
    let mut contents = tlv(tag::OID, oid.as_oid().as_bytes());
    contents.extend_from_slice(parameters.unwrap_or_default());
    tlv(tag::SEQUENCE, &contents)
}

/// `RSASSA-PSS-params` of the fields `fields`.
fn params(fields: &[Vec<u8>]) -> RawTlv {
    RawTlv::from_tag_and_contents(tag::SEQUENCE, &fields.concat())
}

/// SHA-256, 2.16.840.1.101.3.4.2.1.
fn sha256() -> ObjectId {
    ObjectId::from_dotted_opt("2.16.840.1.101.3.4.2.1").unwrap()
}

#[test]
fn fields_decode_in_order() {
    let mgf1 = alg(&ID_MGF1, Some(&alg(&sha256(), None)));
    let given = params(&[
        tlv(HASH_ALGORITHM, &alg(&sha256(), Some(&[0x05, 0x00]))),
        tlv(MASK_GEN_ALGORITHM, &mgf1),
        tlv(SALT_LENGTH, &tlv(tag::INTEGER, &[0x20])),
    ]);
    let decoded = PssParameters::try_from(Some(&given)).unwrap();
    let PssParameters::Valid(fields) = decoded else {
        panic!("{decoded:?}");
    };
    let exp_hash = sha256();
    let exp_salt = Integer::parse(&[0x20]).unwrap();
    assert_eq!(fields.hash_opt(), Some(&exp_hash));
    assert_eq!(fields.mask_hash_opt(), Some(&exp_hash));
    assert_eq!(fields.salt_opt(), Some(&exp_salt));
    assert_eq!(fields.trailer_opt(), None);
}

#[test]
fn unusable_parameters_are_invalid() {
    let null = RawTlv::from_tag_and_contents(tag::NULL, &[]);
    let not_mgf1 = params(&[tlv(
        MASK_GEN_ALGORITHM,
        &alg(&sha256(), Some(&alg(&sha256(), None))),
    )]);
    let mgf1_bare = params(&[tlv(MASK_GEN_ALGORITHM, &alg(&ID_MGF1, None))]);
    for parameters in [None, Some(&null), Some(&not_mgf1), Some(&mgf1_bare)] {
        let decoded = PssParameters::try_from(parameters).unwrap();
        assert_eq!(decoded, PssParameters::Invalid);
    }
}

#[test]
fn undecodable_parameters_are_refused() {
    let padded = params(&[tlv(SALT_LENGTH, &tlv(tag::INTEGER, &[0x00, 0x05]))]);
    let out_of_order = params(&[
        tlv(SALT_LENGTH, &tlv(tag::INTEGER, &[0x05])),
        tlv(HASH_ALGORITHM, &alg(&sha256(), None)),
    ]);
    let octets = tlv(tag::OCTET_STRING, b"x");
    let hash_parameters =
        params(&[tlv(HASH_ALGORITHM, &alg(&sha256(), Some(&octets)))]);
    for (parameters, error) in [
        (
            padded,
            baldssl_core::Error::Der(
                baldssl_core::der::DerError::InvalidInteger,
            ),
        ),
        (
            out_of_order,
            baldssl_core::Error::Der(baldssl_core::der::DerError::TrailingData),
        ),
        (
            hash_parameters,
            baldssl_core::Error::unsupported("PSS hash with parameters"),
        ),
    ] {
        let refused = PssParameters::try_from(Some(&parameters));
        assert_eq!(refused.err(), Some(error), "{parameters:?}");
    }
}
