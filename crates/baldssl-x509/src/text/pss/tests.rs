//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of an RSASSA-PSS certificate whose two signature
//! `AlgorithmIdentifier`s were rewritten to carry each set of parameters.
//! The text is what follows `Signature Algorithm: rsassaPss`, at the
//! indentation of 8 both copies use.

use baldssl_core::{
    Error,
    der::{syntax::ObjectId, tag},
};

use super::*;

/// The indentation of the parameters under both signature lines.
const INDENT: usize = 8;

/// A TLV.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    RawTlv::from_tag_and_contents(tag, contents)
        .as_bytes()
        .to_vec()
}

/// An `AlgorithmIdentifier` of `dotted`, with `parameters` when given.
fn alg(dotted: &str, parameters: Option<&[u8]>) -> Vec<u8> {
    let oid = ObjectId::from_dotted_opt(dotted).unwrap();
    let mut contents = tlv(tag::OID, oid.as_oid().as_bytes());
    contents.extend_from_slice(parameters.unwrap_or_default());
    tlv(tag::SEQUENCE, &contents)
}

/// SHA-256.
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
/// SHA-384.
const SHA384: &str = "2.16.840.1.101.3.4.2.2";
/// MGF1.
const MGF1: &str = "1.2.840.113549.1.1.8";
/// An empty NULL.
const NULL: &[u8] = &[0x05, 0x00];

/// `RSASSA-PSS-params` of the fields `fields`, each already tagged.
fn params(fields: &[Vec<u8>]) -> RawTlv {
    RawTlv::from_tag_and_contents(tag::SEQUENCE, &fields.concat())
}

/// A field `[n]` holding `inner`.
fn field(n: u8, inner: &[u8]) -> Vec<u8> {
    tlv(tag::context_constructed(n), inner)
}

/// What is printed for `parameters`.
fn printed(parameters: Option<&RawTlv>) -> Result<String> {
    let mut out = Vec::new();
    print_signature_parameters(&mut out, parameters, INDENT)?;
    Ok(String::from_utf8(out).unwrap())
}

/// The four lines OpenSSL prints for valid parameters.
fn lines(hash: &str, mask: &str, salt: &str, trailer: &str) -> String {
    let pad = " ".repeat(INDENT);
    format!(
        "{pad}\n{pad}Hash Algorithm: {hash}\n{pad}Mask Algorithm: {mask}\n\
         {pad} Salt Length: 0x{salt}\n{pad}Trailer Field: 0x{trailer}\n"
    )
}

#[test]
fn every_field_given() {
    let sha256 = alg(SHA256, Some(NULL));
    let mgf1 = alg(MGF1, Some(&alg(SHA256, Some(NULL))));
    let given = params(&[
        field(0, &sha256),
        field(1, &mgf1),
        field(2, &tlv(tag::INTEGER, &[0x20])),
    ]);
    let text = printed(Some(&given)).unwrap();
    let exp_text = lines("sha256", "mgf1 with sha256", "20", "01 (default)");
    assert_eq!(text, exp_text);

    let sha384 = alg(SHA384, None);
    let mgf1 = alg(MGF1, Some(&alg(SHA384, None)));
    let all = params(&[
        field(0, &sha384),
        field(1, &mgf1),
        field(2, &tlv(tag::INTEGER, &[0x00, 0x80])),
        field(3, &tlv(tag::INTEGER, &[0x01])),
    ]);
    let text = printed(Some(&all)).unwrap();
    let exp_text = lines("sha384", "mgf1 with sha384", "80", "01");
    assert_eq!(text, exp_text);
}

#[test]
fn absent_fields_print_their_defaults() {
    let empty = params(&[]);
    let text = printed(Some(&empty)).unwrap();
    let exp_text = lines(
        "sha1 (default)",
        "mgf1 with sha1 (default)",
        "14 (default)",
        "01 (default)",
    );
    assert_eq!(text, exp_text);
}

#[test]
fn numbers_print_as_i2a_asn1_integer() {
    let mut big = vec![0x01];
    big.extend_from_slice(&[0x00; 40]);
    let exp_big = format!("01{}\\\n{}", "00".repeat(34), "00".repeat(6));
    for (salt, exp_salt) in [
        (vec![0x00], "00".to_string()),
        (vec![0xff], "-01".to_string()),
        (big, exp_big),
    ] {
        let given = params(&[field(2, &tlv(tag::INTEGER, &salt))]);
        let text = printed(Some(&given)).unwrap();
        let exp_text = lines(
            "sha1 (default)",
            "mgf1 with sha1 (default)",
            &exp_salt,
            "01 (default)",
        );
        assert_eq!(text, exp_text, "{salt:02x?}");
    }
    let trailer = params(&[field(3, &tlv(tag::INTEGER, &[0x02]))]);
    let text = printed(Some(&trailer)).unwrap();
    let exp_text = lines(
        "sha1 (default)",
        "mgf1 with sha1 (default)",
        "14 (default)",
        "02",
    );
    assert_eq!(text, exp_text);
}

#[test]
fn unknown_hashes_print_dotted() {
    let mgf1 = alg(MGF1, Some(&alg("1.2.3.5", None)));
    let given = params(&[field(0, &alg("1.2.3.4", None)), field(1, &mgf1)]);
    let text = printed(Some(&given)).unwrap();
    let exp_text = lines(
        "1.2.3.4",
        "mgf1 with 1.2.3.5",
        "14 (default)",
        "01 (default)",
    );
    assert_eq!(text, exp_text);
}

#[test]
fn unusable_parameters_print_invalid() {
    let null = RawTlv::from_tag_and_contents(tag::NULL, &[]);
    let not_mgf1 = params(&[field(1, &alg(SHA256, Some(&alg(SHA256, None))))]);
    let mgf1_bare = params(&[field(1, &alg(MGF1, None))]);
    let exp_text = format!("{}(INVALID PSS PARAMETERS)\n", " ".repeat(INDENT));
    for parameters in [None, Some(&null), Some(&not_mgf1), Some(&mgf1_bare)] {
        let text = printed(parameters).unwrap();
        assert_eq!(text, exp_text);
    }
}

#[test]
fn parameters_openssl_fails_to_decode_are_refused() {
    let padded = params(&[field(2, &tlv(tag::INTEGER, &[0x00, 0x05]))]);
    let mut trailing_fields = field(2, &tlv(tag::INTEGER, &[0x05]));
    trailing_fields.extend_from_slice(NULL);
    let trailing = params(&[trailing_fields]);
    let octets = tlv(tag::OCTET_STRING, b"x");
    let hash_parameters = params(&[field(0, &alg(SHA256, Some(&octets)))]);
    for parameters in [padded, trailing] {
        let refused = printed(Some(&parameters));
        assert!(refused.is_err());
    }
    let refused = printed(Some(&hash_parameters));
    assert!(matches!(refused, Err(Error::Unsupported(_))));
}
