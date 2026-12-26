//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of an RSASSA-PSS certificate whose two signature
//! `AlgorithmIdentifier`s were rewritten to carry each set of parameters.
//! The text is what follows `Signature Algorithm: rsassaPss`, at the
//! indentation of 8 both copies use.

use baldssl_core::der::{syntax::ObjectId, tag};

use super::*;

/// The indentation of the parameters under both signature lines.
const INDENT: usize = 8;

/// [`INDENT`] in the table's names: the hashes of these parameters have
/// one identifier on every release line.
fn at() -> Indented {
    Indented {
        indent: INDENT,
        objects: crate::ObjectNames::TABLE,
    }
}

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

/// The four lines OpenSSL prints for valid parameters.
fn lines(hash: &str, mask: &str, salt: &str, trailer: &str) -> String {
    let pad = " ".repeat(INDENT);
    format!(
        "{pad}\n{pad}Hash Algorithm: {hash}\n{pad}Mask Algorithm: {mask}\n\
         {pad} Salt Length: 0x{salt}\n{pad}Trailer Field: 0x{trailer}\n"
    )
}

/// Parameters and their text: every field given; every field absent,
/// printed with its default; numbers as `i2a_ASN1_INTEGER` writes them;
/// unknown hashes dotted; and parameters OpenSSL cannot use, printed
/// `(INVALID PSS PARAMETERS)`.
fn pss_texts() -> Vec<(Option<RawTlv>, String)> {
    let defaults = |salt: &str, trailer: &str| {
        lines("sha1 (default)", "mgf1 with sha1 (default)", salt, trailer)
    };
    let invalid = format!("{}(INVALID PSS PARAMETERS)\n", " ".repeat(INDENT));
    let mut big = vec![0x01];
    big.extend_from_slice(&[0x00; 40]);
    let exp_big = format!("01{}\\\n{}", "00".repeat(34), "00".repeat(6));
    let salt = |contents: &[u8]| {
        Some(params(&[field(2, &tlv(tag::INTEGER, contents))]))
    };
    vec![
        (
            Some(params(&[
                field(0, &alg(SHA256, Some(NULL))),
                field(1, &alg(MGF1, Some(&alg(SHA256, Some(NULL))))),
                field(2, &tlv(tag::INTEGER, &[0x20])),
            ])),
            lines("sha256", "mgf1 with sha256", "20", "01 (default)"),
        ),
        (
            Some(params(&[
                field(0, &alg(SHA384, None)),
                field(1, &alg(MGF1, Some(&alg(SHA384, None)))),
                field(2, &tlv(tag::INTEGER, &[0x00, 0x80])),
                field(3, &tlv(tag::INTEGER, &[0x01])),
            ])),
            lines("sha384", "mgf1 with sha384", "80", "01"),
        ),
        (Some(params(&[])), defaults("14 (default)", "01 (default)")),
        (salt(&[0x00]), defaults("00", "01 (default)")),
        (salt(&[0xff]), defaults("-01", "01 (default)")),
        (salt(&big), defaults(&exp_big, "01 (default)")),
        (
            Some(params(&[field(3, &tlv(tag::INTEGER, &[0x02]))])),
            defaults("14 (default)", "02"),
        ),
        (
            Some(params(&[
                field(0, &alg("1.2.3.4", None)),
                field(1, &alg(MGF1, Some(&alg("1.2.3.5", None)))),
            ])),
            lines(
                "1.2.3.4",
                "mgf1 with 1.2.3.5",
                "14 (default)",
                "01 (default)",
            ),
        ),
        (None, invalid.clone()),
        (
            Some(RawTlv::from_tag_and_contents(tag::NULL, &[])),
            invalid.clone(),
        ),
        (
            Some(params(&[field(1, &alg(SHA256, Some(&alg(SHA256, None))))])),
            invalid.clone(),
        ),
        (Some(params(&[field(1, &alg(MGF1, None))])), invalid),
    ]
}

#[test]
fn pss_parameters() {
    for (parameters, exp_text) in pss_texts() {
        let text = PssSignature::try_from(parameters.as_ref())
            .and_then(|parameters| parameters.to_text(at()))
            .unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), exp_text);
    }
}

/// Parameters OpenSSL fails to decode with errors on standard error: a
/// non-minimal salt length, a field after the last, a hash with
/// parameters.
fn refused_pss_parameters() -> [(RawTlv, crate::error::Error); 3] {
    let mut trailing_fields = field(2, &tlv(tag::INTEGER, &[0x05]));
    trailing_fields.extend_from_slice(NULL);
    let octets = tlv(tag::OCTET_STRING, b"x");
    let core = crate::error::Error::Core;
    [
        (
            params(&[field(2, &tlv(tag::INTEGER, &[0x00, 0x05]))]),
            core(baldssl_core::Error::Der(
                baldssl_core::der::DerError::InvalidInteger,
            )),
        ),
        (
            params(&[trailing_fields]),
            core(baldssl_core::Error::Der(
                baldssl_core::der::DerError::TrailingData,
            )),
        ),
        (
            params(&[field(0, &alg(SHA256, Some(&octets)))]),
            core(baldssl_core::Error::unsupported("PSS hash with parameters")),
        ),
    ]
}

#[test]
fn refusals() {
    for (parameters, error) in refused_pss_parameters() {
        let text = PssSignature::try_from(Some(&parameters))
            .and_then(|parameters| parameters.to_text(at()));
        assert_eq!(text.err(), Some(error), "{parameters:02x?}");
    }
}
