//! Keys as OpenSSL's text printers write them (`openssl pkey -text`,
//! `-text_pub`, and the key block of `openssl x509 -text` and `openssl req
//! -text`), byte for byte, in the layout of a release line ([`KeyLayout`]).
//!
//! One printer serves every key, from a [`SubjectPublicKeyView`]: a
//! certificate's key as the certificate holds it (malformed and unsupported
//! keys included, which a [`PublicKey`] cannot hold), and a key value
//! through the view of its encoding. Supported: RSA public keys, EC keys on
//! the named curves P-256, P-384 and P-521, and Ed25519 keys; anything else
//! is [`Error::Unsupported`], naming the algorithm by its dotted object
//! identifier (OID).

use baldssl_core::{
    Error, Result,
    der::{
        Integer, Oid, Reader,
        syntax::{Null, ObjectId, ObjectIdentifier, RawTlv, decode},
        tag,
    },
    encoding::{Decodable, Encodable},
    hex::{self, Case},
    num::BITS_PER_BYTE,
    text::Text,
};
use baldssl_crypto::{
    hash::Algorithm as Hash,
    models::weierstrass::{COMPRESSED_EVEN, COMPRESSED_ODD, UNCOMPRESSED},
};

use crate::{
    AnyPrivateKey, ED448_KEY_LEN, ED25519_KEY_LEN, PssDecoding, PublicKey,
    X448_KEY_LEN, X25519_KEY_LEN,
    asn1::{
        ID_EC_PUBLIC_KEY, ID_ED448, ID_ED25519, ID_RSASSA_PSS, ID_X448,
        ID_X25519, OTHER_ALGORITHMS, PRIME256V1, RSA_ENCRYPTION, SECP256K1,
        SECP384R1, SECP521R1, SubjectPublicKeyInfo,
    },
};

/// How much further in than its header a key's hex dump is
/// (`ASN1_hex_dump(bp, buf, len, off + 4)` in OpenSSL's key printers).
const DUMP_STEP: usize = 4;
/// `BN_BYTES` on LP64: a bignum of at most this many bytes is printed on
/// one line, in decimal and hex (`ASN1_bn_print`, `crypto/asn1/t_pkey.c`).
const BN_BYTES: usize = 8;
/// The indentation of a key printed alone (`openssl pkey -text`).
pub const PKEY_INDENT: usize = 0;
/// The top bit of a byte: a bignum whose first byte has it set gets a
/// sign byte in OpenSSL 3 ([`BnSignByte::Printed`]).
const TOP_BIT: u8 = 0x80;

/// Whether a bignum with its top bit set is printed with a leading `00:`,
/// the two's-complement sign byte (the release-line profile item
/// `BN_SIGN_BYTE` of `baldssl-x509`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BnSignByte {
    /// It is: `ASN1_bn_print` in `crypto/asn1/t_pkey.c` adds it (OpenSSL 3).
    Printed,
    /// It is not (OpenSSL 4).
    Omitted,
}

/// What an EC key's header gives as its size (the release-line profile
/// item `EC_KEY_SIZE` of `baldssl-x509`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcKeySize {
    /// `256 bit` (OpenSSL 3).
    Bits,
    /// `256 bit field, 128 bit security level` (OpenSSL 4).
    BitsAndSecurity,
}

/// How a release line lays out a key block, and where it goes: the
/// [`Text::Layout`] of keys. `baldssl-x509`'s `TextLayout` gives it for each
/// release line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLayout {
    /// Bytes per line of a hex dump.
    pub bytes_per_line: usize,
    /// Whether a bignum gets its sign byte.
    pub bn_sign_byte: BnSignByte,
    /// What an EC key's header gives as its size.
    pub ec_key_size: EcKeySize,
    /// The header's indentation, in spaces: [`PKEY_INDENT`] for a key
    /// alone, 16 in a certificate or a request (`X509_print_ex` calls
    /// `EVP_PKEY_print_public` with 16). The hex dumps go four further.
    pub indent: usize,
}

/// A hex dump as `ASN1_buf_print` (keys, moduli) and `X509_signature_dump`
/// (signatures) both write it: `per_line` bytes per line, lower-case,
/// `:`-separated, each line at `indent` spaces.
pub fn hex_dump(
    out: &mut Vec<u8>,
    bytes: &[u8],
    indent: usize,
    per_line: usize,
) {
    let pad = " ".repeat(indent);
    let per_line = per_line.max(1);
    for (i, b) in bytes.iter().enumerate() {
        if i % per_line == 0 {
            if i > 0 {
                out.push(b'\n');
            }
            out.extend_from_slice(pad.as_bytes());
        }
        out.extend_from_slice(hex::plain(&[*b], Case::Lower).as_bytes());
        if i.saturating_add(1) != bytes.len() {
            out.push(b':');
        }
    }
    out.push(b'\n');
}

/// `ASN1_bn_print`, with [`BN_BYTES`].
fn bn_print(
    out: &mut Vec<u8>,
    label: &str,
    n: &Integer,
    indent: usize,
    layout: KeyLayout,
) {
    out.extend_from_slice(" ".repeat(indent).as_bytes());
    let neg = if n.is_negative() { "-" } else { "" };
    if n.magnitude().is_empty() {
        out.extend_from_slice(format!("{label} 0\n").as_bytes());
        return;
    }
    if let Some(v) = n
        .magnitude_u128_opt()
        .filter(|_| n.magnitude().len() <= BN_BYTES)
    {
        out.extend_from_slice(
            format!("{label} {neg}{v} ({neg}0x{v:x})\n").as_bytes(),
        );
        return;
    }
    let tail = if n.is_negative() { " (Negative)" } else { "" };
    out.extend_from_slice(format!("{label}{tail}\n").as_bytes());
    let mut buf = Vec::with_capacity(n.magnitude().len().saturating_add(1));
    let sign_byte = match layout.bn_sign_byte {
        BnSignByte::Printed => {
            n.magnitude().first().is_some_and(|b| b & TOP_BIT != 0)
        }
        BnSignByte::Omitted => false,
    };
    if sign_byte {
        buf.push(0);
    }
    buf.extend_from_slice(n.magnitude());
    hex_dump(
        out,
        &buf,
        indent.saturating_add(DUMP_STEP),
        layout.bytes_per_line,
    );
}

/// A named curve baldssl prints.
struct Curve {
    /// Its identifier.
    oid: ObjectId,
    /// OpenSSL short name (`ASN1 OID:`).
    sn: &'static str,
    /// `NIST CURVE:`, the name NIST (the National Institute of Standards
    /// and Technology) gives it; `None` for a curve without one, for which
    /// OpenSSL prints no such line.
    nist: Option<&'static str>,
    /// Order bits, the 3.x `Public-Key: (N bit)`.
    bits: usize,
    /// Security level printed by 4.x (NIST SP 800-57 strengths, capped at
    /// 256).
    security: usize,
}

static CURVES: [Curve; 4] = [
    Curve {
        oid: PRIME256V1,
        sn: "prime256v1",
        nist: Some("P-256"),
        bits: 256,
        security: 128,
    },
    Curve {
        oid: SECP384R1,
        sn: "secp384r1",
        nist: Some("P-384"),
        bits: 384,
        security: 192,
    },
    Curve {
        oid: SECP521R1,
        sn: "secp521r1",
        nist: Some("P-521"),
        bits: 521,
        security: 256,
    },
    Curve {
        oid: SECP256K1,
        sn: "secp256k1",
        nist: None,
        bits: 256,
        security: 128,
    },
];

/// The bytes of a field element of a curve of `bits` bits.
fn field_bytes(bits: usize) -> usize {
    bits.div_ceil(BITS_PER_BYTE)
}

/// Whether a key block is of a private key or of a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    /// A private key, its secret printed.
    Private,
    /// A public key.
    Public,
}

impl KeyKind {
    /// The word OpenSSL's headers use (`Private-Key:`, `Public-Key:`).
    fn as_str(self) -> &'static str {
        match self {
            KeyKind::Private => "Private",
            KeyKind::Public => "Public",
        }
    }
}

/// A `SubjectPublicKeyInfo` ([RFC 5280 section 4.1]) as the key printer
/// reads it: the algorithm, its parameters as one TLV when present, and the
/// bytes of the `subjectPublicKey` BIT STRING, which the caller has checked
/// to be a whole number of bytes. Borrowed from a certificate, a request,
/// or a key's encoding.
///
/// [RFC 5280 section 4.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1
#[derive(Debug, Clone, Copy)]
pub struct SubjectPublicKeyView<'a> {
    /// The key algorithm.
    pub algorithm: &'a ObjectId,
    /// Its parameters.
    pub parameters: Option<&'a RawTlv>,
    /// The key, as the algorithm encodes it.
    pub key: &'a [u8],
}

/// What every key block shares: the key, the secret, the indentation, and
/// the release line.
struct KeyBlock<'a> {
    /// The public key's bytes.
    key: &'a [u8],
    /// The secret, for a private key.
    secret: Option<&'a [u8]>,
    /// The header's indentation.
    pad: String,
    /// The hex dump's indentation.
    data: usize,
    /// Private or public.
    kind: KeyKind,
    /// The release line's layout.
    layout: KeyLayout,
}

/// An EC key on a named curve.
fn print_ec_key(
    out: &mut Vec<u8>,
    spki: &SubjectPublicKeyView<'_>,
    block: &KeyBlock<'_>,
) -> Result<()> {
    let KeyBlock {
        key,
        secret,
        pad,
        data,
        kind,
        layout,
    } = block;
    let (key, secret, data, layout) = (*key, *secret, *data, *layout);
    let kind = kind.as_str();
    let params = spki
        .parameters
        .ok_or_else(|| Error::invalid("EC key without parameters"))?;
    if params.as_bytes().first() != Some(&tag::OID) {
        return Err(Error::unsupported(
            "explicit or implicit EC domain parameters",
        ));
    }
    let curve = decode(&ObjectIdentifier, params.as_bytes())?;
    let Some(c) = CURVES.iter().find(|c| curve == c.oid) else {
        return Err(Error::unsupported(format!(
            "EC curve {}",
            curve.to_dotted()?
        )));
    };
    let len = field_bytes(c.bits);
    // SEC 1 section 2.3.3: the prefix octet, then x, then y for an
    // uncompressed point.
    let well_formed = match key.first() {
        Some(&UNCOMPRESSED) => {
            key.len() == len.saturating_mul(2).saturating_add(1)
        }
        Some(&(COMPRESSED_EVEN | COMPRESSED_ODD)) => {
            key.len() == len.saturating_add(1)
        }
        _ => false,
    };
    // The encoding is checked, not whether the point is on the curve:
    // OpenSSL refuses a point off the curve, which baldssl prints.
    if !well_formed {
        return Err(Error::invalid("EC point encoding"));
    }
    let size = match layout.ec_key_size {
        EcKeySize::Bits => format!("{} bit", c.bits),
        EcKeySize::BitsAndSecurity => {
            format!("{} bit field, {} bit security level", c.bits, c.security)
        }
    };
    out.extend_from_slice(format!("{pad}{kind}-Key: ({size})\n").as_bytes());
    // EC_KEY_priv2buf: the scalar at the full length of the order, leading
    // zeros kept, no sign byte, in every release line.
    if let Some(secret) = secret {
        out.extend_from_slice(format!("{pad}priv:\n").as_bytes());
        hex_dump(out, secret, data, layout.bytes_per_line);
    }
    out.extend_from_slice(format!("{pad}pub:\n").as_bytes());
    hex_dump(out, key, data, layout.bytes_per_line);
    let sn = c.sn;
    out.extend_from_slice(format!("{pad}ASN1 OID: {sn}\n").as_bytes());
    if let Some(nist) = c.nist {
        out.extend_from_slice(format!("{pad}NIST CURVE: {nist}\n").as_bytes());
    }
    Ok(())
}

/// The name of an algorithm baldssl does not print, for its error: the
/// dotted OID, with the name when baldssl knows one.
fn unsupported_algorithm(alg: &ObjectId) -> Result<Error> {
    let dotted = alg.to_dotted()?;
    Ok(Error::unsupported(
        match OTHER_ALGORITHMS.iter().find(|(oid, _)| oid == alg) {
            Some((_, name)) => {
                format!("public key algorithm {dotted} ({name})")
            }
            None => format!("public key algorithm {dotted}"),
        },
    ))
}

/// An RSA public key's size, modulus and exponent, as `rsa_to_text`
/// (`providers/implementations/encode_decode/encode_key2text.c`) prints
/// them, from the `RSAPublicKey ::= SEQUENCE { n INTEGER, e INTEGER }` of
/// [RFC 8017 appendix A.1.1].
///
/// [RFC 8017 appendix A.1.1]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1
fn print_rsa_public(
    out: &mut Vec<u8>,
    key: &[u8],
    pad: &str,
    layout: KeyLayout,
) -> Result<()> {
    let mut outer = Reader::new(key);
    let mut seq = outer.sequence()?;
    outer.finish()?;
    let n = Integer::parse(seq.expect(tag::INTEGER)?.value())?;
    let e = Integer::parse(seq.expect(tag::INTEGER)?.value())?;
    seq.finish()?;
    let bits = n.bits();
    out.extend_from_slice(
        format!("{pad}Public-Key: ({bits} bit)\n").as_bytes(),
    );
    bn_print(out, "Modulus:", &n, layout.indent, layout);
    bn_print(out, "Exponent:", &e, layout.indent, layout);
    Ok(())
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

/// The digest `oid` names among [`PSS_DIGESTS`], RFC 8017's default for
/// none.
fn pss_digest(oid: Option<&Oid<'_>>) -> Result<Hash> {
    let Some(oid) = oid else {
        return Ok(DEFAULT_PSS_DIGEST);
    };
    Hash::from_oid_opt(oid)
        .filter(|hash| PSS_DIGESTS.contains(hash))
        .ok_or_else(|| {
            Error::unsupported(
                "RSA-PSS key restricted to a digest OpenSSL does not name",
            )
        })
}

/// A salt length or trailer field as `ASN1_INTEGER_get` gives it to an
/// `int`, `default` for none.
fn pss_number(int: Option<&Integer>, default: i32) -> Result<i32> {
    let Some(int) = int else {
        return Ok(default);
    };
    int.to_i64_opt()
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| {
            Error::unsupported("RSA-PSS key restriction past an int")
        })
}

/// The suffix of a restriction equal to its default.
fn default_mark(is_default: bool) -> &'static str {
    if is_default { DEFAULT_MARK } else { "" }
}

/// The lines `rsa_to_text` prints after an RSA-PSS key's exponent: none of
/// the parameters' restrictions when there are no parameters, otherwise
/// each restriction, its default filled in, named as the providers name
/// digests (`SHA2-256`) and in decimal.
fn pss_restrictions(parameters: Option<&RawTlv>, pad: &str) -> Result<String> {
    if parameters.is_none() {
        return Ok(format!("{pad}No PSS parameter restrictions\n"));
    }
    let fields = match PssDecoding::decode(parameters)? {
        PssDecoding::Valid(fields) => fields,
        PssDecoding::Invalid => {
            return Err(Error::unsupported(
                "RSA-PSS key parameters OpenSSL cannot load",
            ));
        }
    };
    let hash = pss_digest(fields.hash_opt())?;
    let mask_hash = pss_digest(fields.mask_hash_opt())?;
    let salt = pss_number(fields.salt_opt(), DEFAULT_SALT_LENGTH)?;
    let trailer = pss_number(fields.trailer_opt(), DEFAULT_TRAILER_FIELD)?;
    if trailer < 0 {
        return Err(Error::unsupported(
            "RSA-PSS key with a negative trailer field",
        ));
    }
    let hash_name = hash.fetched_name();
    let hash_mark = default_mark(hash == DEFAULT_PSS_DIGEST);
    let mask_name = mask_hash.fetched_name();
    let mask_mark = default_mark(mask_hash == DEFAULT_PSS_DIGEST);
    let salt_mark = default_mark(salt == DEFAULT_SALT_LENGTH);
    let trailer_mark = default_mark(trailer == DEFAULT_TRAILER_FIELD);
    Ok(format!(
        "{pad}PSS parameter restrictions:\n\
         {pad}  Hash Algorithm: {hash_name}{hash_mark}\n\
         {pad}  Mask Algorithm: {MGF1_NAME} with {mask_name}{mask_mark}\n\
         {pad}  Minimum Salt Length: {salt}{salt_mark}\n\
         {pad}  Trailer Field: 0x{trailer:x}{trailer_mark}\n"
    ))
}

/// A key of RFC 8410's curves: its identifier, the name `ecx_to_text`
/// (`providers/implementations/encode_decode/encode_key2text.c`) prints
/// before ` Public-Key:`, and its length.
struct EcxKey {
    /// The algorithm identifier.
    oid: ObjectId,
    /// The name OpenSSL prints.
    name: &'static str,
    /// The public key's length, in bytes.
    len: usize,
}

/// The keys `ecx_to_text` prints, each as a header and a hex dump of the
/// public key.
const ECX_KEYS: [EcxKey; 4] = [
    EcxKey {
        oid: ID_ED25519,
        name: "ED25519",
        len: ED25519_KEY_LEN,
    },
    EcxKey {
        oid: ID_ED448,
        name: "ED448",
        len: ED448_KEY_LEN,
    },
    EcxKey {
        oid: ID_X25519,
        name: "X25519",
        len: X25519_KEY_LEN,
    },
    EcxKey {
        oid: ID_X448,
        name: "X448",
        len: X448_KEY_LEN,
    },
];

/// A key as OpenSSL's text printers write it: a header, the secret when
/// there is one (`priv:`, at its full length), then the public key
/// (`pub:`) and, for EC, the curve.
fn print_key(
    out: &mut Vec<u8>,
    spki: &SubjectPublicKeyView<'_>,
    secret: Option<&[u8]>,
    layout: KeyLayout,
) -> Result<()> {
    let indent = layout.indent;
    let per_line = layout.bytes_per_line;
    let kind = if secret.is_some() {
        KeyKind::Private
    } else {
        KeyKind::Public
    };
    let data = indent.saturating_add(DUMP_STEP);
    let alg = spki.algorithm;
    let key = spki.key;
    let pad = " ".repeat(indent);
    let block = KeyBlock {
        key,
        secret,
        pad: pad.clone(),
        data,
        kind,
        layout,
    };
    if *alg == RSA_ENCRYPTION {
        if secret.is_some() {
            return Err(Error::unsupported("RSA private keys"));
        }
        if let Some(p) = spki.parameters
            && *p != RawTlv::encode(&Null, &())
        {
            return Err(Error::invalid("rsaEncryption parameters"));
        }
        print_rsa_public(out, key, &pad, layout)?;
    } else if *alg == ID_RSASSA_PSS {
        if secret.is_some() {
            return Err(Error::unsupported("RSA-PSS private keys"));
        }
        // The restrictions are decoded first: OpenSSL loads no key whose
        // parameters it cannot use.
        let restrictions = pss_restrictions(spki.parameters, &pad)?;
        print_rsa_public(out, key, &pad, layout)?;
        out.extend_from_slice(restrictions.as_bytes());
    } else if *alg == ID_EC_PUBLIC_KEY {
        print_ec_key(out, spki, &block)?;
    } else if let Some(ecx) = ECX_KEYS.iter().find(|k| *alg == k.oid) {
        // No parameters, and a key of the type's length, RFC 8410 section 3:
        // https://www.rfc-editor.org/rfc/rfc8410#section-3
        if spki.parameters.is_some() || key.len() != ecx.len {
            return Err(Error::invalid(format!("{} public key", ecx.name)));
        }
        let kind = kind.as_str();
        let name = ecx.name;
        out.extend_from_slice(format!("{pad}{name} {kind}-Key:\n").as_bytes());
        if let Some(secret) = secret {
            out.extend_from_slice(format!("{pad}priv:\n").as_bytes());
            hex_dump(out, secret, data, per_line);
        }
        out.extend_from_slice(format!("{pad}pub:\n").as_bytes());
        hex_dump(out, key, data, per_line);
    } else {
        return Err(unsupported_algorithm(alg)?);
    }
    Ok(())
}

/// The key block of a `SubjectPublicKeyInfo`, as a certificate's or a
/// request's `-text` prints it, at `layout.indent`.
///
/// # Errors
///
/// [`Error::Unsupported`] for a key baldssl does not print exactly as
/// OpenSSL does (an algorithm other than RSA, EC on P-256, P-384 or P-521,
/// and Ed25519; explicit EC parameters); [`Error::Invalid`] for malformed
/// contents.
impl Text for SubjectPublicKeyView<'_> {
    type Layout = KeyLayout;

    fn to_text(&self, layout: KeyLayout) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        print_key(&mut out, self, None, layout)?;
        Ok(out)
    }
}

/// `openssl pkey -text_pub` (or `-pubin -text`): a public key as OpenSSL
/// prints it, by release line.
///
/// # Errors
///
/// As for a [`SubjectPublicKeyView`].
impl Text for PublicKey {
    type Layout = KeyLayout;

    fn to_text(&self, layout: KeyLayout) -> Result<Vec<u8>> {
        let spki = SubjectPublicKeyInfo::decode(&self.encode())?;
        let (algorithm, (parameters, ())) = &spki.algorithm;
        SubjectPublicKeyView {
            algorithm,
            parameters: parameters.as_ref(),
            key: &spki.key,
        }
        .to_text(layout)
    }
}

/// `openssl pkey -text`: a private key as OpenSSL prints it, by release
/// line.
///
/// # Errors
///
/// As for a [`SubjectPublicKeyView`]; RSA private keys are
/// [`Error::Unsupported`].
impl Text for AnyPrivateKey {
    type Layout = KeyLayout;

    fn to_text(&self, layout: KeyLayout) -> Result<Vec<u8>> {
        // The printer reads the view of the public key's encoding, so that
        // one printer serves certificates and keys, at the cost of this
        // second decoding.
        let spki =
            SubjectPublicKeyInfo::decode(&PublicKey::from(self).encode())?;
        let (algorithm, (parameters, ())) = &spki.algorithm;
        let view = SubjectPublicKeyView {
            algorithm,
            parameters: parameters.as_ref(),
            key: &spki.key,
        };
        let secret = self.secret();
        let mut out = Vec::new();
        print_key(&mut out, &view, Some(secret.expose()), layout)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use baldssl_crypto::{bignum::BigUint, numeral::BigEndianBytes};
    use baldssl_test_utils::strategies::{bytes, sign_magnitude};
    use proptest::prelude::*;

    use super::*;
    use crate::{Algorithm, ID_MGF1};

    fn int(bytes: &[u8]) -> Integer {
        Integer::parse(bytes).unwrap()
    }

    const fn layout(bn_sign_byte: BnSignByte) -> KeyLayout {
        KeyLayout {
            bytes_per_line: 15,
            bn_sign_byte,
            ec_key_size: EcKeySize::Bits,
            indent: PKEY_INDENT,
        }
    }

    /// A natural number of any size prints through the DER `INTEGER` it
    /// converts to, as OpenSSL prints the same number: the modulus and
    /// exponent of a 512-bit RSA key OpenSSL generated, as `openssl pkey
    /// -text_pub` prints them in 3.5.9 (the sign byte, 15 bytes a line) and
    /// 4.1.0 (no sign byte, 16).
    #[test]
    fn big_integers_print_as_openssl() {
        let modulus = BigUint::from_be_bytes(&baldssl_test_utils::hex(
            concat!(
                "c1e19b3a757f91ed81382814935654958aebefff2e389a0c3b987dc19d952190",
                "be779ecc64fd0e1af54afd42a5e0e458634e07a900a0538059e066b3d1d606c1",
            ),
        ));
        let cases = [
            (
                layout(BnSignByte::Printed),
                concat!(
                    "Modulus:\n",
                    "    00:c1:e1:9b:3a:75:7f:91:ed:81:38:28:14:93:56:\n",
                    "    54:95:8a:eb:ef:ff:2e:38:9a:0c:3b:98:7d:c1:9d:\n",
                    "    95:21:90:be:77:9e:cc:64:fd:0e:1a:f5:4a:fd:42:\n",
                    "    a5:e0:e4:58:63:4e:07:a9:00:a0:53:80:59:e0:66:\n",
                    "    b3:d1:d6:06:c1\n",
                ),
            ),
            (
                KeyLayout {
                    bytes_per_line: 16,
                    ..layout(BnSignByte::Omitted)
                },
                concat!(
                    "Modulus:\n",
                    "    c1:e1:9b:3a:75:7f:91:ed:81:38:28:14:93:56:54:95:\n",
                    "    8a:eb:ef:ff:2e:38:9a:0c:3b:98:7d:c1:9d:95:21:90:\n",
                    "    be:77:9e:cc:64:fd:0e:1a:f5:4a:fd:42:a5:e0:e4:58:\n",
                    "    63:4e:07:a9:00:a0:53:80:59:e0:66:b3:d1:d6:06:c1\n",
                ),
            ),
        ];
        for (layout, expected) in cases {
            let mut out = Vec::new();
            bn_print(&mut out, "Modulus:", &Integer::from(&modulus), 0, layout);
            assert_eq!(String::from_utf8(out).unwrap(), expected);
            let mut out = Vec::new();
            let e = BigUint::from(65_537u64);
            bn_print(&mut out, "Exponent:", &Integer::from(&e), 0, layout);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "Exponent: 65537 (0x10001)\n"
            );
        }
    }

    /// `ASN1_buf_print`'s lines, and `ASN1_bn_print`'s short and long
    /// forms, with and without the sign byte.
    #[test]
    fn dumps() {
        let mut out = Vec::new();
        hex_dump(&mut out, &[0xab; 16], 2, 15);
        assert_eq!(
            out,
            b"  ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:\n  ab\n"
        );
        let mut out = Vec::new();
        hex_dump(&mut out, &[0x01; 19], 1, 18);
        assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 2);
        let printed = layout(BnSignByte::Printed);
        let mut out = Vec::new();
        bn_print(&mut out, "Exponent:", &int(&[0x01, 0x00, 0x01]), 0, printed);
        assert_eq!(out, b"Exponent: 65537 (0x10001)\n");
        let mut out = Vec::new();
        bn_print(&mut out, "Modulus:", &int(&[0x00]), 0, printed);
        assert_eq!(out, b"Modulus: 0\n");
        let mut big = vec![0x00];
        big.extend([0x80; 9]);
        for (sign, start) in [
            (BnSignByte::Printed, &b"Modulus:\n    00:80:"[..]),
            (BnSignByte::Omitted, b"Modulus:\n    80:80:"),
        ] {
            let mut out = Vec::new();
            bn_print(&mut out, "Modulus:", &int(&big), 0, layout(sign));
            assert!(out.starts_with(start), "{sign:?}");
        }
    }

    /// Every layout a release line can give, at `indent`.
    fn layouts(indent: usize) -> impl Iterator<Item = KeyLayout> {
        [
            (15, BnSignByte::Printed, EcKeySize::Bits),
            (15, BnSignByte::Omitted, EcKeySize::BitsAndSecurity),
        ]
        .into_iter()
        .map(
            move |(bytes_per_line, bn_sign_byte, ec_key_size)| KeyLayout {
                bytes_per_line,
                bn_sign_byte,
                ec_key_size,
                indent,
            },
        )
    }

    /// The bytes a hex dump holds, read back from its lines.
    fn read_dump(text: &str) -> Vec<u8> {
        text.split(|c: char| c == ':' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(|s| u8::from_str_radix(s, 16).unwrap())
            .collect()
    }

    /// Every line of `text` with `indent` spaces before it.
    fn shifted(text: &[u8], indent: usize) -> Vec<u8> {
        let pad = " ".repeat(indent);
        let mut out = String::new();
        for line in String::from_utf8(text.to_vec()).unwrap().lines() {
            out.push_str(&pad);
            out.push_str(line);
            out.push('\n');
        }
        out.into_bytes()
    }

    /// The DER INTEGER of a non-negative magnitude without leading zeros
    /// (X.690 section 8.3): a `00` before a top bit set, `00` for zero.
    fn der_integer(magnitude: &[u8]) -> Vec<u8> {
        let mut contents = Vec::new();
        if magnitude.first().is_none_or(|b| b & TOP_BIT != 0) {
            contents.push(0);
        }
        contents.extend_from_slice(magnitude);
        RawTlv::from_tag_and_contents(tag::INTEGER, &contents)
            .as_bytes()
            .to_vec()
    }

    /// An RSAPublicKey (RFC 8017 appendix A.1.1) of the magnitudes `n` and
    /// `e`, as the key of a SubjectPublicKeyInfo.
    fn rsa_key(n: &[u8], e: &[u8]) -> Vec<u8> {
        let contents = [der_integer(n), der_integer(e)].concat();
        RawTlv::from_tag_and_contents(tag::SEQUENCE, &contents)
            .as_bytes()
            .to_vec()
    }

    proptest! {
        /// `hex_dump` reads back to its bytes, `per_line` to a line, every
        /// line at `indent` spaces: ceil(len / per_line) lines.
        #[test]
        fn hex_dump_reads_back(
            data in bytes(80),
            indent in 0usize..20,
            per_line in 1usize..20,
        ) {
            let mut out = Vec::new();
            hex_dump(&mut out, &data, indent, per_line);
            let text = String::from_utf8(out).unwrap();
            prop_assert_eq!(read_dump(&text), data.clone());
            let lines: Vec<&str> = text.lines().collect();
            prop_assert_eq!(lines.len(), data.len().div_ceil(per_line).max(1));
            let pad = " ".repeat(indent);
            for line in lines.iter().filter(|l| !l.is_empty()) {
                prop_assert!(line.starts_with(&pad));
                prop_assert!(!line[indent..].starts_with(' '));
            }
        }

        /// `bn_print` reads back to the integer: on one line in decimal and
        /// hexadecimal up to BN_BYTES bytes, as a dump beyond, with a `00`
        /// before a magnitude whose top bit is set exactly when the layout
        /// prints the sign byte.
        #[test]
        fn bn_print_reads_back((negative, magnitude) in sign_magnitude(40)) {
            let n = Integer::from_sign_magnitude(negative, &magnitude);
            for layout in layouts(0) {
                let mut out = Vec::new();
                bn_print(&mut out, "N:", &n, 0, layout);
                let text = String::from_utf8(out).unwrap();
                if magnitude.is_empty() {
                    prop_assert_eq!(text.as_str(), "N: 0\n");
                } else if magnitude.len() <= BN_BYTES {
                    let v = n.magnitude_u128_opt().unwrap();
                    let sign = if negative { "-" } else { "" };
                    prop_assert_eq!(
                        text,
                        format!("N: {sign}{v} ({sign}0x{v:x})\n")
                    );
                } else {
                    let (head, dump) = text.split_once('\n').unwrap();
                    let tail = if negative { " (Negative)" } else { "" };
                    prop_assert_eq!(head, format!("N:{tail}"));
                    let mut expected = Vec::new();
                    let top = magnitude.first().is_some_and(|b| b & TOP_BIT != 0);
                    if top && layout.bn_sign_byte == BnSignByte::Printed {
                        expected.push(0);
                    }
                    expected.extend_from_slice(&magnitude);
                    prop_assert_eq!(read_dump(dump), expected);
                }
            }
        }

        /// An RSA key's block: `Public-Key: (N bit)` with N the bits of the
        /// modulus, and the modulus read back from it; and indentation is a
        /// shift: the block at `indent` is the block at 0 with `indent`
        /// spaces before every line.
        #[test]
        fn rsa_blocks(
            (_, n) in sign_magnitude(64),
            (_, e) in sign_magnitude(4),
            indent in 0usize..20,
        ) {
            let key = rsa_key(&n, &e);
            let modulus = Integer::from_sign_magnitude(false, &n);
            let view = SubjectPublicKeyView {
                algorithm: &RSA_ENCRYPTION,
                parameters: None,
                key: &key,
            };
            for (flat, deep) in layouts(0).zip(layouts(indent)) {
                let at_zero = view.to_text(flat).unwrap();
                prop_assert_eq!(view.to_text(deep).unwrap(), shifted(&at_zero, indent));
                let text = String::from_utf8(at_zero).unwrap();
                let header = format!("Public-Key: ({} bit)\n", modulus.bits());
                prop_assert!(text.starts_with(&header));
                // A modulus beyond BN_BYTES is a dump, which reads back to
                // it (behind the sign byte where the layout prints one).
                if n.len() > BN_BYTES {
                    let block = text
                        .split_once("Modulus:\n")
                        .and_then(|(_, rest)| rest.split_once("Exponent:"))
                        .map(|(dump, _)| dump)
                        .unwrap();
                    let read = read_dump(block);
                    let read = match (flat.bn_sign_byte, n.first()) {
                        (BnSignByte::Printed, Some(b)) if b & TOP_BIT != 0 => {
                            read[1..].to_vec()
                        }
                        _ => read,
                    };
                    prop_assert_eq!(read, n.clone());
                }
            }
        }
    }

    /// The keys of every algorithm: indentation is a shift, and a private
    /// key's `pub:` block is its public key's (the two representations
    /// print the same public key).
    #[test]
    fn keys_of_every_algorithm() {
        for algorithm in Algorithm::ALL {
            for _ in 0..8 {
                let key = AnyPrivateKey::generate(algorithm).unwrap();
                let public = PublicKey::from(&key);
                for indent in [0, 4, 16] {
                    for (flat, deep) in layouts(0).zip(layouts(indent)) {
                        let private_text = key.to_text(flat).unwrap();
                        assert_eq!(
                            key.to_text(deep).unwrap(),
                            shifted(&private_text, indent),
                            "{algorithm:?}"
                        );
                        let public_text =
                            String::from_utf8(public.to_text(flat).unwrap())
                                .unwrap();
                        let private_text =
                            String::from_utf8(private_text).unwrap();
                        let pub_block = |t: &str| {
                            t.split_once("pub:\n").unwrap().1.to_owned()
                        };
                        assert_eq!(
                            pub_block(&private_text),
                            pub_block(&public_text),
                            "{algorithm:?}"
                        );
                        assert!(private_text.contains("priv:\n"));
                        assert!(!public_text.contains("priv:"));
                    }
                }
            }
        }
    }

    /// An RSA-PSS key's restrictions, as OpenSSL 3.5.10 and 4.1.1 print
    /// them under a certificate's key (at an indentation of 16): none for
    /// no parameters; the defaults, marked, for an empty SEQUENCE; the
    /// given values otherwise, a negative salt length included.
    #[test]
    fn rsa_pss_restrictions() {
        let pad = " ".repeat(16);
        let none = pss_restrictions(None, &pad).unwrap();
        let exp_none = format!("{pad}No PSS parameter restrictions\n");
        assert_eq!(none, exp_none);

        let tlv = |tag: u8, contents: &[u8]| {
            RawTlv::from_tag_and_contents(tag, contents)
                .as_bytes()
                .to_vec()
        };
        let sha = |last: u8| {
            let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last];
            tlv(tag::SEQUENCE, &tlv(tag::OID, &oid))
        };
        let mgf1 = |hash: &[u8]| {
            let mut contents = tlv(tag::OID, ID_MGF1.as_oid().as_bytes());
            contents.extend_from_slice(hash);
            tlv(tag::SEQUENCE, &contents)
        };
        let field =
            |n: u8, inner: &[u8]| tlv(tag::context_constructed(n), inner);
        let params = |fields: &[Vec<u8>]| {
            RawTlv::from_tag_and_contents(tag::SEQUENCE, &fields.concat())
        };
        let restrictions = |given: &RawTlv| pss_restrictions(Some(given), &pad);
        let lines = |hash: &str, mask: &str, salt: &str, trailer: &str| {
            format!(
                "{pad}PSS parameter restrictions:\n\
                 {pad}  Hash Algorithm: {hash}\n\
                 {pad}  Mask Algorithm: MGF1 with {mask}\n\
                 {pad}  Minimum Salt Length: {salt}\n\
                 {pad}  Trailer Field: 0x{trailer}\n"
            )
        };
        let sha256 = 0x01;
        let sha384 = 0x02;
        let sha512 = 0x03;

        let empty = restrictions(&params(&[])).unwrap();
        let exp_empty = lines(
            "SHA1 (default)",
            "SHA1 (default)",
            "20 (default)",
            "1 (default)",
        );
        assert_eq!(empty, exp_empty);

        let sha512_key = params(&[
            field(0, &sha(sha512)),
            field(1, &mgf1(&sha(sha512))),
            field(2, &tlv(tag::INTEGER, &[0x40])),
        ]);
        let text = restrictions(&sha512_key).unwrap();
        let exp_text = lines("SHA2-512", "SHA2-512", "64", "1 (default)");
        assert_eq!(text, exp_text);

        let mixed = params(&[
            field(0, &sha(sha256)),
            field(1, &mgf1(&sha(sha384))),
            field(2, &tlv(tag::INTEGER, &[0x00])),
            field(3, &tlv(tag::INTEGER, &[0x02])),
        ]);
        let text = restrictions(&mixed).unwrap();
        let exp_text = lines("SHA2-256", "SHA2-384", "0", "2");
        assert_eq!(text, exp_text);

        let negative_salt = params(&[field(2, &tlv(tag::INTEGER, &[0xff]))]);
        let text = restrictions(&negative_salt).unwrap();
        let exp_text =
            lines("SHA1 (default)", "SHA1 (default)", "-1", "1 (default)");
        assert_eq!(text, exp_text);

        let md5 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
        let md5_key =
            params(&[field(0, &tlv(tag::SEQUENCE, &tlv(tag::OID, &md5)))]);
        let past_int = params(&[field(
            2,
            &tlv(tag::INTEGER, &[0x7f, 0xff, 0xff, 0xff, 0xff]),
        )]);
        let null = RawTlv::from_tag_and_contents(tag::NULL, &[]);
        for refused in [md5_key, past_int, null] {
            let result = restrictions(&refused);
            assert!(
                matches!(result, Err(Error::Unsupported(_))),
                "{refused:?}"
            );
        }
    }

    /// An X25519 key under a certificate (at an indentation of 16), as
    /// OpenSSL 4.1.1 prints it with 16 bytes a line and 3.5.10 with 15.
    #[test]
    fn x25519_key_as_openssl() {
        let key = baldssl_test_utils::hex(concat!(
            "6823e17969859c791fc8338542265b02",
            "4f35d0a43f9f9fb65501a7733830836c",
        ));
        let view = SubjectPublicKeyView {
            algorithm: &ID_X25519,
            parameters: None,
            key: &key,
        };
        let pad = " ".repeat(16);
        for (bytes_per_line, exp_dump) in [
            (
                16,
                concat!(
                    "68:23:e1:79:69:85:9c:79:1f:c8:33:85:42:26:5b:02:\n",
                    "4f:35:d0:a4:3f:9f:9f:b6:55:01:a7:73:38:30:83:6c\n",
                ),
            ),
            (
                15,
                concat!(
                    "68:23:e1:79:69:85:9c:79:1f:c8:33:85:42:26:5b:\n",
                    "02:4f:35:d0:a4:3f:9f:9f:b6:55:01:a7:73:38:30:\n",
                    "83:6c\n",
                ),
            ),
        ] {
            let layout = KeyLayout {
                bytes_per_line,
                indent: 16,
                ..layout(BnSignByte::Omitted)
            };
            let text =
                String::from_utf8(view.to_text(layout).unwrap()).unwrap();
            let exp_lines = exp_dump
                .lines()
                .map(|line| format!("{pad}    {line}"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let exp_text =
                format!("{pad}X25519 Public-Key:\n{pad}pub:\n{exp_lines}");
            assert_eq!(text, exp_text);
        }
    }

    proptest! {
        /// Every key of RFC 8410's curves prints as its name's header and
        /// a dump that reads back to the key; a key of another length, or
        /// with parameters, is refused.
        #[test]
        fn ecx_blocks(key in proptest::collection::vec(any::<u8>(), ED448_KEY_LEN + 1)) {
            for ecx in &ECX_KEYS {
                let exact = &key[..ecx.len];
                let view = SubjectPublicKeyView {
                    algorithm: &ecx.oid,
                    parameters: None,
                    key: exact,
                };
                let text = String::from_utf8(view.to_text(layout(BnSignByte::Omitted)).unwrap()).unwrap();
                let exp_header = format!("{} Public-Key:\npub:\n", ecx.name);
                prop_assert!(text.starts_with(&exp_header), "{text}");
                let dump = &text[exp_header.len()..];
                prop_assert_eq!(read_dump(dump), exact.to_vec());

                let longer = &key[..=ecx.len];
                let too_long = SubjectPublicKeyView { key: longer, ..view };
                prop_assert!(too_long.to_text(layout(BnSignByte::Omitted)).is_err());
                let null = RawTlv::encode(&Null, &());
                let with_parameters = SubjectPublicKeyView { parameters: Some(&null), ..view };
                prop_assert!(with_parameters.to_text(layout(BnSignByte::Omitted)).is_err());
            }
        }
    }

    /// A secp256k1 key under a certificate (at an indentation of 16), as
    /// OpenSSL 3.5.10 and 4.1.1 print it: its curve's short name, and no
    /// `NIST CURVE:` line, as NIST names no such curve.
    #[test]
    fn secp256k1_key_as_openssl() {
        let key = baldssl_test_utils::hex(concat!(
            "04871a9f307d1a8b4d51c559b04e2c7167109ba8eb3127e4881009",
            "4478d3aabc8308e38dd378d2657be283b4699569c5afbd51bfc761",
            "21685546909648993cc725",
        ));
        let curve = RawTlv::from_tag_and_contents(
            tag::OID,
            SECP256K1.as_oid().as_bytes(),
        );
        let view = SubjectPublicKeyView {
            algorithm: &ID_EC_PUBLIC_KEY,
            parameters: Some(&curve),
            key: &key,
        };
        let pad = " ".repeat(16);
        for (bytes_per_line, ec_key_size, exp_size, exp_dump) in [
            (
                15,
                EcKeySize::Bits,
                "256 bit",
                concat!(
                    "04:87:1a:9f:30:7d:1a:8b:4d:51:c5:59:b0:4e:2c:\n",
                    "71:67:10:9b:a8:eb:31:27:e4:88:10:09:44:78:d3:\n",
                    "aa:bc:83:08:e3:8d:d3:78:d2:65:7b:e2:83:b4:69:\n",
                    "95:69:c5:af:bd:51:bf:c7:61:21:68:55:46:90:96:\n",
                    "48:99:3c:c7:25\n",
                ),
            ),
            (
                16,
                EcKeySize::BitsAndSecurity,
                "256 bit field, 128 bit security level",
                concat!(
                    "04:87:1a:9f:30:7d:1a:8b:4d:51:c5:59:b0:4e:2c:71:\n",
                    "67:10:9b:a8:eb:31:27:e4:88:10:09:44:78:d3:aa:bc:\n",
                    "83:08:e3:8d:d3:78:d2:65:7b:e2:83:b4:69:95:69:c5:\n",
                    "af:bd:51:bf:c7:61:21:68:55:46:90:96:48:99:3c:c7:\n",
                    "25\n",
                ),
            ),
        ] {
            let layout = KeyLayout {
                bytes_per_line,
                ec_key_size,
                indent: 16,
                ..layout(BnSignByte::Omitted)
            };
            let text =
                String::from_utf8(view.to_text(layout).unwrap()).unwrap();
            let exp_lines = exp_dump
                .lines()
                .map(|line| format!("{pad}    {line}"))
                .collect::<Vec<_>>()
                .join("\n");
            let exp_text = format!(
                "{pad}Public-Key: ({exp_size})\n{pad}pub:\n{exp_lines}\n\
                 {pad}ASN1 OID: secp256k1\n"
            );
            assert_eq!(text, exp_text);
        }
    }
}
