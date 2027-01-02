//! Issuing certificates: the `TBSCertificate` of [RFC 5280 section 4.1],
//! signed.
//!
//! ```text
//! Certificate ::= SEQUENCE {
//!     tbsCertificate      TBSCertificate,
//!     signatureAlgorithm  AlgorithmIdentifier,
//!     signatureValue      BIT STRING }
//!
//! TBSCertificate ::= SEQUENCE {
//!     version          [0] EXPLICIT Version DEFAULT v1,
//!     serialNumber     CertificateSerialNumber,
//!     signature        AlgorithmIdentifier,
//!     issuer           Name,
//!     validity         Validity,
//!     subject          Name,
//!     subjectPublicKeyInfo SubjectPublicKeyInfo,
//!     extensions       [3] EXPLICIT Extensions OPTIONAL }
//! ```
//!
//! The certificates written here are version 3 with extensions.
//! [`CertificateTemplate::self_signed`] gives the extensions of the
//! `v3_ca` section of OpenSSL's default configuration file, which `openssl
//! req -x509` uses: a subject key identifier (the SHA-1 of the key's bits,
//! [RFC 5280 section 4.2.1.2], method 1), an authority key identifier, and
//! basic constraints, critical, `CA:TRUE`. The authority key identifier
//! depends on the release line ([`SelfSignedAuthorityKeyId`], which the
//! caller passes): OpenSSL 3's file says
//! `keyid:always,issuer`, so a self-signed certificate carries its own key
//! identifier there too; OpenSSL 4's says `keyid:nonss,issuer:nonss`
//! ("non-self-signed"), so it carries none. baldssl reads no configuration
//! file, so this is what a default installation of OpenSSL writes; one
//! without a configuration file writes only the subject key identifier.
//!
//!
//! [`CertificateTemplate::issued`] gives what `openssl x509 -req -CA`
//! writes for a request: the request's subject and key, the CA's subject
//! as issuer, and no extension from the request. OpenSSL 3.2 and later add
//! a subject key identifier and an authority key identifier (the CA's own
//! subject key identifier, or the hash of its key when it has none);
//! OpenSSL 3.5 leaves the authority key identifier out when the request's
//! key is the CA's, OpenSSL 4 does not. OpenSSL 3.0 adds no extension, so
//! its certificates are version 1. Throughout, a certificate is version 3
//! when it has extensions and version 1 otherwise, as OpenSSL sets it.
//!
//! [RFC 5280 section 4.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1
//! [RFC 5280 section 4.2.1.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2

use core::fmt;
use std::{
    str::FromStr,
    time::{Duration, SystemTime},
};

use crate::error::{Error, ExtensionError, ParseError, Result};
use baldssl_core::{
    der::{
        Integer, Time, TimeRangeError,
        syntax::{
            Any, BitString, Explicit, ObjectId, Optional, RawTlv, Sequence,
            SequenceOf, Signed, encode,
        },
    },
    encoding::Encodable,
    hex::{self, Case},
};
use baldssl_crypto::{
    Digest, hash::Sha1, randomness::Randomness, signature::SignatureAlgorithm,
};
use baldssl_math::bignum::WordOverflow;
use baldssl_pkey::{Pkey, PkeyPublic};

use crate::{
    Certificate, CertificationRequest,
    algorithm::{AlgorithmIdentifier, algorithm_identifier},
    cert::Validity,
    dn::DistinguishedName,
    extension::{
        Extension, ExtensionValue, Extensions, GeneralName, Ia5String,
        KeyUsage, NameConstraints,
    },
    oid::{ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH},
    owned::CertificateBuf,
    version::{Version, version_field},
};

/// The octets of a random serial number once encoded, the most
/// [RFC 5280 section 4.1.2.2] allows ("Conforming CAs MUST NOT use
/// serialNumber values longer than 20 octets").
///
/// [RFC 5280 section 4.1.2.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
const RANDOM_SERIAL_OCTETS: usize = 20;

/// The sign bit of the first octet of a DER INTEGER ([X.690] 8.3.3): a
/// positive value whose first magnitude octet has it set takes a leading
/// zero octet.
///
/// [X.690]: https://www.itu.int/rec/T-REC-X.690
const SIGN_BIT: u8 = 0x80;

/// A certificate serial number, as OpenSSL writes it: any INTEGER.
///
/// [RFC 5280 section 4.1.2.2] asks for a positive integer of at most 20
/// octets, and the random serials are such ([`SerialNumber::random`]).
/// OpenSSL's `-set_serial` writes zero, negative numbers and longer ones
/// all the same (`s2i_ASN1_INTEGER`, `crypto/x509/v3_utl.c`), and so does
/// baldssl, byte for byte.
///
/// [RFC 5280 section 4.1.2.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialNumber(Integer);

/// The serial number with this value. Total.
impl From<Integer> for SerialNumber {
    fn from(value: Integer) -> Self {
        SerialNumber(value)
    }
}

// The machine words. `From<uW>` is the inclusion of [0, 2^W) in the
// serial numbers: injective and monotone, a positive DER INTEGER (zero for
// 0), as OpenSSL's `-set_serial` writes it. `TryFrom<&SerialNumber> for uW`
// is its retraction: `Ok` exactly on the image, where it inverts the
// inclusion, and `WordOverflow` for a negative serial or one of 2^W or
// more. The inclusions commute with the widenings of the words, which is how
// the narrow ones are written.

/// The serial number `v`.
impl From<u8> for SerialNumber {
    fn from(v: u8) -> Self {
        Self::from(u128::from(v))
    }
}

/// The serial number `v`.
impl From<u16> for SerialNumber {
    fn from(v: u16) -> Self {
        Self::from(u128::from(v))
    }
}

/// The serial number `v`.
impl From<u32> for SerialNumber {
    fn from(v: u32) -> Self {
        Self::from(u128::from(v))
    }
}

/// The serial number `v`.
impl From<u64> for SerialNumber {
    fn from(v: u64) -> Self {
        Self::from(u128::from(v))
    }
}

/// The serial number `v`: its big-endian octets as the magnitude of a
/// positive INTEGER, which drops the leading zeros.
impl From<u128> for SerialNumber {
    fn from(v: u128) -> Self {
        SerialNumber(Integer::from_sign_magnitude(false, &v.to_be_bytes()))
    }
}

/// The serial number as a `u8`, when it is in [0, 2^8).
impl TryFrom<&SerialNumber> for u8 {
    type Error = WordOverflow;

    fn try_from(n: &SerialNumber) -> core::result::Result<Self, WordOverflow> {
        u128::try_from(n)
            .and_then(|v| u8::try_from(v).map_err(|_| WordOverflow))
    }
}

/// The serial number as a `u16`, when it is in [0, 2^16).
impl TryFrom<&SerialNumber> for u16 {
    type Error = WordOverflow;

    fn try_from(n: &SerialNumber) -> core::result::Result<Self, WordOverflow> {
        u128::try_from(n)
            .and_then(|v| u16::try_from(v).map_err(|_| WordOverflow))
    }
}

/// The serial number as a `u32`, when it is in [0, 2^32).
impl TryFrom<&SerialNumber> for u32 {
    type Error = WordOverflow;

    fn try_from(n: &SerialNumber) -> core::result::Result<Self, WordOverflow> {
        u128::try_from(n)
            .and_then(|v| u32::try_from(v).map_err(|_| WordOverflow))
    }
}

/// The serial number as a `u64`, when it is in [0, 2^64).
impl TryFrom<&SerialNumber> for u64 {
    type Error = WordOverflow;

    fn try_from(n: &SerialNumber) -> core::result::Result<Self, WordOverflow> {
        u128::try_from(n)
            .and_then(|v| u64::try_from(v).map_err(|_| WordOverflow))
    }
}

/// The serial number as a `u128`, when it is in [0, 2^128).
impl TryFrom<&SerialNumber> for u128 {
    type Error = WordOverflow;

    fn try_from(n: &SerialNumber) -> core::result::Result<Self, WordOverflow> {
        if n.0.is_negative() {
            return Err(WordOverflow);
        }
        n.0.magnitude_u128_opt().ok_or(WordOverflow)
    }
}

impl SerialNumber {
    /// A random serial number of 159 bits, as OpenSSL's `rand_serial`
    /// draws it (`SERIAL_RAND_BITS`): 20 octets once encoded, positive.
    ///
    /// # Errors
    ///
    /// `randomness` failing.
    pub fn random<R>(randomness: &mut R) -> Result<Self>
    where
        R: Randomness,
    {
        let mut bytes = [0u8; RANDOM_SERIAL_OCTETS];
        randomness.fill(&mut bytes).map_err(|e| {
            baldssl_core::Error::Randomness {
                context: "drawing a serial number".into(),
                message: e.to_string(),
            }
        })?;
        // Clearing the sign bit leaves 159 random bits and a positive value
        // that fits in 20 octets.
        if let Some(first) = bytes.first_mut() {
            *first &= !SIGN_BIT;
        }
        Ok(SerialNumber(Integer::from_sign_magnitude(false, &bytes)))
    }

    /// The value.
    #[must_use]
    pub fn as_integer(&self) -> &Integer {
        &self.0
    }

    /// The serial number following the non-negative integer that OpenSSL's
    /// `a2i_ASN1_INTEGER` (`crypto/asn1/f_int.c`, identical in 3.5 and 4.1)
    /// reads in `bytes`: the integer plus one, of any length; `None` where
    /// `a2i_ASN1_INTEGER` fails.
    ///
    /// It reads a line of at most `max_line` bytes at a time (the size of
    /// the caller's buffer, less its terminating NUL, as `BIO_gets` fills
    /// it): one `\n`, then one `\r`, are dropped from the end; a line
    /// ending in `\` continues on the next; a line stops at its first byte
    /// that is not a hexadecimal digit, upper or lower case, and needs two
    /// digits at least; the first line loses a leading `00`; a continued
    /// line loses one more digit (OpenSSL subtracts the `\` it already cut,
    /// reproduced here); and the count of digits must be even. Anything
    /// after the last line read is ignored.
    #[must_use]
    pub fn following_a2i_opt(bytes: &[u8], max_line: usize) -> Option<Self> {
        let held = a2i_opt(bytes, max_line)?;
        Some(SerialNumber(Integer::from_sign_magnitude(
            false,
            &increment(&held),
        )))
    }

    /// The text OpenSSL's `i2a_ASN1_INTEGER` (`crypto/asn1/f_int.c`)
    /// writes of this number: a `-` for a negative number, then two
    /// upper-case hexadecimal digits a byte (`00` for zero), with a `\` and
    /// a newline after every 35 bytes.
    ///
    /// A number of more than 35 bytes is written on continued lines that
    /// [`SerialNumber::following_a2i_opt`] then refuses, as
    /// `a2i_ASN1_INTEGER` counts the continuation twice: OpenSSL cannot read
    /// back what it writes past 35 bytes, and baldssl, which reproduces
    /// both, cannot either.
    #[must_use]
    pub fn to_i2a(&self) -> String {
        let magnitude = self.0.magnitude();
        let mut text =
            String::from(if self.0.is_negative() { "-" } else { "" });
        if magnitude.is_empty() {
            text.push_str("00");
        }
        for (index, line) in magnitude.chunks(I2A_LINE_BYTES).enumerate() {
            if index > 0 {
                text.push_str("\\\n");
            }
            text.push_str(&hex::plain(line, Case::Upper));
        }
        text
    }
}

/// The radix of decimal digits.
const DECIMAL: u16 = 10;
/// The radix of hexadecimal digits.
const HEX: u16 = 16;
/// The prefixes that mark hexadecimal digits in `-set_serial`, as
/// `s2i_ASN1_INTEGER` (`crypto/x509/v3_utl.c`) reads them.
const HEX_PREFIXES: [&str; 2] = ["0x", "0X"];

/// Big-endian bytes of the number written with `digits` in `radix` (10 or
/// 16), without leading zeros; `None` on a character that is not a digit.
fn digits_be_opt(digits: &str, radix: u16) -> Option<Vec<u8>> {
    let mut bytes: Vec<u8> = Vec::new();
    for c in digits.chars() {
        let mut carry = u16::try_from(c.to_digit(radix.into())?).ok()?;
        for byte in bytes.iter_mut().rev() {
            let v = u16::from(*byte).checked_mul(radix)?.checked_add(carry)?;
            *byte = v.to_be_bytes()[1];
            carry = v >> 8;
        }
        if carry != 0 {
            bytes.insert(0, carry.to_be_bytes()[1]);
        }
    }
    Some(bytes)
}

/// The bytes `i2a_ASN1_INTEGER` (`crypto/asn1/f_int.c`) writes on a line
/// before it continues on the next with a `\` (`i % 35 == 0`).
const I2A_LINE_BYTES: usize = 35;

/// The big-endian bytes of the non-negative number OpenSSL's
/// `a2i_ASN1_INTEGER` reads in `bytes`, a line of at most `max_line` bytes
/// at a time, as [`SerialNumber::following_a2i_opt`] describes; `None`
/// where `a2i_ASN1_INTEGER` fails.
fn a2i_opt(bytes: &[u8], max_line: usize) -> Option<Vec<u8>> {
    let mut rest = bytes;
    let mut out = Vec::new();
    let mut first = true;
    loop {
        let take = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |p| p.saturating_add(1))
            .min(max_line);
        let (line, tail) = rest.split_at(take);
        rest = tail;
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = (!line.is_empty()).then_some(line)?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let continued = line.last() == Some(&b'\\');
        let hex = line
            .iter()
            .position(|b| !b.is_ascii_hexdigit())
            .unwrap_or(line.len());
        let digits = line.get(..hex)?;
        if digits.len() < 2 {
            return None;
        }
        let digits = match (first, digits.strip_prefix(b"00")) {
            (true, Some(stripped)) => stripped,
            (true, None) | (false, _) => digits,
        };
        first = false;
        let kept = digits.len().checked_sub(usize::from(continued))?;
        if kept % 2 != 0 {
            return None;
        }
        let (pairs, _) = digits.get(..kept)?.as_chunks::<2>();
        for pair in pairs {
            let text = core::str::from_utf8(pair).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
        }
        if !continued {
            return Some(out);
        }
    }
}

/// One more than the big-endian `bytes`.
fn increment(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for byte in out.iter_mut().rev() {
        let (v, overflow) = byte.overflowing_add(1);
        *byte = v;
        if !overflow {
            return out;
        }
    }
    out.insert(0, 1);
    out
}

/// The serial number of `-set_serial`, as OpenSSL's `s2i_ASN1_INTEGER`
/// reads it: an optional `-`, then hexadecimal digits after `0x` or `0X`
/// (`BN_hex2bn`) or decimal ones (`BN_dec2bn`), each of which takes a `-`
/// of its own, and nothing else. Either sign makes a nonzero value negative;
/// zero is never negative.
///
/// # Errors
///
/// [`ParseError::SerialNumber`] when no digit follows, or a character is not
/// one.
impl FromStr for SerialNumber {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let invalid = || {
            Error::from(ParseError::SerialNumber {
                text: text.to_owned(),
            })
        };
        let (outer, rest) = text
            .strip_prefix('-')
            .map_or((false, text), |rest| (true, rest));
        let (digits, radix) = HEX_PREFIXES
            .iter()
            .find_map(|p| rest.strip_prefix(p))
            .map_or((rest, DECIMAL), |hex| (hex, HEX));
        let (inner, digits) = digits
            .strip_prefix('-')
            .map_or((false, digits), |rest| (true, rest));
        if digits.is_empty() {
            return Err(invalid());
        }
        let magnitude = digits_be_opt(digits, radix).ok_or_else(invalid)?;
        Ok(SerialNumber(Integer::from_sign_magnitude(
            outer || inner,
            &magnitude,
        )))
    }
}

impl Validity {
    /// From `not_before` to `not_after`, seconds after the Unix epoch, each
    /// encoded as [RFC 5280 section 4.1.2.5] requires.
    ///
    /// [RFC 5280 section 4.1.2.5]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
    #[must_use]
    pub fn from_unix_seconds(not_before: u64, not_after: u64) -> Self {
        Validity {
            not_before: Time::from_unix_seconds(not_before),
            not_after: Time::from_unix_seconds(not_after),
        }
    }

    /// From `not_before` to `not_after`, each to the second below, encoded
    /// as [`Validity::from_unix_seconds`] encodes them. The two may be
    /// equal: a certificate valid for one second.
    ///
    /// # Errors
    ///
    /// [`ValidityError::Time`] for a time before 1970 or after 9999, and
    /// [`ValidityError::EndBeforeStart`] when `not_after` is before
    /// `not_before`.
    pub fn between(
        not_before: SystemTime,
        not_after: SystemTime,
    ) -> Result<Self, ValidityError> {
        let start = Time::try_from(not_before)?;
        let end = Time::try_from(not_after)?;
        if end.to_unix_seconds() < start.to_unix_seconds() {
            return Err(ValidityError::EndBeforeStart);
        }
        Ok(Validity {
            not_before: start,
            not_after: end,
        })
    }

    /// From `not_before` for `duration`: [`Validity::between`]
    /// `not_before` and `not_before + duration`.
    ///
    /// # Errors
    ///
    /// [`ValidityError::Time`] for a start before 1970 or an end after 9999.
    pub fn starting_at(
        not_before: SystemTime,
        duration: Duration,
    ) -> Result<Self, ValidityError> {
        // A sum the platform cannot hold is far past 9999 on every platform.
        let not_after = not_before
            .checked_add(duration)
            .ok_or(ValidityError::Time(TimeRangeError::AfterYear9999))?;
        Validity::between(not_before, not_after)
    }
}

/// Why a validity period cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidityError {
    /// A time a certificate cannot hold.
    Time(TimeRangeError),
    /// `notAfter` before `notBefore`: a certificate never valid, which
    /// OpenSSL's `req` and `x509` refuse from 3.2.
    EndBeforeStart,
}

impl From<TimeRangeError> for ValidityError {
    fn from(error: TimeRangeError) -> Self {
        ValidityError::Time(error)
    }
}

/// The reason, for a person: the time's own message, or the order.
impl fmt::Display for ValidityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidityError::Time(error) => write!(f, "{error}"),
            ValidityError::EndBeforeStart => {
                write!(f, "the end of the validity is before its start")
            }
        }
    }
}

impl core::error::Error for ValidityError {}

/// Whether `openssl x509 -req` was given an extension file (`-extfile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExtensionFile {
    /// No extension file.
    #[default]
    Absent,
    /// An extension file gave some of the extensions.
    Given,
}

/// The extensions a CA is asked to write, and where they come from:
/// copied from the request ([`CopyExtensions`]), then an extension file's
/// section ([`crate::Config::extensions`]). Whether there was a file decides
/// whether OpenSSL 4 adds its default key identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedExtensions {
    /// The extensions, in order.
    pub extensions: Extensions,
    /// Whether an extension file gave some of them.
    pub extension_file: ExtensionFile,
    /// When the subject and authority key identifiers are added.
    pub key_identifiers: DefaultKeyIdentifiers,
}

/// Whether `req -x509` with the default configuration writes an authority
/// key identifier in a self-signed certificate
/// (a parameter of [`CertificateTemplate::self_signed`], which the
/// release line decides).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfSignedAuthorityKeyId {
    /// It does, its own key identifier: `keyid:always,issuer` in `v3_ca`
    /// (OpenSSL 3's default configuration).
    Written,
    /// It does not: `keyid:nonss,issuer:nonss` ("non-self-signed", OpenSSL
    /// 4's).
    Omitted,
}

/// When `x509 -req -CA` adds a subject and an authority key identifier
/// ([`IssuedExtensions::key_identifiers`], which the release line
/// decides).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultKeyIdentifiers {
    /// When signing, each one missing, the authority's left out when the
    /// request's key is the CA's (OpenSSL 3.2 to 3.6).
    AtSigning,
    /// As [`DefaultKeyIdentifiers::AtSigning`], and only to a certificate
    /// that has extensions already, so that without any it is version 1
    /// (OpenSSL 3.0).
    AtSigningWithExtensions,
    /// From the default configuration (`extensions = default_skid_akid`),
    /// after the copied extensions, and only without an extension file
    /// (OpenSSL 4).
    FromConfiguration,
}

/// Which of a request's extensions a CA copies into the certificate
/// (`-copy_extensions`), as OpenSSL's `copy_extensions` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CopyExtensions {
    /// None (`none`, the default).
    #[default]
    None,
    /// Those of a kind the certificate does not have yet (`copy`).
    Copy,
    /// All of them, each replacing the certificate's of its kind
    /// (`copyall`).
    CopyAll,
}

/// The mode `-copy_extensions` names, as OpenSSL's `set_ext_copy` reads
/// it: `none`, `copy` or `copyall`, in any case.
///
/// # Errors
///
/// [`ParseError::CopyMode`] for any other name.
impl FromStr for CopyExtensions {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        [
            ("none", CopyExtensions::None),
            ("copy", CopyExtensions::Copy),
            ("copyall", CopyExtensions::CopyAll),
        ]
        .into_iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, mode)| mode)
        .ok_or_else(|| {
            Error::from(ParseError::CopyMode {
                name: name.to_owned(),
            })
        })
    }
}

impl CopyExtensions {
    /// `base` with the request's extensions copied in, in the request's
    /// order.
    ///
    /// # Errors
    ///
    /// A request attribute other than `extensionRequest`, or malformed
    /// extensions.
    pub fn apply(
        self,
        base: &Extensions,
        request: &CertificationRequest,
    ) -> Result<Extensions> {
        let mut out = base.clone();
        if self == CopyExtensions::None {
            return Ok(out);
        }
        let requested = request.requested_extensions()?;
        for view in &requested.views()? {
            let extension = Extension::try_from(view)?;
            if self == CopyExtensions::Copy
                && out.contains_kind(&extension.value)
            {
                continue;
            }
            out = out.override_with(&[extension].into_iter().collect());
        }
        Ok(out)
    }
}

/// The key identifier of a public key: the SHA-1 of the bits of its
/// `subjectPublicKey` ([RFC 5280 section 4.2.1.2], method 1), as OpenSSL's
/// `hash` computes it.
///
/// [RFC 5280 section 4.2.1.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
#[must_use]
pub(crate) fn key_identifier(key: &PkeyPublic) -> Vec<u8> {
    Sha1::digest(&key.public_key_bytes())
}

/// The message when a CA's private key is not the key of its certificate,
/// as OpenSSL's `X509_check_private_key` (`crypto/x509/x509_cmp.c`) finds.
const CA_KEY_MISMATCH: &str = "CA certificate and CA private key do not match";

/// Why a CA certificate cannot issue: an authority key identifier names the
/// CA's subject key identifier, which it lacks.
const CA_WITHOUT_KEY_IDENTIFIER: &str =
    "a CA certificate without a subject key identifier";

/// Why a server certificate cannot be issued without a subject alternative
/// name ([`LeafPurpose::Server`]).
pub(crate) const SERVER_WITHOUT_NAME: &str =
    "a server certificate names at least one identity";

/// What an end-entity certificate is for: its extended key usage ([RFC 5280
/// section 4.2.1.12]).
///
/// [RFC 5280 section 4.2.1.12]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafPurpose {
    /// A TLS server (`serverAuth`): at least one subject alternative name,
    /// which clients match their reference identifier against ([RFC 9525
    /// section 4.1], rule 1; the Common Name is not matched, [RFC 9525
    /// section 1.3]).
    ///
    /// [RFC 9525 section 4.1]: https://www.rfc-editor.org/rfc/rfc9525#section-4.1
    /// [RFC 9525 section 1.3]: https://www.rfc-editor.org/rfc/rfc9525#section-1.3
    Server,
    /// A TLS client (`clientAuth`): subject alternative names optional.
    Client,
}

impl LeafPurpose {
    /// The key purpose identifier of the extended key usage:
    /// `id-kp-serverAuth` or `id-kp-clientAuth`.
    #[must_use]
    pub fn object_id(self) -> ObjectId {
        match self {
            LeafPurpose::Server => ID_KP_SERVER_AUTH,
            LeafPurpose::Client => ID_KP_CLIENT_AUTH,
        }
    }

    /// The extensions of an end-entity certificate for this purpose, which
    /// its issuer writes and its request asks for: critical basic
    /// constraints that are not a CA's, a critical key usage of
    /// `digitalSignature` alone, the extended key usage of the purpose,
    /// and, after them, the subject alternative names `names` when there
    /// are any. The key identifiers are the issuer's to add.
    ///
    /// # Errors
    ///
    /// A server's without a name.
    pub(crate) fn extensions(
        self,
        names: Vec<GeneralName>,
    ) -> Result<LeafExtensions> {
        match self {
            LeafPurpose::Server if names.is_empty() => {
                return Err(Error::invalid(SERVER_WITHOUT_NAME));
            }
            LeafPurpose::Server | LeafPurpose::Client => {}
        }
        let usage = [
            Extension::critical(ExtensionValue::BasicConstraints {
                ca: false,
                path_length: None,
            }),
            Extension::critical(ExtensionValue::KeyUsage(
                KeyUsage::DIGITAL_SIGNATURE,
            )),
            Extension::new(ExtensionValue::ExtendedKeyUsage(vec![
                self.object_id(),
            ])),
        ];
        let names = (!names.is_empty())
            .then(|| Extension::new(ExtensionValue::SubjectAltName(names)));
        Ok(LeafExtensions { usage, names })
    }
}

/// The extensions [`LeafPurpose::extensions`] gives, in two parts, as the
/// certificate puts its key identifiers between them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeafExtensions {
    /// The basic constraints, the key usage and the extended key usage.
    pub(crate) usage: [Extension; 3],
    /// The subject alternative names, when there are any.
    pub(crate) names: Option<Extension>,
}

/// Why a certificate is not issued for a request: its self-signature, the
/// proof that the requester holds the private key, does not verify.
const REQUEST_SIGNATURE_FAILS: &str =
    "the certificate request's signature does not verify under its key";

/// Whom an end-entity certificate is for: its subject and its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafSubject<'a> {
    /// A name and a key the issuer has.
    Key {
        /// `subject`.
        name: &'a DistinguishedName,
        /// `subjectPublicKeyInfo`.
        public_key: &'a PkeyPublic,
    },
    /// The subject and the key of a certificate request ([RFC 2986]), whose
    /// self-signature [`CertificateTemplate::leaf`] checks. The extensions
    /// it asks for are not copied, as `openssl x509 -req` copies none by
    /// default: [`Leaf::names`] are the names.
    ///
    /// [RFC 2986]: https://www.rfc-editor.org/rfc/rfc2986#section-3
    Request(&'a CertificationRequest),
}

/// An end-entity certificate's own fields, for
/// [`CertificateTemplate::leaf`]: everything but its issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf<'a> {
    /// Its subject and its key.
    pub subject: LeafSubject<'a>,
    /// What the certificate is for.
    pub purpose: LeafPurpose,
    /// The subject alternative names, in order: DNS names, IP addresses,
    /// email addresses or URIs.
    pub names: Vec<GeneralName>,
    /// `serialNumber`.
    pub serial: SerialNumber,
    /// `validity`.
    pub validity: Validity,
}

/// A self-signed authority limited to some DNS names, for
/// [`CertificateTemplate::constrained_authority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstrainedAuthority<'a> {
    /// `subject`, which is also `issuer`.
    pub subject: &'a DistinguishedName,
    /// `subjectPublicKeyInfo`.
    pub public_key: &'a PkeyPublic,
    /// `serialNumber`.
    pub serial: SerialNumber,
    /// `validity`.
    pub validity: Validity,
    /// The DNS names it may certify, with the names below them
    /// ([`NameConstraints::dns_only`]).
    pub dns_names: Vec<Ia5String>,
    /// How many CA certificates may follow it in a path: 0 for an
    /// authority that issues end-entity certificates only.
    pub path_length: u64,
}

/// A server certificate for one DNS name, for
/// [`CertificateTemplate::server`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerLeaf<'a> {
    /// The host name: the subject's common name and the only subject
    /// alternative name.
    pub host: &'a Ia5String,
    /// `subjectPublicKeyInfo`.
    pub public_key: &'a PkeyPublic,
    /// `serialNumber`.
    pub serial: SerialNumber,
    /// `validity`.
    pub validity: Validity,
}

/// What a certificate says, before it is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateTemplate {
    /// `serialNumber`.
    pub serial: SerialNumber,
    /// `issuer`, a DER `Name`.
    pub issuer: RawTlv,
    /// `validity`.
    pub validity: Validity,
    /// `subject`, a DER `Name`.
    pub subject: RawTlv,
    /// `subjectPublicKeyInfo`.
    pub public_key: PkeyPublic,
    /// `extensions`, in order.
    pub extensions: Extensions,
}

impl CertificateTemplate {
    /// The self-signed CA certificate `openssl req -x509` writes with its
    /// default configuration: issuer and subject the same name, and the
    /// extensions of `v3_ca`, with an authority key identifier as
    /// `authority_key_id` says (see the module documentation).
    #[must_use]
    pub fn self_signed(
        subject: &DistinguishedName,
        key: &PkeyPublic,
        serial: SerialNumber,
        validity: Validity,
        authority_key_id: SelfSignedAuthorityKeyId,
    ) -> Self {
        let name = subject.to_raw();
        let id = key_identifier(key);
        let mut extensions = vec![Extension::new(
            ExtensionValue::SubjectKeyIdentifier(id.clone()),
        )];
        match authority_key_id {
            SelfSignedAuthorityKeyId::Written => extensions.push(
                Extension::new(ExtensionValue::AuthorityKeyIdentifier(id)),
            ),
            SelfSignedAuthorityKeyId::Omitted => {}
        }
        extensions.push(Extension::critical(
            ExtensionValue::BasicConstraints {
                ca: true,
                path_length: None,
            },
        ));
        CertificateTemplate {
            serial,
            issuer: name.clone(),
            validity,
            subject: name,
            public_key: key.clone(),
            extensions: extensions.into_iter().collect(),
        }
    }

    /// The template with a path length in its basic constraints: at most
    /// `length` CA certificates may follow this one in a path
    /// ([RFC 5280 section 4.2.1.9]). The extension keeps its place and its
    /// criticality, so [`CertificateTemplate::self_signed`] then
    /// `with_path_length(0)` writes what `openssl req -x509 -addext
    /// "basicConstraints=critical,CA:TRUE,pathlen:0"` writes.
    ///
    /// # Errors
    ///
    /// [`ExtensionError::PathLengthWithoutCa`] when the template has no
    /// basic constraints, or they do not say it is a CA: RFC 5280 forbids a
    /// path length then.
    ///
    /// [RFC 5280 section 4.2.1.9]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
    pub fn with_path_length(self, length: u64) -> Result<Self> {
        if !self.is_ca() {
            return Err(ExtensionError::PathLengthWithoutCa.into());
        }
        let extensions = self
            .extensions
            .iter()
            .map(|e| {
                if let ExtensionValue::BasicConstraints { ca, .. } = e.value {
                    Extension {
                        critical: e.critical,
                        value: ExtensionValue::BasicConstraints {
                            ca,
                            path_length: Some(length),
                        },
                    }
                } else {
                    e.clone()
                }
            })
            .collect();
        Ok(CertificateTemplate { extensions, ..self })
    }

    /// Whether the basic constraints say the certificate is a CA.
    fn is_ca(&self) -> bool {
        self.extensions.iter().any(|e| {
            matches!(e.value, ExtensionValue::BasicConstraints { ca: true, .. })
        })
    }

    /// The template with `constraints` as a name constraints extension,
    /// last, and critical, as [RFC 5280 section 4.2.1.10] requires of a
    /// conforming CA ("Conforming CAs MUST mark this extension as
    /// critical").
    ///
    /// # Errors
    ///
    /// [`ExtensionError::NameConstraintsWithoutCa`] when the basic
    /// constraints do not say the certificate is a CA ("MUST be used only
    /// in a CA certificate"), and [`ExtensionError::Duplicate`] when it
    /// already has name constraints.
    ///
    /// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
    pub fn with_name_constraints(
        mut self,
        constraints: NameConstraints,
    ) -> Result<Self> {
        if !self.is_ca() {
            return Err(ExtensionError::NameConstraintsWithoutCa.into());
        }
        self.extensions.push_new(Extension::critical(
            ExtensionValue::NameConstraints(constraints),
        ))?;
        Ok(self)
    }

    /// A self-signed authority limited to some DNS names:
    /// [`CertificateTemplate::self_signed`] with an authority key
    /// identifier, then [`CertificateTemplate::with_path_length`], a key
    /// usage of `keyCertSign` and `cRLSign`, critical, and
    /// [`CertificateTemplate::with_name_constraints`] of
    /// [`NameConstraints::dns_only`]. The key usage is what RFC 5280
    /// requires of a key that verifies certificates ([RFC 5280 section
    /// 4.2.1.3]: "Conforming CAs MUST include this extension"), and what
    /// `openssl verify -x509_strict` requires beside a path length (error
    /// 81 without it). The certificate OpenSSL 3 writes for `openssl req
    /// -x509 -addext "basicConstraints=critical,CA:TRUE,pathlen:N" -addext
    /// "keyUsage=critical,keyCertSign,cRLSign" -addext
    /// "nameConstraints=critical,permitted;DNS:...,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"`;
    /// OpenSSL 4 leaves out the authority key identifier of a self-signed
    /// certificate ([`SelfSignedAuthorityKeyId::Omitted`]).
    ///
    /// [RFC 5280 section 4.2.1.3]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
    ///
    /// # Errors
    ///
    /// [`ExtensionError::NoDnsName`] for no DNS name.
    pub fn constrained_authority(
        authority: ConstrainedAuthority<'_>,
    ) -> Result<Self> {
        let ConstrainedAuthority {
            subject,
            public_key,
            serial,
            validity,
            dns_names,
            path_length,
        } = authority;
        let constraints = NameConstraints::dns_only(dns_names)?;
        let mut template = CertificateTemplate::self_signed(
            subject,
            public_key,
            serial,
            validity,
            SelfSignedAuthorityKeyId::Written,
        )
        .with_path_length(path_length)?;
        template.extensions.push_new(Extension::critical(
            ExtensionValue::KeyUsage(
                KeyUsage::KEY_CERT_SIGN.union(KeyUsage::CRL_SIGN),
            ),
        ))?;
        template.with_name_constraints(constraints)
    }

    /// A server certificate for one host name, issued by `ca`:
    /// [`CertificateTemplate::leaf`] for [`LeafPurpose::Server`], the host
    /// name the subject's only attribute, a common name, and the only
    /// subject alternative name, a `dNSName`. Clients match the
    /// alternative name ([RFC 9525 section 6.3]); the common name keeps
    /// name constraints checking the same name on every OpenSSL release
    /// line, since OpenSSL up to 4.0 checks the common name of a
    /// certificate without a `dNSName`, and 4.1 does not.
    ///
    /// # Errors
    ///
    /// A host name longer than the 64 characters of a common name
    /// ([`NameError`](crate::NameError)), and the errors of
    /// [`CertificateTemplate::leaf`].
    ///
    /// [RFC 9525 section 6.3]: https://www.rfc-editor.org/rfc/rfc9525#section-6.3
    pub fn server(
        server: ServerLeaf<'_>,
        ca: &Certificate<'_>,
        ca_key: &Pkey,
    ) -> Result<Self> {
        let ServerLeaf {
            host,
            public_key,
            serial,
            validity,
        } = server;
        let subject = DistinguishedName::from_common_name(host.as_str())?;
        CertificateTemplate::leaf(
            Leaf {
                subject: LeafSubject::Key {
                    name: &subject,
                    public_key,
                },
                purpose: LeafPurpose::Server,
                names: vec![GeneralName::Dns(host.clone())],
                serial,
                validity,
            },
            ca,
            ca_key,
        )
    }

    /// The certificate a CA issues for `request`, as `openssl x509 -req -CA`
    /// writes it: the request's subject and
    /// key, the CA's subject as issuer, and `extensions` (see
    /// [`IssuedExtensions`]) with the key identifiers OpenSSL adds. The
    /// request's signature is not checked here.
    ///
    /// The key identifiers are a subject key identifier (the hash of the
    /// request's key) and an authority key identifier (the CA's own key
    /// identifier), added as [`IssuedExtensions::key_identifiers`] says.
    /// OpenSSL 3 adds each one missing when it signs
    /// (`do_X509_sign`), leaving the authority key identifier out when the
    /// request's key is the CA's; OpenSSL 3.0 only to a certificate that
    /// has extensions already, so with none it writes version 1. OpenSSL 4
    /// takes them from its default configuration file instead
    /// (`extensions = default_skid_akid`), applied after the copied
    /// extensions, and only without an extension file.
    ///
    /// # Errors
    ///
    /// When `ca_key` is not the key of `ca`, which OpenSSL reports as "CA
    /// certificate and CA private key do not match"; unsupported when the
    /// CA certificate has no subject key identifier, where OpenSSL names
    /// the issuer and serial instead.
    pub fn issued(
        request: &CertificationRequest,
        ca: &Certificate<'_>,
        ca_key: &Pkey,
        serial: SerialNumber,
        validity: Validity,
        extensions: &IssuedExtensions,
    ) -> Result<Self> {
        if !ca.matches_private_key(ca_key) {
            return Err(Error::invalid(CA_KEY_MISMATCH));
        }
        let ca_public = PkeyPublic::from(ca_key);
        let subject_key = request.public_key();
        let ski = || {
            ExtensionValue::SubjectKeyIdentifier(key_identifier(subject_key))
        };
        let akid = || {
            ca.subject_key_identifier_opt()
                .map(ExtensionValue::AuthorityKeyIdentifier)
                .ok_or_else(|| Error::unsupported(CA_WITHOUT_KEY_IDENTIFIER))
        };
        let given = &extensions.extensions;
        let at_signing = || -> Result<Extensions> {
            let mut defaults = Vec::new();
            if !given.contains_kind(&ski()) {
                defaults.push(Extension::new(ski()));
            }
            if subject_key != &ca_public {
                let akid = akid()?;
                if !given.contains_kind(&akid) {
                    defaults.push(Extension::new(akid));
                }
            }
            Ok(given.as_slice().iter().cloned().chain(defaults).collect())
        };
        let all = match extensions.key_identifiers {
            DefaultKeyIdentifiers::FromConfiguration => {
                match extensions.extension_file {
                    ExtensionFile::Given => given.clone(),
                    ExtensionFile::Absent => given.override_with(
                        &[Extension::new(ski()), Extension::new(akid()?)]
                            .into_iter()
                            .collect(),
                    ),
                }
            }
            DefaultKeyIdentifiers::AtSigningWithExtensions
                if given.is_empty() =>
            {
                Extensions::new()
            }
            DefaultKeyIdentifiers::AtSigningWithExtensions
            | DefaultKeyIdentifiers::AtSigning => at_signing()?,
        };
        Ok(CertificateTemplate {
            serial,
            issuer: RawTlv::parse(ca.subject_der)?,
            validity,
            subject: request.subject().clone(),
            public_key: subject_key.clone(),
            extensions: all,
        })
    }

    /// The certificate of an end entity, a TLS server or client, that the CA
    /// `ca` issues with its key `ca_key`. Its issuer is the CA's subject,
    /// and its extensions, in this order:
    ///
    /// - `basicConstraints`, critical, `CA:FALSE`: not a CA ([RFC 5280
    ///   section 4.2.1.9]);
    /// - `keyUsage`, critical, `digitalSignature` ([RFC 5280 section
    ///   4.2.1.3]): the key signs, as in TLS 1.3, and does not sign
    ///   certificates;
    /// - `extendedKeyUsage`, `serverAuth` or `clientAuth`, as
    ///   [`Leaf::purpose`] says ([RFC 5280 section 4.2.1.12]);
    /// - `subjectKeyIdentifier`, the SHA-1 hash of the leaf's key, and
    ///   `authorityKeyIdentifier`, the CA's subject key identifier ([RFC 5280
    ///   section 4.2.1.2], [section 4.2.1.1]);
    /// - `subjectAltName`, [`Leaf::names`] in order, when there are any
    ///   ([RFC 5280 section 4.2.1.6]).
    ///
    /// It is the certificate `openssl x509 -new -force_pubkey ... -CA ...`
    /// writes with these extensions in an extension file, byte for byte, and
    /// for a request ([`LeafSubject::Request`]) the one `openssl x509 -req
    /// -CA ...` writes.
    ///
    /// # Errors
    ///
    /// When `ca_key` is not the key of `ca`; when a request's signature does
    /// not verify; when a server certificate has no name
    /// ([`LeafPurpose::Server`]); unsupported when the CA certificate has no
    /// subject key identifier.
    ///
    /// [RFC 5280 section 4.2.1.9]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
    /// [RFC 5280 section 4.2.1.3]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
    /// [RFC 5280 section 4.2.1.12]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
    /// [RFC 5280 section 4.2.1.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
    /// [section 4.2.1.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
    /// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
    pub fn leaf(
        leaf: Leaf<'_>,
        ca: &Certificate<'_>,
        ca_key: &Pkey,
    ) -> Result<Self> {
        if !ca.matches_private_key(ca_key) {
            return Err(Error::invalid(CA_KEY_MISMATCH));
        }
        let Leaf {
            subject,
            purpose,
            names,
            serial,
            validity,
        } = leaf;
        let (subject, public_key) = match subject {
            LeafSubject::Key { name, public_key } => {
                (name.to_raw(), public_key)
            }
            LeafSubject::Request(request) => {
                if !request.verify() {
                    return Err(Error::invalid(REQUEST_SIGNATURE_FAILS));
                }
                (request.subject().clone(), request.public_key())
            }
        };
        let LeafExtensions { usage, names } = purpose.extensions(names)?;
        let authority = ca
            .subject_key_identifier_opt()
            .ok_or_else(|| Error::unsupported(CA_WITHOUT_KEY_IDENTIFIER))?;
        let subject_key = key_identifier(public_key);
        let identifiers = [
            Extension::new(ExtensionValue::SubjectKeyIdentifier(subject_key)),
            Extension::new(ExtensionValue::AuthorityKeyIdentifier(authority)),
        ];
        let extensions = usage.into_iter().chain(identifiers).chain(names);
        Ok(CertificateTemplate {
            serial,
            issuer: RawTlv::parse(ca.subject_der)?,
            validity,
            subject,
            public_key: public_key.clone(),
            extensions: extensions.collect(),
        })
    }

    /// The DER `TBSCertificate`, signed with `algorithm`: version 3 with
    /// its extensions, or version 1, without a version field (its default)
    /// and without extensions, when there are none, as OpenSSL sets it.
    fn tbs(&self, algorithm: SignatureAlgorithm) -> Result<Vec<u8>> {
        let tbs = Sequence((
            version_field(),
            (
                Signed,
                (
                    algorithm_identifier(),
                    (
                        Any,
                        (
                            Sequence((Any, (Any, ()))),
                            (
                                Any,
                                (
                                    Any,
                                    (
                                        Optional(Explicit::<3, _>(SequenceOf(
                                            Any,
                                        ))),
                                        (),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ));
        let (version, extensions) = if self.extensions.is_empty() {
            (None, None)
        } else {
            (
                Some(Version::v3()),
                Some(self.extensions.iter().map(Extension::to_raw).collect()),
            )
        };
        Ok(encode(
            &tbs,
            &(
                version,
                (
                    self.serial.0.clone(),
                    (
                        AlgorithmIdentifier::try_from(algorithm)?,
                        (
                            self.issuer.clone(),
                            (
                                (
                                    self.validity.not_before.to_der(),
                                    (self.validity.not_after.to_der(), ()),
                                ),
                                (
                                    self.subject.clone(),
                                    (
                                        RawTlv::parse(
                                            &self.public_key.encode(),
                                        )?,
                                        (extensions, ()),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ))
    }

    /// The DER certificate, signed by `issuer_key` with `algorithm`.
    ///
    /// # Errors
    ///
    /// When `algorithm` does not match the key, or has no algorithm
    /// identifier, or a name is not one DER TLV.
    pub fn sign(
        &self,
        issuer_key: &Pkey,
        algorithm: SignatureAlgorithm,
    ) -> Result<Vec<u8>> {
        let tbs = self.tbs(algorithm)?;
        let signature = issuer_key.sign(algorithm, &tbs)?;
        let certificate =
            Sequence((Any, (algorithm_identifier(), (BitString, ()))));
        Ok(encode(
            &certificate,
            &(
                RawTlv::parse(&tbs)?,
                (AlgorithmIdentifier::try_from(algorithm)?, (signature, ())),
            ),
        ))
    }

    /// [`CertificateTemplate::sign`], as a certificate.
    ///
    /// # Errors
    ///
    /// Those of [`CertificateTemplate::sign`].
    pub fn sign_certificate(
        &self,
        issuer_key: &Pkey,
        algorithm: SignatureAlgorithm,
    ) -> Result<CertificateBuf> {
        CertificateBuf::try_from(self.sign(issuer_key, algorithm)?)
    }
}

#[cfg(test)]
mod tests;
