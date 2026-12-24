//! `openssl x509 -text`, reproduced byte for byte (`X509_print_ex` with
//! default flags, as in OpenSSL 3.x and 4.x).
//!
//! Platform note: OpenSSL decides between the one-line and the hex form of a
//! serial number by `sizeof(long)`. baldssl follows LP64 (the data model of
//! Linux and macOS, where `long` and pointers are 64 bits: 8 bytes); OpenSSL
//! on Windows (LLP64, where only `long long` and pointers are 64 bits, and
//! `long` is 4 bytes) prints serials of 5 to 8 bytes in the hex form
//! instead.

use std::str::FromStr;

use crate::error::{Error, ParseError, Result};
use baldssl_core::{
    der::{BitString, Integer, Reader, Time, TimeKind},
    encoding::Encodable,
    hex::{self, Case},
    text::Text,
};
use baldssl_pkey::{KeyLayout, PKEY_INDENT, SubjectPublicKeyView, hex_dump};

use crate::{
    BnSignByte, CertificationRequest, EcKeySize, FullNameEnd, OtherNameLabel,
    algorithm::AlgorithmIdentifier,
    cert::{Certificate, SubjectPublicKeyInfo},
    ext::{ExtensionIndent, ExtensionLayout, Indented},
    name::{NameLayout, NameStyle},
    objects::ObjectNames,
    oid::{ID_RSASSA_PSS, SM2_WITH_SM3},
    version::Version,
};

mod pss;
/// The indentation of the public key inside a certificate's or a
/// request's `Subject Public Key Info:` block (`X509_print_ex` calls
/// `EVP_PKEY_print_public` with 16).
const SPKI_KEY_INDENT: usize = 16;
/// The indentation of the signature's hex dump (`X509_hex_dump(bp,
/// sig, 8)` in `X509_signature_print`).
const SIGNATURE_INDENT: usize = 8;
/// `BN_BYTES` on LP64: a bignum of at most this many bytes is printed on
/// one line, in decimal and hex (`ASN1_bn_print`, `crypto/asn1/t_pkey.c`).
const BN_BYTES: usize = 8;
/// The bytes `i2a_ASN1_INTEGER` writes before a backslash-newline
/// (`crypto/asn1/f_int.c`).
const I2A_BYTES_PER_LINE: usize = 35;

/// Which OpenSSL release line's output to reproduce, as a value: each
/// [`Profile`](crate::Profile) names its line ([`Profile::COMPAT`]), and
/// [`Compat::run`] goes back from a value to its profile. The lines differ
/// in the style of names (3.0), the hex-dump geometry and the EC key header
/// (4.0 and 4.1), how `pkey` writes a private key in DER (from 3.6), and the
/// differences the profile holds; everything else is shared.
/// The interop harness (`scripts/interop`) checks each line against real
/// binaries of it.
///
/// [`Profile::COMPAT`]: crate::Profile::COMPAT
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compat {
    /// OpenSSL 3.0, whose names use the older escaped style
    /// ([`NameStyle::Oneline`]).
    V30,
    /// OpenSSL 3.2 to 3.5.
    V3,
    /// OpenSSL 3.6: as 3.5, except that `pkey` writes a private key in DER
    /// as PKCS#8; `genpkey` does not (the CLI's `Apps::PRIVATE_KEY_DER` and
    /// `Apps::GENERATED_KEY_DER`).
    V36,
    /// OpenSSL 4.0.
    V4,
    /// OpenSSL 4.1, and the later 4.x releases until one differs from it:
    /// as 4.0, except for the differences its profile holds.
    V41,
}

/// The line used when none is named: OpenSSL 3.5 when it is compiled in,
/// otherwise the newest line that is.
impl Default for Compat {
    fn default() -> Self {
        if cfg!(feature = "openssl-3-5") {
            Compat::V3
        } else if cfg!(feature = "openssl-4") {
            Compat::V4
        } else if cfg!(feature = "openssl-3-6") {
            Compat::V36
        } else if cfg!(feature = "openssl-4-1") {
            Compat::V41
        } else {
            Compat::V30
        }
    }
}

impl Compat {
    /// The short name of the line: the release, or its major version when
    /// the line covers several minor ones (`3` for 3.2 to 3.5, `4` for 4.1
    /// and later 4.x).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Compat::V30 => "3.0",
            Compat::V3 => "3",
            Compat::V36 => "3.6",
            Compat::V4 => "4.0",
            Compat::V41 => "4",
        }
    }

    /// Every profile, oldest first.
    pub const ALL: [Compat; 5] = [
        Compat::V30,
        Compat::V3,
        Compat::V36,
        Compat::V4,
        Compat::V41,
    ];

    /// Whether `version` is this profile's name or an OpenSSL version of
    /// its line (`3.0.22` for `3.0`, `3.5.9` for `3`).
    fn covers(self, version: &str) -> bool {
        let name = self.name();
        version == name
            || version
                .strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('.'))
    }
}

/// A profile name (`3.0`, `3`, `3.6`, `4.0`, `4`, [`Compat::name`]) or an
/// OpenSSL version (`3.0.22`, `3.5.9`, `4.0.3`, `4.1.0`): the profile with the
/// longest name that covers it, so that `3.6.1` is `3.6` and not `3`, and
/// `4.0.3` is `4.0` and not `4`.
///
/// # Errors
///
/// [`ParseError::Compat`] naming the accepted profiles, for any other text.
impl FromStr for Compat {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let version = s.trim();
        Compat::ALL
            .into_iter()
            .filter(|c| c.covers(version))
            .max_by_key(|c| c.name().len())
            .ok_or_else(|| {
                Error::from(ParseError::Compat { text: s.to_owned() })
            })
    }
}

/// How a release line lays out `-text`: the [`Profile`] items text
/// printing reads, as a value ([`Text::Layout`] of certificates and
/// requests).
///
/// [`Profile`]: crate::Profile
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextLayout {
    /// [`Profile::KEY_BYTES_PER_LINE`](crate::Profile::KEY_BYTES_PER_LINE).
    key_bytes_per_line: usize,
    /// [`Profile::SIGNATURE_BYTES_PER_LINE`](crate::Profile::SIGNATURE_BYTES_PER_LINE).
    signature_bytes_per_line: usize,
    /// [`Profile::BN_SIGN_BYTE`](crate::Profile::BN_SIGN_BYTE).
    bn_sign_byte: BnSignByte,
    /// [`Profile::EC_KEY_SIZE`](crate::Profile::EC_KEY_SIZE).
    ec_key_size: EcKeySize,
    /// [`Profile::NAME_STYLE`](crate::Profile::NAME_STYLE).
    name_style: NameStyle,
    /// [`Profile::FULL_NAME_END`](crate::Profile::FULL_NAME_END).
    pub(crate) full_name_end: FullNameEnd,
    /// [`Profile::OTHER_NAME_LABEL`](crate::Profile::OTHER_NAME_LABEL).
    pub(crate) other_name_label: OtherNameLabel,
    /// The line's object names ([`Profile::BF_CBC`](crate::Profile::BF_CBC)).
    objects: ObjectNames,
}

impl TextLayout {
    /// The layout of the release line `P`.
    #[must_use]
    pub const fn of<P>() -> Self
    where
        P: crate::Profile,
    {
        TextLayout {
            key_bytes_per_line: P::KEY_BYTES_PER_LINE,
            signature_bytes_per_line: P::SIGNATURE_BYTES_PER_LINE,
            bn_sign_byte: P::BN_SIGN_BYTE,
            ec_key_size: P::EC_KEY_SIZE,
            name_style: P::NAME_STYLE,
            full_name_end: P::FULL_NAME_END,
            other_name_label: P::OTHER_NAME_LABEL,
            objects: ObjectNames::of::<P>(),
        }
    }

    /// The line's object names.
    #[must_use]
    pub(crate) fn objects(&self) -> ObjectNames {
        self.objects
    }

    /// The layout of a name: the line's style and object names.
    #[must_use]
    pub fn name_layout(&self) -> NameLayout {
        NameLayout {
            style: self.name_style,
            objects: self.objects,
        }
    }
}

impl TextLayout {
    /// The layout of a key block in this release line, for a key printed
    /// alone ([`PKEY_INDENT`]): the [`Text::Layout`] of baldssl-pkey's
    /// keys.
    #[must_use]
    pub const fn key_layout(self) -> KeyLayout {
        KeyLayout {
            bytes_per_line: self.key_bytes_per_line,
            bn_sign_byte: self.bn_sign_byte,
            ec_key_size: self.ec_key_size,
            indent: PKEY_INDENT,
        }
    }
}

/// The layout of the release line a value names, through [`Compat::run`].
///
/// # Errors
///
/// [`baldssl_core::Error::Unsupported`] when the line is not compiled in.
impl TryFrom<Compat> for TextLayout {
    type Error = Error;

    fn try_from(compat: Compat) -> Result<Self> {
        /// The layout of the profile it is applied to.
        struct Of;

        impl crate::WithProfile for Of {
            type Output = TextLayout;

            fn call<P>(self) -> TextLayout
            where
                P: crate::Profile,
            {
                TextLayout::of::<P>()
            }
        }

        compat.run(Of)
    }
}

/// The months as `ASN1_TIME_print` names them.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
    "Nov", "Dec",
];

/// The two layouts `ASN1_TIME_print_ex` (`crypto/asn1/a_time.c`) writes a
/// time in, by its flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DateFormat {
    /// `ASN1_DTFLGS_RFC822`, `ASN1_TIME_print`'s, the default:
    /// `Mar  5 08:09:10 2050 GMT`, in the style of [RFC 822 section 5].
    ///
    /// [RFC 822 section 5]: https://www.rfc-editor.org/rfc/rfc822#section-5
    #[default]
    Rfc822,
    /// `ASN1_DTFLGS_ISO8601`: `2050-03-05 08:09:10Z`, ISO 8601 as [RFC 3339
    /// section 5.6] profiles it, with a space between the date and the
    /// time, which its note allows; a year below 1000 is padded with spaces
    /// to four characters (`%4d`).
    ///
    /// [RFC 3339 section 5.6]: https://www.rfc-editor.org/rfc/rfc3339#section-5.6
    Iso8601,
}

/// A time as OpenSSL prints it.
pub trait OpensslTime {
    /// `ASN1_TIME_print_ex` with `format`: the fraction of a second of a
    /// GeneralizedTime, when it has one, follows the seconds.
    fn to_openssl(&self, format: DateFormat) -> String;
}

impl OpensslTime for Time {
    fn to_openssl(&self, format: DateFormat) -> String {
        let fraction = match self.kind() {
            TimeKind::Generalized if !self.fraction().is_empty() => {
                format!(".{}", self.fraction())
            }
            TimeKind::Generalized | TimeKind::Utc => String::new(),
        };
        print_time(self, format, &fraction)
    }
}

/// `ASN1_TIME_print_ex` of `t` in `format`, with the fraction of a second
/// `fraction` (empty, or a `.` and its digits) after the seconds: a
/// GeneralizedTime's own, or the milliseconds an SCT's timestamp carries.
pub(crate) fn print_time(
    t: &Time,
    format: DateFormat,
    fraction: &str,
) -> String {
    let (hour, minute, second) = (t.hour(), t.minute(), t.second());
    match format {
        DateFormat::Rfc822 => {
            // A `Time` holds a month from 1 to 12 (`Time::parse` refuses
            // others), so the lookup always finds one and the fallback is
            // never printed.
            let month = MONTHS
                .get(usize::from(t.month().saturating_sub(1)))
                .copied()
                .unwrap_or("???");
            format!(
                "{month} {:2} {hour:02}:{minute:02}:{second:02}{fraction} {} GMT",
                t.day(),
                t.year()
            )
        }
        DateFormat::Iso8601 => format!(
            "{:4}-{:02}-{:02} {hour:02}:{minute:02}:{second:02}{fraction}Z",
            t.year(),
            t.month(),
            t.day()
        ),
    }
}

/// The text of the serial number lines of `X509_print_ex`.
fn serial_text(serial: &Integer) -> Vec<u8> {
    let mut out = b"        Serial Number:".to_vec();
    // ASN1_INTEGER_get succeeds when the value fits a 64-bit long; it
    // returns -1 on failure, so a serial of exactly -1 also takes the long
    // form.
    let fits = match serial.to_u64_opt() {
        Some(v) => i64::try_from(v).is_ok(),
        None => {
            serial.is_negative()
                && serial.magnitude().len() <= BN_BYTES
                && serial
                    .magnitude_u128_opt()
                    .is_some_and(|m| m <= 1u128 << 63)
        }
    };
    let minus_one = serial.is_negative() && serial.magnitude() == [1];
    let short = serial.magnitude_u128_opt().filter(|_| fits && !minus_one);
    if let Some(v) = short {
        let neg = if serial.is_negative() { "-" } else { "" };
        out.extend_from_slice(format!(" {neg}{v} ({neg}0x{v:x})\n").as_bytes());
    } else {
        out.extend_from_slice(b"\n            ");
        if serial.is_negative() {
            out.extend_from_slice(b" (Negative)");
        }
        out.extend_from_slice(
            hex::colon(serial.magnitude(), Case::Lower).as_bytes(),
        );
        out.push(b'\n');
    }
    out
}

/// The name of a signature algorithm in the line's object names, refusing
/// SM2 with SM3, whose OpenSSL `sig_print` adds lines baldssl does not
/// print.
fn signature_name(
    alg: &AlgorithmIdentifier,
    objects: ObjectNames,
) -> Result<String> {
    if alg.oid == SM2_WITH_SM3 {
        return Err(Error::unsupported("SM2 signatures"));
    }
    objects.long_name(&alg.oid.as_oid())
}

/// What `X509_signature_print` writes after an algorithm's name (and after
/// `Signature Value:` before a signature): the `sig_print` of the
/// algorithm's key type.
enum SignatureParameters {
    /// RSASSA-PSS, whose `sig_print` writes its parameters.
    Pss(pss::PssSignature),
    /// Every other algorithm, whose `sig_print` writes a newline.
    Other,
}

impl TryFrom<&AlgorithmIdentifier> for SignatureParameters {
    type Error = Error;

    fn try_from(alg: &AlgorithmIdentifier) -> Result<Self> {
        if alg.oid == ID_RSASSA_PSS {
            let parameters = alg.parameters.as_ref();
            Ok(SignatureParameters::Pss(pss::PssSignature::try_from(
                parameters,
            )?))
        } else {
            Ok(SignatureParameters::Other)
        }
    }
}

/// The text of the `sig_print`: for RSASSA-PSS, its parameters at
/// [`SIGNATURE_INDENT`], in the line's object names; a newline otherwise.
impl Text for SignatureParameters {
    type Layout = ObjectNames;
    type Error = Error;

    fn to_text(&self, objects: ObjectNames) -> Result<Vec<u8>> {
        match self {
            SignatureParameters::Pss(parameters) => {
                parameters.to_text(Indented {
                    indent: SIGNATURE_INDENT,
                    objects,
                })
            }
            SignatureParameters::Other => Ok(b"\n".to_vec()),
        }
    }
}

/// The version line, as OpenSSL prints it: `n+1 (0xn)` for v1 to v3,
/// otherwise `Unknown (n)` with `n` the value as a signed 64-bit integer,
/// or -1 when it does not fit (OpenSSL's `ASN1_INTEGER_get` result).
fn version_line(version: &Version) -> String {
    match version.known_opt() {
        Some(n) => format!(
            "        Version: {} (0x{n:x})\n",
            u16::from(n).saturating_add(1)
        ),
        None => format!(
            "        Version: Unknown ({})\n",
            version.as_integer().to_i64_opt().unwrap_or(-1)
        ),
    }
}

/// The `openssl x509 -text` block of a certificate, in `layout`.
///
/// # Errors
///
/// [`baldssl_core::Error::Unsupported`] for what baldssl does not print exactly as
/// OpenSSL does (see the module of the extensions printer, RSASSA-PSS and
/// SM2 signatures, keys other than RSA, EC on a named curve and Ed25519);
/// [`baldssl_core::Error::Invalid`] for malformed contents.
impl Text for Certificate<'_> {
    type Layout = TextLayout;
    type Error = Error;

    fn to_text(&self, layout: TextLayout) -> Result<Vec<u8>> {
        let mut out = b"Certificate:\n    Data:\n".to_vec();
        out.extend_from_slice(version_line(&self.version).as_bytes());
        out.extend(serial_text(&self.serial));
        out.extend_from_slice(b"        Signature Algorithm: ");
        out.extend_from_slice(
            signature_name(&self.tbs_signature, layout.objects())?.as_bytes(),
        );
        out.extend(
            SignatureParameters::try_from(&self.tbs_signature)?
                .to_text(layout.objects())?,
        );
        out.extend_from_slice(b"        Issuer: ");
        out.extend(self.issuer.to_text(layout.name_layout())?);
        out.extend_from_slice(b"\n        Validity\n            Not Before: ");
        out.extend_from_slice(
            self.validity
                .not_before
                .to_openssl(DateFormat::Rfc822)
                .as_bytes(),
        );
        out.extend_from_slice(b"\n            Not After : ");
        out.extend_from_slice(
            self.validity
                .not_after
                .to_openssl(DateFormat::Rfc822)
                .as_bytes(),
        );
        out.extend_from_slice(b"\n        Subject: ");
        out.extend(self.subject.to_text(layout.name_layout())?);
        out.push(b'\n');
        out.extend(subject_public_key_info_text(&self.spki, layout)?);
        // X509V3_extensions_print(bp, "X509v3 extensions", exts, 0, 8):
        // the header only when there is an extension.
        if !self.extensions.is_empty() {
            out.extend_from_slice(b"        X509v3 extensions:\n");
            out.extend(self.extensions.to_text(ExtensionLayout {
                indent: ExtensionIndent::Certificate,
                text: layout,
            })?);
        }
        out.extend(signed_text(
            &self.signature_algorithm,
            &self.signature,
            layout,
        )?);
        Ok(out)
    }
}

/// The text of the `Subject Public Key Info:` block of a certificate or a
/// request.
fn subject_public_key_info_text(
    spki: &SubjectPublicKeyInfo<'_>,
    layout: TextLayout,
) -> Result<Vec<u8>> {
    let mut out =
        b"        Subject Public Key Info:\n            Public Key Algorithm: "
            .to_vec();
    out.extend_from_slice(
        layout
            .objects()
            .long_name(&spki.algorithm.oid.as_oid())?
            .as_bytes(),
    );
    out.push(b'\n');
    if spki.public_key.unused() != 0 {
        return Err(Error::invalid("public key BIT STRING with unused bits"));
    }
    let view = SubjectPublicKeyView {
        algorithm: &spki.algorithm.oid,
        parameters: spki.algorithm.parameters.as_ref(),
        key: spki.public_key.bytes(),
    };
    out.extend(view.to_text(KeyLayout {
        indent: SPKI_KEY_INDENT,
        ..layout.key_layout()
    })?);
    Ok(out)
}

/// The view of a key's `SubjectPublicKeyInfo` encoding. The key printer
/// reads that view, which a certificate gives as it is (malformed and
/// unsupported keys included, which a [`PublicKey`](baldssl_pkey::PublicKey) cannot hold); a key
/// that is already a value is printed through the view of its encoding,
/// so that one printer serves both, at the cost of this second decoding.
fn spki_view(der: &[u8]) -> Result<SubjectPublicKeyInfo<'_>> {
    let mut r = Reader::new(der);
    let spki = SubjectPublicKeyInfo::try_from(r.read()?)?;
    r.finish()?;
    Ok(spki)
}

/// The text of the outer part of X.509's `SIGNED{ToBeSigned}` ([X.509]
/// section 6.2), which certificates and requests share: the signature
/// algorithm and the signature, as `X509_signature_print` writes them.
///
/// [X.509]: https://www.itu.int/rec/T-REC-X.509
fn signed_text(
    algorithm: &AlgorithmIdentifier,
    signature: &BitString<'_>,
    layout: TextLayout,
) -> Result<Vec<u8>> {
    let mut out = b"    Signature Algorithm: ".to_vec();
    out.extend_from_slice(
        signature_name(algorithm, layout.objects())?.as_bytes(),
    );
    out.extend_from_slice(b"\n    Signature Value:");
    out.extend(
        SignatureParameters::try_from(algorithm)?.to_text(layout.objects())?,
    );
    if signature.unused() != 0 {
        return Err(Error::unsupported(
            "signature BIT STRING with unused bits",
        ));
    }
    hex_dump(
        &mut out,
        signature.bytes(),
        SIGNATURE_INDENT,
        layout.signature_bytes_per_line,
    );
    Ok(out)
}

/// The `openssl req -text` block of a request, in the layout of the release
/// line laid out by `layout`: the `CertificationRequestInfo` (version, subject,
/// key, attributes), then the signature as for a certificate. OpenSSL
/// prints `Requested Extensions:` under the attributes even when there are
/// none, so this does too.
///
/// # Errors
///
/// [`baldssl_core::Error::Unsupported`] for attributes other than the requested
/// extensions, and as for a [`Certificate`] for the key, the extensions
/// and the signature.
impl Text for CertificationRequest {
    type Layout = TextLayout;
    type Error = Error;

    fn to_text(&self, layout: TextLayout) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(
            b"Certificate Request:\n    Data:\n        Version: 1 (0x0)\n        Subject: ",
        );
        out.extend(self.subject_name()?.to_text(layout.name_layout())?);
        out.push(b'\n');
        let key = self.public_key().encode();
        out.extend(subject_public_key_info_text(&spki_view(&key)?, layout)?);
        let requested = self.requested_extensions()?;
        let extensions = requested.views()?;
        out.extend_from_slice(b"        Attributes:\n");
        if extensions.is_empty() {
            out.extend_from_slice(b"            (none)\n");
        }
        out.extend_from_slice(b"            Requested Extensions:\n");
        out.extend(extensions.to_text(ExtensionLayout {
            indent: ExtensionIndent::Request,
            text: layout,
        })?);
        out.extend(signed_text(
            self.algorithm_id(),
            &BitString::from_bytes(self.signature()),
            layout,
        )?);
        Ok(out)
    }
}

/// `-serial`: `serial=` and the serial as `i2a_ASN1_INTEGER` writes it
/// (upper-case hex, `00` for zero, a backslash-newline every 35 bytes).
#[must_use]
pub fn serial_line(serial: &Integer) -> String {
    let hex = serial.i2a_text();
    format!("serial={hex}\n")
}

/// An INTEGER's text as OpenSSL's `i2a_ASN1_INTEGER` writes it.
pub(crate) trait I2aText {
    /// `i2a_ASN1_INTEGER` (`crypto/asn1/f_int.c`): a `-` for a negative
    /// value, the magnitude in upper-case hex (`00` for zero), and a
    /// backslash-newline before every 35th byte after the first.
    fn i2a_text(&self) -> String;
}

impl I2aText for Integer {
    fn i2a_text(&self) -> String {
        let mut s = String::new();
        if self.is_negative() {
            s.push('-');
        }
        if self.magnitude().is_empty() {
            s.push_str("00");
        }
        for (i, b) in self.magnitude().iter().enumerate() {
            if i > 0 && i % I2A_BYTES_PER_LINE == 0 {
                s.push_str("\\\n");
            }
            s.push_str(&hex::plain(&[*b], Case::Upper));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use baldssl_core::encoding::Decodable;
    use baldssl_test_utils::{fixture, hex};

    use super::*;

    fn int(bytes: &[u8]) -> Integer {
        Integer::parse(bytes).unwrap()
    }

    fn serial(bytes: &[u8]) -> String {
        String::from_utf8(serial_text(&int(bytes))).unwrap()
    }

    /// A serial number's contents and the text of its lines: the short
    /// form while the value fits a 64-bit `long` (but -1, which
    /// `ASN1_INTEGER_get` cannot tell from failure), the long form beyond.
    const SERIALS: [(&[u8], &str); 8] = [
        (&[0x12, 0x34], "        Serial Number: 4660 (0x1234)\n"),
        (&[0x00], "        Serial Number: 0 (0x0)\n"),
        (&[0xfe], "        Serial Number: -2 (-0x2)\n"),
        (
            &[0xff],
            "        Serial Number:\n             (Negative)01\n",
        ),
        (
            &[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            "        Serial Number: 9223372036854775807 (0x7fffffffffffffff)\n",
        ),
        (
            &[0x00, 0x80, 0, 0, 0, 0, 0, 0, 0],
            "        Serial Number:\n            80:00:00:00:00:00:00:00\n",
        ),
        (
            &[0x80, 0, 0, 0, 0, 0, 0, 0],
            "        Serial Number: -9223372036854775808 (-0x8000000000000000)\n",
        ),
        (
            &[0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            "        Serial Number:\n             (Negative)80:00:00:00:00:00:00:01\n",
        ),
    ];

    #[test]
    fn serial_texts() {
        for (contents, text) in SERIALS {
            assert_eq!(serial(contents), text, "{contents:02x?}");
        }
    }

    /// A serial number's contents and its `-serial` line.
    const SERIAL_LINES: [(&[u8], &str); 3] = [
        (&[0x12, 0x34], "serial=1234\n"),
        (&[0x00], "serial=00\n"),
        (&[0xfe], "serial=-02\n"),
    ];

    #[test]
    fn serial_lines() {
        for (contents, line) in SERIAL_LINES {
            assert_eq!(serial_line(&int(contents)), line);
        }
    }

    /// Both formats, for a UTCTime and a GeneralizedTime, with and
    /// without a fraction of a second, and of a year below 1000, as
    /// OpenSSL 3.5.10 and 4.1.1 print them (`x509 -dateopt`).
    #[test]
    fn times() {
        let cases = [
            (
                TimeKind::Utc,
                "200305080910Z",
                "Mar  5 08:09:10 2020 GMT",
                "2020-03-05 08:09:10Z",
            ),
            (
                TimeKind::Utc,
                "500305080910Z",
                "Mar  5 08:09:10 1950 GMT",
                "1950-03-05 08:09:10Z",
            ),
            (
                TimeKind::Generalized,
                "20501231235959.25Z",
                "Dec 31 23:59:59.25 2050 GMT",
                "2050-12-31 23:59:59.25Z",
            ),
            (
                TimeKind::Generalized,
                "09990305080910Z",
                "Mar  5 08:09:10 999 GMT",
                " 999-03-05 08:09:10Z",
            ),
            (
                TimeKind::Generalized,
                "99991231235959.123456789Z",
                "Dec 31 23:59:59.123456789 9999 GMT",
                "9999-12-31 23:59:59.123456789Z",
            ),
        ];
        for (kind, der, rfc822, iso8601) in cases {
            let t = Time::parse(kind, der.as_bytes()).unwrap();
            assert_eq!(t.to_openssl(DateFormat::Rfc822), rfc822, "{der}");
            assert_eq!(t.to_openssl(DateFormat::Iso8601), iso8601, "{der}");
        }
        assert_eq!(DateFormat::default(), DateFormat::Rfc822);
    }

    /// Each release line compiled in gives its key layout: OpenSSL 3
    /// prints a bignum's sign byte and an EC key's size in bits, OpenSSL 4
    /// neither; and the release lines' names parse back.
    #[test]
    fn layouts() {
        for (compat, sign, size) in [
            (Compat::V30, BnSignByte::Printed, EcKeySize::Bits),
            (Compat::V3, BnSignByte::Printed, EcKeySize::Bits),
            (Compat::V36, BnSignByte::Printed, EcKeySize::Bits),
            (Compat::V4, BnSignByte::Omitted, EcKeySize::BitsAndSecurity),
            (Compat::V41, BnSignByte::Omitted, EcKeySize::BitsAndSecurity),
        ] {
            if let Ok(layout) = TextLayout::try_from(compat) {
                let key = layout.key_layout();
                assert_eq!(key.bn_sign_byte, sign, "{compat:?}");
                assert_eq!(key.ec_key_size, size, "{compat:?}");
                assert_eq!(key.indent, PKEY_INDENT, "{compat:?}");
            }
        }
        let parse = |s: &str| s.parse::<Compat>().ok();
        assert_eq!(parse("4.1.0"), Some(Compat::V41));
        assert_eq!(parse("4.2.0"), Some(Compat::V41));
        assert_eq!(parse("4.0.3"), Some(Compat::V4));
        assert_eq!(parse("4.0"), Some(Compat::V4));
        assert_eq!(parse("3"), Some(Compat::V3));
        assert_eq!(parse("1.1.1"), None);
        assert_eq!(parse("30"), None);
        assert_eq!(parse("3.0"), Some(Compat::V30));
        assert_eq!(parse("3.0.22"), Some(Compat::V30));
        assert_eq!(parse("3.5.9"), Some(Compat::V3));
        assert_eq!(parse("3.6"), Some(Compat::V36));
        assert_eq!(parse(" 3.6.5 "), Some(Compat::V36));
        // Every profile parses back from its name.
        for compat in Compat::ALL {
            assert_eq!(parse(compat.name()), Some(compat));
        }
        let Err(error) = "2".parse::<Compat>() else {
            panic!("2 is no profile")
        };
        let message = error.to_string();
        assert!(message.contains("3.0, 3, 3.6, 4.0, 4"), "{message}");
    }

    /// `req -noout -text` against what each release line of OpenSSL prints
    /// for every request of the fixtures (`req/text-<line>.txt`, recorded
    /// by `scripts/gen/request_texts.py` from OpenSSL 3.0.22, 3.5.9 and
    /// 4.1.0): ECDSA and Ed25519 keys, single and multi-valued RDNs.
    #[test]
    fn request_texts() {
        for (file, compat) in [
            ("req/text-v30.txt", Compat::V30),
            ("req/text-v3.txt", Compat::V3),
            ("req/text-v4.txt", Compat::V4),
            ("req/text-v4.txt", Compat::V41),
        ] {
            let Ok(layout) = TextLayout::try_from(compat) else {
                continue;
            };
            let mut count = 0;
            for line in fixture(file).lines().filter(|l| !l.starts_with('#')) {
                let (request, text) = line.split_once(' ').unwrap();
                let request =
                    CertificationRequest::decode(&hex(request)).unwrap();
                assert_eq!(
                    String::from_utf8(request.to_text(layout).unwrap())
                        .unwrap(),
                    String::from_utf8(hex(text)).unwrap(),
                    "{file} {count}"
                );
                count += 1;
            }
            assert_eq!(count, 48, "{file}");
        }
    }
}
