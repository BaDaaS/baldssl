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

use baldssl_core::{
    Error, Result,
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
    ext::ExtensionIndent,
    name::NameStyle,
    objects,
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
/// [`Error::Usage`] naming the accepted profiles, for any other text.
impl FromStr for Compat {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let version = s.trim();
        Compat::ALL
            .into_iter()
            .filter(|c| c.covers(version))
            .max_by_key(|c| c.name().len())
            .ok_or_else(|| {
                let names: Vec<&str> =
                    Compat::ALL.iter().map(|c| c.name()).collect();
                Error::Usage(format!(
                    "expected one of {}, or an OpenSSL version, got {s:?}",
                    names.join(", ")
                ))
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
/// [`Error::Unsupported`] when the line is not compiled in.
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

/// `ASN1_TIME_print` ([RFC 822 section 5] style, the default `-dateopt`).
///
/// [RFC 822 section 5]: https://www.rfc-editor.org/rfc/rfc822#section-5
#[must_use]
pub fn time_rfc822(t: &Time) -> String {
    let frac = if t.kind() == TimeKind::Generalized && !t.fraction().is_empty()
    {
        format!(".{}", t.fraction())
    } else {
        String::new()
    };
    time_rfc822_with_fraction(t, &frac)
}

/// `ASN1_TIME_print` of `t` with the fraction of a second `frac` (empty,
/// or a `.` and its digits) after the seconds, as it prints a
/// GeneralizedTime that has one.
pub(crate) fn time_rfc822_with_fraction(t: &Time, frac: &str) -> String {
    // A `Time` holds a month from 1 to 12 (`Time::parse` refuses others),
    // so the lookup always finds one and the fallback is never printed.
    let month = MONTHS
        .get(usize::from(t.month().saturating_sub(1)))
        .copied()
        .unwrap_or("???");
    format!(
        "{month} {:2} {:02}:{:02}:{:02}{frac} {} GMT",
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.year()
    )
}

/// The serial number lines of `X509_print_ex`.
fn print_serial(out: &mut Vec<u8>, serial: &Integer) {
    out.extend_from_slice(b"        Serial Number:");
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
}

/// The name of a signature algorithm, refusing SM2 with SM3, whose
/// OpenSSL `sig_print` adds lines baldssl does not print.
fn signature_name(alg: &AlgorithmIdentifier) -> Result<String> {
    if alg.oid == SM2_WITH_SM3 {
        return Err(Error::unsupported("SM2 signatures"));
    }
    objects::long_name(&alg.oid.as_oid())
}

/// What `X509_signature_print` writes after the algorithm's name (and
/// after `Signature Value:` before a signature): the `sig_print` of the
/// algorithm's key type, which for RSASSA-PSS is its parameters at
/// [`SIGNATURE_INDENT`], and a newline otherwise.
fn print_signature_parameters(
    out: &mut Vec<u8>,
    alg: &AlgorithmIdentifier,
) -> Result<()> {
    if alg.oid == ID_RSASSA_PSS {
        let parameters = alg.parameters.as_ref();
        pss::print_signature_parameters(out, parameters, SIGNATURE_INDENT)
    } else {
        out.push(b'\n');
        Ok(())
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
/// [`Error::Unsupported`] for what baldssl does not print exactly as
/// OpenSSL does (see the module of the extensions printer, RSASSA-PSS and
/// SM2 signatures, keys other than RSA, EC on a named curve and Ed25519);
/// [`Error::Invalid`] for malformed contents.
impl Text for Certificate<'_> {
    type Layout = TextLayout;

    fn to_text(&self, layout: TextLayout) -> Result<Vec<u8>> {
        print_certificate(self, layout)
    }
}

/// The text form of a certificate, for its [`Text`] impl.
fn print_certificate(
    cert: &Certificate<'_>,
    layout: TextLayout,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Certificate:\n    Data:\n");
    out.extend_from_slice(version_line(&cert.version).as_bytes());
    print_serial(&mut out, &cert.serial);
    out.extend_from_slice(b"        Signature Algorithm: ");
    let tbs_signature = signature_name(&cert.tbs_signature)?;
    out.extend_from_slice(tbs_signature.as_bytes());
    print_signature_parameters(&mut out, &cert.tbs_signature)?;
    out.extend_from_slice(b"        Issuer: ");
    out.extend_from_slice(&cert.issuer.to_openssl(layout.name_style)?);
    out.extend_from_slice(b"\n        Validity\n            Not Before: ");
    out.extend_from_slice(time_rfc822(&cert.validity.not_before).as_bytes());
    out.extend_from_slice(b"\n            Not After : ");
    out.extend_from_slice(time_rfc822(&cert.validity.not_after).as_bytes());
    out.extend_from_slice(b"\n        Subject: ");
    out.extend_from_slice(&cert.subject.to_openssl(layout.name_style)?);
    out.push(b'\n');
    print_subject_public_key_info(&mut out, &cert.spki, layout)?;
    cert.extensions.print_certificate_block(&mut out, layout)?;
    print_signed(&mut out, &cert.signature_algorithm, &cert.signature, layout)?;
    Ok(out)
}

/// The `Subject Public Key Info:` block of a certificate or a request.
fn print_subject_public_key_info(
    out: &mut Vec<u8>,
    spki: &SubjectPublicKeyInfo<'_>,
    layout: TextLayout,
) -> Result<()> {
    out.extend_from_slice(
        b"        Subject Public Key Info:\n            Public Key Algorithm: ",
    );
    out.extend_from_slice(
        objects::long_name(&spki.algorithm.oid.as_oid())?.as_bytes(),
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
    Ok(())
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

/// The outer part of X.509's `SIGNED{ToBeSigned}` ([X.509] section 6.2),
/// which certificates and requests share: the signature algorithm and the
/// signature, as `X509_signature_print` writes them.
///
/// [X.509]: https://www.itu.int/rec/T-REC-X.509
fn print_signed(
    out: &mut Vec<u8>,
    algorithm: &AlgorithmIdentifier,
    signature: &BitString<'_>,
    layout: TextLayout,
) -> Result<()> {
    out.extend_from_slice(b"    Signature Algorithm: ");
    let name = signature_name(algorithm)?;
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b"\n    Signature Value:");
    print_signature_parameters(out, algorithm)?;
    if signature.unused() != 0 {
        return Err(Error::unsupported(
            "signature BIT STRING with unused bits",
        ));
    }
    hex_dump(
        out,
        signature.bytes(),
        SIGNATURE_INDENT,
        layout.signature_bytes_per_line,
    );
    Ok(())
}

/// The `openssl req -text` block of a request, in the layout of the release
/// line laid out by `layout`: the `CertificationRequestInfo` (version, subject,
/// key, attributes), then the signature as for a certificate. OpenSSL
/// prints `Requested Extensions:` under the attributes even when there are
/// none, so this does too.
///
/// # Errors
///
/// [`Error::Unsupported`] for attributes other than the requested
/// extensions, and as for a [`Certificate`] for the key, the extensions
/// and the signature.
impl Text for CertificationRequest {
    type Layout = TextLayout;

    fn to_text(&self, layout: TextLayout) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(
            b"Certificate Request:\n    Data:\n        Version: 1 (0x0)\n        Subject: ",
        );
        out.extend_from_slice(
            &self.subject_name()?.to_openssl(layout.name_style)?,
        );
        out.push(b'\n');
        let key = self.public_key().encode();
        print_subject_public_key_info(&mut out, &spki_view(&key)?, layout)?;
        let requested = self.requested_extensions()?;
        let extensions = requested.views()?;
        out.extend_from_slice(b"        Attributes:\n");
        if extensions.is_empty() {
            out.extend_from_slice(b"            (none)\n");
        }
        out.extend_from_slice(b"            Requested Extensions:\n");
        extensions.print_list(&mut out, ExtensionIndent::Request, layout)?;
        print_signed(
            &mut out,
            self.algorithm_id(),
            &BitString::from_bytes(self.signature()),
            layout,
        )?;
        Ok(out)
    }
}

/// `-serial`: `serial=` and the serial as `i2a_ASN1_INTEGER` writes it
/// (upper-case hex, `00` for zero, a backslash-newline every 35 bytes).
#[must_use]
pub fn serial_line(serial: &Integer) -> String {
    let hex = i2a_integer(serial);
    format!("serial={hex}\n")
}

/// `i2a_ASN1_INTEGER` (`crypto/asn1/f_int.c`): a `-` for a negative value,
/// the magnitude in upper-case hex (`00` for zero), and a backslash-newline
/// before every 35th byte after the first.
pub(crate) fn i2a_integer(int: &Integer) -> String {
    let mut s = String::new();
    if int.is_negative() {
        s.push('-');
    }
    if int.magnitude().is_empty() {
        s.push_str("00");
    }
    for (i, b) in int.magnitude().iter().enumerate() {
        if i > 0 && i % I2A_BYTES_PER_LINE == 0 {
            s.push_str("\\\n");
        }
        s.push_str(&hex::plain(&[*b], Case::Upper));
    }
    s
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
        let mut out = Vec::new();
        print_serial(&mut out, &int(bytes));
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn serial_forms() {
        assert_eq!(
            serial(&[0x12, 0x34]),
            "        Serial Number: 4660 (0x1234)\n"
        );
        assert_eq!(serial(&[0x00]), "        Serial Number: 0 (0x0)\n");
        assert_eq!(serial(&[0xfe]), "        Serial Number: -2 (-0x2)\n");
        assert_eq!(
            serial(&[0xff]),
            "        Serial Number:\n             (Negative)01\n"
        );
        let max = [0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(
            serial(&max).contains("9223372036854775807 (0x7fffffffffffffff)")
        );
        let over = [0x00, 0x80, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            serial(&over),
            "        Serial Number:\n            80:00:00:00:00:00:00:00\n"
        );
        let min = [0x80, 0, 0, 0, 0, 0, 0, 0];
        assert!(
            serial(&min)
                .contains(" -9223372036854775808 (-0x8000000000000000)")
        );
    }

    #[test]
    fn serial_lines() {
        assert_eq!(serial_line(&int(&[0x12, 0x34])), "serial=1234\n");
        assert_eq!(serial_line(&int(&[0x00])), "serial=00\n");
        assert_eq!(serial_line(&int(&[0xfe])), "serial=-02\n");
    }

    #[test]
    fn times() {
        let t = Time::parse(TimeKind::Utc, b"260301090807Z").unwrap();
        assert_eq!(time_rfc822(&t), "Mar  1 09:08:07 2026 GMT");
        let t =
            Time::parse(TimeKind::Generalized, b"20500101000000.25Z").unwrap();
        assert_eq!(time_rfc822(&t), "Jan  1 00:00:00.25 2050 GMT");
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
        let Err(Error::Usage(message)) = "2".parse::<Compat>() else {
            panic!("2 is no profile")
        };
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
