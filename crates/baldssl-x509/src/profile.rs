//! Release-line profiles: where OpenSSL's release lines differ, as types.
//!
//! baldssl reproduces OpenSSL 3.0, 3.2 to 3.5, 3.6, 4.0 and 4.1, which differ in
//! observable ways (messages, layouts, encodings, and a few semantics). A
//! [`Profile`] is the signature of those differences: one item per point
//! where release lines differ, the shared behaviour as the item's default,
//! and one type per line ([`OpenSsl30`], [`OpenSsl35`], [`OpenSsl36`],
//! [`OpenSsl4`], [`OpenSsl41`]) that overrides an item only where its line differs. Code
//! that depends on the line is generic over `P: Profile` and monomorphised
//! for each line, so adding an item without deciding it for every line
//! does not compile, and a line's code is built only with its feature.
//!
//! Path validation ([`TrustStore::verify`](crate::TrustStore::verify)),
//! issuing ([`CertificateTemplate`](crate::CertificateTemplate)) and text
//! printing ([`TextLayout`](crate::TextLayout)) are on it; the CLI adds
//! the differences of OpenSSL's applications. [`Compat`] is the line as a
//! value, which each profile names ([`Profile::COMPAT`]).
//!
//! Each line is compiled in by its Cargo feature (`openssl-3-0`,
//! `openssl-3-5`, `openssl-3-6`, `openssl-4`, `openssl-4-1`). Cargo features are additive,
//! so this crate can compile several lines at once (its tests check each);
//! the `baldssl` binary enables exactly one, the line it imitates. Where a
//! line is chosen from a value ([`Compat`]), [`Compat::run`] applies a
//! computation to its profile, and refuses a line that is not compiled in.
//!
//! # The run-time choice is a rank-2 function
//!
//! A computation that works for any profile is a function
//! `forall P: Profile. R`, which a Rust closure cannot be (its type
//! parameters are fixed when it is created). [`WithProfile`] is that
//! function as a trait with a generic method, and [`Compat::run`] applies
//! it to the profile a value names: the pair (a [`Compat`], a
//! [`WithProfile`]) is the Church encoding of the existential "some `P`
//! with `Profile`", `exists P. Profile P` being `forall R. (forall P.
//! Profile P -> R) -> R`.

#[cfg(not(any(
    feature = "openssl-3-0",
    feature = "openssl-3-5",
    feature = "openssl-3-6",
    feature = "openssl-4",
    feature = "openssl-4-1"
)))]
compile_error!(
    "baldssl-x509: enable at least one release line: openssl-3-0, \
     openssl-3-5, openssl-3-6, openssl-4 or openssl-4-1"
);

#[cfg(test)]
mod tests;

use crate::error::{Error, Result};
use baldssl_crypto::signature::rsa::pss::SaltLengthSyntax;

use crate::{Compat, NameStyle};

/// What keeps [`Profile`] to this module's types.
mod sealed {
    /// Only the release lines of this module are profiles.
    pub trait Sealed {}
}

/// How a certificate's validity times are compared with the verification
/// time (`ossl_x509_check_cert_time` in `crypto/x509/x509_vfy.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateTimes {
    /// OpenSSL 3.0 to 3.6: the verification time is converted to an ASN.1
    /// time, which holds the years 0 to 9999 only; outside them the
    /// conversion fails, which `X509_cmp_time` reports as 0, and
    /// `ossl_x509_check_cert_time` as error 13 at the first certificate it
    /// checks. A certificate is valid from its notBefore to the second
    /// before its notAfter: `X509_cmp_time`'s comparison is `<=`, so it has
    /// expired at its notAfter.
    Asn1Compared,
    /// OpenSSL 4.0 and later: any 64-bit time, and a certificate valid from
    /// its notBefore through its notAfter, both included ([RFC 5280,
    /// section 4.1.2.5][rfc5280]). A notAfter of 99991231235959Z, which
    /// RFC 5280 assigns to a certificate with no well-defined expiration
    /// date, never expires.
    ///
    /// [rfc5280]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
    PosixCompared,
}

/// How an email check reads the `SmtpUTF8Mailbox` names
/// ([`Profile::EMAIL_CHECK`]): `X509_check_email` and `do_x509_check` in
/// `crypto/x509/v3_utl.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailCheck {
    /// With the `rfc822Name`s, in one loop, compared as addresses; a
    /// mailbox counts as an alternative name of the kind (OpenSSL 3.0 to
    /// 3.6).
    OneLoop,
    /// In a second pass, compared octet for octet and without the subject,
    /// after the `rfc822Name`s (OpenSSL 4.0 and 4.1).
    TwoPasses,
}

/// What `X509_VERIFY_PARAM` refuses as a host name or an email address
/// to verify against ([`Profile::PARAM_VALIDATION`]):
/// `crypto/x509/x509_vpm.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamValidation {
    /// A value with a NUL byte, but as its last (OpenSSL 3.0 to 3.6).
    NulOnly,
    /// A host name or an email address that does not validate
    /// (`validate_hostname_part`, `validate_email_name`; OpenSSL 4.0 and
    /// 4.1).
    Names,
}

/// How an IPv4 address is read from text ([`Profile::IPV4_TEXT`]):
/// `ipv4_from_asc` in `crypto/x509/v3_utl.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv4Text {
    /// With `sscanf("%d.%d.%d.%d%n")`: each number after optional
    /// whitespace and an optional sign, leading zeros allowed, and
    /// anything after the last number that starts with whitespace
    /// (OpenSSL 3.0).
    Scanf,
    /// Four decimal numbers of 0 to 255 without leading zeros, separated by
    /// dots, and nothing else (OpenSSL 3.5 to 4.1).
    Strict,
}

/// Which identity checks of path validation take the caller's flags
/// ([`Profile::IDENTITY_FLAGS`]): `check_id` in `crypto/x509/x509_vfy.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityFlags {
    /// The host check alone; the email and IP checks take none (OpenSSL 3.0
    /// to 3.6).
    HostOnly,
    /// The host, email and IP checks all take them (OpenSSL 4.0 and 4.1).
    All,
}

/// When a host or email check consults the subject's common name or email
/// attribute ([`Profile::SUBJECT_CHECK`]): `do_x509_check` in
/// `crypto/x509/v3_utl.c`. Path validation's name constraints check the
/// target's common names as `dNSName`s on the same condition, the `dNSName`
/// being the kind (`check_name_constraints` in `crypto/x509/x509_vfy.c`,
/// which OpenSSL 4.1 changed to mirror `do_x509_check`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectCheck {
    /// When the certificate has no alternative name of the kind checked,
    /// and with [`CheckFlag::AlwaysCheckSubject`](crate::CheckFlag)
    /// (OpenSSL 3.0 to 4.0).
    WithoutAltNames,
    /// Only with [`CheckFlag::AlwaysCheckSubject`](crate::CheckFlag)
    /// (OpenSSL 4.1).
    WhenAsked,
}

/// How a name constraint finds the host of a URI ([`Profile::URI_HOST`]):
/// `nc_uri` in `crypto/x509/v3_ncons.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriHost {
    /// After the first `:`, which `//` must follow, up to the next `:`,
    /// else the next `/`, else the end; an empty host is refused (OpenSSL
    /// 3.0).
    AfterSlashes,
    /// As `OSSL_parse_url` (`crypto/http/http_lib.c`) reads the URI up to
    /// its first NUL: a scheme and `://` first, user information up to an
    /// `@` dropped, the host up to a `:`, `/`, `?` or `#` (or a bracketed
    /// IPv6 literal, brackets included), then a port of decimal digits no
    /// greater than 65535 and a path starting with `/`, `?` or `#`; a URI
    /// that does not parse so is refused (OpenSSL 3.5 to 4.1).
    ParsedUrl,
}

/// Whether path validation refuses a certificate with two extensions of one
/// type ([`Profile::DUPLICATE_EXTENSIONS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateExtensions {
    /// Not checked (OpenSSL 3.0 to 4.0).
    Unchecked,
    /// Refused with `X509_V_ERR_DUPLICATE_EXTENSION` (error 104), the
    /// first check of each certificate in `check_extensions`
    /// (`crypto/x509/x509_vfy.c`), from the flag `scan_ext_flags`
    /// (`crypto/x509/v3_purp.c`) sets (OpenSSL 4.1).
    Refused,
}

/// Whether the release line pairs a signature algorithm's identifier with a
/// hash and a key type (`crypto/objects/obj_xref.txt`, which
/// `OBJ_find_sigid_algs` searches). Path validation takes no certificate as
/// the issuer of one whose signature algorithm has no pair
/// (`check_sig_alg_match`, `crypto/x509/v3_purp.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmPair {
    /// It has a row.
    Listed,
    /// It has none.
    Missing,
}

/// Whether an RSA key signs and verifies with a digest, as the message's
/// hash and as MGF1's ([`Profile::SM3_WITH_RSA`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestWithRsa {
    /// It does.
    Allowed,
    /// The digest cannot be set on the key's signature context.
    Refused,
}

/// The object identifier OpenSSL names `bf-cbc` (Blowfish in CBC mode,
/// `crypto/objects/objects.txt`), [`Profile::BF_CBC`]. OpenSSL 3.5.10, 4.0.4
/// and 4.1.1 moved it from `1.3.6.1.4.1.3029.1.2` to
/// `1.3.6.1.4.1.3029.1.1.2`; 3.0.22 and 3.6.5, the latest releases of their
/// lines, keep the first. The other identifier has no name, and prints dotted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BfCbcOid {
    /// `1.3.6.1.4.1.3029.1.1.2`, where OpenSSL 3.5.10, 4.0.4 and 4.1.1
    /// moved it.
    Moved,
    /// `1.3.6.1.4.1.3029.1.2`, as OpenSSL 3.0.22 and 3.6.5 have it.
    Original,
}

/// What follows the names of a CRL distribution point's full name in
/// `-text` ([`Profile::FULL_NAME_END`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullNameEnd {
    /// A newline: `print_distpoint` (`crypto/x509/v3_crld.c`) puts one
    /// after `OSSL_GENERAL_NAMES_print` (OpenSSL 3.2 and later).
    Newline,
    /// Nothing: `print_distpoint` in OpenSSL 3.0 writes the names with its
    /// own `print_gens`, which separates them by newlines and ends without
    /// one, so what follows (the reasons, the CRL issuer) continues on the
    /// line of the last name.
    Unterminated,
}

/// How `i2v_GENERAL_NAME` (`crypto/x509/v3_san.c`) names an `otherName`
/// ([`Profile::OTHER_NAME_LABEL`]), before `X509V3_EXT_val_prn` adds the
/// `:` that separates a name from its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtherNameLabel {
    /// `othername: XmppAddr`, so that the line reads
    /// `othername: XmppAddr:j@x` (OpenSSL 3.4 and later).
    Bare,
    /// `othername: XmppAddr:`, so that the line reads
    /// `othername: XmppAddr::j@x`: OpenSSL 3.0 to 3.3 end the name with a
    /// colon of their own, a duplicate OpenSSL 3.4 removed (commit
    /// de8861a7e3, "Remove duplicate colon in otherName display").
    TrailingColon,
}

/// What a configuration's field given twice does
/// ([`Profile::REPEATED_FIELDS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeatedFields {
    /// The last one is used (OpenSSL 3.0 to 4.0).
    LastWins,
    /// It is refused, `X509V3_R_DUPLICATE_FIELD` (OpenSSL 4.1).
    Refused,
}

/// The layout items of a key block, which baldssl-pkey's printer reads:
/// whether a bignum gets its sign byte ([`Profile::BN_SIGN_BYTE`]), and
/// what an EC key's header gives as its size ([`Profile::EC_KEY_SIZE`]).
pub use baldssl_pkey::{BnSignByte, EcKeySize};

/// The message of `X509_V_ERR_CERT_NOT_YET_VALID` (error 9) up to OpenSSL
/// 3.5 (`crypto/x509/x509_txt.c`).
pub(crate) const NOT_YET_VALID: &str = "certificate is not yet valid";

/// The message of error 9 from OpenSSL 3.6, which adds the hint about the
/// clock (`crypto/x509/x509_txt.c`).
#[cfg(any(
    feature = "openssl-3-6",
    feature = "openssl-4",
    feature = "openssl-4-1"
))]
const NOT_YET_VALID_OR_CLOCK: &str =
    "certificate is not yet valid or the system clock is incorrect";

/// Where an OpenSSL release line differs from the others: each item's
/// default is the behaviour the lines share, overridden by the lines that
/// differ. See the module documentation.
pub trait Profile: sealed::Sealed + 'static {
    /// The release line, as a value.
    const COMPAT: Compat;
    /// The release line, for people: `OpenSSL 3.5`.
    const NAME: &'static str;
    /// The Cargo feature that compiles it in.
    const FEATURE: &'static str;

    /// The message of `X509_V_ERR_CERT_NOT_YET_VALID` (error 9).
    const NOT_YET_VALID: &'static str = NOT_YET_VALID;

    /// How validity times compare with the verification time.
    const CERTIFICATE_TIMES: CertificateTimes = CertificateTimes::Asn1Compared;

    /// Bytes per line in `ASN1_buf_print` (keys, modulus): 15 in OpenSSL
    /// 3, 16 in 4.
    const KEY_BYTES_PER_LINE: usize = 15;

    /// Bytes per line in `X509_signature_dump`: 18 in OpenSSL 3, 24 in 4.
    const SIGNATURE_BYTES_PER_LINE: usize = 18;

    /// Whether `ASN1_bn_print` (`crypto/asn1/t_pkey.c`) prints the sign
    /// byte of a bignum whose top bit is set.
    const BN_SIGN_BYTE: BnSignByte = BnSignByte::Printed;

    /// The size an EC key's header gives (`Public-Key: (...)`), as
    /// `ec_to_text` in
    /// `providers/implementations/encode_decode/encode_key2text.c` writes
    /// it: the field size in 3.x, and the security level too in 4.
    const EC_KEY_SIZE: EcKeySize = EcKeySize::Bits;

    /// How the release line prints names: in the older escaped style in
    /// OpenSSL 3.0 (`XN_FLAG_ONELINE`), in UTF-8 from 3.2.
    const NAME_STYLE: NameStyle = NameStyle::Utf8;

    /// Whether path validation refuses a certificate that has two
    /// extensions of one type: OpenSSL 4.1 does, with error 104, which RFC
    /// 5280 section 4.2 asks for; the lines before do not check it.
    const DUPLICATE_EXTENSIONS: DuplicateExtensions =
        DuplicateExtensions::Unchecked;

    /// What a field of an extension's configuration given twice does, as
    /// in `basicConstraints = CA:TRUE, CA:FALSE`: the last one is used up
    /// to OpenSSL 4.0; 4.1 refuses it (`v2i_BASIC_CONSTRAINTS` in
    /// `crypto/x509/v3_bcons.c`, which raises `X509V3_R_DUPLICATE_FIELD`).
    const REPEATED_FIELDS: RepeatedFields = RepeatedFields::LastWins;

    /// The pairs of ECDSA with the SHA-3 hashes, which OpenSSL 3.0 has not
    /// (`sigoid_srt`, `crypto/objects/obj_xref.h`).
    const ECDSA_WITH_SHA3: AlgorithmPair = AlgorithmPair::Listed;

    /// The pairs of RSASSA-PKCS1-v1_5 with SHA-512/224 and SHA-512/256,
    /// which OpenSSL has from 4.1 (`sigoid_srt`,
    /// `crypto/objects/obj_xref.h`).
    const RSA_WITH_TRUNCATED_SHA512: AlgorithmPair = AlgorithmPair::Missing;

    /// How the RSA signature provider reads a salt length
    /// (`rsa_pss_saltlen`, in `rsa_set_ctx_params`,
    /// `providers/implementations/signature/rsa_sig.c`, and `rsa_sig.c.in`
    /// in 3.6): with `atoi`, and in 3.0 without the name `auto-digestmax`
    /// (`OSSL_PKEY_RSA_PSS_SALT_LEN_AUTO_DIGEST_MAX`, from 3.1); with
    /// `ossl_strtoint` from 4.1, which refuses what is not a whole `int`
    /// (OpenSSL 4.0 still reads `12abc` as 12; 4.1 refuses it).
    const PSS_SALT_LENGTH: SaltLengthSyntax = SaltLengthSyntax::Atoi;

    /// Whether the RSA signature provider takes SM3, which OpenSSL 3.0
    /// refuses ("digest not allowed": it is not in the list of
    /// `ossl_digest_rsa_sign_get_md_nid`,
    /// `providers/common/securitycheck_default.c`).
    const SM3_WITH_RSA: DigestWithRsa = DigestWithRsa::Allowed;

    /// What follows the full name of a CRL distribution point in `-text`:
    /// a newline from OpenSSL 3.2, nothing in 3.0 (`print_distpoint` in
    /// `crypto/x509/v3_crld.c`).
    const FULL_NAME_END: FullNameEnd = FullNameEnd::Newline;

    /// How an alternative name labels an `otherName`: `othername: X` from
    /// OpenSSL 3.4, `othername: X:` before, which prints a double colon
    /// (`i2v_GENERAL_NAME` in `crypto/x509/v3_san.c`).
    const OTHER_NAME_LABEL: OtherNameLabel = OtherNameLabel::Bare;

    /// The object identifier named `bf-cbc`, in printing and in parsing
    /// (`crypto/objects/objects.txt` of the line's latest release).
    const BF_CBC: BfCbcOid = BfCbcOid::Moved;

    /// When a host or email check, or the name constraints on the target's
    /// common names, consult the subject: without an alternative name of
    /// the kind checked up to OpenSSL 4.0, only when asked in 4.1
    /// (`do_x509_check`, `crypto/x509/v3_utl.c`; `check_name_constraints`,
    /// `crypto/x509/x509_vfy.c`).
    const SUBJECT_CHECK: SubjectCheck = SubjectCheck::WithoutAltNames;

    /// How a name constraint finds the host of a URI: after `//` in
    /// OpenSSL 3.0, as `OSSL_parse_url` reads it from 3.5 (`nc_uri`,
    /// `crypto/x509/v3_ncons.c`).
    const URI_HOST: UriHost = UriHost::ParsedUrl;

    /// Which identity checks of path validation take the caller's flags:
    /// the host check alone up to OpenSSL 3.6, all three from 4.0
    /// (`check_id`, `crypto/x509/x509_vfy.c`).
    const IDENTITY_FLAGS: IdentityFlags = IdentityFlags::HostOnly;

    /// How an IPv4 address is read from text: with `sscanf` in OpenSSL
    /// 3.0, strictly from 3.5 (`ipv4_from_asc`, `crypto/x509/v3_utl.c`).
    const IPV4_TEXT: Ipv4Text = Ipv4Text::Strict;

    /// What `X509_VERIFY_PARAM` refuses as a host name or an email address:
    /// a NUL byte up to OpenSSL 3.6, what does not validate from 4.0
    /// (`crypto/x509/x509_vpm.c`).
    const PARAM_VALIDATION: ParamValidation = ParamValidation::NulOnly;

    /// How an email check reads the `SmtpUTF8Mailbox` names: with the
    /// `rfc822Name`s up to OpenSSL 3.6, in a second pass from 4.0
    /// (`X509_check_email`, `crypto/x509/v3_utl.c`).
    const EMAIL_CHECK: EmailCheck = EmailCheck::OneLoop;
}

/// OpenSSL 3.0.
#[cfg(feature = "openssl-3-0")]
#[derive(Debug, Clone, Copy)]
pub enum OpenSsl30 {}

#[cfg(feature = "openssl-3-0")]
impl sealed::Sealed for OpenSsl30 {}

#[cfg(feature = "openssl-3-0")]
impl Profile for OpenSsl30 {
    const COMPAT: Compat = Compat::V30;
    const NAME: &'static str = "OpenSSL 3.0";
    const FEATURE: &'static str = "openssl-3-0";
    const IPV4_TEXT: Ipv4Text = Ipv4Text::Scanf;
    const NAME_STYLE: NameStyle = NameStyle::Oneline;
    const ECDSA_WITH_SHA3: AlgorithmPair = AlgorithmPair::Missing;
    const PSS_SALT_LENGTH: SaltLengthSyntax =
        SaltLengthSyntax::AtoiWithoutDigestMax;
    const SM3_WITH_RSA: DigestWithRsa = DigestWithRsa::Refused;
    const FULL_NAME_END: FullNameEnd = FullNameEnd::Unterminated;
    const OTHER_NAME_LABEL: OtherNameLabel = OtherNameLabel::TrailingColon;
    const BF_CBC: BfCbcOid = BfCbcOid::Original;
    const URI_HOST: UriHost = UriHost::AfterSlashes;
}

/// OpenSSL 3.2 to 3.5, measured on 3.5.
#[cfg(feature = "openssl-3-5")]
#[derive(Debug, Clone, Copy)]
pub enum OpenSsl35 {}

#[cfg(feature = "openssl-3-5")]
impl sealed::Sealed for OpenSsl35 {}

#[cfg(feature = "openssl-3-5")]
impl Profile for OpenSsl35 {
    const COMPAT: Compat = Compat::V3;
    const NAME: &'static str = "OpenSSL 3.5";
    const FEATURE: &'static str = "openssl-3-5";
}

/// OpenSSL 3.6.
#[cfg(feature = "openssl-3-6")]
#[derive(Debug, Clone, Copy)]
pub enum OpenSsl36 {}

#[cfg(feature = "openssl-3-6")]
impl sealed::Sealed for OpenSsl36 {}

#[cfg(feature = "openssl-3-6")]
impl Profile for OpenSsl36 {
    const COMPAT: Compat = Compat::V36;
    const NAME: &'static str = "OpenSSL 3.6";
    const FEATURE: &'static str = "openssl-3-6";
    const NOT_YET_VALID: &'static str = NOT_YET_VALID_OR_CLOCK;
    const BF_CBC: BfCbcOid = BfCbcOid::Original;
}

/// OpenSSL 4.0.
#[cfg(feature = "openssl-4")]
#[derive(Debug, Clone, Copy)]
pub enum OpenSsl4 {}

#[cfg(feature = "openssl-4")]
impl sealed::Sealed for OpenSsl4 {}

#[cfg(feature = "openssl-4")]
impl Profile for OpenSsl4 {
    const COMPAT: Compat = Compat::V4;
    const NAME: &'static str = "OpenSSL 4.0";
    const FEATURE: &'static str = "openssl-4";
    const NOT_YET_VALID: &'static str = NOT_YET_VALID_OR_CLOCK;
    const CERTIFICATE_TIMES: CertificateTimes = CertificateTimes::PosixCompared;
    const IDENTITY_FLAGS: IdentityFlags = IdentityFlags::All;
    const PARAM_VALIDATION: ParamValidation = ParamValidation::Names;
    const EMAIL_CHECK: EmailCheck = EmailCheck::TwoPasses;
    const KEY_BYTES_PER_LINE: usize = 16;
    const SIGNATURE_BYTES_PER_LINE: usize = 24;
    const BN_SIGN_BYTE: BnSignByte = BnSignByte::Omitted;
    const EC_KEY_SIZE: EcKeySize = EcKeySize::BitsAndSecurity;
}

/// OpenSSL 4.1, and the later 4.x releases until one differs from it.
#[cfg(feature = "openssl-4-1")]
#[derive(Debug, Clone, Copy)]
pub enum OpenSsl41 {}

#[cfg(feature = "openssl-4-1")]
impl sealed::Sealed for OpenSsl41 {}

#[cfg(feature = "openssl-4-1")]
impl Profile for OpenSsl41 {
    const COMPAT: Compat = Compat::V41;
    const NAME: &'static str = "OpenSSL 4.1";
    const FEATURE: &'static str = "openssl-4-1";
    const NOT_YET_VALID: &'static str = NOT_YET_VALID_OR_CLOCK;
    const CERTIFICATE_TIMES: CertificateTimes = CertificateTimes::PosixCompared;
    const IDENTITY_FLAGS: IdentityFlags = IdentityFlags::All;
    const PARAM_VALIDATION: ParamValidation = ParamValidation::Names;
    const EMAIL_CHECK: EmailCheck = EmailCheck::TwoPasses;
    const KEY_BYTES_PER_LINE: usize = 16;
    const SIGNATURE_BYTES_PER_LINE: usize = 24;
    const BN_SIGN_BYTE: BnSignByte = BnSignByte::Omitted;
    const EC_KEY_SIZE: EcKeySize = EcKeySize::BitsAndSecurity;
    const DUPLICATE_EXTENSIONS: DuplicateExtensions =
        DuplicateExtensions::Refused;
    const REPEATED_FIELDS: RepeatedFields = RepeatedFields::Refused;
    const RSA_WITH_TRUNCATED_SHA512: AlgorithmPair = AlgorithmPair::Listed;
    const PSS_SALT_LENGTH: SaltLengthSyntax = SaltLengthSyntax::Strict;
    const SUBJECT_CHECK: SubjectCheck = SubjectCheck::WhenAsked;
}

/// A release line compiled in, for tests whose subject does not depend on
/// the line: 3.5 when it is compiled in, otherwise the newest that is.
#[cfg(all(test, feature = "openssl-3-5"))]
pub(crate) type AnyProfile = OpenSsl35;
/// See the item of the same name compiled with `openssl-3-5`.
#[cfg(all(test, not(feature = "openssl-3-5"), feature = "openssl-4"))]
pub(crate) type AnyProfile = OpenSsl4;
/// See the item of the same name compiled with `openssl-3-5`.
#[cfg(all(
    test,
    not(feature = "openssl-3-5"),
    not(feature = "openssl-4"),
    feature = "openssl-3-6"
))]
pub(crate) type AnyProfile = OpenSsl36;
/// See the item of the same name compiled with `openssl-3-5`.
#[cfg(all(
    test,
    not(feature = "openssl-3-5"),
    not(feature = "openssl-4"),
    not(feature = "openssl-3-6"),
    feature = "openssl-3-0"
))]
pub(crate) type AnyProfile = OpenSsl30;
/// See the item of the same name compiled with `openssl-3-5`.
#[cfg(all(
    test,
    not(feature = "openssl-3-5"),
    not(feature = "openssl-4"),
    not(feature = "openssl-3-6"),
    not(feature = "openssl-3-0"),
    feature = "openssl-4-1"
))]
pub(crate) type AnyProfile = OpenSsl41;

/// A computation for any profile, `forall P: Profile. Output`: what
/// [`Compat::run`] applies to the profile chosen at run time.
pub trait WithProfile {
    /// What the computation gives.
    type Output;

    /// The computation for the profile `P`.
    fn call<P>(self) -> Self::Output
    where
        P: Profile;
}

impl Compat {
    /// Applies `f` to the profile of this release line.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] when the line is not compiled in (its Cargo
    /// feature is off).
    pub fn run<F>(self, f: F) -> Result<F::Output>
    where
        F: WithProfile,
    {
        match self {
            #[cfg(feature = "openssl-3-0")]
            Compat::V30 => Ok(f.call::<OpenSsl30>()),
            #[cfg(feature = "openssl-3-5")]
            Compat::V3 => Ok(f.call::<OpenSsl35>()),
            #[cfg(feature = "openssl-3-6")]
            Compat::V36 => Ok(f.call::<OpenSsl36>()),
            #[cfg(feature = "openssl-4")]
            Compat::V4 => Ok(f.call::<OpenSsl4>()),
            #[cfg(feature = "openssl-4-1")]
            Compat::V41 => Ok(f.call::<OpenSsl41>()),
            #[allow(
                unreachable_patterns,
                reason = "reached only when a release line's feature is off"
            )]
            other => Err(Error::unsupported(format!(
                "the OpenSSL {} profile, which this build leaves out (its \
                 Cargo feature is off)",
                other.name()
            ))),
        }
    }
}
