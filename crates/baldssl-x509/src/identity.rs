//! Whether a certificate is for a host name, an email address or an IP
//! address, as OpenSSL's `X509_check_host`, `X509_check_email` and
//! `X509_check_ip` ask (`crypto/x509/v3_utl.c`): the identity is compared
//! with the subject alternative names of its kind ([RFC 5280 section
//! 4.2.1.6]) and, as the release line says ([`Profile::SUBJECT_CHECK`]),
//! with the subject's common name or email attribute.
//!
//! The rules are OpenSSL's, which [RFC 9525] (service identity in TLS)
//! mostly shares:
//!
//! - a host name compares without regard to ASCII case; a name of the
//!   certificate holding a NUL byte matches nothing;
//! - a wildcard `*` stands for one or more letters, digits or hyphens, in
//!   the first label only, at its start or end (`*.example.com`,
//!   `f*.example.com`, `*f.example.com`, not `f*o.example.com`), with two
//!   labels at least after it, and never in or against an internationalized
//!   label (`xn--`) unless it is the whole label. RFC 9525 section 6.3
//!   allows only a whole-label wildcard; OpenSSL takes partial ones unless
//!   asked not to ([`CheckFlag::NoPartialWildcards`]);
//! - a host name starting with `.` asks for any subdomain: it matches the
//!   names that end with it;
//! - an email address compares its domain without regard to case, and its
//!   local part exactly ([RFC 5280 section 7.5]), against the `rfc822Name`s
//!   and the `SmtpUTF8Mailbox` names ([RFC 8398 section 3]) as the release
//!   line reads them ([`Profile::EMAIL_CHECK`]); a mailbox compares octet
//!   for octet from OpenSSL 4.0;
//! - an IP address compares its octets exactly, so an IPv4 address never
//!   matches an IPv4-mapped IPv6 one, and a host name never matches an
//!   `iPAddress`, nor an address a `dNSName`.
//!
//! The alternative names are read as `X509_get_ext_d2i` reads them: a
//! certificate with two such extensions, or one that does not decode, has
//! none, and the subject is consulted.
//!
//! [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
//! [RFC 5280 section 7.5]: https://www.rfc-editor.org/rfc/rfc5280#section-7.5
//! [RFC 8398 section 3]: https://www.rfc-editor.org/rfc/rfc8398#section-3
//! [RFC 9525]: https://www.rfc-editor.org/rfc/rfc9525#section-6.3

use std::net::IpAddr;

use baldssl_core::der::{Oid, Reader, Tlv, syntax::ObjectId, tag};

use crate::{
    Certificate, EmailCheck, Profile, SubjectCheck,
    error::{Error, Result},
    ext::{
        GN_DIRECTORY_NAME, GN_DNS_NAME, GN_EDI_PARTY_NAME, GN_IP_ADDRESS,
        GN_OTHER_NAME, GN_REGISTERED_ID, GN_RFC822_NAME, GN_URI,
        GN_X400_ADDRESS,
    },
    name::AttributeValue,
    oid::{
        EMAIL_ADDRESS, ID_AT_COMMON_NAME, ID_CE_SUBJECT_ALT_NAME,
        ID_ON_SMTP_UTF8_MAILBOX,
    },
};

/// A flag of the checks: OpenSSL's `X509_CHECK_FLAG_*`
/// (`include/openssl/x509v3.h`), each with its value there as its
/// discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CheckFlag {
    /// Consult the subject even when the certificate has alternative names
    /// of the kind checked (`X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT`).
    AlwaysCheckSubject = 0x1,
    /// No wildcard matches: `*` is a character like any other
    /// (`X509_CHECK_FLAG_NO_WILDCARDS`).
    NoWildcards = 0x2,
    /// Only whole-label wildcards (`*.example.com`)
    /// (`X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`).
    NoPartialWildcards = 0x4,
    /// A whole-label wildcard may stand for several labels
    /// (`X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS`).
    MultiLabelWildcards = 0x8,
    /// A host name starting with `.` matches one level of subdomains only
    /// (`X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS`).
    SingleLabelSubdomains = 0x10,
    /// Never consult the subject (`X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`).
    NeverCheckSubject = 0x20,
}

impl CheckFlag {
    /// OpenSSL's value of the flag.
    #[allow(
        clippy::as_conversions,
        reason = "reading the discriminant of a fieldless repr(u8) enum"
    )]
    const fn bit(self) -> u8 {
        self as u8
    }
}

/// A set of [`CheckFlag`]s: what OpenSSL's `flags` argument holds. The
/// empty set is OpenSSL's default, `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CheckFlags(u8);

impl CheckFlags {
    /// No flag.
    pub const NONE: CheckFlags = CheckFlags(0);

    /// The set with `flag` added.
    #[must_use]
    pub const fn with(self, flag: CheckFlag) -> CheckFlags {
        CheckFlags(self.0 | flag.bit())
    }

    /// Whether the set holds `flag`.
    #[must_use]
    pub const fn contains(self, flag: CheckFlag) -> bool {
        self.0 & flag.bit() != 0
    }
}

/// What a check finds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum NameCheck {
    /// The certificate is for the identity: the name of the certificate
    /// that matched, as written there (for a host, the peer name
    /// `X509_check_host` gives, a wildcard pattern included).
    Match(Vec<u8>),
    /// It is not.
    NoMatch,
}

/// Why a host name or email address cannot be checked: it holds a NUL byte,
/// which `X509_check_host` and `X509_check_email` refuse (they return -2),
/// except as its last byte.
const NUL_IN_IDENTITY: &str = "a host name or email address with a NUL byte";

/// The identifier octet of an `otherName`'s value, `[0] EXPLICIT`
/// ([RFC 5280 section 4.2.1.6]).
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
const OTHER_NAME_VALUE: u8 = tag::context_constructed(0);

/// The prefix of an internationalized label ([RFC 5890 section 2.3.2.1]).
///
/// [RFC 5890 section 2.3.2.1]: https://www.rfc-editor.org/rfc/rfc5890#section-2.3.2.1
const IDNA_PREFIX: &[u8; 4] = b"xn--";

/// Whether a host name starting with `.` asks for its subdomains: OpenSSL's
/// internal `_X509_CHECK_FLAG_DOT_SUBDOMAINS`, set by the check itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subdomains {
    /// The name is compared whole.
    No,
    /// The certificate's names may match by their end.
    Asked,
}

/// What the comparisons need of the check.
#[derive(Debug, Clone, Copy)]
struct Comparison {
    /// The caller's flags.
    flags: CheckFlags,
    /// Whether subdomains are asked for.
    subdomains: Subdomains,
}

impl Comparison {
    /// The comparison of the parts of an email address: no flag.
    const PLAIN: Comparison = Comparison {
        flags: CheckFlags::NONE,
        subdomains: Subdomains::No,
    };
}

/// `skip_prefix`: when subdomains are asked for, the end of `pattern` that
/// is as long as `subject`, if what it drops holds no NUL (and, with
/// [`CheckFlag::SingleLabelSubdomains`], no dot); `pattern` otherwise.
fn skip_prefix(
    pattern: &[u8],
    subject_len: usize,
    comparison: Comparison,
) -> &[u8] {
    match comparison.subdomains {
        Subdomains::No => pattern,
        Subdomains::Asked => {
            let mut rest = pattern;
            while rest.len() > subject_len {
                let Some((&first, tail)) = rest.split_first() else {
                    break;
                };
                let single =
                    comparison.flags.contains(CheckFlag::SingleLabelSubdomains);
                if first == 0 || (single && first == b'.') {
                    break;
                }
                rest = tail;
            }
            if rest.len() == subject_len {
                rest
            } else {
                pattern
            }
        }
    }
}

/// `equal_nocase`: `pattern` (the certificate's) and `subject` (the
/// identity) are equal without regard to ASCII case, and `pattern` holds no
/// NUL.
fn equal_nocase(
    pattern: &[u8],
    subject: &[u8],
    comparison: Comparison,
) -> bool {
    let pattern = skip_prefix(pattern, subject.len(), comparison);
    pattern.len() == subject.len()
        && pattern
            .iter()
            .zip(subject)
            .all(|(&l, &r)| l != 0 && l.eq_ignore_ascii_case(&r))
}

/// `equal_case`: equal octets.
fn equal_case(pattern: &[u8], subject: &[u8], comparison: Comparison) -> bool {
    skip_prefix(pattern, subject.len(), comparison) == subject
}

/// `equal_email`: the domain, from the last `@` of either, without regard
/// to case, and what precedes it exactly; the whole exactly without an `@`
/// (or with one at the start).
fn equal_email(pattern: &[u8], subject: &[u8], _: Comparison) -> bool {
    if pattern.len() != subject.len() {
        return false;
    }
    let at = pattern
        .iter()
        .zip(subject)
        .rposition(|(&a, &b)| a == b'@' || b == b'@');
    let local_end = match at {
        Some(i) => {
            let (Some(a), Some(b)) = (pattern.get(i..), subject.get(i..))
            else {
                return false;
            };
            if !equal_nocase(a, b, Comparison::PLAIN) {
                return false;
            }
            if i == 0 { pattern.len() } else { i }
        }
        None => pattern.len(),
    };
    match (pattern.get(..local_end), subject.get(..local_end)) {
        (Some(a), Some(b)) => equal_case(a, b, Comparison::PLAIN),
        (None, _) | (_, None) => false,
    }
}

/// Whether `label` starts with the internationalized prefix, in any case.
fn is_idna(label: &[u8]) -> bool {
    label
        .get(..IDNA_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(IDNA_PREFIX))
}

/// `wildcard_match`: `subject` is `prefix`, then what the wildcard stands
/// for, then `suffix`.
fn wildcard_match(
    prefix: &[u8],
    suffix: &[u8],
    subject: &[u8],
    comparison: Comparison,
) -> bool {
    let Some(end) = subject.len().checked_sub(suffix.len()) else {
        return false;
    };
    if end < prefix.len() {
        return false;
    }
    let (Some(head), Some(tail), Some(middle)) = (
        subject.get(..prefix.len()),
        subject.get(end..),
        subject.get(prefix.len()..end),
    ) else {
        return false;
    };
    if !equal_nocase(prefix, head, comparison)
        || !equal_nocase(tail, suffix, comparison)
    {
        return false;
    }
    let whole_label = prefix.is_empty() && suffix.first() == Some(&b'.');
    if whole_label && middle.is_empty() {
        return false;
    }
    let multi = whole_label
        && comparison.flags.contains(CheckFlag::MultiLabelWildcards);
    if !whole_label && is_idna(subject) {
        return false;
    }
    if middle == b"*" {
        return true;
    }
    middle.iter().all(|&c| {
        c.is_ascii_alphanumeric() || c == b'-' || (multi && c == b'.')
    })
}

/// The state of `valid_star` within a label.
#[derive(Debug, Clone, Copy, Default)]
struct LabelState {
    /// At the start of a label (`LABEL_START`).
    start: bool,
    /// After a hyphen (`LABEL_HYPHEN`).
    hyphen: bool,
    /// In an internationalized label (`LABEL_IDNA`).
    idna: bool,
}

/// `valid_star`: the position of the one wildcard of `pattern` that may
/// match, or none, when `pattern` is a host name of letters, digits,
/// hyphens and dots, its labels not starting with a hyphen nor empty, its
/// last not ending in one, with two dots at least.
fn valid_star_opt(pattern: &[u8], flags: CheckFlags) -> Option<usize> {
    let mut star = None;
    let mut state = LabelState {
        start: true,
        ..LabelState::default()
    };
    let mut dots = 0usize;
    for (i, &c) in pattern.iter().enumerate() {
        if c == b'*' {
            let at_start = state.start;
            let next = i.checked_add(1).and_then(|j| pattern.get(j));
            let at_end = next.is_none_or(|&n| n == b'.');
            if star.is_some() || state.idna || dots > 0 {
                return None;
            }
            if flags.contains(CheckFlag::NoPartialWildcards)
                && !(at_start && at_end)
            {
                return None;
            }
            if !at_start && !at_end {
                return None;
            }
            star = Some(i);
            state.start = false;
        } else if c.is_ascii_alphanumeric() {
            let rest = pattern.get(i..).unwrap_or_default();
            if state.start && is_idna(rest) {
                state.idna = true;
            }
            state.hyphen = false;
            state.start = false;
        } else if c == b'.' {
            if state.hyphen || state.start {
                return None;
            }
            state = LabelState {
                start: true,
                ..LabelState::default()
            };
            dots = dots.saturating_add(1);
        } else if c == b'-' {
            if state.start {
                return None;
            }
            state.hyphen = true;
        } else {
            return None;
        }
    }
    if state.start || state.hyphen || dots < 2 {
        return None;
    }
    star
}

/// `equal_wildcard`: a host name of the certificate, which may hold a
/// wildcard, against the identity.
fn equal_wildcard(
    pattern: &[u8],
    subject: &[u8],
    comparison: Comparison,
) -> bool {
    let dotted = subject.len() > 1 && subject.first() == Some(&b'.');
    let star = if dotted {
        None
    } else {
        valid_star_opt(pattern, comparison.flags)
    };
    let Some(i) = star else {
        return equal_nocase(pattern, subject, comparison);
    };
    match (
        pattern.get(..i),
        i.checked_add(1).and_then(|j| pattern.get(j..)),
    ) {
        (Some(prefix), Some(suffix)) => {
            wildcard_match(prefix, suffix, subject, comparison)
        }
        (None, _) | (_, None) => false,
    }
}

/// Whether an email check reads the `SmtpUTF8Mailbox` names with the
/// `rfc822Name`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mailboxes {
    /// In the same loop, compared as addresses (OpenSSL 3).
    Read,
    /// Not: OpenSSL 4 reads them in a second pass
    /// ([`Identity::SmtpUtf8`]).
    Skipped,
}

/// What is checked, and how its names compare.
#[derive(Debug, Clone, Copy)]
enum Identity<'q> {
    /// A host name, against `dNSName`s and the common name.
    Host(&'q [u8]),
    /// An email address, against `rfc822Name`s (and `SmtpUTF8Mailbox`
    /// names, as `Mailboxes` says) and the email attribute.
    Email(&'q [u8], Mailboxes),
    /// An email address, against `SmtpUTF8Mailbox` names alone, compared
    /// exactly, and never the subject: OpenSSL 4's
    /// `ossl_x509_check_smtputf8` (`do_x509_check` with `GEN_OTHERNAME`,
    /// whose comparison is `equal_case`).
    SmtpUtf8(&'q [u8]),
    /// An IP address's octets, against `iPAddress`es.
    Ip(&'q [u8]),
}

impl Identity<'_> {
    /// The identifier octet of the primitive alternative names of its kind,
    /// when it reads one.
    fn alt_name_octet_opt(self) -> Option<u8> {
        match self {
            Identity::Host(_) => Some(GN_DNS_NAME),
            Identity::Email(..) => Some(GN_RFC822_NAME),
            Identity::SmtpUtf8(_) => None,
            Identity::Ip(_) => Some(GN_IP_ADDRESS),
        }
    }

    /// Whether it reads the `SmtpUTF8Mailbox` names.
    fn reads_mailboxes(self) -> bool {
        match self {
            Identity::Email(_, Mailboxes::Read) | Identity::SmtpUtf8(_) => true,
            Identity::Email(_, Mailboxes::Skipped)
            | Identity::Host(_)
            | Identity::Ip(_) => false,
        }
    }

    /// The subject attribute consulted, when one is.
    fn subject_attribute_opt(self) -> Option<ObjectId> {
        match self {
            Identity::Host(_) => Some(ID_AT_COMMON_NAME),
            Identity::Email(..) => Some(EMAIL_ADDRESS),
            Identity::SmtpUtf8(_) | Identity::Ip(_) => None,
        }
    }

    /// Whether the certificate's `name` is this identity, as
    /// `do_check_string` compares them.
    fn matches(self, name: &[u8], comparison: Comparison) -> bool {
        if name.is_empty() {
            return false;
        }
        match self {
            Identity::Host(host) => {
                if comparison.flags.contains(CheckFlag::NoWildcards) {
                    equal_nocase(name, host, comparison)
                } else {
                    equal_wildcard(name, host, comparison)
                }
            }
            Identity::Email(email, _) => equal_email(name, email, comparison),
            Identity::SmtpUtf8(email) => {
                equal_case(name, email, Comparison::PLAIN)
            }
            Identity::Ip(octets) => name == octets,
        }
    }
}

/// An alternative name, as the checks read it.
enum AltName<'a> {
    /// A name of a primitive kind: its identifier octet and contents.
    Primitive(u8, &'a [u8]),
    /// An `SmtpUTF8Mailbox` `otherName`: the contents of its value when it
    /// is a UTF8String, as RFC 8398 has it; `None` otherwise, which the
    /// checks ignore.
    SmtpUtf8Mailbox(Option<&'a [u8]>),
    /// Another constructed name, whose fields decode.
    Other,
}

/// One `GeneralName`, as `d2i_GENERAL_NAMES` accepts it: of a kind RFC 5280
/// knows, a constructed one's fields decoding.
fn alt_name<'a>(tlv: &Tlv<'a>) -> Result<AltName<'a>> {
    match tlv.octet_opt() {
        Some(
            octet @ (GN_RFC822_NAME | GN_DNS_NAME | GN_URI | GN_IP_ADDRESS
            | GN_REGISTERED_ID),
        ) => Ok(AltName::Primitive(octet, tlv.value())),
        Some(GN_OTHER_NAME) => {
            let mut fields = Reader::new(tlv.value());
            let type_id = Oid::parse(fields.expect(tag::OID)?.value())?;
            // `value [0] EXPLICIT ANY DEFINED BY type-id`.
            let value = fields.expect(OTHER_NAME_VALUE)?;
            fields.finish()?;
            let mut inner = Reader::new(value.value());
            let any = inner.read()?;
            inner.finish()?;
            if type_id != ID_ON_SMTP_UTF8_MAILBOX {
                return Ok(AltName::Other);
            }
            let utf8 = (any.octet_opt() == Some(tag::UTF8_STRING))
                .then(|| any.value());
            Ok(AltName::SmtpUtf8Mailbox(utf8))
        }
        Some(GN_X400_ADDRESS | GN_DIRECTORY_NAME | GN_EDI_PARTY_NAME) => {
            let mut fields = Reader::new(tlv.value());
            while !fields.is_empty() {
                fields.read()?;
            }
            Ok(AltName::Other)
        }
        Some(_) | None => Err(Error::invalid("GeneralName of no known kind")),
    }
}

/// The alternative names, as `X509_get_ext_d2i` gives them: none when the
/// certificate has no such extension, has two, or has one that does not
/// decode.
fn alt_names_opt<'a>(cert: &Certificate<'a>) -> Option<Vec<AltName<'a>>> {
    let mut found = cert
        .extensions
        .iter()
        .filter(|e| e.oid == ID_CE_SUBJECT_ALT_NAME);
    let (Some(extension), None) = (found.next(), found.next()) else {
        return None;
    };
    let decoded = || -> Result<Vec<AltName<'a>>> {
        let mut outer = Reader::new(extension.value);
        let mut names = outer.sequence()?;
        outer.finish()?;
        let mut out = Vec::new();
        while !names.is_empty() {
            out.push(alt_name(&names.read()?)?);
        }
        Ok(out)
    };
    decoded().ok()
}

/// The contents of a UTF8String, as `ASN1_STRING_to_UTF8` gives them: they
/// must be UTF-8.
fn utf8_string(contents: &[u8]) -> Result<Vec<u8>> {
    core::str::from_utf8(contents)
        .map(|text| text.as_bytes().to_vec())
        .map_err(|_| Error::invalid("UTF8String that is not UTF-8"))
}

/// An IA5String in UTF-8, as `ASN1_STRING_to_UTF8` converts it: each octet
/// a character of Latin-1.
fn latin1_utf8(contents: &[u8]) -> Vec<u8> {
    contents
        .iter()
        .map(|&b| char::from(b))
        .collect::<String>()
        .into_bytes()
}

/// A subject attribute's value in UTF-8, as `ASN1_STRING_to_UTF8` converts
/// it: a UTF8String must be UTF-8.
fn subject_utf8(value: &Tlv<'_>) -> Result<Vec<u8>> {
    if value.octet_opt() == Some(tag::UTF8_STRING) {
        return utf8_string(value.value());
    }
    let mut out = Vec::new();
    value.utf8_into(&mut out)?;
    Ok(out)
}

/// The identity without a terminating NUL, which the checks tolerate as the
/// last byte of a name of two bytes or more; refused with a NUL elsewhere.
fn without_nul(identity: &[u8]) -> Result<&[u8]> {
    let trimmed = match identity.split_last() {
        Some((0, rest)) if !rest.is_empty() => rest,
        _ => identity,
    };
    if trimmed.contains(&0) {
        return Err(Error::invalid(NUL_IN_IDENTITY));
    }
    Ok(trimmed)
}

impl Certificate<'_> {
    /// `X509_check_host`: whether the certificate is for the host name
    /// `host`, as the release line `P` checks it.
    ///
    /// # Errors
    ///
    /// A host name with a NUL byte (but as its last), and a subject common
    /// name that does not convert to UTF-8 when it is consulted.
    pub fn check_host<P>(
        &self,
        host: &[u8],
        flags: CheckFlags,
    ) -> Result<NameCheck>
    where
        P: Profile,
    {
        let host = without_nul(host)?;
        let subdomains = if host.len() > 1 && host.first() == Some(&b'.') {
            Subdomains::Asked
        } else {
            Subdomains::No
        };
        self.check::<P>(Identity::Host(host), Comparison { flags, subdomains })
    }

    /// `X509_check_email`: whether the certificate is for the email address
    /// `email`, as the release line `P` checks it ([`Profile::EMAIL_CHECK`]):
    /// OpenSSL 3 reads the `rfc822Name` and `SmtpUTF8Mailbox` names in one
    /// loop, comparing both as addresses, and once a mailbox is seen it
    /// compares the `rfc822Name`s after it converted from Latin-1 to UTF-8
    /// (`alt_type` stays 0); OpenSSL 4 reads the `rfc822Name`s
    /// ([`Certificate::check_rfc822`]) and, without a match there, the
    /// mailboxes ([`Certificate::check_smtp_utf8`]).
    ///
    /// # Errors
    ///
    /// An address with a NUL byte (but as its last), and a string that does
    /// not convert to UTF-8 where it is compared.
    pub fn check_email<P>(
        &self,
        email: &[u8],
        flags: CheckFlags,
    ) -> Result<NameCheck>
    where
        P: Profile,
    {
        let email = without_nul(email)?;
        let comparison = Comparison {
            flags,
            subdomains: Subdomains::No,
        };
        match P::EMAIL_CHECK {
            EmailCheck::OneLoop => self.check::<P>(
                Identity::Email(email, Mailboxes::Read),
                comparison,
            ),
            EmailCheck::TwoPasses => {
                // Only a match of the first pass counts: an error there is
                // passed over, as `X509_check_email` compares it with 1.
                let first = self.check::<P>(
                    Identity::Email(email, Mailboxes::Skipped),
                    comparison,
                );
                if let Ok(found @ NameCheck::Match(_)) = first {
                    return Ok(found);
                }
                self.check_names(Identity::SmtpUtf8(email), comparison)
                    .map(|found| found.unwrap_or(NameCheck::NoMatch))
            }
        }
    }

    /// OpenSSL 4's `ossl_x509_check_rfc822`: the email check of the
    /// `rfc822Name`s and the email attribute alone, as the release line `P`
    /// consults the subject; what verification asks of an address whose
    /// local part is ASCII.
    ///
    /// # Errors
    ///
    /// An address with a NUL byte (but as its last), and a subject email
    /// attribute that does not convert to UTF-8 when it is consulted.
    pub fn check_rfc822<P>(
        &self,
        email: &[u8],
        flags: CheckFlags,
    ) -> Result<NameCheck>
    where
        P: Profile,
    {
        let email = without_nul(email)?;
        let comparison = Comparison {
            flags,
            subdomains: Subdomains::No,
        };
        self.check::<P>(Identity::Email(email, Mailboxes::Skipped), comparison)
    }

    /// OpenSSL 4's `ossl_x509_check_smtputf8`: whether an `SmtpUTF8Mailbox`
    /// name ([RFC 8398 section 3]) is `email`, octet for octet, never the
    /// subject; what verification asks of an address whose local part is
    /// not ASCII.
    ///
    /// # Errors
    ///
    /// An address with a NUL byte (but as its last), and a mailbox that is
    /// not UTF-8.
    ///
    /// [RFC 8398 section 3]: https://www.rfc-editor.org/rfc/rfc8398#section-3
    pub fn check_smtp_utf8(
        &self,
        email: &[u8],
        flags: CheckFlags,
    ) -> Result<NameCheck> {
        let email = without_nul(email)?;
        let comparison = Comparison {
            flags,
            subdomains: Subdomains::No,
        };
        self.check_names(Identity::SmtpUtf8(email), comparison)
            .map(|found| found.unwrap_or(NameCheck::NoMatch))
    }

    /// `X509_check_ip`: whether the certificate is for the IP address `ip`,
    /// its four or sixteen octets against the `iPAddress` names. The subject
    /// is never consulted.
    ///
    /// # Errors
    ///
    /// None in practice: an IP check reads no subject string.
    pub fn check_ip(&self, ip: IpAddr, flags: CheckFlags) -> Result<NameCheck> {
        let octets = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        let comparison = Comparison {
            flags,
            subdomains: Subdomains::No,
        };
        // An IP check consults no subject, so the release line does not
        // matter: any compiled-in line gives the same answer.
        self.check_names(Identity::Ip(&octets), comparison)
            .map(|found| found.unwrap_or(NameCheck::NoMatch))
    }

    /// `do_x509_check`: the alternative names of the identity's kind, then
    /// the subject when the release line and the flags say so.
    fn check<P>(
        &self,
        identity: Identity<'_>,
        comparison: Comparison,
    ) -> Result<NameCheck>
    where
        P: Profile,
    {
        if let Some(found) = self.check_names(identity, comparison)? {
            return Ok(found);
        }
        let flags = comparison.flags;
        let Some(attribute) = identity.subject_attribute_opt() else {
            return Ok(NameCheck::NoMatch);
        };
        let asked = flags.contains(CheckFlag::AlwaysCheckSubject);
        let consulted = match P::SUBJECT_CHECK {
            SubjectCheck::WithoutAltNames => true,
            SubjectCheck::WhenAsked => asked,
        };
        if !consulted || flags.contains(CheckFlag::NeverCheckSubject) {
            return Ok(NameCheck::NoMatch);
        }
        for value in self
            .subject
            .rdns
            .iter()
            .flatten()
            .filter(|a| a.oid == attribute)
            .map(|a| &a.value)
        {
            // An empty string matches nothing, and is not converted.
            if value.value().is_empty() {
                continue;
            }
            let utf8 = subject_utf8(value)?;
            if identity.matches(&utf8, comparison) {
                return Ok(NameCheck::Match(utf8));
            }
        }
        Ok(NameCheck::NoMatch)
    }

    /// The alternative names of the identity's kind: a match, a final
    /// no-match (names of the kind were there and the subject is not to be
    /// consulted), or `None` to go on to the subject.
    fn check_names(
        &self,
        identity: Identity<'_>,
        comparison: Comparison,
    ) -> Result<Option<NameCheck>> {
        let Some(names) = alt_names_opt(self) else {
            return Ok(None);
        };
        let wanted = identity.alt_name_octet_opt();
        let mut present = false;
        // Whether a mailbox was read, after which OpenSSL 3 converts the
        // `rfc822Name`s to UTF-8 (`alt_type` is left at 0).
        let mut converted = false;
        for name in &names {
            match name {
                AltName::SmtpUtf8Mailbox(Some(value))
                    if identity.reads_mailboxes() =>
                {
                    present = true;
                    converted = true;
                    // An empty string matches nothing, and is not
                    // converted.
                    if value.is_empty() {
                        continue;
                    }
                    let utf8 = utf8_string(value)?;
                    if identity.matches(&utf8, comparison) {
                        return Ok(Some(NameCheck::Match(utf8)));
                    }
                }
                AltName::Primitive(octet, value) if Some(*octet) == wanted => {
                    present = true;
                    let candidate = if converted {
                        latin1_utf8(value)
                    } else {
                        value.to_vec()
                    };
                    if identity.matches(&candidate, comparison) {
                        return Ok(Some(NameCheck::Match(candidate)));
                    }
                }
                AltName::Primitive(..)
                | AltName::SmtpUtf8Mailbox(_)
                | AltName::Other => {}
            }
        }
        let always = comparison.flags.contains(CheckFlag::AlwaysCheckSubject);
        Ok((present && !always).then_some(NameCheck::NoMatch))
    }
}

#[cfg(test)]
mod tests;
