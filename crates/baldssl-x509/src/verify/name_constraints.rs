//! Name constraints ([RFC 5280 section 4.2.1.10]) in path validation, as
//! OpenSSL checks them (`check_name_constraints` in
//! `crypto/x509/x509_vfy.c`, `NAME_CONSTRAINTS_check` in
//! `crypto/x509/v3_ncons.c`).
//!
//! From the top of the chain down, every certificate but a self-issued one
//! that is not the target is checked against the constraints of each
//! certificate above it, the trust anchor's included. Its names are its
//! subject as a `directoryName`, each email attribute of the subject as an
//! `rfc822Name`, and each alternative name; for the target, its common
//! names too, as `dNSName`s, when the release line and the flags say so
//! ([`Profile::SUBJECT_CHECK`]). A name is checked against the subtrees of
//! its kind only: it must be inside one permitted subtree of its kind, if
//! there are any, and inside no excluded one.
//!
//! A name is inside a subtree, by kind:
//!
//! - `directoryName`: the subtree's name, in the form OpenSSL compares
//!   names in, starts the name's;
//! - `dNSName`: the name ends with the base without regard to ASCII case, at
//!   a label boundary unless the base starts with `.`; an empty base holds
//!   every name;
//! - `rfc822Name`: a base with a local part is the whole address (the local
//!   part exactly, the domain without regard to case); a base starting with
//!   `.` holds the addresses whose domain ends with it; any other base is
//!   the domain;
//! - `uniformResourceIdentifier`: the URI's host, as the release line finds
//!   it ([`Profile::URI_HOST`]), is the base, or ends with it when it starts
//!   with `.`, without regard to ASCII case;
//! - `iPAddress`: the address, masked by the base's mask, is the base's
//!   address masked; an IPv4 address is never in an IPv6 range.
//!
//! Beyond RFC 5280, OpenSSL checks the target's common names, and refuses
//! an email address without `@`, a URI whose host it cannot find, and
//! more than 2^20 comparisons of names with subtrees.
//!
//! Refused, with a baldssl error rather than a verdict: an
//! `SmtpUTF8Mailbox` name ([RFC 8398 section 6]) checked against an
//! `rfc822Name` subtree, which OpenSSL compares through Punycode; and a
//! certificate whose name constraints or alternative names do not decode,
//! or appear twice, which OpenSSL marks invalid.
//!
//! [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
//! [RFC 8398 section 6]: https://www.rfc-editor.org/rfc/rfc8398#section-6

use baldssl_core::der::{Oid, Tlv, tag};

use super::{Callback, Halt, Node, Report, VerifyError};
use crate::{
    CheckFlag, CheckFlags, Profile, SubjectCheck, UriHost,
    alt_name::{AltName, general_names},
    error::{Error, Result},
    ext::{
        GN_DIRECTORY_NAME, GN_DNS_NAME, GN_IP_ADDRESS, GN_RFC822_NAME, GN_URI,
        name_constraints::{Bounds, NameConstraintsView, SubtreesField},
    },
    identity::subject_utf8,
    name::Name,
    oid::{
        EMAIL_ADDRESS, ID_AT_COMMON_NAME, ID_CE_NAME_CONSTRAINTS,
        ID_CE_SUBJECT_ALT_NAME, ID_ON_SMTP_UTF8_MAILBOX,
    },
};

/// The most comparisons of names with subtrees one check makes: past it,
/// OpenSSL refuses the certificate with error 1 (`NAME_CHECK_MAX`,
/// `crypto/x509/v3_ncons.c`).
const NAME_CHECK_MAX: usize = 1 << 20;

/// The octets of an IPv4 address in an `iPAddress` name.
const IPV4_OCTETS: usize = 4;

/// The octets of an IPv6 address in an `iPAddress` name.
const IPV6_OCTETS: usize = 16;

/// The octets of an IPv4 range in an `iPAddress` base: an address and a
/// mask ([RFC 5280 section 4.2.1.10]).
///
/// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
const IPV4_RANGE_OCTETS: usize = 8;

/// The octets of an IPv6 range in an `iPAddress` base.
const IPV6_RANGE_OCTETS: usize = 32;

/// What separates a URI's scheme from the rest (`OSSL_URL_SCHEME_SUFFIX`,
/// `include/openssl/http.h`; `nc_uri` in OpenSSL 3.0 looks for it too).
const SCHEME_SUFFIX: &[u8] = b"://";

/// The greatest port `OSSL_parse_url` accepts.
const MAX_PORT: u32 = 65_535;

/// A name, or a subtree's base, ready to compare: a directory name in the
/// form OpenSSL compares names in, any other as it is encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Constrained<'a> {
    /// A `directoryName`: the encoding of its canonical form
    /// ([`Name::canonical`]), which OpenSSL computes when it decodes a name.
    Directory(Vec<u8>),
    /// A name of a primitive kind: its identifier octet and contents.
    Primitive(u8, &'a [u8]),
    /// An `otherName`.
    OtherName {
        /// `type-id`.
        type_id: Oid<'a>,
        /// `value`.
        value: Tlv<'a>,
    },
    /// An `x400Address` or an `ediPartyName`: its identifier octet.
    Constructed(u8),
}

/// What a name or a base is of, as `nc_match` compares them: a
/// `GeneralName` choice, and an `otherName`'s type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind<'a> {
    /// A choice other than `otherName`, by its identifier octet.
    Choice(u8),
    /// An `otherName` of this type.
    OtherName(Oid<'a>),
}

impl<'a> TryFrom<AltName<'a>> for Constrained<'a> {
    type Error = Error;

    fn try_from(name: AltName<'a>) -> Result<Self> {
        Ok(match name {
            AltName::Directory(name) => Constrained::Directory(
                Name::from_contents(name.value())?.canonical()?.encoding(),
            ),
            AltName::Primitive(octet, contents) => {
                Constrained::Primitive(octet, contents)
            }
            AltName::OtherName { type_id, value } => {
                Constrained::OtherName { type_id, value }
            }
            AltName::Constructed(octet) => Constrained::Constructed(octet),
        })
    }
}

impl<'a> Constrained<'a> {
    /// What a subtree's base is of.
    fn kind(&self) -> Kind<'a> {
        match self {
            Constrained::Directory(_) => Kind::Choice(GN_DIRECTORY_NAME),
            Constrained::Primitive(octet, _)
            | Constrained::Constructed(octet) => Kind::Choice(*octet),
            Constrained::OtherName { type_id, .. } => Kind::OtherName(*type_id),
        }
    }

    /// What a name is checked as: its kind, but an `SmtpUTF8Mailbox`, which
    /// is checked against the `rfc822Name` subtrees ([RFC 8398 section 6]).
    ///
    /// [RFC 8398 section 6]: https://www.rfc-editor.org/rfc/rfc8398#section-6
    fn effective_kind(&self) -> Kind<'a> {
        match self {
            Constrained::OtherName { type_id, .. }
                if *type_id == ID_ON_SMTP_UTF8_MAILBOX =>
            {
                Kind::Choice(GN_RFC822_NAME)
            }
            Constrained::OtherName { .. }
            | Constrained::Directory(_)
            | Constrained::Primitive(..)
            | Constrained::Constructed(_) => self.kind(),
        }
    }

    /// The octets compared: a directory name's canonical encoding, a
    /// primitive name's contents, an `otherName`'s value; nothing for the
    /// other kinds, which are never compared.
    fn octets(&self) -> &[u8] {
        match self {
            Constrained::Directory(encoding) => encoding,
            Constrained::Primitive(_, contents) => contents,
            Constrained::OtherName { value, .. } => value.value(),
            Constrained::Constructed(_) => &[],
        }
    }
}

/// Where a name is against one base (`nc_match_single`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    /// Inside the subtree (`X509_V_OK`).
    Inside,
    /// Outside it (`X509_V_ERR_PERMITTED_VIOLATION`).
    Outside,
    /// Not comparable: the check ends with this error.
    Refused(VerifyError),
}

impl Placed {
    /// Inside when `inside` holds, outside otherwise.
    fn from_inside(inside: bool) -> Placed {
        if inside {
            Placed::Inside
        } else {
            Placed::Outside
        }
    }
}

/// `ia5ncasecmp` over equal lengths: equal without regard to ASCII case.
fn equal_nocase(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The last `len` octets of `octets`, when it has that many.
fn tail_opt(octets: &[u8], len: usize) -> Option<&[u8]> {
    octets.get(octets.len().checked_sub(len)?..)
}

/// `nc_dn`: the base's canonical encoding starts the name's. An empty base
/// starts every name.
fn directory_inside(name: &[u8], base: &[u8]) -> Placed {
    Placed::from_inside(name.starts_with(base))
}

/// `nc_dns`: the name ends with the base, without regard to ASCII case,
/// and, when it is longer, a dot comes before that end unless the base
/// starts with one. An empty base holds every name.
fn dns_inside(name: &[u8], base: &[u8]) -> Placed {
    if base.is_empty() {
        return Placed::Inside;
    }
    let Some(end) = tail_opt(name, base.len()) else {
        return Placed::Outside;
    };
    if name.len() > base.len() {
        let before = name
            .len()
            .checked_sub(base.len())
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| name.get(i));
        if base.first() != Some(&b'.') && before != Some(&b'.') {
            return Placed::Outside;
        }
    }
    Placed::from_inside(equal_nocase(base, end))
}

/// `nc_email`: see the module.
fn email_inside(name: &[u8], base: &[u8]) -> Placed {
    let base_at = base.iter().rposition(|&b| b == b'@');
    let Some(name_at) = name.iter().rposition(|&b| b == b'@') else {
        return Placed::Refused(VerifyError::UnsupportedNameSyntax);
    };
    if base_at.is_none() && base.first() == Some(&b'.') {
        let inside = name.len() > base.len()
            && tail_opt(name, base.len())
                .is_some_and(|end| equal_nocase(base, end));
        return Placed::from_inside(inside);
    }
    let base_host = match base_at {
        Some(at) => {
            if at != 0 {
                if at != name_at {
                    return Placed::Outside;
                }
                let (Some(base_local), Some(name_local)) =
                    (base.get(..at), name.get(..name_at))
                else {
                    return Placed::Outside;
                };
                if base_local.contains(&0) || name_local.contains(&0) {
                    return Placed::Refused(VerifyError::UnsupportedNameSyntax);
                }
                if base_local != name_local {
                    return Placed::Outside;
                }
            }
            base.get(at.saturating_add(1)..).unwrap_or_default()
        }
        None => base,
    };
    // `name_at` is an index of `name`, so the fallback is never taken.
    let name_host = name.get(name_at.saturating_add(1)..).unwrap_or_default();
    Placed::from_inside(
        base_host.len() == name_host.len()
            && equal_nocase(base_host, name_host),
    )
}

/// `nc_uri`: the host against the base (see the module).
fn uri_inside<P>(name: &[u8], base: &[u8]) -> Placed
where
    P: Profile,
{
    let host = match P::URI_HOST {
        UriHost::AfterSlashes => host_after_slashes_opt(name),
        UriHost::ParsedUrl => parsed_host_opt(name),
    };
    let Some(host) = host else {
        return Placed::Refused(VerifyError::UnsupportedNameSyntax);
    };
    if base.first() == Some(&b'.') {
        let inside = host.len() > base.len()
            && tail_opt(host, base.len())
                .is_some_and(|end| equal_nocase(end, base));
        return Placed::from_inside(inside);
    }
    Placed::from_inside(host.len() == base.len() && equal_nocase(host, base))
}

/// OpenSSL 3.0's host of a URI: after the first `:`, which `//` must
/// follow, up to the next `:`, else the next `/`, else the end; `None` for
/// no `://` or an empty host.
fn host_after_slashes_opt(uri: &[u8]) -> Option<&[u8]> {
    let colon = uri.iter().position(|&b| b == b':')?;
    let rest = uri.get(colon..)?;
    let host = rest.strip_prefix(SCHEME_SUFFIX)?;
    let end = host
        .iter()
        .position(|&b| b == b':')
        .or_else(|| host.iter().position(|&b| b == b'/'))
        .unwrap_or(host.len());
    let host = host.get(..end)?;
    (!host.is_empty()).then_some(host)
}

/// The host `OSSL_parse_url` (`crypto/http/http_lib.c`) finds in a URI, as
/// `nc_uri` reads it from OpenSSL 3.5: `None` for a URI that does not parse
/// or has no scheme.
fn parsed_host_opt(uri: &[u8]) -> Option<&[u8]> {
    // `OPENSSL_strndup` stops at the first NUL.
    let url = uri.split(|&b| b == 0).next().unwrap_or_default();
    let scheme_end = url
        .iter()
        .position(|&b| !(b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
        .unwrap_or(url.len());
    let starts_alpha = url.first().is_some_and(u8::is_ascii_alphabetic);
    let after_scheme = url.get(scheme_end..).unwrap_or_default();
    // Without a scheme the URL may still parse, but `nc_uri` then refuses
    // it with the same error.
    let authority = match after_scheme.strip_prefix(SCHEME_SUFFIX) {
        Some(rest) if starts_alpha && scheme_end > 0 => rest,
        Some(_) | None => return None,
    };
    let authority_end = authority
        .iter()
        .position(|b| b"/?#".contains(b))
        .unwrap_or(authority.len());
    let host_start = authority
        .get(..authority_end)?
        .iter()
        .position(|&b| b == b'@')
        .map_or(0, |at| at.saturating_add(1));
    let from_host = authority.get(host_start..)?;
    let host_len = if from_host.first() == Some(&b'[') {
        // An IPv6 literal, to its `]`, within the authority.
        let within = authority_end.checked_sub(host_start)?;
        let close =
            from_host.get(1..within)?.iter().position(|&b| b == b']')?;
        close.checked_add(2)?
    } else {
        from_host
            .iter()
            .position(|b| b":/?#".contains(b))
            .unwrap_or(from_host.len())
    };
    let host = from_host.get(..host_len)?;
    let mut rest = from_host.get(host_len..)?;
    if let Some(port) = rest.strip_prefix(b":") {
        let digits = port.iter().take_while(|b| b.is_ascii_digit()).count();
        if !port_accepted(port.get(..digits)?) {
            return None;
        }
        rest = port.get(digits..)?;
    }
    match rest.first() {
        None | Some(b'/' | b'?' | b'#') => Some(host),
        Some(_) => None,
    }
}

/// Whether `sscanf("%u")` reads the decimal `digits` as a port no greater
/// than 65535: at least one digit, the value as `strtoul` gives it (the
/// largest `unsigned long` when it overflows 64 bits) truncated to 32 bits,
/// as `scanf` stores it in an `unsigned int`. Signs and spaces, which
/// `sscanf` takes, leave no digit before them, so `OSSL_parse_url` refuses
/// the path that follows.
fn port_accepted(digits: &[u8]) -> bool {
    if digits.is_empty() {
        return false;
    }
    let value = digits.iter().try_fold(0u64, |value, &d| {
        value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d.wrapping_sub(b'0'))))
    });
    let value = value.unwrap_or(u64::MAX);
    // The mask leaves 32 bits, so the conversion succeeds and the fallback
    // is never taken.
    let stored = u32::try_from(value & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    stored <= MAX_PORT
}

/// `nc_ip`: the address masked is the base's masked, for an address of 4
/// or 16 octets and a base of twice that (an address and a mask).
fn ip_inside(name: &[u8], base: &[u8]) -> Placed {
    if !matches!(name.len(), IPV4_OCTETS | IPV6_OCTETS)
        || !matches!(base.len(), IPV4_RANGE_OCTETS | IPV6_RANGE_OCTETS)
    {
        return Placed::Refused(VerifyError::UnsupportedNameSyntax);
    }
    if name.len().checked_mul(2) != Some(base.len()) {
        return Placed::Outside;
    }
    let Some((address, mask)) = base.split_at_checked(name.len()) else {
        return Placed::Outside;
    };
    let inside = name
        .iter()
        .zip(address)
        .zip(mask)
        .all(|((&n, &a), &m)| n & m == a & m);
    Placed::from_inside(inside)
}

/// `nc_match_single`: where `name` is against `base`, a base of its kind.
fn place<P>(name: &Constrained<'_>, base: &Constrained<'_>) -> Result<Placed>
where
    P: Profile,
{
    let base_octets = base.octets();
    Ok(match name {
        Constrained::OtherName { type_id, .. }
            if *type_id == ID_ON_SMTP_UTF8_MAILBOX =>
        {
            return Err(Error::unsupported(
                "an SmtpUTF8Mailbox name under an rfc822Name constraint",
            ));
        }
        Constrained::Directory(encoding) => {
            directory_inside(encoding, base_octets)
        }
        Constrained::Primitive(GN_DNS_NAME, contents) => {
            dns_inside(contents, base_octets)
        }
        Constrained::Primitive(GN_RFC822_NAME, contents) => {
            email_inside(contents, base_octets)
        }
        Constrained::Primitive(GN_URI, contents) => {
            uri_inside::<P>(contents, base_octets)
        }
        Constrained::Primitive(GN_IP_ADDRESS, contents) => {
            ip_inside(contents, base_octets)
        }
        Constrained::OtherName { .. }
        | Constrained::Primitive(..)
        | Constrained::Constructed(_) => {
            Placed::Refused(VerifyError::UnsupportedConstraintType)
        }
    })
}

/// One subtree, decoded.
struct Subtree<'a> {
    /// Its base.
    base: Constrained<'a>,
    /// What its `minimum` and `maximum` say.
    bounds: Bounds,
}

/// The name constraints of a certificate, decoded once.
pub(super) struct Constraints<'a> {
    /// `permittedSubtrees`.
    permitted: Vec<Subtree<'a>>,
    /// `excludedSubtrees`.
    excluded: Vec<Subtree<'a>>,
}

impl<'a> Constraints<'a> {
    /// The name constraints of `node`'s certificate, when it has them.
    ///
    /// # Errors
    ///
    /// Two `nameConstraints` extensions, or one that does not decode, as
    /// `d2i_NAME_CONSTRAINTS` decodes it.
    pub(super) fn of(node: &Node<'_, 'a>) -> Result<Option<Self>> {
        let mut found = node
            .cert
            .extensions
            .iter()
            .filter(|e| e.oid == ID_CE_NAME_CONSTRAINTS);
        let extension = match (found.next(), found.next()) {
            (None, _) => return Ok(None),
            (Some(extension), None) => extension,
            (Some(_), Some(_)) => {
                return Err(Error::invalid("two nameConstraints extensions"));
            }
        };
        let view = NameConstraintsView::try_from(extension.value)?;
        let subtrees = |field| {
            view.subtrees(field)
                .map(|subtree| {
                    Ok(Subtree {
                        base: Constrained::try_from(AltName::try_from(
                            &subtree.base,
                        )?)?,
                        bounds: subtree.bounds,
                    })
                })
                .collect::<Result<Vec<_>>>()
        };
        Ok(Some(Constraints {
            permitted: subtrees(SubtreesField::Permitted)?,
            excluded: subtrees(SubtreesField::Excluded)?,
        }))
    }

    /// The number of subtrees.
    fn len(&self) -> usize {
        self.permitted.len().saturating_add(self.excluded.len())
    }

    /// `nc_match`: the error of `name` against these constraints, if any.
    fn violation_opt<P>(
        &self,
        name: &Constrained<'_>,
    ) -> Result<Option<VerifyError>>
    where
        P: Profile,
    {
        let kind = name.effective_kind();
        let mut permitted = PermittedSeen::None;
        for subtree in self.permitted.iter().filter(|s| s.base.kind() == kind) {
            match subtree.bounds {
                Bounds::Limited => return Ok(Some(VerifyError::SubtreeMinMax)),
                Bounds::Whole => {}
            }
            match permitted {
                PermittedSeen::Inside => continue,
                PermittedSeen::None | PermittedSeen::Outside => {}
            }
            permitted = match place::<P>(name, &subtree.base)? {
                Placed::Inside => PermittedSeen::Inside,
                Placed::Outside => PermittedSeen::Outside,
                Placed::Refused(error) => return Ok(Some(error)),
            };
        }
        match permitted {
            PermittedSeen::Outside => {
                return Ok(Some(VerifyError::PermittedViolation));
            }
            PermittedSeen::None | PermittedSeen::Inside => {}
        }
        for subtree in self.excluded.iter().filter(|s| s.base.kind() == kind) {
            match subtree.bounds {
                Bounds::Limited => return Ok(Some(VerifyError::SubtreeMinMax)),
                Bounds::Whole => {}
            }
            match place::<P>(name, &subtree.base)? {
                Placed::Inside => {
                    return Ok(Some(VerifyError::ExcludedViolation));
                }
                Placed::Outside => {}
                Placed::Refused(error) => return Ok(Some(error)),
            }
        }
        Ok(None)
    }
}

/// What the permitted subtrees of a name's kind have shown so far
/// (`match` in `nc_match`: 0, 1, 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PermittedSeen {
    /// None of the kind.
    None,
    /// Some of the kind, the name inside none.
    Outside,
    /// The name inside one.
    Inside,
}

/// The names of a certificate that its issuers' constraints apply to,
/// decoded once.
struct Names<'c, 'a> {
    /// The certificate.
    node: &'c Node<'c, 'a>,
    /// The number of subject attributes.
    subject_entries: usize,
    /// The subject as a `directoryName`.
    subject: Constrained<'a>,
    /// The alternative names.
    alternatives: Vec<Constrained<'a>>,
}

impl<'c, 'a> Names<'c, 'a> {
    /// The names of `node`'s certificate.
    ///
    /// # Errors
    ///
    /// Two `subjectAltName` extensions, or one that does not decode, which
    /// OpenSSL marks invalid.
    fn of(node: &'c Node<'c, 'a>) -> Result<Self> {
        let mut found = node
            .cert
            .extensions
            .iter()
            .filter(|e| e.oid == ID_CE_SUBJECT_ALT_NAME);
        let alternatives = match (found.next(), found.next()) {
            (None, _) => Vec::new(),
            (Some(extension), None) => general_names(extension.value)?
                .into_iter()
                .map(Constrained::try_from)
                .collect::<Result<_>>()?,
            (Some(_), Some(_)) => {
                return Err(Error::invalid("two subjectAltName extensions"));
            }
        };
        Ok(Names {
            node,
            subject_entries: node.cert.subject.rdns.iter().map(Vec::len).sum(),
            subject: Constrained::Directory(node.subject.encoding()),
            alternatives,
        })
    }

    /// `NAME_CONSTRAINTS_check`: the first error of these names against
    /// `constraints`, if any.
    fn violation_opt<P>(
        &self,
        constraints: &Constraints<'_>,
    ) -> Result<Option<VerifyError>>
    where
        P: Profile,
    {
        let names =
            self.subject_entries.saturating_add(self.alternatives.len());
        if names > 0 && constraints.len() > NAME_CHECK_MAX / names {
            return Ok(Some(VerifyError::Unspecified));
        }
        if self.subject_entries > 0 {
            if let Some(error) =
                constraints.violation_opt::<P>(&self.subject)?
            {
                return Ok(Some(error));
            }
            for value in self
                .node
                .cert
                .subject
                .rdns
                .iter()
                .flatten()
                .filter(|a| a.oid == EMAIL_ADDRESS)
                .map(|a| a.value)
            {
                if value.octet_opt() != Some(tag::IA5_STRING) {
                    return Ok(Some(VerifyError::UnsupportedNameSyntax));
                }
                let email =
                    Constrained::Primitive(GN_RFC822_NAME, value.value());
                if let Some(error) = constraints.violation_opt::<P>(&email)? {
                    return Ok(Some(error));
                }
            }
        }
        for name in &self.alternatives {
            if let Some(error) = constraints.violation_opt::<P>(name)? {
                return Ok(Some(error));
            }
        }
        Ok(None)
    }

    /// `NAME_CONSTRAINTS_check_CN`: the first error of the common names
    /// that look like host names, as `dNSName`s, against `constraints`.
    ///
    /// # Errors
    ///
    /// A common name that does not convert to UTF-8.
    fn common_name_violation_opt<P>(
        &self,
        constraints: &Constraints<'_>,
    ) -> Result<Option<VerifyError>>
    where
        P: Profile,
    {
        for value in self
            .node
            .cert
            .subject
            .rdns
            .iter()
            .flatten()
            .filter(|a| a.oid == ID_AT_COMMON_NAME)
        {
            let utf8 = subject_utf8(&value.value)?;
            let host = match dns_id(&utf8) {
                DnsId::Host(host) => host,
                DnsId::NotHost => continue,
                DnsId::EmbeddedNul => {
                    return Ok(Some(VerifyError::UnsupportedNameSyntax));
                }
            };
            let name = Constrained::Primitive(GN_DNS_NAME, host);
            if let Some(error) = constraints.violation_opt::<P>(&name)? {
                return Ok(Some(error));
            }
        }
        Ok(None)
    }

    /// Whether the certificate has a `dNSName` (`has_san_id`), its
    /// alternative names read as `X509_get_ext_d2i` reads them.
    fn has_dns_name(&self) -> bool {
        self.node.cert.alt_names_opt().is_some_and(|names| {
            names
                .iter()
                .any(|n| matches!(n, AltName::Primitive(GN_DNS_NAME, _)))
        })
    }
}

/// What `cn2dnsid` makes of a common name in UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsId<'n> {
    /// A host name of two labels at least, trailing NULs removed.
    Host(&'n [u8]),
    /// Not a host name: it is not checked.
    NotHost,
    /// A NUL byte before the last other byte.
    EmbeddedNul,
}

/// `cn2dnsid`: trailing NULs dropped, a NUL left refused; then a host name
/// when every byte is a letter, a digit or `_`, or a `-` or `.` neither
/// first nor last, a `.` having neither `.` nor `-` after it nor `-`
/// before, with at least one `.`.
fn dns_id(utf8: &[u8]) -> DnsId<'_> {
    let end = utf8
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |i| i.saturating_add(1));
    let name = utf8.get(..end).unwrap_or_default();
    if name.contains(&0) {
        return DnsId::EmbeddedNul;
    }
    let last = name.len().saturating_sub(1);
    let mut dotted = false;
    for (i, &c) in name.iter().enumerate() {
        if c.is_ascii_alphanumeric() || c == b'_' {
            continue;
        }
        if i > 0 && i < last {
            if c == b'-' {
                continue;
            }
            let next = name.get(i.saturating_add(1)).copied();
            let previous = name.get(i.saturating_sub(1)).copied();
            if c == b'.'
                && next != Some(b'.')
                && previous != Some(b'-')
                && next != Some(b'-')
            {
                dotted = true;
                continue;
            }
        }
        return DnsId::NotHost;
    }
    if dotted {
        DnsId::Host(name)
    } else {
        DnsId::NotHost
    }
}

/// `check_name_constraints`: records, for each certificate from the top
/// down, skipping a self-issued one that is not the target, the error of
/// its names against the constraints of each certificate above it, at the
/// certificate's depth.
pub(super) fn check<P, C>(
    chain: &[&Node<'_, '_>],
    flags: CheckFlags,
    report: &mut Report<'_, C>,
) -> core::result::Result<(), Halt>
where
    P: Profile,
    C: Callback,
{
    let constraints = chain
        .iter()
        .map(|node| Constraints::of(node))
        .collect::<Result<Vec<_>>>()?;
    if constraints.iter().all(Option::is_none) {
        return Ok(());
    }
    for (i, node) in chain.iter().enumerate().rev() {
        if i != 0 && node.is_self_issued() {
            continue;
        }
        let above = constraints.get(i.saturating_add(1)..).unwrap_or_default();
        if above.iter().all(Option::is_none) {
            continue;
        }
        let names = Names::of(node)?;
        for nc in above.iter().rev().flatten() {
            let mut error = names.violation_opt::<P>(nc)?;
            if error.is_none()
                && i == 0
                && common_names_checked::<P>(&names, flags)
            {
                error = names.common_name_violation_opt::<P>(nc)?;
            }
            if let Some(error) = error {
                report.record(error, i)?;
            }
        }
    }
    Ok(())
}

/// Whether the target's common names are checked: never with
/// [`CheckFlag::NeverCheckSubject`]; with
/// [`CheckFlag::AlwaysCheckSubject`]; otherwise, up to OpenSSL 4.0, when
/// it has no `dNSName` ([`Profile::SUBJECT_CHECK`]).
fn common_names_checked<P>(names: &Names<'_, '_>, flags: CheckFlags) -> bool
where
    P: Profile,
{
    if flags.contains(CheckFlag::NeverCheckSubject) {
        return false;
    }
    if flags.contains(CheckFlag::AlwaysCheckSubject) {
        return true;
    }
    match P::SUBJECT_CHECK {
        SubjectCheck::WithoutAltNames => !names.has_dns_name(),
        SubjectCheck::WhenAsked => false,
    }
}

#[cfg(test)]
mod tests;
