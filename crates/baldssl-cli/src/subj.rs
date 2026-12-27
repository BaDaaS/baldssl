//! The `-subj` argument of `req` and `x509`: a distinguished name written
//! `/type=value/...`, as OpenSSL's `parse_name` (`apps/lib/apps.c`) reads
//! it, and the warnings it prints for what it skips. The name itself, and
//! the string type of each value, are `baldssl-x509`'s.

use core::fmt;

use baldssl_x509::{
    AttributeName, AttributeTypeAndValue, DistinguishedName, ObjectNames,
    RelativeDistinguishedName, StringTypes, ValueError,
};

use crate::outputs::Outputs;

/// The warnings `parse_name` prints, after the command's name.
mod message {
    /// An attribute name OpenSSL does not know.
    pub(super) const UNKNOWN_ATTRIBUTE: &str =
        "warning: Skipping unknown subject name attribute";
    /// After an unknown attribute that follows a `+`.
    pub(super) const PLUS_HINT: &str = "hint: a '+' in a value string needs \
        be escaped using '\\' else a new member of a multi-valued RDN is \
        expected";
    /// An attribute without a value: before and after its name.
    pub(super) const EMPTY_VALUE: (&str, &str) = (
        "warning: No value provided for subject name attribute",
        "skipped",
    );
}

/// How the bytes of `-subj` are read: `req`'s default (Latin-1, one byte
/// per character, so that UTF-8 input is encoded twice) or `-utf8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEncoding {
    /// One character per byte (OpenSSL's `MBSTRING_ASC`).
    Latin1,
    /// UTF-8 (OpenSSL's `MBSTRING_UTF8`, `req -utf8`).
    Utf8,
}

impl InputEncoding {
    /// The characters of `bytes`: under Latin-1 each byte is the code point
    /// of its value.
    fn characters_opt(self, bytes: &[u8]) -> Option<Vec<char>> {
        match self {
            InputEncoding::Latin1 => {
                Some(bytes.iter().map(|&b| char::from(b)).collect())
            }
            InputEncoding::Utf8 => core::str::from_utf8(bytes)
                .ok()
                .map(|s| s.chars().collect()),
        }
    }
}

/// Whether an unescaped `+` in `-subj` starts a further member of the same
/// RDN (`req -multivalue-rdn`, which OpenSSL 3 always applies) or is part
/// of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdnMode {
    /// A `+` is part of the value: every RDN has one member.
    SingleValued,
    /// A `+` starts a further member of the RDN.
    MultiValued,
}

impl RdnMode {
    /// Whether an unescaped `+` starts a further member of the RDN.
    fn plus_starts_member(self) -> bool {
        match self {
            RdnMode::SingleValued => false,
            RdnMode::MultiValued => true,
        }
    }
}

/// Where an attribute of `-subj` stands in its RDN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdnPosition {
    /// The first member, after a `/`.
    First,
    /// A further member of a multi-valued RDN, after a `+`.
    Further,
}

/// What `-subj` parsing skips, as OpenSSL warns about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjWarning {
    /// An attribute OpenSSL does not know; OpenSSL adds a hint about `+`
    /// when it was a further member of an RDN.
    UnknownAttribute {
        /// The attribute as written.
        name: String,
        /// Where it stood in its RDN.
        position: RdnPosition,
    },
    /// An attribute with an empty value.
    EmptyValue {
        /// The attribute as written.
        name: String,
    },
}

impl SubjWarning {
    /// Records OpenSSL's warning on standard error, after `command`.
    pub fn record(&self, command: &str, out: &mut Outputs) {
        match self {
            SubjWarning::UnknownAttribute { name, position } => {
                out.diagnostic(format!(
                    "{command} {} \"{name}\"",
                    message::UNKNOWN_ATTRIBUTE
                ));
                match position {
                    RdnPosition::Further => out.diagnostic(format!(
                        "{command} {}",
                        message::PLUS_HINT
                    )),
                    RdnPosition::First => {}
                }
            }
            SubjWarning::EmptyValue { name } => {
                let (before, after) = message::EMPTY_VALUE;
                out.diagnostic(format!(
                    "{command} {before} \"{name}\", {after}"
                ));
            }
        }
    }
}

/// Why `-subj` could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjError {
    /// Not starting with `/`.
    NotAName(String),
    /// An attribute type with no `=` after it.
    MissingEquals(String),
    /// A `\` at the end.
    TrailingEscape,
    /// Input that is not UTF-8 under [`InputEncoding::Utf8`].
    InvalidUtf8,
    /// A value its attribute does not allow.
    Value {
        /// The attribute as written.
        name: String,
        /// Why.
        error: ValueError,
    },
    /// An attribute OpenSSL knows but cannot encode
    /// ([`AttributeName::Unencodable`]).
    NotEncodable {
        /// The attribute as written.
        name: String,
        /// Its value, as written.
        value: String,
    },
}

impl fmt::Display for SubjError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SubjError::NotAName(text) => write!(
                f,
                "subject name is expected to be in the format \
                 /type0=value0/type1=value1/type2=... where characters may \
                 be escaped by \\. This name is not in that format: '{text}'"
            ),
            SubjError::MissingEquals(t) => write!(
                f,
                "Missing '=' after RDN type string '{t}' in subject name \
                 string"
            ),
            SubjError::TrailingEscape => {
                write!(f, "Escape character at end of subject name string")
            }
            SubjError::InvalidUtf8 => write!(f, "invalid UTF8 string"),
            SubjError::Value { name, error } => match error {
                ValueError::TooShort { .. } | ValueError::TooLong { .. } => {
                    write!(f, "{error} for {name}")
                }
                ValueError::IllegalCharacters => write!(f, "{error} in {name}"),
            },
            SubjError::NotEncodable { name, value } => write!(
                f,
                "Error adding subject name attribute \"/{name}={value}\""
            ),
        }
    }
}

impl std::error::Error for SubjError {}

/// The name `-subj` gives, and the attributes it skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSubject {
    /// The name.
    pub name: DistinguishedName,
    /// What was skipped, in order, as OpenSSL warns about it.
    pub warnings: Vec<SubjWarning>,
}

/// One `type=value` of `-subj`, read: the type as written, the value
/// unescaped, and where the next one stands.
struct Member<'t> {
    /// The attribute as written.
    typestr: String,
    /// The value, its escapes removed.
    value: Vec<u8>,
    /// What follows it.
    rest: &'t [u8],
    /// Where the next member stands in its RDN.
    next: RdnPosition,
}

/// Reads one `type=value` from `rest`, up to an unescaped `/`, or `+`
/// under [`RdnMode::MultiValued`].
fn member(rest: &[u8], rdn_mode: RdnMode) -> Result<Member<'_>, SubjError> {
    let mut parts = rest.splitn(2, |&b| b == b'=');
    let (Some(type_bytes), Some(mut rest)) = (parts.next(), parts.next())
    else {
        return Err(SubjError::MissingEquals(
            String::from_utf8_lossy(rest).into_owned(),
        ));
    };
    let typestr = String::from_utf8_lossy(type_bytes).into_owned();
    let mut value = Vec::new();
    let mut next = RdnPosition::First;
    while let Some((&b, after)) = rest.split_first() {
        if b == b'/' {
            rest = after;
            break;
        }
        if b == b'+' && rdn_mode.plus_starts_member() {
            next = RdnPosition::Further;
            rest = after;
            break;
        }
        if b == b'\\' {
            let Some((&escaped, after_escape)) = after.split_first() else {
                return Err(SubjError::TrailingEscape);
            };
            value.push(escaped);
            rest = after_escape;
        } else {
            value.push(b);
            rest = after;
        }
    }
    Ok(Member {
        typestr,
        value,
        rest,
        next,
    })
}

/// The name `-subj` gives, as OpenSSL's `parse_name` reads it
/// (`apps/lib/apps.c`): `/type=value` pairs, `\` escaping the next
/// character, an unescaped `+` starting a further member of the same RDN
/// under [`RdnMode::MultiValued`]. Unknown attributes and empty values are
/// skipped with a warning, as OpenSSL does. Each value is read as
/// `encoding` says and typed by `baldssl-x509` under the global mask
/// `mask` (usually [`baldssl_x509::UTF8_ONLY`]).
///
/// # Errors
///
/// [`SubjError`]: a malformed argument, or a value its attribute does not
/// allow.
pub fn parse(
    text: &[u8],
    encoding: InputEncoding,
    rdn_mode: RdnMode,
    mask: StringTypes,
    objects: ObjectNames,
) -> Result<ParsedSubject, SubjError> {
    let Some(mut rest) = text.strip_prefix(b"/") else {
        return Err(SubjError::NotAName(
            String::from_utf8_lossy(text).into_owned(),
        ));
    };
    let mut name = DistinguishedName::default();
    let mut warnings = Vec::new();
    let mut position = RdnPosition::First;
    while !rest.is_empty() {
        let Member {
            typestr,
            value,
            rest: after,
            next,
        } = member(rest, rdn_mode)?;
        let here = position;
        (rest, position) = (after, next);
        let oid = match (
            AttributeName::lookup(&typestr, objects),
            value.is_empty(),
        ) {
            (AttributeName::Unknown, _) => {
                warnings.push(SubjWarning::UnknownAttribute {
                    name: typestr,
                    position: here,
                });
                continue;
            }
            (AttributeName::Known(_) | AttributeName::Unencodable, true) => {
                warnings.push(SubjWarning::EmptyValue { name: typestr });
                continue;
            }
            (AttributeName::Unencodable, false) => {
                return Err(SubjError::NotEncodable {
                    value: String::from_utf8_lossy(&value).into_owned(),
                    name: typestr,
                });
            }
            (AttributeName::Known(oid), false) => oid,
        };
        let chars = encoding
            .characters_opt(&value)
            .ok_or(SubjError::InvalidUtf8)?;
        let atv =
            AttributeTypeAndValue::new(oid, &chars, mask).map_err(|error| {
                SubjError::Value {
                    name: typestr,
                    error,
                }
            })?;
        match (here, name.0.last_mut()) {
            (RdnPosition::Further, Some(last)) => last.0.push(atv),
            (RdnPosition::First, _) | (RdnPosition::Further, None) => {
                name.0.push(RelativeDistinguishedName(vec![atv]));
            }
        }
    }
    Ok(ParsedSubject { name, warnings })
}

#[cfg(test)]
mod tests;
