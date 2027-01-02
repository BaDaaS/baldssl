//! The errors of `baldssl-x509`: what went wrong in a certificate, a
//! request, a configuration, an extension, a name or a validity period,
//! typed.
//!
//! The command line decides how each is reported (as a usage error, in
//! OpenSSL's words where it has them). `Display` describes the error.

use core::fmt;

use baldssl_core::{base64::Base64Error, der::DerError, pem::PemError};

use crate::{dn::NameError, issue::ValidityError, text::Compat};

/// What a function of `baldssl-x509` fails with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// What the encodings and the other libraries refuse: malformed DER or
    /// PEM, an invalid structure, input baldssl does not handle.
    Core(baldssl_core::Error),
    /// A configuration file that does not read, or lacks a section.
    Config(ConfigError),
    /// An extension written as text that is not one.
    Extension(ExtensionError),
    /// A name or a number that is not one of a type's values.
    Parse(ParseError),
    /// A value a distinguished name's attribute does not allow, from the
    /// name's builder.
    Name(NameError),
    /// A validity period a certificate cannot hold.
    Validity(ValidityError),
}

/// A result whose error is `baldssl-x509`'s.
pub type Result<T, E = Error> = core::result::Result<T, E>;

impl Error {
    /// Input baldssl does not handle ([`baldssl_core::Error::Unsupported`]).
    pub fn unsupported(what: impl Into<String>) -> Self {
        Error::Core(baldssl_core::Error::unsupported(what))
    }

    /// An invalid structure ([`baldssl_core::Error::Invalid`]).
    pub fn invalid(what: impl Into<String>) -> Self {
        Error::Core(baldssl_core::Error::invalid(what))
    }
}

/// Why a configuration file cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// A `[section]` header without a name, on this line (from 1).
    BadSectionHeader {
        /// The line number.
        line: usize,
    },
    /// A line that is neither a header nor `name = value`.
    MissingEquals {
        /// The line number.
        line: usize,
    },
    /// The extension section asked for is not in the file.
    NoExtensionSection {
        /// The section.
        section: String,
    },
    /// An extension's `@section` value names a section not in the file.
    NoValueSection {
        /// The extension.
        extension: String,
        /// The section.
        section: String,
    },
}

/// Why an extension cannot be built, from a line of text or from its
/// parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionError {
    /// A line without `name=value`.
    NotNameValue {
        /// The line.
        line: String,
    },
    /// A short name OpenSSL does not know as an extension.
    UnknownName {
        /// The name.
        name: String,
    },
    /// A key usage that is not one of `keyUsage`'s.
    UnknownKeyUsage {
        /// The usage.
        name: String,
    },
    /// A purpose of `extendedKeyUsage` that names no object.
    UnknownPurpose {
        /// The purpose.
        name: String,
    },
    /// Text for an IA5String that is not ASCII.
    NotAscii {
        /// The text.
        text: String,
    },
    /// A `subjectAltName` item without a value.
    AltNameWithoutValue {
        /// The kind of name (`DNS`, `IP`, ...).
        kind: String,
    },
    /// A `subjectAltName` value that is not ASCII.
    AltNameNotAscii {
        /// The value.
        value: String,
    },
    /// A `subjectAltName` IP address that does not read.
    AltNameBadIp {
        /// The value.
        value: String,
    },
    /// A `basicConstraints` item that is not one of its fields.
    BadBasicConstraint {
        /// The item's name.
        name: String,
        /// Its value, if it has one.
        value: Option<String>,
    },
    /// A `basicConstraints` field given twice where the release line
    /// refuses it.
    RepeatedBasicConstraint {
        /// The field.
        name: String,
    },
    /// An extension of a kind already there.
    Duplicate {
        /// The extension's identifier, dotted.
        oid: String,
    },
    /// A value with an empty item.
    EmptyItem {
        /// The value.
        value: String,
    },
    /// An IP range whose prefix is longer than its address.
    IpRangePrefix {
        /// The prefix length given.
        prefix: u8,
        /// The bits of the address: 32, or 128.
        max: u8,
    },
    /// An IP range whose address has a bit set after its prefix.
    IpRangeHostBits {
        /// The address.
        address: std::net::IpAddr,
        /// The prefix length.
        prefix: u8,
    },
    /// Name constraints with neither permitted nor excluded subtrees.
    EmptyNameConstraints,
    /// A path length for a certificate whose basic constraints do not say
    /// it is a CA, or that has none.
    PathLengthWithoutCa,
    /// Name constraints for a certificate whose basic constraints do not
    /// say it is a CA, or that has none: RFC 5280 allows them only in a CA
    /// certificate.
    NameConstraintsWithoutCa,
    /// DNS-only name constraints of no name, which would permit every DNS
    /// name.
    NoDnsName,
}

/// Why a text is not a value of a type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Not a serial number (`-set_serial`).
    SerialNumber {
        /// The text.
        text: String,
    },
    /// Not a mode of copying a request's extensions.
    CopyMode {
        /// The name.
        name: String,
    },
    /// Not a release line's name.
    Compat {
        /// The text.
        text: String,
    },
}

impl From<baldssl_core::Error> for Error {
    fn from(e: baldssl_core::Error) -> Self {
        Error::Core(e)
    }
}

impl From<DerError> for Error {
    fn from(e: DerError) -> Self {
        Error::Core(e.into())
    }
}

impl From<PemError> for Error {
    fn from(e: PemError) -> Self {
        Error::Core(e.into())
    }
}

impl From<Base64Error> for Error {
    fn from(e: Base64Error) -> Self {
        Error::Core(e.into())
    }
}

impl From<ConfigError> for Error {
    fn from(e: ConfigError) -> Self {
        Error::Config(e)
    }
}

impl From<ExtensionError> for Error {
    fn from(e: ExtensionError) -> Self {
        Error::Extension(e)
    }
}

impl From<ParseError> for Error {
    fn from(e: ParseError) -> Self {
        Error::Parse(e)
    }
}

impl From<NameError> for Error {
    fn from(e: NameError) -> Self {
        Error::Name(e)
    }
}

impl From<ValidityError> for Error {
    fn from(e: ValidityError) -> Self {
        Error::Validity(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Core(e) => write!(f, "{e}"),
            Error::Config(e) => write!(f, "{e}"),
            Error::Extension(e) => write!(f, "{e}"),
            Error::Parse(e) => write!(f, "{e}"),
            Error::Name(e) => write!(f, "{e}"),
            Error::Validity(e) => write!(f, "{e}"),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::BadSectionHeader { line } => {
                write!(f, "configuration line {line}: bad section header")
            }
            ConfigError::MissingEquals { line } => {
                write!(f, "configuration line {line}: missing equal sign")
            }
            ConfigError::NoExtensionSection { section } => {
                write!(f, "no extension section {section:?}")
            }
            ConfigError::NoValueSection { extension, section } => {
                write!(f, "{extension}: no section {section:?}")
            }
        }
    }
}

impl core::error::Error for ConfigError {}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtensionError::NotNameValue { line } => {
                write!(f, "extension {line:?}: expected name=value")
            }
            ExtensionError::UnknownName { name } => {
                write!(f, "unknown extension name {name:?}")
            }
            ExtensionError::UnknownKeyUsage { name } => {
                write!(f, "keyUsage: unknown usage {name:?}")
            }
            ExtensionError::UnknownPurpose { name } => {
                write!(f, "extendedKeyUsage: unknown purpose {name:?}")
            }
            ExtensionError::NotAscii { text } => {
                write!(f, "{text:?} is not ASCII")
            }
            ExtensionError::AltNameWithoutValue { kind } => {
                write!(f, "subjectAltName: {kind} without a value")
            }
            ExtensionError::AltNameNotAscii { value } => {
                write!(f, "subjectAltName: {value:?} is not ASCII")
            }
            ExtensionError::AltNameBadIp { value } => {
                write!(f, "subjectAltName: bad IP address {value:?}")
            }
            ExtensionError::BadBasicConstraint { name, value } => {
                write!(f, "basicConstraints: bad item {name}:{value:?}")
            }
            ExtensionError::RepeatedBasicConstraint { name } => {
                write!(f, "basicConstraints: field {name} given twice")
            }
            ExtensionError::Duplicate { oid } => {
                write!(f, "duplicate extension {oid}")
            }
            ExtensionError::EmptyItem { value } => {
                write!(f, "extension value {value:?}: empty item")
            }
            ExtensionError::IpRangePrefix { prefix, max } => {
                write!(f, "IP range: prefix /{prefix} longer than {max} bits")
            }
            ExtensionError::IpRangeHostBits { address, prefix } => {
                write!(
                    f,
                    "IP range {address}/{prefix}: bits set after the prefix"
                )
            }
            ExtensionError::PathLengthWithoutCa => {
                write!(f, "basicConstraints: a path length needs CA:TRUE")
            }
            ExtensionError::EmptyNameConstraints => {
                write!(f, "nameConstraints: no permitted or excluded subtree")
            }
            ExtensionError::NameConstraintsWithoutCa => {
                write!(f, "nameConstraints: only in a CA certificate")
            }
            ExtensionError::NoDnsName => {
                write!(f, "nameConstraints: no DNS name to permit")
            }
        }
    }
}

impl core::error::Error for ExtensionError {}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::SerialNumber { text } => {
                write!(f, "invalid serial number {text}")
            }
            ParseError::CopyMode { name } => {
                write!(f, "unknown extension copy mode {name:?}")
            }
            ParseError::Compat { text } => {
                let names: Vec<&str> =
                    Compat::ALL.iter().map(|c| c.name()).collect();
                write!(
                    f,
                    "expected one of {}, or an OpenSSL version, got {text:?}",
                    names.join(", ")
                )
            }
        }
    }
}

impl core::error::Error for ParseError {}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests;
