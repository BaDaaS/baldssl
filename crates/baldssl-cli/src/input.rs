//! Decoding a command's input, reading it through the command's world, and
//! the `-inform`/`-outform` values, shared by the commands.

use std::ffi::OsStr;

use crate::error::Result;
use baldssl_core::{
    encoding::Decodable,
    pem::{self, Pem},
};
use baldssl_pkey::AnyPrivateKey;
use baldssl_x509::{CertificationRequest, Format};

use crate::{args, world::ReadInput};

/// What `opt_format` in OpenSSL's `apps/lib/opt.c` prints before a format
/// value it does not know.
const BAD_FORMAT: &str = "Bad format";
/// What `opt_next` in `apps/lib/opt.c` prints, after the command name,
/// before a format value it does not know.
const INVALID_FORMAT: &str = "Invalid format";

/// The names of the formats, as OpenSSL's `opt_format` (`apps/lib/opt.c`)
/// reads them for [`format_value`], in any case.
const FORMAT_NAMES: [(&str, Format); 2] =
    [("PEM", Format::Pem), ("DER", Format::Der)];

/// The format `name` names, in any case, as `opt_format` reads it.
fn format_named_opt(name: &str) -> Option<Format> {
    FORMAT_NAMES
        .into_iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, format)| format)
}

/// The value of `-inform`, `-outform` or another format option of
/// `command`: `PEM` or `DER`, in any case, as OpenSSL's `opt_format` reads it.
///
/// # Errors
///
/// [`Error::Usage`](crate::error::Error::Usage) for anything else, with
/// OpenSSL's three lines: `Bad format "<value>"` from `opt_format`,
/// `<command>: Invalid format "<value>" for option -<option>` from
/// `opt_next` (`apps/lib/opt.c`), and `<command>: Use -help for summary.`,
/// as every application ends a usage error.
pub fn format_value(
    value: &OsStr,
    command: &str,
    option: &str,
) -> Result<Format> {
    value.to_str().and_then(format_named_opt).ok_or_else(|| {
        // `opt_format`'s two lines, then the hint every application ends a
        // usage error with (`goto opthelp`); the command name in front of
        // the first is the one every usage error gets.
        let value = value.to_string_lossy();
        let lines = format!(
            "{BAD_FORMAT} \"{value}\"\n{command}: {INVALID_FORMAT} \
             \"{value}\" for option -{option}"
        );
        args::opthelp(command, Some(&lines))
    })
}

/// How a command writes what it produces: in `-outform`, unless `-noout`,
/// which wins wherever it comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputForm {
    /// PEM.
    #[default]
    Pem,
    /// DER.
    Der,
    /// Nothing (`-noout`).
    Nothing,
}

impl OutputForm {
    /// After `-outform <format>`: that format, unless `-noout` came first.
    #[must_use]
    pub fn with_format(self, format: Format) -> OutputForm {
        match (self, format) {
            (OutputForm::Nothing, _) => OutputForm::Nothing,
            (OutputForm::Pem | OutputForm::Der, Format::Pem) => OutputForm::Pem,
            (OutputForm::Pem | OutputForm::Der, Format::Der) => OutputForm::Der,
        }
    }
}

/// The private key `bytes` hold, PEM or DER, `form` or detected.
///
/// # Errors
///
/// Bytes that are not a key baldssl reads.
pub fn decode_key(bytes: &[u8], form: Option<Format>) -> Result<AnyPrivateKey> {
    match Format::given_or_detected(form, bytes) {
        Format::Pem => Ok(AnyPrivateKey::from_pem(bytes)?),
        Format::Der => Ok(AnyPrivateKey::decode(bytes)?),
    }
}

/// The certificate request `bytes` hold, PEM or DER, `form` or detected.
///
/// # Errors
///
/// Bytes that are not a certificate request.
pub fn decode_request(
    bytes: &[u8],
    form: Option<Format>,
) -> Result<CertificationRequest> {
    match Format::given_or_detected(form, bytes) {
        Format::Pem => {
            let block =
                pem::decode_first(bytes, &[CertificationRequest::LABEL])?;
            Ok(CertificationRequest::decode(&block.contents)?)
        }
        Format::Der => Ok(CertificationRequest::decode(bytes)?),
    }
}

/// A private key file read through `input`, PEM or DER (`-key`, `-CAkey`).
///
/// # Errors
///
/// A file `input` cannot read, or bytes that are not a key.
pub fn read_key<W>(
    input: &mut W,
    path: &OsStr,
    form: Option<Format>,
) -> Result<AnyPrivateKey>
where
    W: ReadInput,
{
    decode_key(&input.read_input(Some(path))?, form)
}

/// A certificate request file, or standard input, read through `input`,
/// PEM or DER.
///
/// # Errors
///
/// A file `input` cannot read, or bytes that are not a request.
pub fn read_request<W>(
    input: &mut W,
    path: Option<&OsStr>,
    form: Option<Format>,
) -> Result<CertificationRequest>
where
    W: ReadInput,
{
    decode_request(&input.read_input(path)?, form)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use crate::error::Error;
    use baldssl_x509::Format;

    use super::{OutputForm, format_value};

    /// A format value in any case, and OpenSSL's three lines for any other.
    #[test]
    fn format_values() {
        let value = |v: &str| format_value(OsStr::new(v), "x509", "inform");
        assert_eq!(value("der").unwrap(), Format::Der);
        assert_eq!(value("Pem").unwrap(), Format::Pem);
        assert_eq!(value("dEr").unwrap(), Format::Der);
        assert_eq!(value("pem ").ok(), None);
        assert_eq!(
            value("xyz").err(),
            Some(Error::Usage(
                "Bad format \"xyz\"\nx509: Invalid format \"xyz\" for option \
                 -inform\nx509: Use -help for summary."
                    .into()
            ))
        );
    }

    /// `-noout` wins over `-outform`, in either order; the last
    /// `-outform` wins over the ones before.
    #[test]
    fn noout_is_sticky() {
        let after = |steps: &[Option<Format>]| {
            steps
                .iter()
                .fold(OutputForm::default(), |form, step| match step {
                    Some(f) => form.with_format(*f),
                    None => OutputForm::Nothing,
                })
        };
        assert_eq!(after(&[]), OutputForm::Pem);
        assert_eq!(after(&[Some(Format::Der)]), OutputForm::Der);
        assert_eq!(
            after(&[Some(Format::Der), Some(Format::Pem)]),
            OutputForm::Pem
        );
        assert_eq!(after(&[None, Some(Format::Der)]), OutputForm::Nothing);
        assert_eq!(after(&[Some(Format::Der), None]), OutputForm::Nothing);
    }
}
