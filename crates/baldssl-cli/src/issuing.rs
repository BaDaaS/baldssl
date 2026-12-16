//! The options that set the fields of a certificate baldssl signs, shared
//! by `req -x509` and `x509 -req`: the serial number (`-set_serial`, or a
//! serial file), the validity (`-days`, `-not_before`, `-not_after`), and
//! the digest it is signed with.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    str::FromStr,
};

use crate::error::{Error, Result};
use baldssl_core::{
    der::{Time, TimeKind},
    hex::{self, Case},
    num::atoi,
};
use baldssl_crypto::Algorithm as Digest;
use baldssl_os::Access;
use baldssl_pkey::AnyPrivateKey;
use baldssl_x509::{SerialNumber, SignatureAlgorithm, Validity};

use crate::{
    args::{self, IntKind},
    line::{Apps as _, EndBeforeStart, Line, NumberReading, TimeFieldError},
    outputs::Outputs,
    world::{DrawRandomness, ReadInput},
};

/// The validity in days without `-days`: `DEFAULT_DAYS` in OpenSSL's
/// `apps/req.c` and `apps/x509.c`.
pub const DEFAULT_DAYS: i64 = 30;

/// The value of `-days` below which OpenSSL refuses it: `UNSET_DAYS` in
/// `apps/req.c` and `apps/x509.c`, which also means that no `-days` was
/// given (-1 is accepted, "for testing expiration checks").
const UNSET_DAYS: i32 = -2;

/// What OpenSSL says, after the command name, of a `-days` of
/// [`UNSET_DAYS`] or less.
const DAYS_TOO_SMALL: &str = "-days parameter arg must be >= -1";

/// What `set_cert_times` (`apps/lib/apps.c`) says of an end before the
/// start, for `req` and `x509`, which compare the times strictly.
const END_BEFORE_START: &str = "Error: end date before start date";

/// The option `-days`, as OpenSSL names it in its messages.
const DAYS_OPTION: &str = "days";

/// Seconds in a day: the unit `-days` is counted in.
const SECONDS_PER_DAY: i64 = 86_400;

/// The value of `-not_before` and `-not_after` that means now
/// (`ASN1_TIME_set_string_X509` is skipped for it in OpenSSL's
/// `set_cert_times`, `apps/lib/apps.c`).
const TODAY: &str = "today";

/// The length of a UTCTime written `YYMMDDHHMMSSZ` ([RFC 5280 section
/// 4.1.2.5.1]).
///
/// [RFC 5280 section 4.1.2.5.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.1
const UTC_TIME_LEN: usize = 13;

/// The length of a GeneralizedTime written `YYYYMMDDHHMMSSZ` ([RFC 5280
/// section 4.1.2.5.2]).
///
/// [RFC 5280 section 4.1.2.5.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.2
const GENERALIZED_TIME_LEN: usize = 15;

/// What `set_cert_times` (`apps/lib/apps.c`) prints when the end of the
/// validity cannot be set, past 9999.
const NOT_AFTER_ERROR: &str = "Error setting notAfter certificate field";

/// What `req` and `x509` print for a second `-set_serial` (`apps/req.c`,
/// `apps/x509.c`).
const SERIAL_TWICE: &str = "Serial number supplied twice";

/// What `load_serial` (`apps/lib/apps.c`) prints when a serial file holds
/// no hexadecimal number.
const UNABLE_TO_LOAD_NUMBER: &str = "unable to load number";

/// The serial number following the one a serial file holds, as OpenSSL's
/// `x509` takes it (`load_serial` in `apps/lib/apps.c`): the file's
/// hexadecimal digits, around white space, plus one, of any length.
///
/// # Errors
///
/// [`Error::Usage`] when the file holds no hexadecimal number.
fn following_serial_file(text: &str) -> Result<SerialNumber> {
    SerialNumber::following_hex(text.trim()).map_err(|e| match e {
        baldssl_x509::Error::Core(baldssl_core::Error::Invalid(_)) => {
            Error::Usage(UNABLE_TO_LOAD_NUMBER.into())
        }
        e @ (baldssl_x509::Error::Core(_)
        | baldssl_x509::Error::Config(_)
        | baldssl_x509::Error::Extension(_)
        | baldssl_x509::Error::Parse(_)) => e.into(),
    })
}

/// The contents of a serial file holding `serial`, as `save_serial` in
/// `apps/lib/apps.c` writes it with `i2a_ASN1_INTEGER`: a `-` for a
/// negative number, upper-case hexadecimal digits, an even number of them
/// (`00` for zero), and a newline.
fn serial_file(serial: &SerialNumber) -> String {
    let value = serial.as_integer();
    let magnitude = value.magnitude();
    let mut text = String::from(if value.is_negative() { "-" } else { "" });
    if magnitude.is_empty() {
        text.push_str("00");
    } else {
        text.push_str(&hex::plain(magnitude, Case::Upper));
    }
    text.push('\n');
    text
}

/// `error` with `prefix` before its message, for the errors of the
/// `FromStr` impls, which do not know the command or the option.
fn prefixed(prefix: &str, error: Error) -> Error {
    match error {
        Error::Usage(m) => Error::Usage(format!("{prefix}: {m}")),
        Error::Library(baldssl_core::Error::Unsupported(m)) => {
            Error::unsupported(format!("{prefix}: {m}"))
        }
        Error::Library(baldssl_core::Error::Invalid(m)) => {
            Error::invalid(format!("{prefix}: {m}"))
        }
        e @ (Error::Reported { .. }
        | Error::NotFound { .. }
        | Error::Io { .. }
        | Error::Library(_)) => e,
    }
}

/// The serial number of `-set_serial` of `command` (see the `FromStr` of
/// [`SerialNumber`]), read as the option is, as `apps/req.c` and
/// `apps/x509.c` do: `previous` is the one an earlier `-set_serial` gave.
///
/// # Errors
///
/// [`Error::Reported`], after OpenSSL's lines on `out`, for a second
/// `-set_serial` ("Serial number supplied twice"); OpenSSL's usage error, the hint
/// alone, on what `s2i_ASN1_INTEGER` does not read.
pub fn set_serial(
    command: &str,
    value: &OsStr,
    previous: Option<&SerialNumber>,
    out: &mut Outputs,
) -> Result<SerialNumber> {
    if previous.is_some() {
        return Err(args::opthelp_after(command, out, SERIAL_TWICE.as_bytes()));
    }
    value
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| args::opthelp(command, None))
}

/// A `-not_before` or `-not_after` time: now, or a given time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidityTime {
    /// `today`: the time the certificate is made.
    Today,
    /// A UTCTime or GeneralizedTime.
    At(Time),
}

/// `today`, or a UTCTime or GeneralizedTime without fraction, written as
/// RFC 5280 requires (UTCTime through 2049), as OpenSSL's
/// `ASN1_TIME_set_string_X509` does.
///
/// # Errors
///
/// [`Error::Usage`] on any other text.
impl FromStr for ValidityTime {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let invalid = || Error::Usage(format!("invalid time {text}"));
        if text == TODAY {
            return Ok(ValidityTime::Today);
        }
        let kind = match text.len() {
            UTC_TIME_LEN => TimeKind::Utc,
            GENERALIZED_TIME_LEN => TimeKind::Generalized,
            _ => return Err(invalid()),
        };
        let time = Time::parse(kind, text.as_bytes()).map_err(|_| invalid())?;
        if !time.fraction().is_empty() {
            return Err(invalid());
        }
        Ok(ValidityTime::At(time.to_rfc5280()))
    }
}

impl ValidityTime {
    /// The time, `now` being the time the certificate is made.
    fn at(&self, now: u64) -> Time {
        match self {
            ValidityTime::Today => Time::from_unix_seconds(now),
            ValidityTime::At(t) => t.clone(),
        }
    }
}

/// The value of `-<option>`, a [`ValidityTime`].
///
/// # Errors
///
/// A usage error on what is not one.
pub fn validity_time(option: &str, value: &OsStr) -> Result<ValidityTime> {
    let prefix = format!("-{option}");
    value
        .to_str()
        .ok_or_else(|| {
            Error::Usage(format!("{prefix}: invalid time {}", value.display()))
        })?
        .parse()
        .map_err(|e| prefixed(&prefix, e))
}

/// The validity options: `-days` ([`DEFAULT_DAYS`] by default, as in
/// OpenSSL), and the explicit times, which win over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lifetime {
    /// `-days`: negative for a validity that ends before now (-1).
    pub days: i64,
    /// `-not_before`.
    pub not_before: Option<ValidityTime>,
    /// `-not_after`.
    pub not_after: Option<ValidityTime>,
}

impl Default for Lifetime {
    fn default() -> Self {
        Lifetime {
            days: DEFAULT_DAYS,
            not_before: None,
            not_after: None,
        }
    }
}

impl Lifetime {
    /// Reads `-days` of `command`, whose value is of kind `kind`, as the
    /// release line does: checked by `opt_next` ([`args::int`]), then read
    /// as [`Apps::DAYS_VALUE`](crate::line::Apps::DAYS_VALUE) says, and
    /// refused at `UNSET_DAYS` or less.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`] with OpenSSL's messages.
    pub fn set_days(
        &mut self,
        command: &str,
        value: &OsStr,
        kind: IntKind,
    ) -> Result<()> {
        let checked = args::int(command, DAYS_OPTION, value, kind)?;
        let days = match Line::DAYS_VALUE {
            NumberReading::Atoi => atoi(value.as_encoded_bytes()),
            NumberReading::Checked => checked,
        };
        if days <= UNSET_DAYS {
            return Err(Error::Usage(DAYS_TOO_SMALL.into()));
        }
        self.days = i64::from(days);
        Ok(())
    }

    /// The validity, starting now unless `-not_before` says otherwise, as
    /// OpenSSL's `set_cert_times` (`apps/lib/apps.c`) sets it: the end is
    /// `-not_after`, or `-days` after now.
    ///
    /// # Errors
    ///
    /// [`Error::Reported`], after OpenSSL's line on `out`, when `-days`
    /// takes the end past 9999 (where `X509_time_adj_ex` fails; OpenSSL
    /// says so from 3.4, see
    /// [`Apps::TIME_FIELD_ERROR`](crate::line::Apps::TIME_FIELD_ERROR)), and when the end is before the start (`-days -1`, or
    /// `-not_after` before `-not_before`), which `req` and `x509` refuse
    /// from 3.2
    /// ([`Apps::END_BEFORE_START`](crate::line::Apps::END_BEFORE_START)).
    pub fn validity(&self, now: u64, out: &mut Outputs) -> Result<Validity> {
        let not_before = self
            .not_before
            .as_ref()
            .map_or_else(|| Time::from_unix_seconds(now), |t| t.at(now));
        let not_after = match &self.not_after {
            Some(t) => t.at(now),
            None => self.days_after(now, out)?,
        };
        let backwards =
            not_after.to_unix_seconds() < not_before.to_unix_seconds();
        match Line::END_BEFORE_START {
            EndBeforeStart::Refused if backwards => {
                out.diagnostic(END_BEFORE_START);
                return Err(Error::Reported {
                    code: 1,
                    output: Vec::new(),
                });
            }
            EndBeforeStart::Refused | EndBeforeStart::Accepted => {}
        }
        Ok(Validity {
            not_before,
            not_after,
        })
    }

    /// The end `-days` sets, that many days after `now` (-1 day ends
    /// before now; the clock is past 1970 by more than a day, so the end is
    /// not before 1970).
    ///
    /// # Errors
    ///
    /// [`Error::Reported`] past the end of 9999, after OpenSSL's line on
    /// `out` ([`NOT_AFTER_ERROR`]) where the release line prints it
    /// ([`Apps::TIME_FIELD_ERROR`](crate::line::Apps::TIME_FIELD_ERROR)); a usage error should the sum leave 64
    /// bits, which `-days`, an `int`, cannot make it.
    fn days_after(&self, now: u64, out: &mut Outputs) -> Result<Time> {
        let end = i64::try_from(now)
            .ok()
            .and_then(|now| {
                self.days
                    .checked_mul(SECONDS_PER_DAY)
                    .and_then(|d| d.checked_add(now))
            })
            .and_then(|end| u64::try_from(end).ok())
            .ok_or_else(|| {
                Error::Usage(format!("-days {} too large", self.days))
            })?;
        Time::from_unix_seconds_opt(end).ok_or_else(|| {
            match Line::TIME_FIELD_ERROR {
                TimeFieldError::Printed => out.diagnostic(NOT_AFTER_ERROR),
                TimeFieldError::Silent => {}
            }
            Error::Reported {
                code: 1,
                output: Vec::new(),
            }
        })
    }
}

/// What a missing serial file means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissingSerialFile {
    /// An error.
    #[default]
    Refused,
    /// A new file, starting from a random number (`-CAcreateserial`).
    Created,
}

/// Where the serial number of a certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SerialSource {
    /// 159 random bits, as OpenSSL draws them.
    #[default]
    Random,
    /// `-set_serial`.
    Given(SerialNumber),
    /// A serial file (`-CAserial`, or the CA's file name with `.srl`), as
    /// OpenSSL's `x509` keeps it: the number read is incremented, used, and
    /// written back.
    File {
        /// The file.
        path: PathBuf,
        /// When it does not exist.
        missing: MissingSerialFile,
    },
}

/// The default serial file of a CA certificate, as OpenSSL names it: the
/// file name with its extension, if any, replaced by `.srl`.
#[must_use]
pub fn default_serial_file(ca: &OsStr) -> PathBuf {
    Path::new(ca).with_extension("srl")
}

impl SerialSource {
    /// The serial number to use: a random one drawn from `world`, or one
    /// following the serial file `world` holds. A serial file's new
    /// contents go to `out`, written before the certificate is signed, as
    /// OpenSSL's `x509_load_serial` saves it.
    ///
    /// # Errors
    ///
    /// A missing file that is not to be created, an unreadable one, or one
    /// that holds no number.
    pub fn next<W>(
        &self,
        world: &mut W,
        out: &mut Outputs,
    ) -> Result<SerialNumber>
    where
        W: DrawRandomness + ReadInput,
    {
        match self {
            SerialSource::Random => {
                Ok(SerialNumber::random(world.randomness())?)
            }
            SerialSource::Given(s) => Ok(s.clone()),
            SerialSource::File { path, missing } => {
                let shown = path.display().to_string();
                let present = match world.read_input(Some(path.as_os_str())) {
                    Ok(bytes) => Some(bytes),
                    Err(Error::NotFound { .. }) => None,
                    Err(e) => return Err(e),
                };
                let serial = match (present, missing) {
                    (Some(bytes), _) => {
                        let text =
                            std::str::from_utf8(&bytes).map_err(|_| {
                                Error::Usage(format!(
                                    "{shown}: unable to load number"
                                ))
                            })?;
                        following_serial_file(text)
                            .map_err(|e| prefixed(&shown, e))?
                    }
                    (None, MissingSerialFile::Created) => {
                        SerialNumber::random(world.randomness())?
                    }
                    (None, MissingSerialFile::Refused) => {
                        return Err(Error::Io {
                            context: shown,
                            message: "No such file or directory".into(),
                        });
                    }
                };
                out.file(path, Access::Default, serial_file(&serial));
                Ok(serial)
            }
        }
    }
}

/// The digest a certificate or a request can be signed with: SHA-2 and
/// SHA-3, every digest baldssl has but SHA-1, which baldssl does not sign
/// with, and MD5, SHA-512/224, SHA-512/256, RIPEMD-160, SM3 and BLAKE2,
/// with which ECDSA has no algorithm identifier, so that OpenSSL refuses to
/// sign with them too (exit code 1).
/// `None` for those.
#[must_use]
pub fn signing_digest_opt(digest: Digest) -> Option<Digest> {
    match digest {
        Digest::Md5
        | Digest::Sha1
        | Digest::Sha512_224
        | Digest::Sha512_256
        | Digest::Ripemd160
        | Digest::Sm3
        | Digest::Blake2b512
        | Digest::Blake2s256 => None,
        d @ (Digest::Sha224
        | Digest::Sha256
        | Digest::Sha384
        | Digest::Sha512
        | Digest::Sha3_224
        | Digest::Sha3_256
        | Digest::Sha3_384
        | Digest::Sha3_512) => Some(d),
    }
}

/// The signature algorithm: the key's default, with the digest of a
/// `-<digest>` option as ECDSA's hash. Ed25519 fixes its hash, so a digest
/// does not change it, as in OpenSSL.
#[must_use]
pub fn signature_algorithm(
    key: &AnyPrivateKey,
    digest: Option<Digest>,
) -> SignatureAlgorithm {
    match (key.default_signature_algorithm(), digest) {
        (SignatureAlgorithm::Ecdsa(_), Some(hash)) => {
            SignatureAlgorithm::Ecdsa(hash)
        }
        (default, _) => default,
    }
}

#[cfg(test)]
mod tests;
