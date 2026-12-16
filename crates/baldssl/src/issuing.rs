//! The options that set the fields of a certificate baldssl signs, shared
//! by `req -x509` and `x509 -req`: the serial number (`-set_serial`, or a
//! serial file), the validity (`-days`, `-not_before`, `-not_after`), and
//! the digest it is signed with.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use baldssl_core::{
    Error, Result,
    der::{Time, TimeKind},
};
use baldssl_crypto::Algorithm as Digest;
use baldssl_fs::{Access, read_if_present};
use baldssl_pkey::AnyPrivateKey;
use baldssl_x509::{SerialNumber, SignatureAlgorithm, Validity};

use crate::{
    args::{self, IntKind},
    line::{Apps as _, EndBeforeStart, Line, NumberReading},
    outputs::Outputs,
};

/// The validity in days without `-days`: `DEFAULT_DAYS` in OpenSSL's
/// `apps/req.c` and `apps/x509.c`.
pub(crate) const DEFAULT_DAYS: i64 = 30;

/// What `set_cert_times` (`apps/lib/apps.c`) prints when the end of the
/// validity cannot be set, past 9999.
const NOT_AFTER_ERROR: &str = "Error setting notAfter certificate field";

/// What `load_serial` (`apps/lib/apps.c`) prints, before the file's name,
/// when `a2i_ASN1_INTEGER` reads no number in it.
const UNABLE_TO_LOAD: &str = "Unable to load number from";

/// A failure whose line OpenSSL prints on its own, without the command's
/// name: the line goes to `out`, and the failure carries nothing more.
fn reported(out: &mut Outputs, line: &str) -> Error {
    out.diagnostic(line);
    Error::Reported {
        code: 1,
        output: Vec::new(),
    }
}

/// What `req` and `x509` print for a second `-set_serial` (`apps/req.c`,
/// `apps/x509.c`).
const SERIAL_TWICE: &str = "Serial number supplied twice";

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

/// `error` with `prefix` before its message, for the errors of the
/// `FromStr` impls, which do not know the command or the option.
fn prefixed(prefix: &str, error: Error) -> Error {
    match error {
        Error::Usage(m) => Error::Usage(format!("{prefix}: {m}")),
        Error::Unsupported(m) => Error::Unsupported(format!("{prefix}: {m}")),
        Error::Invalid(m) => Error::Invalid(format!("{prefix}: {m}")),
        e @ (Error::Reported { .. }
        | Error::NotFound { .. }
        | Error::Io { .. }
        | Error::Base64(_)
        | Error::Pem(_)
        | Error::Der(_)) => e,
    }
}

/// The serial number of `-set_serial` of `command` (see the `FromStr` of
/// [`SerialNumber`]), read as the option is, as `apps/req.c` and
/// `apps/x509.c` do: `previous` is the one an earlier `-set_serial` gave.
///
/// # Errors
///
/// [`Error::Reported`], after OpenSSL's lines on `out`, for a second
/// `-set_serial` ([`SERIAL_TWICE`]); OpenSSL's usage error, the hint
/// alone, on what `s2i_ASN1_INTEGER` does not read.
pub(crate) fn set_serial(
    command: &str,
    value: &OsStr,
    previous: Option<&SerialNumber>,
    out: &mut Outputs,
) -> Result<SerialNumber> {
    if previous.is_some() {
        out.diagnostic(SERIAL_TWICE);
        out.diagnostic(format!("{command}: Use -help for summary."));
        return Err(Error::Reported {
            code: 1,
            output: Vec::new(),
        });
    }
    value
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| args::opthelp(command, None))
}

/// Seconds since the Unix epoch, now.
///
/// # Errors
///
/// [`Error::Invalid`] when the clock is before 1970, which no certificate
/// time baldssl writes can start from.
pub(crate) fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::invalid("the system clock is before 1970"))
}

/// A `-not_before` or `-not_after` time: now, or a given time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ValidityTime {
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
pub(crate) fn validity_time(
    option: &str,
    value: &OsStr,
) -> Result<ValidityTime> {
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
pub(crate) struct Lifetime {
    /// `-days`: negative for a validity that ends before now (-1).
    pub(crate) days: i64,
    /// `-not_before`.
    pub(crate) not_before: Option<ValidityTime>,
    /// `-not_after`.
    pub(crate) not_after: Option<ValidityTime>,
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
    /// refused at [`UNSET_DAYS`] or less.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`] with OpenSSL's messages.
    pub(crate) fn set_days(
        &mut self,
        command: &str,
        value: &OsStr,
        kind: IntKind,
    ) -> Result<()> {
        let checked = args::int(command, DAYS_OPTION, value, kind)?;
        let days = match Line::DAYS_VALUE {
            NumberReading::Atoi => args::atoi(value),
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
    /// When the clock is before 1970; [`Error::Reported`], after OpenSSL's
    /// line on `out`, when `-days` takes the end past 9999
    /// ([`NOT_AFTER_ERROR`], as `X509_time_adj_ex` fails there), and when
    /// the end is before the start (`-days -1`, or `-not_after` before
    /// `-not_before`), which `req` and `x509` refuse from 3.2
    /// ([`Apps::END_BEFORE_START`](crate::line::Apps::END_BEFORE_START)).
    pub(crate) fn validity(&self, out: &mut Outputs) -> Result<Validity> {
        let now = unix_now()?;
        let not_before = self
            .not_before
            .as_ref()
            .map_or_else(|| Time::from_unix_seconds(now), |t| t.at(now));
        let not_after = if let Some(t) = &self.not_after {
            t.at(now)
        } else {
            self.days_after(now, out)?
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
}

impl Lifetime {
    /// The end `-days` sets, that many days after `now` (-1 day ends
    /// before now; the clock is past 1970 by more than a day, so the end is
    /// not before 1970).
    ///
    /// # Errors
    ///
    /// [`Error::Reported`], after OpenSSL's line on `out`, past the end of
    /// 9999 ([`NOT_AFTER_ERROR`]); a usage error should the sum leave 64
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
            out.diagnostic(NOT_AFTER_ERROR);
            Error::Reported {
                code: 1,
                output: Vec::new(),
            }
        })
    }
}

/// What a missing serial file means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum MissingSerialFile {
    /// An error.
    #[default]
    Refused,
    /// A new file, starting from a random number (`-CAcreateserial`).
    Created,
}

/// Where the serial number of a certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum SerialSource {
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
pub(crate) fn default_serial_file(ca: &OsStr) -> PathBuf {
    Path::new(ca).with_extension("srl")
}

impl SerialSource {
    /// The serial number to use; a serial file's new contents go to
    /// `out`, written before the certificate is signed, as OpenSSL's
    /// `x509_load_serial` saves it.
    ///
    /// # Errors
    ///
    /// A missing file that is not to be created, an unreadable one, or one
    /// that holds no number.
    pub(crate) fn next(&self, out: &mut Outputs) -> Result<SerialNumber> {
        match self {
            SerialSource::Random => SerialNumber::random(),
            SerialSource::Given(s) => Ok(s.clone()),
            SerialSource::File { path, missing } => {
                let shown = path.display().to_string();
                let serial = match (read_if_present(path)?, missing) {
                    (Some(bytes), _) => SerialNumber::following_file_opt(
                        &bytes,
                    )
                    .ok_or_else(|| {
                        reported(out, &format!("{UNABLE_TO_LOAD} {shown}"))
                    })?,
                    (None, MissingSerialFile::Created) => {
                        SerialNumber::random()?
                    }
                    // `perror(serialfile)` in `load_serial`.
                    (None, MissingSerialFile::Refused) => {
                        return Err(reported(
                            out,
                            &format!("{shown}: No such file or directory"),
                        ));
                    }
                };
                out.file(path, Access::Default, serial.to_serial_file());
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
pub(crate) fn signing_digest_opt(digest: Digest) -> Option<Digest> {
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
pub(crate) fn signature_algorithm(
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
