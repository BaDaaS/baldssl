//! What OpenSSL 4's `X509_VERIFY_PARAM` accepts as a host name or an email
//! address to verify against (`crypto/x509/x509_vpm.c`, the same in 4.0.4
//! and 4.1.1): `validate_string_name`, then `validate_hostname_part` or
//! `validate_email_name`. OpenSSL 3 checks only for an embedded NUL byte.

use crate::{
    ParamValidation, Profile,
    error::{Error, Result},
    ip_text::ip_from_text_opt,
    verify::PeerIdentity,
};

/// The longest host name or email domain (`validate_hostname_part`).
const MAX_HOST_LEN: usize = 256;
/// The shortest host name or email domain.
const MIN_HOST_LEN: usize = 2;
/// The longest label.
const MAX_LABEL_LEN: usize = 63;
/// The longest email address: 64 for the local part, 1 for `@`, 255 for
/// the domain (`validate_email_name`).
const MAX_EMAIL_LEN: usize = 320;
/// The longest local part.
const MAX_LOCAL_LEN: usize = 64;

/// The characters a label may hold besides `-` (`ossl_charset_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Charset {
    /// Letters, digits and `_` (`OSSL_CHARSET_ASCII_ALNUM`): host names and
    /// the domain of an `rfc822Name`.
    AsciiAlnum,
    /// Any byte but `.` and `-` (`OSSL_CHARSET_NONASCII`): the domain of an
    /// `SmtpUTF8Mailbox`.
    NonAscii,
}

/// The form an email address is valid as, by its local part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailForm {
    /// An `rfc822Name`: an ASCII local part, a host name domain.
    Rfc822,
    /// An `SmtpUTF8Mailbox` ([RFC 8398]): a local part with a non-ASCII
    /// byte.
    ///
    /// [RFC 8398]: https://www.rfc-editor.org/rfc/rfc8398#section-3
    SmtpUtf8,
}

/// `is_label_ok`: whether `c` may be in a label (outside a `-`).
fn label_ok(c: u8, charset: Charset) -> bool {
    let allowed = match charset {
        Charset::AsciiAlnum => c.is_ascii_alphanumeric() || c == b'_',
        Charset::NonAscii => true,
    };
    allowed && c != b'.' && c != b'-'
}

/// `validate_hostname_part`: 2 to 256 bytes, labels of at most 63, none
/// starting with `-` or, but the first, with `.`, none ending with `-`, and
/// no final `.` or `-`.
fn hostname_ok(name: &[u8], charset: Charset) -> bool {
    if !(MIN_HOST_LEN..=MAX_HOST_LEN).contains(&name.len()) {
        return false;
    }
    let mut label = 0usize;
    let mut previous = 0u8;
    for (i, &c) in name.iter().enumerate() {
        if c == b'.' {
            if (label == 0 && i != 0) || previous == b'-' {
                return false;
            }
            label = 0;
        } else {
            if (label == 0 && c == b'-') || (!label_ok(c, charset) && c != b'-')
            {
                return false;
            }
            label = label.saturating_add(1);
        }
        if label > MAX_LABEL_LEN {
            return false;
        }
        previous = c;
    }
    previous != b'.' && previous != b'-'
}

/// `validate_string_name`: the name without a terminating NUL, when it is
/// not empty and holds no other NUL.
fn string_name_opt(name: &[u8]) -> Option<&[u8]> {
    let name = match name.split_last() {
        Some((0, rest)) => rest,
        _ => name,
    };
    (!name.is_empty() && !name.contains(&0)).then_some(name)
}

impl PeerIdentity {
    /// The host name OpenSSL 4's `X509_VERIFY_PARAM_add1_host` keeps of
    /// `name`, without a terminating NUL; `None` when it refuses it.
    #[must_use]
    pub fn valid_host_opt(name: &[u8]) -> Option<&[u8]> {
        let name = string_name_opt(name)?;
        hostname_ok(name, Charset::AsciiAlnum).then_some(name)
    }

    /// The form OpenSSL 4's `X509_VERIFY_PARAM_set1_email` keeps `email`
    /// as, by `validate_email_name` (the last `@` separates a local part
    /// of at most 64 bytes, without NUL, from a domain valid as a host
    /// name, of letters, digits and `_` for an `rfc822Name`); `None` when
    /// it refuses it.
    #[must_use]
    pub fn email_form_opt(email: &[u8]) -> Option<EmailForm> {
        let email = string_name_opt(email)?;
        if email.len() > MAX_EMAIL_LEN {
            return None;
        }
        let at = email.iter().rposition(|&c| c == b'@')?;
        let (local, domain) = (email.get(..at)?, email.get(at + 1..)?);
        if local.len() > MAX_LOCAL_LEN || local.contains(&0) {
            return None;
        }
        if local.is_ascii() {
            hostname_ok(domain, Charset::AsciiAlnum)
                .then_some(EmailForm::Rfc822)
        } else {
            hostname_ok(domain, Charset::NonAscii)
                .then_some(EmailForm::SmtpUtf8)
        }
    }
}

/// Why `X509_VERIFY_PARAM` refuses a value: OpenSSL's `set1` functions
/// return 0.
const PARAM_REFUSED: &str = "a host name, email address or IP address \
                             X509_VERIFY_PARAM refuses";

/// Why baldssl refuses an email address: an `SmtpUTF8Mailbox`, which OpenSSL
/// 4 checks against a kind of name baldssl does not read.
const SMTP_UTF8_ADDRESS: &str = "verification against an SmtpUTF8Mailbox";

/// The C string `value` holds: up to its first NUL byte, as `opt_verify`
/// passes a value with a length of 0, which the `set1` functions measure
/// with `strlen`.
fn c_string(value: &[u8]) -> &[u8] {
    let end = value.iter().position(|&c| c == 0).unwrap_or(value.len());
    value.get(..end).unwrap_or_default()
}

impl PeerIdentity {
    /// `X509_VERIFY_PARAM_set1_host(param, name, 0)`, as the release line
    /// `P` does it: the host name replaces any before it, an empty one
    /// clears them, and OpenSSL 4 refuses one that does not validate.
    ///
    /// # Errors
    ///
    /// The host name OpenSSL 4 refuses; the hosts are then cleared, as
    /// `set1_host` clears them first.
    pub fn set_host<P>(&mut self, name: &[u8]) -> Result<()>
    where
        P: Profile,
    {
        self.hosts.clear();
        let name = c_string(name);
        if name.is_empty() {
            return Ok(());
        }
        match P::PARAM_VALIDATION {
            ParamValidation::NulOnly => {}
            ParamValidation::Names => {
                if PeerIdentity::valid_host_opt(name).is_none() {
                    return Err(Error::invalid(PARAM_REFUSED));
                }
            }
        }
        self.hosts.push(name.to_vec());
        Ok(())
    }

    /// `X509_VERIFY_PARAM_set1_email(param, email, 0)`, as the release line
    /// `P` does it: the address replaces any before it; OpenSSL 3 keeps any,
    /// the empty one included, and OpenSSL 4 one that validates as an
    /// `rfc822Name` or an `SmtpUTF8Mailbox`.
    ///
    /// # Errors
    ///
    /// The address OpenSSL 4 refuses, and, unsupported, an `SmtpUTF8Mailbox`
    /// address there, which baldssl does not check.
    pub fn set_email<P>(&mut self, email: &[u8]) -> Result<()>
    where
        P: Profile,
    {
        self.email = None;
        let email = c_string(email);
        match P::PARAM_VALIDATION {
            ParamValidation::NulOnly => {}
            ParamValidation::Names => {
                match PeerIdentity::email_form_opt(email) {
                    Some(EmailForm::Rfc822) => {}
                    Some(EmailForm::SmtpUtf8) => {
                        return Err(Error::unsupported(SMTP_UTF8_ADDRESS));
                    }
                    None => return Err(Error::invalid(PARAM_REFUSED)),
                }
            }
        }
        self.email = Some(email.to_vec());
        Ok(())
    }

    /// `X509_VERIFY_PARAM_set1_ip_asc(param, text)`: the address `text`
    /// writes, as the release line `P` reads it ([`ip_from_text_opt`]),
    /// replaces any before it.
    ///
    /// # Errors
    ///
    /// A text that writes no address; the address before it is then kept,
    /// as `set1_ip_asc` reads the text before it changes anything.
    pub fn set_ip_text<P>(&mut self, text: &[u8]) -> Result<()>
    where
        P: Profile,
    {
        let ip = ip_from_text_opt::<P>(text)
            .ok_or_else(|| Error::invalid(PARAM_REFUSED))?;
        self.ip = Some(ip);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
