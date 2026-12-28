//! An IP address read from text as OpenSSL's `a2i_ipadd` reads it
//! (`crypto/x509/v3_utl.c`): what `X509_check_ip_asc`, `x509 -checkip` and
//! `verify -verify_ip` take. A text with a `:` is IPv6, any other IPv4.
//!
//! IPv6 is a list of groups separated by `:` (`CONF_parse_list`), each of
//! one to four hexadecimal digits, two octets big-endian, or, last, an IPv4
//! address of more than four characters; one `::` (two or three empty
//! groups at the start, the end or alone) stands for the zero groups that
//! make sixteen octets. IPv4 is read as the release line reads it
//! ([`Profile::IPV4_TEXT`]): with `sscanf` in OpenSSL 3.0, strictly later.

use std::net::IpAddr;

use crate::{
    Certificate, Ipv4Text, Profile,
    error::{Error, Result},
    identity::{CheckFlags, NameCheck},
};

/// The octets of an IPv4 address.
const V4_OCTETS: usize = 4;
/// The octets of an IPv6 address.
const V6_OCTETS: usize = 16;
/// The most characters of a hexadecimal group; a longer last group is an
/// IPv4 address.
const GROUP_DIGITS: usize = 4;
/// The largest value of an octet.
const OCTET_MAX: u32 = 255;

/// Why `X509_check_ip_asc` refuses a text (it returns -2).
pub(crate) const NOT_AN_IP_ADDRESS: &str = "text that is not an IP address";

/// Whether `c` is C's `isspace`: space, tab, newline, vertical tab, form
/// feed, carriage return.
fn is_c_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// One `%d` of `sscanf`: whitespace, an optional sign, then decimal digits,
/// and what follows; a value beyond 255 in magnitude is reported as such
/// (C saturates an overflowing `%d`, which the range check then refuses).
fn scan_int_opt(text: &[u8]) -> Option<(i64, &[u8])> {
    let start = text
        .iter()
        .position(|&c| !is_c_space(c))
        .unwrap_or(text.len());
    let rest = text.get(start..)?;
    let (negative, rest) = match rest.first() {
        Some(b'-') => (true, rest.get(1..)?),
        Some(b'+') => (false, rest.get(1..)?),
        _ => (false, rest),
    };
    let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let (number, after) = rest.split_at(digits);
    let magnitude = number.iter().try_fold(0i64, |acc, &d| {
        acc.checked_mul(10)?.checked_add(i64::from(d - b'0'))
    });
    // A magnitude past i64 is far past 255: the range check refuses it.
    let magnitude = magnitude.unwrap_or(i64::MAX);
    let value = if negative { -magnitude } else { magnitude };
    Some((value, after))
}

/// `ipv4_from_asc` of OpenSSL 3.0: `sscanf(in, "%d.%d.%d.%d%n")`, each in
/// 0 to 255, then the end of the text or whitespace.
fn ipv4_scanf_opt(text: &[u8]) -> Option<[u8; V4_OCTETS]> {
    let mut out = [0u8; V4_OCTETS];
    let mut rest = text;
    for (i, octet) in out.iter_mut().enumerate() {
        if i > 0 {
            rest = rest.strip_prefix(b".")?;
        }
        let (value, after) = scan_int_opt(rest)?;
        *octet = u8::try_from(value).ok()?;
        rest = after;
    }
    match rest.first() {
        None => Some(out),
        Some(&c) if is_c_space(c) => Some(out),
        Some(_) => None,
    }
}

/// `ipv4_from_asc` of OpenSSL 3.5 and later: four components of decimal
/// digits, each at most 255 and without a leading zero, separated by dots.
fn ipv4_strict_opt(text: &[u8]) -> Option<[u8; V4_OCTETS]> {
    let mut out = [0u8; V4_OCTETS];
    let mut parts = text.split(|&c| c == b'.');
    for octet in &mut out {
        let part = parts.next()?;
        let leading_zero = part.len() > 1 && part.first() == Some(&b'0');
        if part.is_empty()
            || leading_zero
            || !part.iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let value = part.iter().try_fold(0u32, |acc, &d| {
            let next = acc * 10 + u32::from(d - b'0');
            (next <= OCTET_MAX).then_some(next)
        })?;
        *octet = u8::try_from(value).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// An IPv4 address, as the release line reads it.
fn ipv4_opt<P>(text: &[u8]) -> Option<[u8; V4_OCTETS]>
where
    P: Profile,
{
    match P::IPV4_TEXT {
        Ipv4Text::Scanf => ipv4_scanf_opt(text),
        Ipv4Text::Strict => ipv4_strict_opt(text),
    }
}

/// One group of one to four hexadecimal digits (`ipv6_hex`).
fn hex_group_opt(group: &[u8]) -> Option<[u8; 2]> {
    let value = group.iter().try_fold(0u16, |acc, &c| {
        let digit = char::from(c).to_digit(16)?;
        Some((acc << 4) | u16::try_from(digit).ok()?)
    })?;
    Some(value.to_be_bytes())
}

/// `ipv6_from_asc`, with `ipv6_cb` for each group.
fn ipv6_opt<P>(text: &[u8]) -> Option<[u8; V6_OCTETS]>
where
    P: Profile,
{
    let mut octets = [0u8; V6_OCTETS];
    let mut total = 0usize;
    let mut zero_pos: Option<usize> = None;
    let mut zero_count = 0usize;
    let groups: Vec<&[u8]> = text.split(|&c| c == b':').collect();
    let last = groups.len().saturating_sub(1);
    for (i, group) in groups.iter().enumerate() {
        if total == V6_OCTETS {
            return None;
        }
        if group.is_empty() {
            match zero_pos {
                None => zero_pos = Some(total),
                Some(pos) if pos != total => return None,
                Some(_) => {}
            }
            zero_count = zero_count.saturating_add(1);
        } else if group.len() > GROUP_DIGITS {
            // Only last, and with four octets left.
            if total > V6_OCTETS - V4_OCTETS || i != last {
                return None;
            }
            let v4 = ipv4_opt::<P>(group)?;
            octets
                .get_mut(total..total + V4_OCTETS)?
                .copy_from_slice(&v4);
            total += V4_OCTETS;
        } else {
            let pair = hex_group_opt(group)?;
            octets.get_mut(total..total + 2)?.copy_from_slice(&pair);
            total += 2;
        }
    }
    match zero_pos {
        None => (total == V6_OCTETS).then_some(octets),
        Some(pos) => {
            let placed = match zero_count {
                // `:::` and longer runs.
                4.. => false,
                // `::` alone.
                3 => total == 0,
                // `::` at the start or the end.
                2 => pos == 0 || pos == total,
                // `::` inside.
                _ => pos != 0 && pos != total,
            };
            if total == V6_OCTETS || !placed {
                return None;
            }
            let mut out = [0u8; V6_OCTETS];
            let head = octets.get(..pos)?;
            out.get_mut(..pos)?.copy_from_slice(head);
            let tail = octets.get(pos..total)?;
            let start = V6_OCTETS - (total - pos);
            out.get_mut(start..)?.copy_from_slice(tail);
            Some(out)
        }
    }
}

/// `a2i_ipadd`: the IP address `text` writes, as the release line `P`
/// reads it; `None` when it writes none. The text ends at its first NUL
/// byte, as a C string does.
#[must_use]
pub fn ip_from_text_opt<P>(text: &[u8]) -> Option<IpAddr>
where
    P: Profile,
{
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    let text = text.get(..end)?;
    if text.contains(&b':') {
        ipv6_opt::<P>(text).map(IpAddr::from)
    } else {
        ipv4_opt::<P>(text).map(IpAddr::from)
    }
}

impl Certificate<'_> {
    /// `X509_check_ip_asc`: [`Certificate::check_ip`] of the address `text`
    /// writes, as the release line `P` reads it ([`ip_from_text_opt`]).
    ///
    /// # Errors
    ///
    /// A text that writes no IP address (OpenSSL returns -2).
    pub fn check_ip_text<P>(
        &self,
        text: &[u8],
        flags: CheckFlags,
    ) -> Result<NameCheck>
    where
        P: Profile,
    {
        let ip = ip_from_text_opt::<P>(text)
            .ok_or_else(|| Error::invalid(NOT_AN_IP_ADDRESS))?;
        self.check_ip(ip, flags)
    }
}

#[cfg(test)]
mod tests;
