//! Integer conversions `From` and `TryFrom` cannot make: in `const` code,
//! where trait methods are not callable, and truncations that must stay
//! branch-free because they run on secret data (a `TryFrom` would branch
//! on the value). This module is the only place an `as` converts integers;
//! each conversion says why it loses nothing, or what it keeps.

/// baldssl builds for 32-bit and 64-bit targets only, so a `usize` holds
/// every `u32` and fits in a `u64`.
const _: () = assert!(
    usize::BITS == 32 || usize::BITS == 64,
    "baldssl supports 32-bit and 64-bit targets"
);

/// Bits in a byte, as a `usize`: for converting a length in bytes to one
/// in bits and back, and for the position of a bit in a byte string.
pub const BITS_PER_BYTE: usize = u32_to_usize(u8::BITS);

/// A `u32` as a `usize`: lossless, a `usize` being at least 32 bits.
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "lossless on the 32-bit and 64-bit targets asserted above; \
              `usize::try_from` is not callable in const code"
)]
pub const fn u32_to_usize(x: u32) -> usize {
    x as usize
}

/// A `usize` as a `u64`: lossless, a `usize` being at most 64 bits.
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "lossless on the 32-bit and 64-bit targets asserted above; \
              `u64::try_from` is not callable in const code"
)]
pub const fn usize_to_u64(x: usize) -> u64 {
    x as u64
}

/// A `u64` as a `u128`: lossless.
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "a widening; `u128::from` is not callable in const code"
)]
pub const fn u64_to_u128(x: u64) -> u128 {
    x as u128
}

/// A `u8` as a `u64`: lossless.
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "a widening; `u64::from` is not callable in const code"
)]
pub const fn u8_to_u64(x: u8) -> u64 {
    x as u64
}

/// A `u8` as a `u32`: lossless.
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "a widening; `u32::from` is not callable in const code"
)]
pub const fn u8_to_u32(x: u8) -> u32 {
    x as u32
}

/// The low 64 bits of a `u128`, without a branch: the low limb of a
/// double-word product or sum in constant-time arithmetic.
#[allow(
    clippy::cast_possible_truncation,
    reason = "keeping the low bits is the conversion this function names"
)]
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "the truncation is the operation; a checked conversion would \
              branch on secret data"
)]
pub const fn low_u64(x: u128) -> u64 {
    x as u64
}

/// The low 32 bits of a `usize`: callers pass a limb index, far below
/// 2^32.
#[allow(
    clippy::cast_possible_truncation,
    reason = "keeping the low bits is the conversion this function names"
)]
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "callers pass values below 2^32, and `u32::try_from` is not \
              callable in const code"
)]
pub const fn low_u32(x: usize) -> u32 {
    x as u32
}

/// The low 8 bits of a `u32`, without a branch: an octet of a shifted
/// value (a UTF-8 byte of a code point).
#[allow(
    clippy::cast_possible_truncation,
    reason = "keeping the low bits is the conversion this function names"
)]
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "the truncation is the operation: callers mask or shift the \
              value to the octet they want"
)]
pub const fn low_u8(x: u32) -> u8 {
    x as u8
}

/// The low 32 bits of an `i64`, as a C cast from `long` to `int` keeps
/// them in two's complement (what `atoi` returns for a value no `int`
/// holds).
#[allow(
    clippy::cast_possible_truncation,
    reason = "keeping the low bits is the conversion this function names"
)]
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "the truncation is the operation, as the C cast it reproduces"
)]
pub const fn low_i32(x: i64) -> i32 {
    x as i32
}

/// The low 32 bits of a `u64` read as a two's-complement `i32`: C's
/// `(int)` of a `size_t` on an LP64 platform, which OpenSSL applies to some
/// sizes after checking them as `size_t`s, and baldssl reproduces.
#[allow(
    clippy::cast_possible_truncation,
    reason = "keeping the low bits is the conversion this function names"
)]
#[allow(
    clippy::cast_possible_wrap,
    reason = "reading the top bit as the sign is C's conversion"
)]
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "the truncation and the wrap are the operation"
)]
pub const fn low_i32_of_u64(x: u64) -> i32 {
    x as u32 as i32
}

/// The white-space characters of the POSIX ("C") locale, which C's number
/// readers skip before a number: space, tab, newline, vertical tab, form
/// feed and carriage return ([POSIX.1-2024, XBD section 7.3.1][lc-ctype],
/// the `space` class).
///
/// [lc-ctype]: https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap07.html#tag_07_03_01
pub const C_SPACE: &[u8] = b" \t\n\x0b\x0c\r";

/// Whether the number [`strtol`] read fits a `long`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongRange {
    /// It does, and the value is the number.
    Within,
    /// It does not, and the value is the bound it passes (`ERANGE`).
    Saturated,
}

/// What [`strtol`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strtol<'a> {
    /// The number, 0 without digits.
    pub value: i64,
    /// Whether it fits.
    pub range: LongRange,
    /// How many digits it has.
    pub digits: usize,
    /// What follows the digits (`endptr`, when there are digits).
    pub rest: &'a [u8],
}

/// C's `strtol(text, &end, 10)` with a 64-bit `long`: white space
/// ([`C_SPACE`]) and a sign, then the decimal digits that follow, as many as
/// there are. The value saturates at the bounds of a `long`.
#[must_use]
pub fn strtol(text: &[u8]) -> Strtol<'_> {
    let start = text
        .iter()
        .position(|b| !C_SPACE.contains(b))
        .unwrap_or(text.len());
    // `start` is at most the length, and so is the number of digits below.
    let unspaced = text.get(start..).unwrap_or_default();
    let (negative, unsigned) = match unspaced.split_first() {
        Some((b'-', tail)) => (true, tail),
        Some((b'+', tail)) => (false, tail),
        Some(_) | None => (false, unspaced),
    };
    let digits = unsigned.iter().take_while(|b| b.is_ascii_digit()).count();
    let (number, rest) = unsigned.split_at(digits);
    // Saturating, far past what any `long` holds.
    let magnitude = number.iter().fold(0i128, |sum, b| {
        let digit = i128::from(b.saturating_sub(b'0'));
        sum.saturating_mul(10).saturating_add(digit)
    });
    let signed = if negative {
        magnitude.saturating_neg()
    } else {
        magnitude
    };
    let (value, range) = match i64::try_from(signed) {
        Ok(value) => (value, LongRange::Within),
        Err(_) if negative => (i64::MIN, LongRange::Saturated),
        Err(_) => (i64::MAX, LongRange::Saturated),
    };
    Strtol {
        value,
        range,
        digits,
        rest,
    }
}

/// C's `atoi`, as glibc and macOS compute it, `(int)strtol(text, NULL, 10)`
/// (`0x10` is 0, `010` is 10, `12x` is 12, nothing is 0): the low 32 bits of
/// what [`strtol`] reads.
#[must_use]
pub fn atoi(text: &[u8]) -> i32 {
    low_i32(strtol(text).value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `atoi` against what glibc and macOS give: the decimal digits at the
    /// start, after C white space and a sign; the low 32 bits of what
    /// `strtol` saturates to.
    #[test]
    fn atoi_known_answers() {
        for (text, exp_value) in [
            ("10", 10),
            ("010", 10),
            ("0x10", 0),
            ("-0x10", 0),
            (" +12x", 12),
            ("\t-7", -7),
            ("", 0),
            ("x", 0),
            ("-", 0),
            ("2147483647", i32::MAX),
            ("-2147483648", i32::MIN),
            ("2147483648", i32::MIN),
            ("10000000000", 1_410_065_408),
            ("99999999999999999999", -1),
            ("-99999999999999999999", 0),
        ] {
            let value = atoi(text.as_bytes());
            assert_eq!(value, exp_value, "{text:?}");
        }
    }

    /// What `strtol` reports beside the value: where it stops, how many
    /// digits it read, and whether the number passes a bound of `long`.
    #[test]
    fn strtol_known_answers() {
        let read = |value, range, digits, rest| Strtol {
            value,
            range,
            digits,
            rest,
        };
        let (within, saturated) = (LongRange::Within, LongRange::Saturated);
        for (text, exp_read) in [
            (&b" -12 x"[..], read(-12, within, 2, &b" x"[..])),
            (b"", read(0, within, 0, b"")),
            (b"+x", read(0, within, 0, b"x")),
            (b"9223372036854775807", read(i64::MAX, within, 19, b"")),
            (b"9223372036854775808", read(i64::MAX, saturated, 19, b"")),
            (b"-9223372036854775808", read(i64::MIN, within, 19, b"")),
            (b"-9223372036854775809", read(i64::MIN, saturated, 19, b"")),
        ] {
            let shown = String::from_utf8_lossy(text);
            assert_eq!(strtol(text), exp_read, "{shown:?}");
        }
    }

    /// The widenings are the `From` conversions, and the truncations keep
    /// the low bits.
    #[test]
    fn conversions() {
        for x in [0u32, 1, 0x8000_0000, u32::MAX] {
            assert_eq!(Some(u32_to_usize(x)), usize::try_from(x).ok());
        }
        for x in [0usize, 1, usize::MAX] {
            assert_eq!(Some(usize_to_u64(x)), u64::try_from(x).ok());
        }
        for x in [0u64, 1, u64::MAX] {
            assert_eq!(u64_to_u128(x), u128::from(x));
        }
        for x in [0u8, 1, u8::MAX] {
            assert_eq!(u8_to_u64(x), u64::from(x));
            assert_eq!(u8_to_u32(x), u32::from(x));
        }
        for x in [0i64, 1, -1, i64::from(i32::MIN), i64::from(i32::MAX)] {
            assert_eq!(Some(low_i32(x)), i32::try_from(x).ok());
        }
        assert_eq!(low_i32(10_000_000_000), 1_410_065_408);
        assert_eq!(low_i32(1 << 32), 0);
        assert_eq!(low_u64(u128::MAX), u64::MAX);
        assert_eq!(low_u64(1 << 64), 0);
        assert_eq!(low_u32(7), 7);
        assert_eq!(low_u8(0x1ff), 0xff);
        assert_eq!(low_i32_of_u64((1 << 32) + 512), 512);
        assert_eq!(low_i32_of_u64(1 << 31), i32::MIN);
        assert_eq!(low_i32_of_u64(u64::from(u32::MAX)), -1);
        assert_eq!(low_i32_of_u64(1 << 32), 0);
    }
}
