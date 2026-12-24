//! Hexadecimal formatting in the shapes OpenSSL prints.

/// The hexadecimal digits by value, lower case.
const LOWER: &[u8; 16] = b"0123456789abcdef";
/// The hexadecimal digits by value, upper case.
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Letter case of the hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    /// `ab`
    Lower,
    /// `AB`
    Upper,
}

/// Appends the two digits of `b`, the high one first.
fn push_byte(out: &mut String, b: u8, case: Case) {
    let table = match case {
        Case::Lower => LOWER,
        Case::Upper => UPPER,
    };
    for nibble in [b >> 4, b & 0x0f] {
        if let Some(&c) = table.get(usize::from(nibble)) {
            out.push(char::from(c));
        }
    }
}

/// `de:ad:be:ef`, the separator-joined form of `OPENSSL_buf2hexstr`.
#[must_use]
pub fn colon(bytes: &[u8], case: Case) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        push_byte(&mut out, b, case);
    }
    out
}

/// `deadbeef`.
#[must_use]
pub fn plain(bytes: &[u8], case: Case) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        push_byte(&mut out, b, case);
    }
    out
}

/// Parses a hex string with no separators: the inverse of [`plain`], for the
/// round-trip property test.
///
/// # Errors
///
/// Returns `None` on odd length or a non-hex digit.
/// `BIO_hex_string(out, indent, width, data, len)`
/// (`crypto/bio/bio_dump.c`): the octets as upper-case pairs separated
/// by `:`, a `:` and a newline after every `width`-th, each line after the
/// first starting with `indent` spaces; nothing for no octets. The first
/// line's indentation is the caller's.
#[must_use]
pub fn bio_hex_string(data: &[u8], indent: usize, width: usize) -> String {
    let pad = " ".repeat(indent);
    let mut out = String::new();
    let Some((last, init)) = data.split_last() else {
        return out;
    };
    let mut column: usize = 0;
    for (i, &octet) in init.iter().enumerate() {
        if i > 0 && column == 0 {
            out.push_str(&pad);
        }
        push_byte(&mut out, octet, Case::Upper);
        out.push(':');
        column = column.saturating_add(1);
        if column >= width {
            column = 0;
            out.push('\n');
        }
    }
    if !init.is_empty() && column == 0 {
        out.push_str(&pad);
    }
    push_byte(&mut out, *last, Case::Upper);
    out
}

#[cfg(test)]
#[must_use]
pub(crate) fn parse_opt(s: &str) -> Option<Vec<u8>> {
    fn val_opt(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => c.checked_sub(b'0'),
            b'a'..=b'f' => c.checked_sub(b'a' - 10),
            b'A'..=b'F' => c.checked_sub(b'A' - 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .chunks(2)
        .map(|p| match p {
            [h, l] => Some((val_opt(*h)? << 4) | val_opt(*l)?),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    /// Octets, the indentation and the width, and what `BIO_hex_string`
    /// writes for them: nothing for none, no separator after the last, a
    /// newline after each full line and the indentation before the next.
    const BIO_HEX_STRINGS: [(&[u8], usize, usize, &str); 5] = [
        (&[], 4, 2, ""),
        (&[0xab], 4, 2, "AB"),
        (&[0x01, 0x02, 0x03], 4, 4, "01:02:03"),
        (&[0x01, 0x02, 0x03], 2, 2, "01:02:\n  03"),
        (&[0x01, 0x02, 0x03, 0x04], 1, 2, "01:02:\n 03:04"),
    ];

    #[test]
    fn bio_hex_strings() {
        for (data, indent, width, exp_text) in BIO_HEX_STRINGS {
            assert_eq!(super::bio_hex_string(data, indent, width), exp_text);
        }
    }

    use super::*;
    use proptest::prelude::*;

    #[test]
    fn shapes() {
        assert_eq!(colon(&[0xde, 0xad, 0x01], Case::Lower), "de:ad:01");
        assert_eq!(colon(&[0xde, 0xad, 0x01], Case::Upper), "DE:AD:01");
        assert_eq!(colon(&[], Case::Upper), "");
        assert_eq!(plain(&[0x0f, 0xa0], Case::Upper), "0FA0");
        assert_eq!(parse_opt("0fA0"), Some(vec![0x0f, 0xa0]));
        assert_eq!(parse_opt("0"), None);
        assert_eq!(parse_opt("zz"), None);
    }

    proptest! {
        #[test]
        fn roundtrip(data in prop::collection::vec(any::<u8>(), 0..64)) {
            prop_assert_eq!(parse_opt(&plain(&data, Case::Lower)).unwrap(), data.clone());
            prop_assert_eq!(parse_opt(&plain(&data, Case::Upper)).unwrap(), data.clone());
            let c = colon(&data, Case::Lower);
            prop_assert_eq!(c.len(), (data.len() * 3).saturating_sub(1));
        }
    }
}
