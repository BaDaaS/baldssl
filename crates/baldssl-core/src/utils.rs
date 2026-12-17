//! Generic helpers that reproduce how C formats values, for the text forms
//! that must match OpenSSL's byte for byte.

/// The bytes `printf` writes for `%.*s` given a string's data and length:
/// those before the first NUL, the whole string without one (C99 section
/// 7.19.6.1: "the array shall contain a null character" only if the
/// precision is greater than the array's size; characters are written up
/// to it or to the precision, whichever comes first).
#[must_use]
pub fn c_string(bytes: &[u8]) -> &[u8] {
    // Without a NUL, the whole string.
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes.split_at(end).0
}

/// What C writes of `text` into a buffer of `size` bytes, its last byte
/// the NUL: at most `size - 1` bytes (`BIO_snprintf`, `i2t_ASN1_OBJECT`
/// into a fixed buffer). The cut falls on a character boundary, so for
/// ASCII text, as OpenSSL's object names and dotted identifiers are, it is
/// exactly C's.
#[must_use]
pub fn c_buffer(text: &str, size: usize) -> &str {
    let max = size.saturating_sub(1);
    let end = text.floor_char_boundary(max);
    text.split_at(end).0
}

#[cfg(test)]
mod tests {
    use super::{c_buffer, c_string};

    /// Texts, buffer sizes, and what fits: `size - 1` bytes, cut on a
    /// character boundary.
    const C_BUFFERS: [(&str, usize, &str); 5] = [
        ("abc", 4, "abc"),
        ("abcd", 4, "abc"),
        ("abc", 1, ""),
        ("abc", 0, ""),
        ("a\u{e9}b", 3, "a"),
    ];

    #[test]
    fn c_buffers() {
        for (text, size, exp_written) in C_BUFFERS {
            assert_eq!(c_buffer(text, size), exp_written, "{text} {size}");
        }
    }

    /// Strings and what `%.*s` writes of them: up to the first NUL.
    const C_STRINGS: [(&[u8], &[u8]); 4] =
        [(b"", b""), (b"ab", b"ab"), (b"a\0b", b"a"), (b"\0", b"")];

    #[test]
    fn c_strings() {
        for (bytes, written) in C_STRINGS {
            assert_eq!(c_string(bytes), written);
        }
    }
}
