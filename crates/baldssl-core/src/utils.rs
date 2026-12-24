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

#[cfg(test)]
mod tests {
    use super::c_string;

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
