//! Reading the response files (`.rsp`) of NIST's [Cryptographic Algorithm
//! Validation Program][cavp]: lines `name = value`, headers `[name = n]`,
//! comments from `#`, and lengths in bits or bytes depending on the
//! validation system. The files end their lines with CRLF.
//!
//! [cavp]: https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program

/// Bits per byte, for the lengths the files give in bits.
pub const BITS_PER_BYTE: usize = 8;

/// The `name = value` fields of a response file, in order, without its
/// comments, its `[...]` headers and its blank lines.
#[must_use]
pub fn fields(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
        .filter_map(|l| l.split_once(" = "))
        .collect()
}

/// The header `[name = n]`, as a number.
///
/// # Panics
///
/// If the file has no such header, or its value is not a number.
#[must_use]
pub fn header(text: &str, name: &str) -> usize {
    let prefix = format!("[{name} = ");
    text.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix(prefix.as_str())?.strip_suffix(']'))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no header [{name} = n]"))
}

/// A length in bits as bytes, for the byte-oriented files, whose lengths
/// are whole bytes.
///
/// # Panics
///
/// If `bits` is not a multiple of 8.
#[must_use]
pub fn whole_bytes(bits: usize) -> usize {
    assert!(bits.is_multiple_of(BITS_PER_BYTE), "{bits} bits");
    bits / BITS_PER_BYTE
}

#[cfg(test)]
mod tests {
    use super::{fields, header, whole_bytes};

    /// A response file in the shape of SHA3VS's, with CRLF line ends.
    const RSP: &str = "#  CAVS 19.0\r\n#  comment = not a field\r\n\r\n\
                       [L = 256]\r\n\r\nLen = 0\r\nMsg = 00\r\n\
                       MD = a7ff\r\n";

    #[test]
    fn reads_fields_and_headers() {
        assert_eq!(fields(RSP), [("Len", "0"), ("Msg", "00"), ("MD", "a7ff")]);
        assert_eq!(header(RSP, "L"), 256);
    }

    #[test]
    #[should_panic(expected = "no header [Outputlen = n]")]
    fn a_missing_header_panics() {
        let _ = header(RSP, "Outputlen");
    }

    #[test]
    fn whole_bytes_of_bits() {
        assert_eq!(whole_bytes(0), 0);
        assert_eq!(whole_bytes(256), 32);
    }

    #[test]
    #[should_panic(expected = "7 bits")]
    fn a_partial_byte_panics() {
        let _ = whole_bytes(7);
    }
}
