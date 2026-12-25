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

/// The bytes a line of [`dump`] shows (`DUMP_WIDTH` in
/// `crypto/bio/bio_dump.c`, with no indentation).
pub const DUMP_WIDTH: usize = 16;
/// The column after which [`dump`] writes `-` rather than a space, between
/// the two halves of a line (`j == 7` in `BIO_dump_indent_cb`).
const DUMP_HALF: usize = 7;
/// What [`dump`] writes after a byte in the first half of a line's
/// hexadecimal columns, and after the last byte of the second.
const DUMP_BYTE_SEPARATOR: u8 = b' ';
/// What [`dump`] writes after the byte in column [`DUMP_HALF`].
const DUMP_HALF_SEPARATOR: u8 = b'-';
/// What [`dump`] writes for each byte the last line lacks: two digits'
/// width and the separator.
const DUMP_MISSING: &[u8] = b"   ";
/// What separates a line's offset from its bytes in [`dump`].
const DUMP_OFFSET_SEPARATOR: &[u8] = b" - ";
/// What separates a line's hexadecimal bytes from their characters in
/// [`dump`].
const DUMP_GAP: &[u8] = b"  ";
/// The printable characters [`dump`] shows as themselves: ASCII from the
/// space to the tilde; it shows every other byte as [`DUMP_UNPRINTABLE`].
const DUMP_PRINTABLE: core::ops::RangeInclusive<u8> = b' '..=b'~';
/// What [`dump`] shows for a byte that is not printable.
const DUMP_UNPRINTABLE: u8 = b'.';

/// `bytes` as OpenSSL's `BIO_dump` writes them (`BIO_dump_indent_cb` with
/// no indentation, `crypto/bio/bio_dump.c`): a line per [`DUMP_WIDTH`]
/// bytes, each the offset in four lower-case hexadecimal digits (more when
/// it needs them), `" - "`, every byte in two lower-case digits followed by
/// a space (a `-` after the eighth), three spaces for each byte the last
/// line lacks, two spaces, the bytes as characters, and a newline. Nothing
/// for no bytes.
#[must_use]
pub fn dump(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (row, chunk) in bytes.chunks(DUMP_WIDTH).enumerate() {
        let offset = row.saturating_mul(DUMP_WIDTH);
        out.extend_from_slice(format!("{offset:04x}").as_bytes());
        out.extend_from_slice(DUMP_OFFSET_SEPARATOR);
        for column in 0..DUMP_WIDTH {
            match chunk.get(column) {
                Some(&b) => {
                    out.extend_from_slice(plain(&[b], Case::Lower).as_bytes());
                    out.push(if column == DUMP_HALF {
                        DUMP_HALF_SEPARATOR
                    } else {
                        DUMP_BYTE_SEPARATOR
                    });
                }
                None => out.extend_from_slice(DUMP_MISSING),
            }
        }
        out.extend_from_slice(DUMP_GAP);
        out.extend(chunk.iter().map(|b| {
            if DUMP_PRINTABLE.contains(b) {
                *b
            } else {
                DUMP_UNPRINTABLE
            }
        }));
        out.push(b'\n');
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

    /// A shared secret OpenSSL 3.5.10 printed with `pkeyutl -derive
    /// -hexdump`: an X25519 secret (32 bytes, two full lines) and an X448
    /// one (56 bytes, ending on half a line), from OpenSSL 3.5.10 and 4.1.1.
    #[test]
    fn dump_as_openssl() {
        let secret = parse_opt(
            "6ff71974c45b40d589fd7a9e87b573373f4952ca1ae5563d2595eba7a2b96e2d",
        )
        .unwrap();
        let exp_secret = concat!(
            "0000 - 6f f7 19 74 c4 5b 40 d5-89 fd 7a 9e 87 b5 73 37   ",
            "o..t.[@...z...s7\n",
            "0010 - 3f 49 52 ca 1a e5 56 3d-25 95 eb a7 a2 b9 6e 2d   ",
            "?IR...V=%.....n-\n",
        );
        let x448 = parse_opt(concat!(
            "fbca4c4c1e141cd55c975c9ebb6e1fe7681bf8bf9beb0b62fa9972cb",
            "0dd40241c213820798f7eb7e43689af03e1aa7f772b22e5f4b960601",
        ))
        .unwrap();
        let exp_x448 = concat!(
            "0000 - fb ca 4c 4c 1e 14 1c d5-5c 97 5c 9e bb 6e 1f e7   ",
            "..LL....\\.\\..n..\n",
            "0010 - 68 1b f8 bf 9b eb 0b 62-fa 99 72 cb 0d d4 02 41   ",
            "h......b..r....A\n",
            "0020 - c2 13 82 07 98 f7 eb 7e-43 68 9a f0 3e 1a a7 f7   ",
            ".......~Ch..>...\n",
            "0030 - 72 b2 2e 5f 4b 96 06 01-                          ",
            "r.._K...\n",
        );

        let dumped = dump(&secret);
        let x448_dumped = dump(&x448);

        assert_eq!(dumped, exp_secret.as_bytes());
        assert_eq!(x448_dumped, exp_x448.as_bytes());
        assert_eq!(dump(&[]), b"");
    }

    proptest! {
        /// A line per [`DUMP_WIDTH`] bytes, each of the same length up to
        /// its characters, and the bytes read back from the hexadecimal
        /// columns.
        #[test]
        fn dump_reads_back(data in prop::collection::vec(any::<u8>(), 0..100)) {
            let exp_lines = data.len().div_ceil(DUMP_WIDTH);
            let dumped = dump(&data);

            let text = String::from_utf8_lossy(&dumped).into_owned();
            let lines: Vec<&str> = text.lines().collect();
            prop_assert_eq!(lines.len(), exp_lines);
            let mut read = Vec::new();
            for line in lines {
                let columns = line.get(7..7 + 3 * DUMP_WIDTH).unwrap();
                let digits: String =
                    columns.chars().filter(char::is_ascii_hexdigit).collect();
                read.extend(parse_opt(&digits).unwrap());
            }
            prop_assert_eq!(read, data);
        }

        #[test]
        fn roundtrip(data in prop::collection::vec(any::<u8>(), 0..64)) {
            prop_assert_eq!(parse_opt(&plain(&data, Case::Lower)).unwrap(), data.clone());
            prop_assert_eq!(parse_opt(&plain(&data, Case::Upper)).unwrap(), data.clone());
            let c = colon(&data, Case::Lower);
            prop_assert_eq!(c.len(), (data.len() * 3).saturating_sub(1));
        }
    }
}
