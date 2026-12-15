//! Positional notation: the representations of a number as a string of
//! digits, as traits, one per notation and per direction, so that a
//! function can ask for exactly the representation it uses
//! (`where N: FromHex`).
//!
//! # The structure
//!
//! A numeral in base $b$ is a word $d_{k-1} \dots d_0$ over the digits
//! $D_b = \{0, \dots, b - 1\}$, most significant first. Its value is the
//! evaluation map $\mathrm{ev}_b : D_b^* \to \mathbb{N}$,
//! $\mathrm{ev}_b(w\,d) = b\,\mathrm{ev}_b(w) + d$, a left fold (Horner's
//! rule). By the existence and uniqueness of the base-$b$ representation
//! ([Knuth, TAOCP vol. 2, section 4.1][taocp]), $\mathrm{ev}_b$ is a
//! bijection between the *canonical* words, those with no leading zero
//! digit, and $\mathbb{N}$; on all words it is a surjection whose fibres
//! are $\{0^j w\}$, the leading zeros it forgets.
//!
//! So each notation has two maps, a trait each:
//!
//! - a writer (`To*`), the inverse of $\mathrm{ev}_b$ on canonical words:
//!   a section, which writes no leading zero, and `"0"` for zero;
//! - a reader (`From*`), $\mathrm{ev}_b$ itself: a retraction, lenient
//!   rather than canonical, as it accepts leading zeros and both cases of
//!   the letter digits.
//!
//! Their laws: `from(to(x)) == x` (the round trip), and `to(from(s))` is
//! `s` without its leading zeros and in lower case (the idempotent
//! `to . from` is the canonicalisation of the numerals, its fixed points the
//! canonical ones). The two directions are separate traits as in
//! [`baldssl_core::encoding`], whose canonical byte encodings
//! ([`baldssl_core::encoding::Encodable`]) are the base-256 numerals.
//!
//! Changing base commutes with evaluation when one base is a power of the
//! other: a byte is two hexadecimal digits, a monoid homomorphism $h :
//! D_{256}^* \to D_{16}^*$ with $\mathrm{ev}_{16} \circ h =
//! \mathrm{ev}_{256}$. The implementations are tested on that square.
//!
//! # Why not `Display`, `LowerHex` and `FromStr`
//!
//! The standard library's text forms are `Display` and the `fmt` traits.
//! A number may be secret (an RSA private exponent), and a secret shows
//! nothing in `Debug` or `Display`, so that no `{}` in a message prints it.
//! The writers here are explicit calls instead, which a reviewer sees.
//! `FromStr` would not say which base it reads.
//!
//! [taocp]: https://www-cs-faculty.stanford.edu/~knuth/taocp.html

/// A string that is not a numeral in the base it was read in: empty, or
/// with a character that is not a digit (a sign, a prefix, a space).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidNumeral;

impl core::fmt::Display for InvalidNumeral {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid numeral")
    }
}

/// An invalid input, with this error's message.
impl From<InvalidNumeral> for baldssl_core::Error {
    fn from(e: InvalidNumeral) -> Self {
        baldssl_core::Error::invalid(e.to_string())
    }
}

/// The hexadecimal (base 16) writer: lower-case digits, most significant
/// first, no leading zero and no prefix; `"0"` for zero.
pub trait ToHex: crate::sealed::Sealed {
    /// The canonical hexadecimal numeral.
    #[must_use]
    fn to_hex(&self) -> String;
}

/// The hexadecimal (base 16) reader: digits in either case, most
/// significant first, leading zeros allowed, no prefix.
pub trait FromHex: crate::sealed::Sealed + Sized {
    /// The value of the numeral: `"ff"`, `"FF"` and `"00ff"` are 255.
    ///
    /// # Errors
    ///
    /// [`InvalidNumeral`] when there is no digit, or a character is not a
    /// hexadecimal digit (`"0x"`, a sign, a space).
    fn from_hex(hex: &str) -> Result<Self, InvalidNumeral>;
}

/// The decimal (base 10) writer: most significant digit first, no leading
/// zero; `"0"` for zero.
pub trait ToDecimal: crate::sealed::Sealed {
    /// The canonical decimal numeral.
    #[must_use]
    fn to_decimal(&self) -> String;
}

/// The decimal (base 10) reader: ASCII digits, most significant first,
/// leading zeros allowed, no sign.
pub trait FromDecimal: crate::sealed::Sealed + Sized {
    /// The value of the numeral: `"65537"` and `"065537"` are 65537.
    ///
    /// # Errors
    ///
    /// [`InvalidNumeral`] when there is no digit, or a character is not a
    /// decimal digit.
    fn from_decimal(decimal: &str) -> Result<Self, InvalidNumeral>;
}

/// Big-endian bytes (base 256) beyond the canonical encoding
/// ([`baldssl_core::encoding::Encodable`], the minimal bytes): the lenient
/// reader and fixed-length writing, which DER INTEGERs (a sign byte) and
/// RSA (a modulus-length block, [RFC 8017, section 4.1][rfc8017-4.1])
/// need.
///
/// Laws: `from_be_bytes(encode(x)) == x`, and `from_be_bytes` forgets
/// leading zeros, so `from_be_bytes(to_be_bytes_padded_opt(x, len)) == x`
/// for every `len` at least `byte_len(x)`, which is the length of
/// `encode(x)`.
///
/// [rfc8017-4.1]: https://www.rfc-editor.org/rfc/rfc8017#section-4.1
pub trait BigEndianBytes: crate::sealed::Sealed + Sized {
    /// The value of these big-endian bytes, leading zeros allowed: the
    /// evaluation map in base 256, total.
    #[must_use]
    fn from_be_bytes(bytes: &[u8]) -> Self;

    /// The big-endian bytes on exactly `len` bytes, left-padded with zeros;
    /// `None` when the value needs more.
    #[must_use]
    fn to_be_bytes_padded_opt(&self, len: usize) -> Option<Vec<u8>>;

    /// The length in bytes of the minimal encoding.
    #[must_use]
    fn byte_len(&self) -> usize;
}
