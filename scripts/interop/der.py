"""DER (Distinguished Encoding Rules, ITU-T X.690) values, built from their
parts, for the extensions of the generated certificates.

Every length is DER's definite form: one octet below 128, otherwise `0x80`
plus the count of the big-endian length octets that follow (X.690 section
8.1.3). An INTEGER is the minimal two's complement, big-endian (section
8.3.2). An OBJECT IDENTIFIER joins its first two arcs and writes every arc
in base 128, big-endian, the high bit set on every octet but the last
(section 8.19).

<https://www.itu.int/rec/T-REC-X.690>
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import IntEnum

# The octets a long-form length's first octet counts after it, in its low
# seven bits; the high bit says the form is long (X.690 section 8.1.3.5).
LONG_LENGTH = 0x80
# The largest length the short form holds (X.690 section 8.1.3.4).
SHORT_LENGTH_MAX = 0x7F
# The bits of an arc each base-128 octet holds, and the bit that says
# another octet follows (X.690 section 8.19.2).
ARC_BITS = 7
ARC_MORE = 0x80
# The first arc's weight in the subidentifier that joins the first two
# (X.690 section 8.19.4).
FIRST_ARC_WEIGHT = 40
# The bits of an identifier octet that say the class is context-specific
# (`0x80`) and the encoding constructed (`0x20`) (X.690 section 8.1.2).
CONTEXT = 0x80
CONSTRUCTED = 0x20
# The bits of an octet.
OCTET_BITS = 8


class Tag(IntEnum):
    """The universal tags the extensions use (ITU-T X.680 section 8.6)."""

    BOOLEAN = 0x01
    INTEGER = 0x02
    BIT_STRING = 0x03
    OCTET_STRING = 0x04
    NULL = 0x05
    OID = 0x06
    UTF8_STRING = 0x0C
    PRINTABLE_STRING = 0x13
    T61_STRING = 0x14
    IA5_STRING = 0x16
    VISIBLE_STRING = 0x1A
    UNIVERSAL_STRING = 0x1C
    BMP_STRING = 0x1E
    SEQUENCE = 0x30
    SET = 0x31


def length(n: int) -> bytes:
    """The DER length octets of `n`."""
    if n <= SHORT_LENGTH_MAX:
        return bytes([n])
    octets = n.to_bytes((n.bit_length() + OCTET_BITS - 1) // OCTET_BITS)
    return bytes([LONG_LENGTH | len(octets)]) + octets


def tlv(tag: int, contents: bytes) -> bytes:
    """The element of identifier octet `tag` holding `contents`."""
    return bytes([tag]) + length(len(contents)) + contents


def sequence(*parts: bytes) -> bytes:
    """A SEQUENCE of the encoded `parts`, in order."""
    return tlv(Tag.SEQUENCE, b"".join(parts))


def set_of(*parts: bytes) -> bytes:
    """A SET of the encoded `parts`, in the order given."""
    return tlv(Tag.SET, b"".join(parts))


def explicit(number: int, *parts: bytes) -> bytes:
    """`[number]`, constructed: an EXPLICIT tag, or an IMPLICIT one over a
    constructed type, holding the encoded `parts`."""
    return tlv(CONTEXT | CONSTRUCTED | number, b"".join(parts))


def implicit(number: int, contents: bytes) -> bytes:
    """`[number] IMPLICIT` over a primitive type: its `contents` alone."""
    return tlv(CONTEXT | number, contents)


def oid(dotted: str) -> bytes:
    """The OBJECT IDENTIFIER `dotted`."""
    return tlv(Tag.OID, oid_contents(dotted))


def oid_contents(dotted: str) -> bytes:
    """The contents octets of the OBJECT IDENTIFIER `dotted`, without its
    identifier and length octets: what an IMPLICIT tag over it holds."""
    first, second, *rest = (int(arc) for arc in dotted.split("."))
    return b"".join(
        base128(arc) for arc in (first * FIRST_ARC_WEIGHT + second, *rest)
    )


def base128(arc: int) -> bytes:
    """`arc` in base 128, big-endian, the high bit set on every octet but
    the last."""
    groups = [arc & SHORT_LENGTH_MAX]
    arc >>= ARC_BITS
    while arc:
        groups.append(ARC_MORE | (arc & SHORT_LENGTH_MAX))
        arc >>= ARC_BITS
    return bytes(reversed(groups))


def integer(value: int) -> bytes:
    """The INTEGER `value`."""
    size = value.bit_length() // OCTET_BITS + 1
    return tlv(Tag.INTEGER, value.to_bytes(size, signed=True))


def integer_octets(contents: bytes) -> bytes:
    """An INTEGER of the given contents, minimal or not."""
    return tlv(Tag.INTEGER, contents)


def string(tag: Tag, contents: bytes) -> bytes:
    """A string of type `tag` holding the octets `contents` as they are."""
    return tlv(tag, contents)


def utf8(text: str) -> bytes:
    """A UTF8String of `text`."""
    return tlv(Tag.UTF8_STRING, text.encode())


def ia5(contents: bytes) -> bytes:
    """An IA5String of the octets `contents`."""
    return tlv(Tag.IA5_STRING, contents)


def name(*rdns: Sequence[tuple[str, bytes]]) -> bytes:
    """A `Name`: a SEQUENCE of RDNs, each a SET of (type, value) pairs, the
    value already encoded."""
    return sequence(
        *(
            set_of(*(sequence(oid(t), value) for t, value in rdn))
            for rdn in rdns
        )
    )
