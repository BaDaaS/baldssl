//! Serial numbers from and to machine words: the encodings OpenSSL writes
//! for `-set_serial`, and the laws of the inclusion and its retraction.

use baldssl_core::der::{
    Integer,
    syntax::{Signed, encode},
};
use baldssl_math::bignum::WordOverflow;
use baldssl_test_utils::hex;
use proptest::prelude::*;

use crate::SerialNumber;

/// The serial INTEGER of `openssl req -x509 -set_serial N`, for words at
/// each width's boundary: OpenSSL 3.5.10 and 4.1.1 write the same.
const OPENSSL: [(u128, &str); 13] = [
    (0, "020100"),
    (1, "020101"),
    (127, "02017f"),
    (128, "02020080"),
    (255, "020200ff"),
    (256, "02020100"),
    (65_535, "020300ffff"),
    (65_536, "0203010000"),
    (4_294_967_295, "020500ffffffff"),
    (4_294_967_296, "02050100000000"),
    (18_446_744_073_709_551_615, "020900ffffffffffffffff"),
    (18_446_744_073_709_551_616, "0209010000000000000000"),
    (u128::MAX, "021100ffffffffffffffffffffffffffffffff"),
];

/// The DER INTEGER of a serial number.
fn der(serial: &SerialNumber) -> Vec<u8> {
    encode(&Signed, serial.as_integer())
}

/// Each word is the INTEGER OpenSSL writes for it, and the serial
/// `-set_serial`'s parser reads from its decimal digits.
#[test]
fn matches_openssl() {
    for (value, expected) in OPENSSL {
        let serial = SerialNumber::from(value);
        assert_eq!(der(&serial), hex(expected), "{value}");
        assert_eq!(value.to_string().parse::<SerialNumber>(), Ok(serial));
    }
}

/// A word converts back exactly below its 2^W; a negative serial and one
/// past the width do not.
#[test]
fn retraction_boundaries() {
    let at = |v: u128| SerialNumber::from(v);
    assert_eq!(u8::try_from(&at(255)), Ok(255));
    assert_eq!(u8::try_from(&at(256)), Err(WordOverflow));
    assert_eq!(u16::try_from(&at(65_535)), Ok(65_535));
    assert_eq!(u16::try_from(&at(65_536)), Err(WordOverflow));
    assert_eq!(u32::try_from(&at(u128::from(u32::MAX))), Ok(u32::MAX));
    assert_eq!(
        u32::try_from(&at(u128::from(u32::MAX) + 1)),
        Err(WordOverflow)
    );
    assert_eq!(u64::try_from(&at(u128::from(u64::MAX))), Ok(u64::MAX));
    assert_eq!(
        u64::try_from(&at(u128::from(u64::MAX) + 1)),
        Err(WordOverflow)
    );
    assert_eq!(u128::try_from(&at(u128::MAX)), Ok(u128::MAX));
    let over =
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1; 17]));
    assert_eq!(u128::try_from(&over), Err(WordOverflow));
    let negative = SerialNumber::from(Integer::from(-1i64));
    assert_eq!(u8::try_from(&negative), Err(WordOverflow));
    assert_eq!(u128::try_from(&negative), Err(WordOverflow));
}

proptest! {
    /// The retraction inverts the inclusion, for every width.
    #[test]
    fn round_trip(v in any::<u128>()) {
        let low = v.to_le_bytes();
        let w8 = low[0];
        let w16 = u16::from_le_bytes([low[0], low[1]]);
        let w32 = u32::from_le_bytes([low[0], low[1], low[2], low[3]]);
        let w64 = u64::from_le_bytes([
            low[0], low[1], low[2], low[3], low[4], low[5], low[6], low[7],
        ]);
        prop_assert_eq!(u8::try_from(&SerialNumber::from(w8)), Ok(w8));
        prop_assert_eq!(u16::try_from(&SerialNumber::from(w16)), Ok(w16));
        prop_assert_eq!(u32::try_from(&SerialNumber::from(w32)), Ok(w32));
        prop_assert_eq!(u64::try_from(&SerialNumber::from(w64)), Ok(w64));
        prop_assert_eq!(u128::try_from(&SerialNumber::from(v)), Ok(v));
    }

    /// The inclusions commute with the widenings of the words.
    #[test]
    fn inclusions_commute_with_widening(v in any::<u64>()) {
        let low = v.to_le_bytes();
        let w8 = low[0];
        let w16 = u16::from_le_bytes([low[0], low[1]]);
        let w32 = u32::from_le_bytes([low[0], low[1], low[2], low[3]]);
        prop_assert_eq!(SerialNumber::from(w8), SerialNumber::from(u64::from(w8)));
        prop_assert_eq!(SerialNumber::from(w16), SerialNumber::from(u64::from(w16)));
        prop_assert_eq!(SerialNumber::from(w32), SerialNumber::from(u64::from(w32)));
        prop_assert_eq!(SerialNumber::from(v), SerialNumber::from(u128::from(v)));
    }

    /// The inclusion is monotone: a larger word encodes no shorter.
    #[test]
    fn monotone(a in any::<u128>(), b in any::<u128>()) {
        let (small, large) = if a <= b { (a, b) } else { (b, a) };
        prop_assert!(der(&SerialNumber::from(small)).len() <= der(&SerialNumber::from(large)).len());
    }
}
