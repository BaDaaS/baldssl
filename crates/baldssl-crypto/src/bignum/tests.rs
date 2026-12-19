//! `BigUint` against `u128` on small values, and its laws on large ones.

use crate::ct::ChoiceVartime;
use core::fmt::Write;

use proptest::prelude::*;

use baldssl_core::der::{
    Integer,
    syntax::{Natural, Unsigned, decode, encode},
};

use super::{
    BigUint, BigUintVartime, DivisionByZero, NegativeInteger, WordOverflow,
};
use crate::{
    algebra::{
        encoding::{Decodable, Encodable, InvalidEncoding},
        neutral::{One, Zero},
    },
    numeral::{
        BigEndianBytes, FromDecimal, FromHex, InvalidNumeral, ToDecimal, ToHex,
    },
};

fn n(v: u128) -> BigUint {
    BigUint::from(v)
}

/// A natural of up to `limbs` random limbs, given as big-endian bytes.
fn natural(limbs: usize) -> impl Strategy<Value = BigUint> {
    prop::collection::vec(any::<u8>(), 0..=8 * limbs)
        .prop_map(|b| BigUint::from_be_bytes(&b))
}

/// The edge values: zero, one, a limb of ones, and carries across every
/// limb (`2^(64 k) - 1` plus one is `2^(64 k)`).
#[test]
fn edges() {
    assert!(BigUint::zero().is_zero().to_bool_vartime());
    assert_eq!(BigUint::zero().bits(), 0);
    assert_eq!(BigUint::zero().encode(), Vec::<u8>::new());
    assert_eq!(BigUint::from(1u64).bits(), 1);
    for k in 1..6 {
        let ones = BigUint::from_be_bytes(&vec![0xff; 8 * k]);
        let carried = ones.add_vartime(&BigUint::from(1u64));
        let mut expected = vec![1u8];
        expected.extend(vec![0u8; 8 * k]);
        assert_eq!(carried.encode(), expected, "{k} limbs");
        assert_eq!(carried.bits(), 64 * k + 1);
        assert_eq!(carried.sub_vartime_opt(&BigUint::from(1u64)), Some(ones));
    }
    // (2^k - 1)^2 = 2^(2k) - 2^(k + 1) + 1, for k not a multiple of 64:
    // a product whose carries run through every limb.
    let one = BigUint::from(1u64);
    for k in [197, 521, 1023] {
        let m = one.shl_vartime(k).sub_vartime_opt(&one).unwrap();
        let square = m.mul_vartime(&m);
        let expected = one
            .shl_vartime(2 * k)
            .sub_vartime_opt(&one.shl_vartime(k + 1))
            .unwrap()
            .add_vartime(&one);
        assert_eq!(square, expected, "k = {k}");
    }
    // A leading zero byte is not part of the number.
    assert_eq!(BigUint::from_be_bytes(&[0, 0, 1, 2]).encode(), [1, 2]);
    assert_eq!(BigUint::from_be_bytes(&[0; 20]), BigUint::zero());
    assert_eq!(
        BigUint::from(0x0102u64).to_be_bytes_padded_opt(4),
        Some(vec![0, 0, 1, 2])
    );
    assert_eq!(BigUint::from(0x0102u64).to_be_bytes_padded_opt(1), None);
    assert_eq!(
        BigUint::from(1u64).sub_vartime_opt(&BigUint::from(2u64)),
        None
    );
    assert_eq!(
        format!("{:?}", BigUint::from(0x1234u64)),
        "BigUint(13 bits)",
        "Debug shows the length only"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Against `u128`: every operation, on values whose results fit.
    #[test]
    fn against_u128(a in any::<u64>(), b in any::<u64>(), s in 0usize..64) {
        let (a, b) = (u128::from(a), u128::from(b));
        prop_assert_eq!(u128::try_from(&n(a).add_vartime(&n(b))), Ok(a + b));
        prop_assert_eq!(u128::try_from(&n(a).mul_vartime(&n(b))), Ok(a * b));
        prop_assert_eq!(
            n(a).sub_vartime_opt(&n(b)).and_then(|d| u128::try_from(&d).ok()),
            a.checked_sub(b)
        );
        prop_assert_eq!(n(a).cmp(&n(b)), a.cmp(&b));
        prop_assert_eq!(u128::try_from(&n(a).shl_vartime(s)), Ok(a << s));
        prop_assert_eq!(u128::try_from(&n(a << 64 | b).shr_vartime(s)), Ok((a << 64 | b) >> s));
        prop_assert_eq!(n(a).bits(), usize::try_from(128 - a.leading_zeros()).unwrap());
        for i in 0..128 {
            prop_assert_eq!(n(a).bit_vartime(i), (a >> i) & 1 == 1);
        }
    }

    /// The commutative semiring laws, on numbers of several limbs.
    #[test]
    fn semiring(a in natural(5), b in natural(5), c in natural(5)) {
        let zero = BigUint::zero();
        let one = BigUint::from(1u64);
        prop_assert_eq!(a.add_vartime(&b), b.add_vartime(&a));
        prop_assert_eq!(a.mul_vartime(&b), b.mul_vartime(&a));
        prop_assert_eq!(
            a.add_vartime(&b).add_vartime(&c),
            a.add_vartime(&b.add_vartime(&c))
        );
        prop_assert_eq!(
            a.mul_vartime(&b).mul_vartime(&c),
            a.mul_vartime(&b.mul_vartime(&c))
        );
        prop_assert_eq!(
            a.mul_vartime(&b.add_vartime(&c)),
            a.mul_vartime(&b).add_vartime(&a.mul_vartime(&c))
        );
        prop_assert_eq!(&a.add_vartime(&zero), &a);
        prop_assert_eq!(&a.mul_vartime(&one), &a);
        prop_assert_eq!(a.mul_vartime(&zero), zero);
    }

    /// Subtraction inverts addition, and is refused below zero; the order
    /// agrees with it.
    #[test]
    fn subtraction(a in natural(5), b in natural(5)) {
        let sum = a.add_vartime(&b);
        prop_assert_eq!(sum.sub_vartime_opt(&b), Some(a.clone()));
        prop_assert_eq!(sum.sub_vartime_opt(&a), Some(b.clone()));
        match a.sub_vartime_opt(&b) {
            Some(d) => {
                prop_assert!(a >= b);
                prop_assert_eq!(d.add_vartime(&b), a);
            }
            None => prop_assert!(a < b),
        }
    }

    /// Shifts are multiplication and floor division by powers of two.
    #[test]
    fn shifts(a in natural(4), s in 0usize..200) {
        let power = BigUint::from(1u64).shl_vartime(s);
        prop_assert_eq!(power.bits(), s + 1);
        prop_assert_eq!(a.shl_vartime(s), a.mul_vartime(&power));
        prop_assert_eq!(a.shl_vartime(s).shr_vartime(s), a.clone());
        // a >> s is the floor: (a >> s) 2^s <= a < ((a >> s) + 1) 2^s.
        let q = a.shr_vartime(s);
        prop_assert!(q.mul_vartime(&power) <= a);
        prop_assert!(q.add_vartime(&BigUint::from(1u64)).mul_vartime(&power) > a);
    }

    /// The encoding is canonical and round-trips: the minimal bytes give
    /// the number back, have no leading zero, and are `byte_len` long;
    /// padding to a length and decoding agree.
    #[test]
    fn encoding(bytes in prop::collection::vec(any::<u8>(), 0..80), pad in 0usize..10) {
        let a = BigUint::from_be_bytes(&bytes);
        let minimal = a.encode();
        prop_assert_eq!(minimal.first().copied().unwrap_or(1) != 0, true);
        prop_assert_eq!(minimal.len(), a.byte_len());
        prop_assert_eq!(BigUint::from_be_bytes(&minimal), a.clone());
        let padded = a.to_be_bytes_padded_opt(minimal.len() + pad).unwrap();
        prop_assert_eq!(BigUint::from_be_bytes(&padded), a.clone());
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        prop_assert_eq!(&minimal[..], &bytes[first..]);
    }

    /// Division against `u128`.
    #[test]
    fn division_against_u128(a in any::<u128>(), b in any::<u128>()) {
        let got = n(a).div_rem_vartime(&n(b));
        if let (Some(q), Some(r)) = (a.checked_div(b), a.checked_rem(b)) {
            let (bq, br) = got.unwrap();
            prop_assert_eq!(u128::try_from(&bq), Ok(q));
            prop_assert_eq!(u128::try_from(&br), Ok(r));
        } else {
            prop_assert_eq!(got, Err(DivisionByZero));
        }
    }

    /// The division law on numbers of several limbs: `a = q b + r` and
    /// `r < b`, which determine `q` and `r`.
    #[test]
    fn division_law(a in natural(8), b in natural(5)) {
        prop_assume!(!b.is_zero().to_bool_vartime());
        let (q, r) = a.div_rem_vartime(&b).unwrap();
        prop_assert!(r < b);
        prop_assert_eq!(q.mul_vartime(&b).add_vartime(&r), a);
    }
}

/// Division by zero is an error, whatever the dividend.
#[test]
fn division_by_zero() {
    for a in [
        BigUint::zero(),
        BigUint::from(7u64),
        BigUint::from(u128::MAX),
    ] {
        assert_eq!(a.div_rem_vartime(&BigUint::zero()), Err(DivisionByZero));
    }
    assert_eq!(DivisionByZero.to_string(), "division by zero");
}

/// The division law on every number of these limbs: dividends of up to
/// four limbs and divisors of two or three, each limb one of the values
/// where Algorithm D's estimate and its add-back step (D6) happen, which
/// random limbs almost never reach (Knuth puts the add-back's
/// probability near `2 / 2^64`).
#[test]
fn division_on_awkward_limbs() {
    const LIMBS: [u64; 5] = [0, 1, 1 << 63, (1 << 63) - 1, u64::MAX];
    let number = |digits: &[usize]| {
        let bytes: Vec<u8> = digits
            .iter()
            .flat_map(|&i| LIMBS[i].to_be_bytes())
            .collect();
        BigUint::from_be_bytes(&bytes)
    };
    let mut divisions = 0;
    for a in 0..LIMBS.len().pow(4) {
        let a_digits: Vec<usize> = (0..4)
            .map(|k| (a / LIMBS.len().pow(k)) % LIMBS.len())
            .collect();
        let dividend = number(&a_digits);
        for len in [2, 3] {
            for b in 0..LIMBS.len().pow(len) {
                let b_digits: Vec<usize> = (0..len)
                    .map(|k| (b / LIMBS.len().pow(k)) % LIMBS.len())
                    .collect();
                let divisor = number(&b_digits);
                if divisor.is_zero().to_bool_vartime() {
                    continue;
                }
                let (q, r) = dividend.div_rem_vartime(&divisor).unwrap();
                assert!(r < divisor);
                assert_eq!(q.mul_vartime(&divisor).add_vartime(&r), dividend);
                divisions += 1;
            }
        }
    }
    assert!(divisions > 80_000);
}

/// Hexadecimal digits, most significant first, in either case: known
/// values, every length up to two limbs, and the rejections.
#[test]
fn from_hex() {
    assert_eq!(BigUint::from_hex("ff").ok(), Some(n(255)));
    assert_eq!(BigUint::from_hex("FF").ok(), Some(n(255)));
    assert_eq!(BigUint::from_hex("0").ok(), Some(BigUint::zero()));
    assert_eq!(BigUint::from_hex("000a").ok(), Some(n(10)));
    assert_eq!(
        BigUint::from_hex("10000000000000000").ok(),
        Some(n(1 << 64))
    );
    assert_eq!(
        BigUint::from_hex("ffffffffffffffffffffffffffffffff").ok(),
        Some(n(u128::MAX))
    );
    for bad in ["", "0x1f", "g", "12 34", "\u{e9}"] {
        assert_eq!(BigUint::from_hex(bad).ok(), None, "{bad:?}");
    }
}

proptest! {
    /// Parsing a number's hexadecimal digits gives the number back.
    #[test]
    fn hex_round_trip(a in any::<u128>()) {
        prop_assert_eq!(BigUint::from_hex(&format!("{a:x}")).ok(), Some(n(a)));
        prop_assert_eq!(BigUint::from_hex(&format!("{a:040X}")).ok(), Some(n(a)));
    }

    /// The remainder is the one of the division.
    #[test]
    fn remainder(a in natural(6), b in natural(4)) {
        match a.div_rem_vartime(&b) {
            Ok((_, r)) => prop_assert_eq!(a.rem_vartime(&b), Ok(r)),
            Err(e) => prop_assert_eq!(a.rem_vartime(&b), Err(e)),
        }
    }
}

#[test]
fn remainder_by_zero() {
    assert_eq!(n(7).rem_vartime(&BigUint::zero()), Err(DivisionByZero));
    assert_eq!(n(7).rem_vartime(&n(3)), Ok(n(1)));
}

/// A negative DER `INTEGER` is no natural number; zero converts.
#[test]
fn integers() {
    let minus = Integer::from(-5i64);
    assert_eq!(BigUint::try_from(&minus), Err(NegativeInteger));
    assert_eq!(NegativeInteger.to_string(), "negative integer");
    assert_eq!(BigUint::try_from(&Integer::from(0i64)), Ok(BigUint::zero()));
    assert_eq!(Natural::from(&BigUint::zero()), Natural::from_be_bytes(&[]));
}

proptest! {
    /// The conversions with the DER types are a bijection on the naturals:
    /// round trips through `Natural`, through `Integer`, and through the
    /// DER encoding of an unsigned `INTEGER`, give the number back, and
    /// they commute with the encoding (the square of AGENTS.md).
    #[test]
    fn der_round_trips(a in natural(20)) {
        let nat = Natural::from(&a);
        prop_assert_eq!(nat.as_be_bytes(), &a.encode()[..]);
        prop_assert_eq!(BigUint::from(&nat), a.clone());
        let int = Integer::from(&a);
        prop_assert!(!int.is_negative());
        prop_assert_eq!(int.magnitude(), &a.encode()[..]);
        prop_assert_eq!(BigUint::try_from(&int), Ok(a.clone()));
        let der = encode(&Unsigned, &nat);
        let back: Natural = decode(&Unsigned, &der).unwrap();
        prop_assert_eq!(BigUint::from(&back), a);
    }
}

/// The canonical form of a numeral: lower case, without leading zeros,
/// `"0"` when nothing is left. It is `to . from`, the idempotent whose
/// fixed points are the canonical numerals.
fn canonical(numeral: &str) -> String {
    let lower = numeral.to_ascii_lowercase();
    let digits = lower.trim_start_matches('0');
    if digits.is_empty() {
        String::from("0")
    } else {
        String::from(digits)
    }
}

/// The hexadecimal digits of bytes, two a byte: the homomorphism of free
/// monoids from base 256 to base 16.
fn hex_of_bytes(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        // Writing to a `String` cannot fail.
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The readers refuse what is not a numeral: no digit, a sign, a prefix, a
/// space, a letter of another base, a digit that is not ASCII.
#[test]
fn numeral_rejections() {
    for bad in ["", "0x1f", "g", "12 34", "-1", "+1", "\u{e9}", "\u{661}"] {
        assert_eq!(BigUint::from_hex(bad), Err(InvalidNumeral), "{bad:?}");
    }
    for bad in ["", "1a", "12 34", "-1", "+1", "1_000", "\u{661}"] {
        assert_eq!(BigUint::from_decimal(bad), Err(InvalidNumeral), "{bad:?}");
    }
    assert_eq!(InvalidNumeral.to_string(), "invalid numeral");
}

/// Zero's numerals are `"0"`, its encoding is empty, and both readers read
/// it back.
#[test]
fn zero_numerals() {
    assert_eq!(BigUint::zero().to_hex(), "0");
    assert_eq!(BigUint::zero().to_decimal(), "0");
    assert_eq!(BigUint::decode(&[]), Ok(BigUint::zero()));
    assert_eq!(BigUint::from_decimal("000"), Ok(BigUint::zero()));
}

/// The canonical decoding refuses a leading zero byte, which the lenient
/// reader accepts: the one place the two differ.
#[test]
fn decode_refuses_leading_zero() {
    assert_eq!(BigUint::decode(&[0]), Err(InvalidEncoding));
    assert_eq!(BigUint::decode(&[0, 1]), Err(InvalidEncoding));
    assert_eq!(BigUint::from_be_bytes(&[0, 1]), n(1));
    assert_eq!(BigUint::decode(&[1, 0]), Ok(n(256)));
}

/// A number overflows each machine word at the word's first power of two,
/// and not one below it.
#[test]
fn word_boundaries() {
    let two = |k: usize| BigUint::from(1u64).shl_vartime(k);
    let below = |k: usize| two(k).sub_vartime_opt(&n(1)).unwrap();
    assert_eq!(u8::try_from(&below(8)), Ok(u8::MAX));
    assert_eq!(u8::try_from(&two(8)), Err(WordOverflow));
    assert_eq!(u16::try_from(&below(16)), Ok(u16::MAX));
    assert_eq!(u16::try_from(&two(16)), Err(WordOverflow));
    assert_eq!(u32::try_from(&below(32)), Ok(u32::MAX));
    assert_eq!(u32::try_from(&two(32)), Err(WordOverflow));
    assert_eq!(u64::try_from(&below(64)), Ok(u64::MAX));
    assert_eq!(u64::try_from(&two(64)), Err(WordOverflow));
    assert_eq!(u128::try_from(&below(128)), Ok(u128::MAX));
    assert_eq!(u128::try_from(&two(128)), Err(WordOverflow));
    assert_eq!(
        WordOverflow.to_string(),
        "number too large for the machine word"
    );
}

proptest! {
    /// Each inclusion of a machine word is inverted by its retraction, and
    /// the inclusions commute with the widenings of the words.
    #[test]
    fn machine_words(
        a8 in any::<u8>(),
        a16 in any::<u16>(),
        a32 in any::<u32>(),
        a64 in any::<u64>(),
        a128 in any::<u128>(),
    ) {
        prop_assert_eq!(u8::try_from(&BigUint::from(a8)), Ok(a8));
        prop_assert_eq!(u16::try_from(&BigUint::from(a16)), Ok(a16));
        prop_assert_eq!(u32::try_from(&BigUint::from(a32)), Ok(a32));
        prop_assert_eq!(u64::try_from(&BigUint::from(a64)), Ok(a64));
        prop_assert_eq!(u128::try_from(&BigUint::from(a128)), Ok(a128));
        prop_assert_eq!(BigUint::from(a8), n(u128::from(a8)));
        prop_assert_eq!(BigUint::from(a16), n(u128::from(a16)));
        prop_assert_eq!(BigUint::from(a32), n(u128::from(a32)));
        prop_assert_eq!(BigUint::from(a64), n(u128::from(a64)));
    }

    /// The retraction is defined exactly on the image: a number converts to
    /// a `u128` if and only if it has at most 128 bits, and then back to
    /// itself.
    #[test]
    fn word_retraction(a in natural(4)) {
        match u128::try_from(&a) {
            Ok(w) => {
                prop_assert!(a.bits() <= 128);
                prop_assert_eq!(n(w), a);
            }
            Err(WordOverflow) => prop_assert!(a.bits() > 128),
        }
    }

    /// The inclusion is additive: the sum of two words, which a `u128`
    /// holds, is the sum of their numbers.
    #[test]
    fn inclusion_is_additive(a in any::<u64>(), b in any::<u64>()) {
        prop_assert_eq!(
            BigUint::from(a).add_vartime(&BigUint::from(b)),
            n(u128::from(a) + u128::from(b))
        );
    }

    /// The canonical encoding: decoding inverts it, and only its own bytes
    /// decode (canonicity), on any bytes.
    #[test]
    fn canonical_encoding(
        a in natural(6),
        bytes in prop::collection::vec(any::<u8>(), 0..60),
    ) {
        prop_assert_eq!(BigUint::decode(&a.encode()), Ok(a.clone()));
        if let Ok(x) = BigUint::decode(&bytes) {
            prop_assert_eq!(x.encode(), bytes);
        }
    }

    /// The hexadecimal writer against the standard library's, its round
    /// trip, and the reader's canonicalisation.
    #[test]
    fn hexadecimal(a in any::<u128>(), b in natural(6), s in "[0-9a-fA-F]{1,40}") {
        prop_assert_eq!(n(a).to_hex(), format!("{a:x}"));
        prop_assert_eq!(BigUint::from_hex(&b.to_hex()), Ok(b.clone()));
        prop_assert_eq!(canonical(&b.to_hex()), b.to_hex());
        prop_assert_eq!(BigUint::from_hex(&s).unwrap().to_hex(), canonical(&s));
    }

    /// The decimal writer against the standard library's, its round trip,
    /// and the reader's canonicalisation.
    #[test]
    fn decimal(a in any::<u128>(), b in natural(6), s in "[0-9]{1,60}") {
        prop_assert_eq!(n(a).to_decimal(), a.to_string());
        prop_assert_eq!(BigUint::from_decimal(&a.to_string()), Ok(n(a)));
        prop_assert_eq!(BigUint::from_decimal(&b.to_decimal()), Ok(b.clone()));
        prop_assert_eq!(
            BigUint::from_decimal(&s).unwrap().to_decimal(),
            canonical(&s)
        );
    }

    /// Changing base commutes with evaluation: the hexadecimal numeral of a
    /// number is the hexadecimal of its bytes, canonicalised (a byte below
    /// 16 gives a leading zero digit).
    #[test]
    fn base_change(a in natural(6)) {
        prop_assert_eq!(a.to_hex(), canonical(&hex_of_bytes(&a.encode())));
    }
}

proptest! {
    /// The neutral elements: `x + 0 = x`, `x 1 = x`, `0 x = 0`, and
    /// `is_zero` holds exactly at zero.
    #[test]
    fn neutral_elements(x in natural(6)) {
        prop_assert_eq!(x.add_vartime(&BigUint::zero()), x.clone());
        prop_assert_eq!(x.mul_vartime(&BigUint::one()), x.clone());
        prop_assert_eq!(BigUint::zero().mul_vartime(&x), BigUint::zero());
        prop_assert_eq!(
            x.is_zero().to_bool_vartime(),
            x == BigUint::zero()
        );
    }
}

/// Euclid's edges: `gcd(a, 0) = a`, coprime and non-coprime inverses, and
/// the inverse modulo 1 and 0.
#[test]
fn gcd_and_inverse_edges() {
    let n = |v: u64| BigUint::from(v);
    let gcds = [((0, 0), 0), ((12, 0), 12), ((0, 12), 12), ((12, 18), 6)];
    for ((a, b), exp_gcd) in gcds {
        assert_eq!(n(a).gcd_vartime(&n(b)), n(exp_gcd), "gcd({a}, {b})");
    }
    let inverses = [
        ((3, 7), Some(5)),
        ((6, 9), None),
        ((5, 1), Some(0)),
        ((5, 0), None),
        ((0, 7), None),
    ];
    for ((a, m), exp_inverse) in inverses {
        let inverse = n(a).inverse_mod_vartime_opt(&n(m));
        assert_eq!(inverse, exp_inverse.map(n), "{a}^-1 mod {m}");
    }
}

proptest! {
    /// The gcd is commutative, divides both, and is the largest such: `a / g`
    /// and `b / g` are coprime.
    #[test]
    fn gcd_laws(a in natural(6), b in natural(6)) {
        let g = a.gcd_vartime(&b);
        prop_assert_eq!(&g, &b.gcd_vartime(&a));
        if !g.is_zero().to_bool_vartime() {
            let (qa, ra) = a.div_rem_vartime(&g).unwrap();
            let (qb, rb) = b.div_rem_vartime(&g).unwrap();
            prop_assert!((ra.is_zero() & rb.is_zero()).to_bool_vartime());
            prop_assert_eq!(qa.gcd_vartime(&qb), BigUint::one());
        }
    }

    /// An inverse exists exactly when the gcd is 1 (or the modulus is 1), is
    /// below the modulus, and is one: `a x = 1 mod m`.
    #[test]
    fn inverse_laws(a in natural(6), m in natural(6)) {
        let one = BigUint::one();
        let g = a.gcd_vartime(&m);
        let unit = g == one || m == one;
        match a.inverse_mod_vartime_opt(&m) {
            Some(x) => {
                prop_assert!(unit);
                prop_assert!(x < m);
                let product = a.mul_vartime(&x).rem_vartime(&m);
                prop_assert_eq!(product, one.rem_vartime(&m));
            }
            None => prop_assert!(m.is_zero().to_bool_vartime() || !unit),
        }
    }
}
