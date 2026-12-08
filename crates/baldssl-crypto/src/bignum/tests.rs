//! `BigUint` against `u128` on small values, and its laws on large ones.

use proptest::prelude::*;

use baldssl_core::der::{
    Integer,
    syntax::{Natural, Unsigned, decode, encode},
};

use super::{BigUint, NegativeInteger};
use crate::algebra::{
    laws,
    natural::{DivisionByZero, NaturalVartime, SemiringVartime},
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
    assert!(BigUint::zero().is_zero());
    assert_eq!(BigUint::zero().bits(), 0);
    assert_eq!(BigUint::zero().to_be_bytes(), Vec::<u8>::new());
    assert_eq!(BigUint::from_u64(1).bits(), 1);
    for k in 1..6 {
        let ones = BigUint::from_be_bytes(&vec![0xff; 8 * k]);
        let carried = ones.add_vartime(&BigUint::from_u64(1));
        let mut expected = vec![1u8];
        expected.extend(vec![0u8; 8 * k]);
        assert_eq!(carried.to_be_bytes(), expected, "{k} limbs");
        assert_eq!(carried.bits(), 64 * k + 1);
        assert_eq!(carried.sub_vartime_opt(&BigUint::from_u64(1)), Some(ones));
    }
    // (2^k - 1)^2 = 2^(2k) - 2^(k + 1) + 1, for k not a multiple of 64:
    // a product whose carries run through every limb.
    let one = BigUint::from_u64(1);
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
    assert_eq!(BigUint::from_be_bytes(&[0, 0, 1, 2]).to_be_bytes(), [1, 2]);
    assert_eq!(BigUint::from_be_bytes(&[0; 20]), BigUint::zero());
    assert_eq!(
        BigUint::from_u64(0x0102).to_be_bytes_padded_opt(4),
        Some(vec![0, 0, 1, 2])
    );
    assert_eq!(BigUint::from_u64(0x0102).to_be_bytes_padded_opt(1), None);
    assert_eq!(
        BigUint::from_u64(1).sub_vartime_opt(&BigUint::from_u64(2)),
        None
    );
    assert_eq!(
        format!("{:?}", BigUint::from_u64(0x1234)),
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
        prop_assert_eq!(n(a).add_vartime(&n(b)).to_u128_opt(), Some(a + b));
        prop_assert_eq!(n(a).mul_vartime(&n(b)).to_u128_opt(), Some(a * b));
        prop_assert_eq!(
            n(a).sub_vartime_opt(&n(b)).and_then(|d| d.to_u128_opt()),
            a.checked_sub(b)
        );
        prop_assert_eq!(n(a).cmp(&n(b)), a.cmp(&b));
        prop_assert_eq!(n(a).shl_vartime(s).to_u128_opt(), Some(a << s));
        prop_assert_eq!(n(a << 64 | b).shr_vartime(s).to_u128_opt(), Some((a << 64 | b) >> s));
        prop_assert_eq!(n(a).bits(), usize::try_from(128 - a.leading_zeros()).unwrap());
        for i in 0..128 {
            prop_assert_eq!(n(a).bit_vartime(i), (a >> i) & 1 == 1);
        }
    }

    /// The commutative semiring laws ([`laws::semiring_vartime`]), on
    /// numbers of several limbs.
    #[test]
    fn semiring(a in natural(5), b in natural(5), c in natural(5)) {
        laws::semiring_vartime(&a, &b, &c);
    }

    /// The laws of the naturals ([`laws::natural_vartime`]): subtraction as
    /// the witness of the order, Euclidean division, the shifts and the
    /// binary representation, on numbers of several limbs, with divisors
    /// longer and shorter than the dividend, and shifts past their length.
    #[test]
    fn natural_laws(a in natural(8), b in natural(5), s in 0usize..600) {
        laws::natural_vartime(&a, &b, s);
        laws::natural_vartime(&b, &a, s);
    }

    /// The same laws where the order and the division meet their edge: a
    /// divisor equal to the dividend, and zero on either side.
    #[test]
    fn natural_laws_edges(a in natural(5), s in 0usize..200) {
        let zero = BigUint::zero();
        laws::natural_vartime(&a, &a, s);
        laws::natural_vartime(&a, &zero, s);
        laws::natural_vartime(&zero, &a, s);
    }

    /// The encoding is canonical and round-trips: the minimal bytes give
    /// the number back, have no leading zero, and are `byte_len` long;
    /// padding to a length and decoding agree.
    #[test]
    fn encoding(bytes in prop::collection::vec(any::<u8>(), 0..80), pad in 0usize..10) {
        let a = BigUint::from_be_bytes(&bytes);
        let minimal = a.to_be_bytes();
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
            prop_assert_eq!(bq.to_u128_opt(), Some(q));
            prop_assert_eq!(br.to_u128_opt(), Some(r));
        } else {
            prop_assert_eq!(got, Err(DivisionByZero));
        }
    }
}

/// Division by zero is an error, whatever the dividend.
#[test]
fn division_by_zero() {
    for a in [
        BigUint::zero(),
        BigUint::from_u64(7),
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
                if divisor.is_zero() {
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
    assert_eq!(BigUint::from_hex_opt("ff"), Some(n(255)));
    assert_eq!(BigUint::from_hex_opt("FF"), Some(n(255)));
    assert_eq!(BigUint::from_hex_opt("0"), Some(BigUint::zero()));
    assert_eq!(BigUint::from_hex_opt("000a"), Some(n(10)));
    assert_eq!(BigUint::from_hex_opt("10000000000000000"), Some(n(1 << 64)));
    assert_eq!(
        BigUint::from_hex_opt("ffffffffffffffffffffffffffffffff"),
        Some(n(u128::MAX))
    );
    for bad in ["", "0x1f", "g", "12 34", "\u{e9}"] {
        assert_eq!(BigUint::from_hex_opt(bad), None, "{bad:?}");
    }
}

proptest! {
    /// Parsing a number's hexadecimal digits gives the number back.
    #[test]
    fn hex_round_trip(a in any::<u128>()) {
        prop_assert_eq!(BigUint::from_hex_opt(&format!("{a:x}")), Some(n(a)));
        prop_assert_eq!(BigUint::from_hex_opt(&format!("{a:040X}")), Some(n(a)));
    }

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
        prop_assert_eq!(nat.as_be_bytes(), &a.to_be_bytes()[..]);
        prop_assert_eq!(BigUint::from(&nat), a.clone());
        let int = Integer::from(&a);
        prop_assert!(!int.is_negative());
        prop_assert_eq!(int.magnitude(), &a.to_be_bytes()[..]);
        prop_assert_eq!(BigUint::try_from(&int), Ok(a.clone()));
        let der = encode(&Unsigned, &nat);
        let back: Natural = decode(&Unsigned, &der).unwrap();
        prop_assert_eq!(BigUint::from(&back), a);
    }
}

/// Euclid's edges: `gcd(a, 0) = a`, coprime and non-coprime inverses, and
/// the inverse modulo 1 and 0.
#[test]
fn gcd_and_inverse_edges() {
    let n = BigUint::from_u64;
    assert_eq!(n(0).gcd_vartime(&n(0)), n(0));
    assert_eq!(n(12).gcd_vartime(&n(0)), n(12));
    assert_eq!(n(0).gcd_vartime(&n(12)), n(12));
    assert_eq!(n(12).gcd_vartime(&n(18)), n(6));
    assert_eq!(n(3).inverse_mod_vartime_opt(&n(7)), Some(n(5)));
    assert_eq!(n(6).inverse_mod_vartime_opt(&n(9)), None);
    assert_eq!(n(5).inverse_mod_vartime_opt(&n(1)), Some(n(0)));
    assert_eq!(n(5).inverse_mod_vartime_opt(&n(0)), None);
    assert_eq!(n(0).inverse_mod_vartime_opt(&n(7)), None);
}

proptest! {
    /// The laws of the gcd and the inverse ([`laws::euclidean_vartime`]):
    /// the gcd divides both and is the largest such, as `a / g` and `b / g`
    /// are coprime; an inverse exists exactly when the gcd is 1, and is one.
    #[test]
    fn gcd_and_inverse(a in natural(6), b in natural(6)) {
        laws::euclidean_vartime(&a, &b);
        laws::euclidean_vartime(&b, &a);
    }

    /// The same laws on small numbers, where common factors are frequent
    /// and the inverse often does not exist.
    #[test]
    fn gcd_and_inverse_small(a in 0u64..200, b in 0u64..200) {
        laws::euclidean_vartime(&BigUint::from_u64(a), &BigUint::from_u64(b));
    }
}
