//! `BigUint` against `u128` on small values, and its laws on large ones.

use proptest::prelude::*;

use baldssl_core::der::{
    Integer,
    syntax::{Natural, Unsigned, decode, encode},
};

use super::{BigUint, DivisionByZero, NegativeInteger};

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

    /// The commutative semiring laws, on numbers of several limbs.
    #[test]
    fn semiring(a in natural(5), b in natural(5), c in natural(5)) {
        let zero = BigUint::zero();
        let one = BigUint::from_u64(1);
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
        let power = BigUint::from_u64(1).shl_vartime(s);
        prop_assert_eq!(power.bits(), s + 1);
        prop_assert_eq!(a.shl_vartime(s), a.mul_vartime(&power));
        prop_assert_eq!(a.shl_vartime(s).shr_vartime(s), a.clone());
        // a >> s is the floor: (a >> s) 2^s <= a < ((a >> s) + 1) 2^s.
        let q = a.shr_vartime(s);
        prop_assert!(q.mul_vartime(&power) <= a);
        prop_assert!(q.add_vartime(&BigUint::from_u64(1)).mul_vartime(&power) > a);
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

    /// The division law on numbers of several limbs: `a = q b + r` and
    /// `r < b`, which determine `q` and `r`.
    #[test]
    fn division_law(a in natural(8), b in natural(5)) {
        prop_assume!(!b.is_zero());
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
    /// The gcd divides both and is the largest such: `a / g` and `b / g`
    /// are coprime. An inverse exists exactly when the gcd is 1, and is
    /// one.
    #[test]
    fn gcd_and_inverse(a in natural(6), b in natural(6)) {
        let g = a.gcd_vartime(&b);
        prop_assert_eq!(g.clone(), b.gcd_vartime(&a));
        if !g.is_zero() {
            let (qa, ra) = a.div_rem_vartime(&g).unwrap();
            let (qb, rb) = b.div_rem_vartime(&g).unwrap();
            prop_assert!(ra.is_zero() && rb.is_zero());
            prop_assert_eq!(qa.gcd_vartime(&qb), BigUint::from_u64(1));
        }
        let one = BigUint::from_u64(1);
        match a.inverse_mod_vartime_opt(&b) {
            Some(x) => {
                prop_assert!(g == one || b == one);
                prop_assert!(x < b);
                prop_assert_eq!(a.mul_vartime(&x).rem_vartime_opt(&b), one.rem_vartime_opt(&b));
            }
            None => prop_assert!(b.is_zero() || (g != one && b != one)),
        }
    }
}
