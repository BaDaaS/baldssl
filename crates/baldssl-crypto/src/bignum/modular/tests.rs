//! Montgomery arithmetic against the schoolbook reduction, its laws, and
//! Fermat's little theorem on primes from the standards.

use proptest::prelude::*;

use super::{Modulus, ModulusError};
use crate::{
    algebra::natural::{NaturalVartime, SemiringVartime},
    bignum::BigUint,
};

/// The 2048-bit MODP prime of [RFC 3526, section 3][rfc3526-3],
/// `2^2048 - 2^1984 - 1 + 2^64 (floor(2^1918 pi) + 124476)`, as the RFC
/// prints it.
///
/// [rfc3526-3]: https://www.rfc-editor.org/rfc/rfc3526#section-3
const MODP_2048: [&str; 8] = [
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74",
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437",
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed",
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05",
    "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb",
    "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b",
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718",
    "3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff",
];

/// P-256's field prime, `2^256 - 2^224 + 2^192 + 2^96 - 1` ([SEC 2],
/// section 2.4.2).
///
/// [SEC 2]: https://www.secg.org/sec2-v2.pdf
const P256: &str =
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";

fn from_hex(h: &str) -> BigUint {
    let bytes: Vec<u8> = (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect();
    BigUint::from_be_bytes(&bytes)
}

/// `a mod n`, by division: the reference.
fn rem(a: &BigUint, n: &BigUint) -> BigUint {
    a.div_rem_vartime(n).unwrap().1
}

/// An odd modulus of up to `limbs` limbs, at least 3.
fn odd_modulus(limbs: usize) -> impl Strategy<Value = BigUint> {
    prop::collection::vec(any::<u8>(), 1..=8 * limbs).prop_map(|mut b| {
        if let Some(last) = b.last_mut() {
            *last |= 1;
        }
        let n = BigUint::from_be_bytes(&b);
        if n < BigUint::from_u64(3) {
            BigUint::from_u64(3)
        } else {
            n
        }
    })
}

fn natural(limbs: usize) -> impl Strategy<Value = BigUint> {
    prop::collection::vec(any::<u8>(), 0..=8 * limbs)
        .prop_map(|b| BigUint::from_be_bytes(&b))
}

/// `x^e mod n` by repeated multiplication of `u128`s, for small values.
fn pow_u128(x: u128, e: u32, n: u128) -> u128 {
    (0..e).fold(1 % n, |acc, _| acc * (x % n) % n)
}

#[test]
fn errors() {
    for n in [0u64, 1, 2] {
        assert_eq!(
            Modulus::new(&BigUint::from_u64(n)).err(),
            Some(ModulusError::TooSmall),
            "{n}"
        );
    }
    for n in [4u64, 10, 1 << 40] {
        assert_eq!(
            Modulus::new(&BigUint::from_u64(n)).err(),
            Some(ModulusError::Even),
            "{n}"
        );
    }
    assert_eq!(ModulusError::Even.to_string(), "even modulus");
    assert!(Modulus::new(&BigUint::from_u64(3)).is_ok());
}

/// Fermat's little theorem, `x^(p - 1) = 1` modulo a prime `p`, and
/// `x^p = x`, on primes from the standards: a known answer for the whole
/// of the exponentiation.
#[test]
fn fermat() {
    let modp = from_hex(&MODP_2048.concat());
    assert_eq!(modp.bits(), 2048);
    for p in [from_hex(P256), modp] {
        let m = Modulus::new(&p).unwrap();
        let one = BigUint::from_u64(1);
        let p_minus_1 = p.sub_vartime_opt(&one).unwrap();
        for x in [2u64, 3, 65_537] {
            let r = m.residue(&BigUint::from_u64(x));
            assert_eq!(m.value_of(&m.pow_vartime(&r, &p_minus_1)), one);
            assert_eq!(m.value_of(&m.pow_ct(&r, &p_minus_1, p.bits())), one);
            assert_eq!(
                m.value_of(&m.pow_ct(&r, &p, p.bits())),
                BigUint::from_u64(x)
            );
        }
    }
}

/// The edges: 0, 1 and `n - 1` survive the round trip; `(n - 1)^2 = 1`;
/// `x - x = 0`; and inputs at or above `n` are reduced.
#[test]
fn edges() {
    let n = from_hex(P256);
    let m = Modulus::new(&n).unwrap();
    let one = BigUint::from_u64(1);
    let n_minus_1 = n.sub_vartime_opt(&one).unwrap();
    for a in [BigUint::zero(), one.clone(), n_minus_1.clone()] {
        assert_eq!(m.value_of(&m.residue(&a)), a);
    }
    let minus_one = m.residue(&n_minus_1);
    assert_eq!(m.value_of(&m.mul_ct(&minus_one, &minus_one)), one);
    assert_eq!(
        m.value_of(&m.sub_ct(&minus_one, &minus_one)),
        BigUint::zero()
    );
    assert_eq!(m.value_of(&m.add_ct(&minus_one, &m.one())), BigUint::zero());
    assert_eq!(m.value_of(&m.residue(&n)), BigUint::zero());
    assert_eq!(m.value_of(&m.residue(&n.add_vartime(&one))), one);
    assert_eq!(format!("{:?}", m.one()), "Residue(4 limbs)");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Montgomery form is a ring isomorphism from Z/n: every operation,
    /// mapped back, is the schoolbook one reduced modulo `n`.
    #[test]
    fn isomorphism(n in odd_modulus(6), a in natural(8), b in natural(8)) {
        let m = Modulus::new(&n).unwrap();
        let (x, y) = (m.residue(&a), m.residue(&b));
        prop_assert_eq!(m.value_of(&x), rem(&a, &n));
        prop_assert_eq!(m.value_of(&m.mul_ct(&x, &y)), rem(&a.mul_vartime(&b), &n));
        prop_assert_eq!(m.value_of(&m.add_ct(&x, &y)), rem(&a.add_vartime(&b), &n));
        // a - b = a + (n - b mod n), in the naturals.
        let neg_b = n.sub_vartime_opt(&rem(&b, &n)).unwrap();
        prop_assert_eq!(m.value_of(&m.sub_ct(&x, &y)), rem(&a.add_vartime(&neg_b), &n));
    }

    /// Exponentiation: `x^(a + b) = x^a x^b`, and the constant-time ladder
    /// agrees with square-and-multiply.
    #[test]
    fn exponents(n in odd_modulus(4), x in natural(4), a in natural(2), b in natural(2)) {
        let m = Modulus::new(&n).unwrap();
        let r = m.residue(&x);
        let bits = 2 * 64 + 1;
        let lhs = m.pow_ct(&r, &a.add_vartime(&b), bits);
        let rhs = m.mul_ct(&m.pow_ct(&r, &a, bits), &m.pow_ct(&r, &b, bits));
        prop_assert_eq!(m.value_of(&lhs), m.value_of(&rhs));
        prop_assert_eq!(m.value_of(&m.pow_vartime(&r, &a)), m.value_of(&m.pow_ct(&r, &a, bits)));
    }

    /// Against `u128` on small values.
    #[test]
    fn against_u128(n in 3u64.., x in any::<u64>(), e in 0u32..300) {
        let n = n | 1;
        let m = Modulus::new(&BigUint::from_u64(n)).unwrap();
        let r = m.residue(&BigUint::from_u64(x));
        let expected = pow_u128(u128::from(x), e, u128::from(n));
        let e_big = BigUint::from_u64(u64::from(e));
        prop_assert_eq!(m.value_of(&m.pow_vartime(&r, &e_big)).to_u128_opt(), Some(expected));
        prop_assert_eq!(m.value_of(&m.pow_ct(&r, &e_big, 9)).to_u128_opt(), Some(expected));
    }
}
