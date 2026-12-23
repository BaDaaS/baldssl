//! Montgomery arithmetic against the schoolbook reduction, its laws, and
//! Fermat's little theorem on primes from the standards.

use crate::ct::ChoiceVartime;
use proptest::prelude::*;

use super::{
    Modulus, ModulusError, ModulusMismatch, ModulusVartime, ResidueCt,
    ResidueVartime,
    kernel::{Portable, ResidueKernel},
};
use crate::{
    algebra::{
        laws,
        natural::{NaturalVartime, SemiringVartime},
        neutral::Zero,
    },
    bignum::BigUint,
    ct::{Choice, CtEq, CtSwap},
    numeral::{BigEndianBytes, FromHex},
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
    BigUint::from_hex(h).unwrap()
}

/// An odd modulus of up to `limbs` limbs, at least 3.
fn odd_modulus(limbs: usize) -> impl Strategy<Value = BigUint> {
    prop::collection::vec(any::<u8>(), 1..=8 * limbs).prop_map(|mut b| {
        if let Some(last) = b.last_mut() {
            *last |= 1;
        }
        let n = BigUint::from_be_bytes(&b);
        if n < BigUint::from(3u64) {
            BigUint::from(3u64)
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
            Modulus::new(&BigUint::from(n)).err(),
            Some(ModulusError::TooSmall),
            "{n}"
        );
    }
    for n in [4u64, 10, 1 << 40] {
        assert_eq!(
            Modulus::new(&BigUint::from(n)).err(),
            Some(ModulusError::Even),
            "{n}"
        );
    }
    assert_eq!(ModulusError::Even.to_string(), "even modulus");
    assert!(Modulus::new(&BigUint::from(3u64)).is_ok());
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
        let one = BigUint::from(1u64);
        let p_minus_1 = p.sub_vartime_opt(&one).unwrap();
        for x in [2u64, 3, 65_537] {
            let r = m.residue_vartime(&BigUint::from(x));
            assert_eq!(r.pow_vartime(&p_minus_1).to_biguint_vartime(), one);
            assert_eq!(
                r.pow_ct(&p_minus_1, p.bits()).to_biguint_vartime(),
                one
            );
            assert_eq!(
                r.pow_ct(&p, p.bits()).to_biguint_vartime(),
                BigUint::from(x)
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
    let one = BigUint::from(1u64);
    let n_minus_1 = n.sub_vartime_opt(&one).unwrap();
    for a in [BigUint::zero(), one.clone(), n_minus_1.clone()] {
        assert_eq!(m.residue_vartime(&a).to_biguint_vartime(), a);
    }
    let minus_one = m.residue_vartime(&n_minus_1);
    assert_eq!(
        minus_one.mul_ct(&minus_one).unwrap().to_biguint_vartime(),
        one
    );
    assert_eq!(
        minus_one.sub_ct(&minus_one).unwrap().to_biguint_vartime(),
        BigUint::zero()
    );
    assert_eq!(
        minus_one
            .add_ct(&minus_one.one())
            .unwrap()
            .to_biguint_vartime(),
        BigUint::zero()
    );
    assert_eq!(m.residue_vartime(&n).to_biguint_vartime(), BigUint::zero());
    assert_eq!(
        m.residue_vartime(&n.add_vartime(&one)).to_biguint_vartime(),
        one
    );
    assert_eq!(format!("{:?}", minus_one.one()), "Residue(4 limbs)");
}

/// Residues of two moduli never combine: a [`ModulusMismatch`], for moduli
/// of other widths and of the same width, where the limbs alone would give
/// a wrong value or index out of bounds.
#[test]
fn moduli_do_not_mix() {
    let small = Modulus::new(&BigUint::from(7u64)).unwrap();
    let other = Modulus::new(&BigUint::from(1_000_003u64)).unwrap();
    let big = Modulus::new(&from_hex(P256)).unwrap();
    let x = small.residue_vartime(&BigUint::from(3u64));
    for y in [
        other.residue_vartime(&BigUint::from(5u64)),
        big.residue_vartime(&BigUint::from(5u64)),
    ] {
        assert_eq!(x.add_ct(&y).err(), Some(ModulusMismatch));
        assert_eq!(x.sub_ct(&y).err(), Some(ModulusMismatch));
        assert_eq!(x.mul_ct(&y).err(), Some(ModulusMismatch));
        assert_eq!(y.mul_ct(&x).err(), Some(ModulusMismatch));
        assert!(!x.ct_eq(&y).to_bool_vartime());
    }
    assert_eq!(ModulusMismatch.to_string(), "residues of different moduli");
    // A copy of the modulus is the same modulus.
    let copy = small.clone();
    let z = copy.residue_vartime(&BigUint::from(4u64));
    assert_eq!(x.add_ct(&z).unwrap().to_biguint_vartime(), BigUint::zero());
}

/// Equality of residues is the equality of what they stand for.
#[test]
fn equality() {
    let m = Modulus::new(&from_hex(P256)).unwrap();
    let a = m.residue_vartime(&BigUint::from(5u64));
    let b =
        m.residue_vartime(&from_hex(P256).add_vartime(&BigUint::from(5u64)));
    let c = m.residue_vartime(&BigUint::from(6u64));
    assert!(a.ct_eq(&b).to_bool_vartime());
    assert!(!a.ct_eq(&c).to_bool_vartime());
    assert!(a.ct_eq(&a.clone()).to_bool_vartime());
    assert!(core::ptr::eq(a.modulus(), &raw const m));
}

/// A kernel that is wrong in one place: its subtraction flips the low bit
/// of the reference's. It is what a faulty assembly kernel looks like to
/// [`laws::residue_kernel`], which must refuse it.
struct WrongSub;

impl crate::sealed::Sealed for WrongSub {}

impl crate::ct::ConstantTime for WrongSub {}

impl ResidueKernel for WrongSub {
    fn mul(n: &[u64], n_prime: u64, a: &[u64], b: &[u64]) -> Vec<u64> {
        Portable::mul(n, n_prime, a, b)
    }

    fn add(n: &[u64], a: &[u64], b: &[u64]) -> Vec<u64> {
        Portable::add(n, a, b)
    }

    fn sub(n: &[u64], a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut out = Portable::sub(n, a, b);
        out[0] ^= 1;
        out
    }
}

/// The check of a kernel refuses one that differs from the reference.
#[test]
#[should_panic(expected = "residues: sub")]
fn a_wrong_kernel_is_refused() {
    let n = BigUint::from(1_000_003u64);
    let m = Modulus::<WrongSub>::with_kernel(&n).unwrap();
    let x = m.residue_vartime(&BigUint::from(5u64));
    laws::residue_kernel(&x, &x);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// The kernel agrees with the reference on random residues and on the
    /// boundaries 0, 1 and n - 1.
    #[test]
    fn kernel_agrees(n in odd_modulus(6), a in natural(8), b in natural(8)) {
        let m = Modulus::new(&n).unwrap();
        let n_minus_1 = n.sub_vartime_opt(&BigUint::from(1u64)).unwrap();
        let values = [
            m.residue_vartime(&a),
            m.residue_vartime(&b),
            m.residue_vartime(&BigUint::zero()),
            m.residue_vartime(&BigUint::from(1u64)),
            m.residue_vartime(&n_minus_1),
        ];
        for x in &values {
            for y in &values {
                laws::residue_kernel(x, y);
            }
        }
    }

    /// Montgomery form is a ring isomorphism from Z/n: every operation,
    /// mapped back, is the schoolbook one reduced modulo `n`.
    #[test]
    fn isomorphism(n in odd_modulus(6), a in natural(8), b in natural(8)) {
        let m = Modulus::new(&n).unwrap();
        let (x, y) = (m.residue_vartime(&a), m.residue_vartime(&b));
        prop_assert_eq!(x.to_biguint_vartime(), a.rem_vartime(&n).unwrap());
        prop_assert_eq!(x.mul_ct(&y).unwrap().to_biguint_vartime(), a.mul_vartime(&b).rem_vartime(&n).unwrap());
        prop_assert_eq!(x.add_ct(&y).unwrap().to_biguint_vartime(), a.add_vartime(&b).rem_vartime(&n).unwrap());
        // a - b = a + (n - b mod n), in the naturals.
        let neg_b = n.sub_vartime_opt(&b.rem_vartime(&n).unwrap()).unwrap();
        prop_assert_eq!(x.sub_ct(&y).unwrap().to_biguint_vartime(), a.add_vartime(&neg_b).rem_vartime(&n).unwrap());
    }

    /// Exponentiation: `x^(a + b) = x^a x^b`, and the constant-time ladder
    /// agrees with square-and-multiply.
    #[test]
    fn exponents(n in odd_modulus(4), x in natural(4), a in natural(2), b in natural(2)) {
        let m = Modulus::new(&n).unwrap();
        let r = m.residue_vartime(&x);
        let bits = 2 * 64 + 1;
        let lhs = r.pow_ct(&a.add_vartime(&b), bits);
        let rhs = r.pow_ct(&a, bits).mul_ct(&r.pow_ct(&b, bits)).unwrap();
        prop_assert_eq!(lhs.to_biguint_vartime(), rhs.to_biguint_vartime());
        prop_assert_eq!(r.pow_vartime(&a).to_biguint_vartime(), r.pow_ct(&a, bits).to_biguint_vartime());
    }

    /// The swap of the ladder: it exchanges under TRUE, keeps under FALSE,
    /// and twice under one choice is the identity.
    #[test]
    fn swap_laws(n in odd_modulus(4), a in natural(4), b in natural(4), c in any::<bool>()) {
        let m = Modulus::new(&n).unwrap();
        let (mut x, mut y) = (m.residue_vartime(&a), m.residue_vartime(&b));
        let (a, b) = (x.to_biguint_vartime(), y.to_biguint_vartime());
        let choice = Choice::from_bit(u64::from(c));
        x.swap_ct(&mut y, choice);
        let expected = if c { (b.clone(), a.clone()) } else { (a.clone(), b.clone()) };
        prop_assert_eq!((x.to_biguint_vartime(), y.to_biguint_vartime()), expected);
        x.swap_ct(&mut y, choice);
        prop_assert_eq!((x.to_biguint_vartime(), y.to_biguint_vartime()), (a, b));
    }

    /// The ladder reads only the low `bits` bits of the exponent: bits
    /// above them change nothing.
    #[test]
    fn exponent_bits_above_the_bound(n in odd_modulus(4), x in natural(4), e in natural(2), high in natural(2)) {
        let m = Modulus::new(&n).unwrap();
        let r = m.residue_vartime(&x);
        let bits = e.bits();
        let longer = e.add_vartime(&high.shl_vartime(bits));
        prop_assert_eq!(r.pow_ct(&longer, bits).to_biguint_vartime(), r.pow_vartime(&e).to_biguint_vartime());
    }

    /// Against `u128` on small values.
    #[test]
    fn against_u128(n in 3u64.., x in any::<u64>(), e in 0u32..300) {
        let n = n | 1;
        let m = Modulus::new(&BigUint::from(n)).unwrap();
        let r = m.residue_vartime(&BigUint::from(x));
        let expected = pow_u128(u128::from(x), e, u128::from(n));
        let e_big = BigUint::from(u64::from(e));
        prop_assert_eq!(u128::try_from(&r.pow_vartime(&e_big).to_biguint_vartime()), Ok(expected));
        prop_assert_eq!(u128::try_from(&r.pow_ct(&e_big, 9).to_biguint_vartime()), Ok(expected));
    }
}
