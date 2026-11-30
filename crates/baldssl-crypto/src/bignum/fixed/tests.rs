//! The constant-time operations against the variable-time ones they
//! replace, which are tested against their definitions: the same values.

use proptest::prelude::*;

use super::Fixed;
use crate::{
    algebra::natural::{NaturalVartime, SemiringVartime},
    bignum::BigUint,
};

fn natural(limbs: usize) -> impl Strategy<Value = BigUint> {
    prop::collection::vec(any::<u8>(), 1..=8 * limbs)
        .prop_map(|b| BigUint::from_be_bytes(&b))
}

/// The width for numbers of up to `limbs` limbs: one spare limb.
fn fixed(x: &BigUint, limbs: usize) -> Fixed {
    Fixed::from_biguint_opt(x, limbs + 1).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// The inverse: the same as Euclid's, and existing exactly when Euclid's
    /// does, for `a < n` with `a` or `n` odd.
    #[test]
    fn inverse(a in natural(3), n in natural(3), make_a_odd in any::<bool>()) {
        let one = BigUint::one();
        let a = if make_a_odd { a.shr_vartime(1).shl_vartime(1).add_vartime(&one) } else { a };
        let n = if make_a_odd { n } else { n.shr_vartime(1).shl_vartime(1).add_vartime(&one) };
        prop_assume!(!a.is_zero() && a < n);
        let (inv, exists) = Fixed::inverse_ct(&fixed(&a, 3), &fixed(&n, 3));
        let expected = a.inverse_mod_vartime_opt(&n);
        prop_assert_eq!(exists.to_bool_vartime(), expected.is_some());
        if let Some(x) = expected {
            prop_assert_eq!(inv.to_biguint(), x);
        }
    }

    /// The gcd, even numbers included.
    #[test]
    fn gcd(a in natural(3), b in natural(3), shift in 0usize..20) {
        let a = a.shl_vartime(shift);
        let b = b.shl_vartime(shift / 2);
        prop_assume!(!a.is_zero() && !b.is_zero());
        let g = Fixed::gcd_ct(&fixed(&a, 4), &fixed(&b, 4));
        prop_assert_eq!(g.to_biguint(), a.gcd_vartime(&b));
    }

    /// The remainder.
    #[test]
    fn rem(a in natural(4), m in natural(3)) {
        prop_assume!(!m.is_zero());
        let r = fixed(&a, 4).rem_ct(&fixed(&m, 4));
        prop_assert_eq!(r.to_biguint(), a.rem_vartime_opt(&m).unwrap());
    }

    /// Exact division, by even and odd divisors.
    #[test]
    fn div_exact(q in natural(2), b in natural(2), shift in 0usize..30) {
        let b = b.shl_vartime(shift);
        prop_assume!(!b.is_zero());
        let a = q.mul_vartime(&b);
        let d = fixed(&a, 5).div_exact_ct(&fixed(&b, 5));
        prop_assert_eq!(d.to_biguint(), q);
    }
}

/// The edges: an inverse modulo an even number, no inverse when they share
/// a factor, the inverse of 1, `gcd(x, x)`, and `Debug` shows the width.
#[test]
fn edges() {
    let n = |v: u64| fixed(&BigUint::from_u64(v), 1);
    let (inv, ok) = Fixed::inverse_ct(&n(3), &n(10));
    assert!(ok.to_bool_vartime());
    assert_eq!(inv.to_biguint(), BigUint::from_u64(7));
    let (_, ok) = Fixed::inverse_ct(&n(6), &n(9));
    assert!(!ok.to_bool_vartime());
    let (inv, ok) = Fixed::inverse_ct(&n(1), &n(65_537));
    assert!(ok.to_bool_vartime());
    assert_eq!(inv.to_biguint(), BigUint::one());
    assert_eq!(
        Fixed::gcd_ct(&n(12), &n(12)).to_biguint(),
        BigUint::from_u64(12)
    );
    assert_eq!(
        Fixed::gcd_ct(&n(48), &n(18)).to_biguint(),
        BigUint::from_u64(6)
    );
    assert_eq!(format!("{:?}", n(5)), "Fixed(2 limbs)");
    assert!(
        Fixed::from_biguint_opt(&BigUint::one().shl_vartime(64), 1).is_none()
    );
}
