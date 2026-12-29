//! The signed packing, its canonical decoder, the infinity norm and the
//! bounded sampler, at two toy moduli.

use proptest::prelude::*;

use super::{Interval, SampleBoundedVartime};
use crate::{
    algebra::{field::PrimeField, fp::Fp},
    lattice::{
        encoding::EncodingError,
        poly::Poly,
        test_params::{Q17, Q12289},
    },
};

/// The polynomial of degree 8 of $\mathbb{Z}_{12289}$ with these centred
/// coefficients.
fn centred(c: &[i64]) -> Poly<Fp<Q12289, 1>, 8> {
    Poly::from(core::array::from_fn(|i| {
        Fp::from_u64(u64::try_from(c[i].rem_euclid(12289)).unwrap())
    }))
}

/// Least significant bit first, $b - f_i$: in $[-2, 2]$ at 3 bits, the
/// coefficients 2, -2, 0 pack as 0, 4, 2: 0b010_100_000 = 0xa0 0x00.
#[test]
fn bit_order() {
    let f = centred(&[2, -2, 0, 2, 2, 2, 2, 2]);
    assert_eq!(f.pack_signed::<Interval<2, 2>>(), [0xa0, 0x00, 0x00]);
    assert_eq!(Poly::<Fp<Q12289, 1>, 8>::packed_len::<Interval<2, 2>>(), 3);
}

/// A value above $a + b$ is refused, and a wrong length.
#[test]
fn rejections() {
    // 5 in the first 3 bits, above a + b = 4.
    assert_eq!(
        Poly::<Fp<Q12289, 1>, 8>::unpack_signed::<Interval<2, 2>>(&[5, 0, 0]),
        Err(EncodingError::OutOfRange)
    );
    assert_eq!(
        Poly::<Fp<Q12289, 1>, 8>::unpack_signed::<Interval<2, 2>>(&[0; 4]),
        Err(EncodingError::Length {
            expected: 3,
            actual: 4
        })
    );
}

/// The norm of the centred values, at both ends of $(-q/2, q/2]$.
#[test]
fn infinity_norm() {
    assert_eq!(centred(&[0; 8]).infinity_norm(), 0);
    assert_eq!(centred(&[3, -7, 1, 0, 0, 0, 0, 0]).infinity_norm(), 7);
    assert_eq!(centred(&[6144, 0, 0, 0, 0, 0, 0, 0]).infinity_norm(), 6144);
    assert_eq!(centred(&[-6144, 0, 0, 0, 0, 0, 0, 0]).infinity_norm(), 6144);
}

/// The sampler on half-bytes: for eta = 2, 15 is rejected and z gives
/// 2 - (z mod 5); for eta = 4, 9 to 15 are rejected and z gives 4 - z.
#[test]
fn bounded_sampler() {
    let mut stream = [0xf0u8, 0x31, 0x9e, 0x08].into_iter().cycle();
    let f = Poly::<Fp<Q17, 1>, 4>::sample_bounded_vartime::<Interval<2, 2>, _>(
        || stream.next().unwrap(),
    );
    // Half-bytes 0, (15), 1, 3: 2, 1, -1, then 14, 9: -2, 1.
    let expected = [2, 1, -1, -2].map(|v: i64| {
        Fp::<Q17, 1>::from_u64(u64::try_from(v.rem_euclid(17)).unwrap())
    });
    assert_eq!(f, Poly::from(expected));
    let mut stream = [0xf0u8, 0x31, 0x9e, 0x08].into_iter().cycle();
    let g = Poly::<Fp<Q17, 1>, 4>::sample_bounded_vartime::<Interval<4, 4>, _>(
        || stream.next().unwrap(),
    );
    // 0, (15), 1, 3, (14), (9), 8: 4, 3, 1, -4.
    let expected = [4, 3, 1, -4].map(|v: i64| {
        Fp::<Q17, 1>::from_u64(u64::try_from(v.rem_euclid(17)).unwrap())
    });
    assert_eq!(g, Poly::from(expected));
}

proptest! {
    /// The packing is canonical: unpacking inverts packing on the range,
    /// and whatever unpacks packs back to itself.
    #[test]
    fn canonical(
        c in prop::collection::vec(-4i64..=4, 8),
        bytes in prop::collection::vec(any::<u8>(), 4),
    ) {
        let f = centred(&c);
        prop_assert_eq!(
            Poly::unpack_signed::<Interval<4, 4>>(&f.pack_signed::<Interval<4, 4>>()),
            Ok(f)
        );
        if let Ok(g) = Poly::<Fp<Q12289, 1>, 8>::unpack_signed::<Interval<4, 4>>(&bytes) {
            prop_assert_eq!(g.pack_signed::<Interval<4, 4>>(), bytes);
        }
    }

    /// Where $a + b + 1$ is a power of two every string unpacks, as
    /// ML-DSA's $z$ and $t_0$ do.
    #[test]
    fn full_ranges_are_bijections(bytes in prop::collection::vec(any::<u8>(), 4)) {
        let f = Poly::<Fp<Q12289, 1>, 8>::unpack_signed::<Interval<7, 8>>(&bytes).unwrap();
        prop_assert_eq!(f.pack_signed::<Interval<7, 8>>(), bytes);
        prop_assert!(f.infinity_norm() <= 8);
    }

    /// Every sampled coefficient lies in $[-\eta, \eta]$.
    #[test]
    fn samples_are_bounded(bytes in prop::collection::vec(any::<u8>(), 64)) {
        let mut stream = bytes.into_iter().cycle();
        let f = Poly::<Fp<Q12289, 1>, 16>::sample_bounded_vartime::<Interval<2, 2>, _>(
            || stream.next().unwrap(),
        );
        prop_assert!(f.infinity_norm() <= 2);
    }
}
