//! The samplers, worked by hand on a toy ring, and their ranges as
//! properties.

use proptest::prelude::*;

use super::{SampleInBallVartime, SampleUniformVartime, Weight};
use crate::{
    algebra::{field::PrimeField, fp::Fp},
    lattice::{
        ntt::NttPoly,
        poly::Poly,
        test_params::{FnDsa512, Linear17, Q17},
    },
};

type P8 = Poly<Fp<Q17, 1>, 8>;

/// The residue of a coefficient as a signed integer in $(-q/2, q/2)$.
fn centered(c: Fp<Q17, 1>) -> i64 {
    let v = i64::try_from(u64::from(&c)).unwrap();
    if v > 8 { v - 17 } else { v }
}

/// $\eta = 2$, $N = 8$, 4 bytes, worked by hand: all zero gives 0, all
/// ones $2 - 2 = 0$; 0x01 sets the first of the four bits of every even
/// coefficient, so they alternate 1, 0; 0x0c sets bits 2 and 3, the $y$ of
/// every even coefficient, so they alternate $-2$, 0.
#[test]
fn cbd_known_answers() {
    let zero = P8::from([Fp::from_u64(0); 8]);
    assert_eq!(P8::sample_cbd::<2, 4>(&[0; 4]), zero);
    assert_eq!(P8::sample_cbd::<2, 4>(&[0xff; 4]), zero);
    assert_eq!(P8::sample_cbd::<3, 6>(&[0xff; 6]), zero);
    let alternating = |v: u64| {
        P8::from(core::array::from_fn(|i| {
            Fp::from_u64(if i % 2 == 0 { v } else { 0 })
        }))
    };
    assert_eq!(P8::sample_cbd::<2, 4>(&[0x01; 4]), alternating(1));
    assert_eq!(P8::sample_cbd::<2, 4>(&[0x0c; 4]), alternating(17 - 2));
}

proptest! {
    /// Every coefficient of the centred binomial distribution lies in
    /// $[-\eta, \eta]$.
    #[test]
    fn cbd_range(b2 in prop::array::uniform4(any::<u8>()), b3 in prop::array::uniform6(any::<u8>())) {
        for c in P8::sample_cbd::<2, 4>(&b2).coefficients() {
            prop_assert!(centered(*c).abs() <= 2);
        }
        for c in P8::sample_cbd::<3, 6>(&b3).coefficients() {
            prop_assert!(centered(*c).abs() <= 3);
        }
    }
}

/// Uniform sampling modulo 17 with 5-bit candidates every 8 bits, worked
/// by hand: 0x11 (17) and 0xff (31) are rejected, 0x10 gives 16, 0x23 gives
/// 3 (its low 5 bits), 0x00 gives 0.
#[test]
fn uniform_known_answers() {
    let stream = [0x11u8, 0x10, 0xff, 0x23, 0x00];
    let mut bytes = stream.iter().cycle();
    let a = NttPoly::<Linear17, 8>::sample_uniform_vartime::<5, 8, _>(|| {
        *bytes.next().unwrap()
    });
    let got: Vec<u64> = a.coefficients().iter().map(u64::from).collect();
    assert_eq!(got, [16, 3, 0, 16, 3, 0, 16, 3]);
}

/// Candidates packed without gaps: 5-bit candidates every 5 bits read the
/// bits of the stream in order, 0b00001_00010 in the first two bytes giving
/// 2 then 1.
#[test]
fn uniform_packed() {
    let stream = [0b0010_0010u8, 0b0000_0000];
    let mut bytes = stream.iter().cycle();
    let a = NttPoly::<Linear17, 8>::sample_uniform_vartime::<5, 5, _>(|| {
        *bytes.next().unwrap()
    });
    assert_eq!(u64::from(&a.coefficients()[0]), 2);
    assert_eq!(u64::from(&a.coefficients()[1]), 1);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Every coefficient is below $q$, on FN-DSA's ring with 14-bit
    /// candidates every 16 bits.
    #[test]
    fn uniform_range(seed in prop::collection::vec(any::<u8>(), 64)) {
        let mut bytes = seed.iter().cycle();
        let a = NttPoly::<FnDsa512, 512>::sample_uniform_vartime::<14, 16, _>(|| *bytes.next().unwrap());
        for c in a.coefficients() {
            prop_assert!(u64::from(c) < 12289);
        }
    }
}

proptest! {
    /// A polynomial of weight $\tau$ has exactly $\tau$ nonzero
    /// coefficients, each $\pm 1$.
    #[test]
    fn ball_has_its_weight(
        signs in any::<[u8; 8]>(),
        positions in prop::collection::vec(0u8..16, 1..32),
    ) {
        // Every position is below N = 16, so each draw is kept or retried
        // within the cycle, and the sampler ends.
        let bytes: Vec<u8> = signs.into_iter().chain(positions.iter().copied().cycle().take(4096)).collect();
        let mut stream = bytes.into_iter();
        let c = Poly::<Fp<Q17, 1>, 16>::sample_in_ball_vartime::<Weight<5>, _>(
            || stream.next().unwrap_or(0),
        );
        let one = Fp::<Q17, 1>::from_u64(1);
        let nonzero = c.coefficients().iter().filter(|&&x| x != Fp::from_u64(0)).count();
        prop_assert_eq!(nonzero, 5);
        prop_assert!(c.coefficients().iter().all(|&x| x == Fp::from_u64(0) || x == one || x == -one));
    }
}
