//! ML-DSA's ring against FIPS 204: the zetas of Appendix B as printed, the
//! order of $\zeta$, the transform's laws, and $\mathrm{RejNTTPoly}$
//! worked by hand.

use baldssl_math::{
    algebra::{
        field::{FieldVartime, PrimeField},
        fp::Exponent,
        neutral::One,
    },
    lattice::{ntt::NttParams, sample::SampleUniformVartime},
};
use proptest::prelude::*;

use super::{
    FieldMlDsa, MlDsa, NttMlDsa, PolyMlDsa, REJ_NTT_BITS, REJ_NTT_STRIDE,
};
use crate::lattice::DEGREE;

/// is printed as 0).
#[allow(
    clippy::unreadable_literal,
    reason = "the values as the standard prints them, without separators, \
              so that they compare against it by eye"
)]
const FIPS204_ZETAS: [u64; 256] = [
    0, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987, 7778734,
    3542485, 2682288, 2129892, 3764867, 7375178, 557458, 7159240, 5010068,
    4317364, 2663378, 6705802, 4855975, 7946292, 676590, 7044481, 5152541,
    1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733, 3602218,
    3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875, 394148,
    928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050, 3415069,
    1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364, 5483103,
    3192354, 556856, 3870317, 2917338, 1853806, 3345963, 1858416, 3073009,
    1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357, 2508980,
    2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088, 1528066,
    482649, 1148858, 5418153, 7814814, 169688, 2462444, 5046034, 4213992,
    4892034, 1987814, 5183169, 1736313, 235407, 5130263, 3258457, 5801164,
    1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354, 7062739,
    2461387, 3035980, 621164, 3901472, 7153756, 2925816, 3374250, 1356448,
    5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254, 348812,
    8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507, 1753,
    6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600, 1182243,
    87208, 636927, 4415111, 4423672, 6084020, 5095502, 4663471, 8352605,
    822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952, 6695264,
    4969849, 2678278, 4611469, 4829411, 635956, 8129971, 5925040, 4234153,
    6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961, 3747250,
    2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000, 2998219,
    141835, 8291116, 2513018, 7025525, 613238, 7070156, 6161950, 7921677,
    6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452, 6757063,
    2105286, 6006015, 6346610, 586241, 7200804, 527981, 5637006, 6903432,
    1994046, 2491325, 6987258, 507927, 7192532, 7655613, 6545891, 5346675,
    8041997, 2647994, 3009748, 5767564, 4148469, 749577, 4357667, 3980599,
    2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144, 3994671,
    8368538, 7009900, 3020393, 3363542, 214880, 545376, 7609976, 3105558,
    7277073, 508145, 7826699, 860144, 3430436, 140244, 6866265, 6195333,
    3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710, 8077412,
    3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983,
];

/// The zetas are the standard's: Appendix B, from index 1 (`zetas[0]`,
/// unused, is printed as 0).
#[test]
fn zetas_are_the_standards() {
    assert_eq!(MlDsa::ZETAS[1..], FIPS204_ZETAS[1..]);
}

/// $q = 2^{23} - 2^{13} + 1$, and $\zeta = 1753$ has order 512:
/// $\zeta^{256} = -1$ (section 2.5).
#[test]
fn modulus_and_root() {
    assert_eq!(FieldMlDsa::MODULUS, [(1 << 23) - (1 << 13) + 1]);
    let zeta = FieldMlDsa::from_u64(MlDsa::ZETA);
    assert_eq!(zeta.pow_vartime(&Exponent::from([256])), -FieldMlDsa::one());
}

fn poly(words: &[u64]) -> PolyMlDsa {
    PolyMlDsa::from(core::array::from_fn(|i| FieldMlDsa::from_u64(words[i])))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    /// The transform is a ring isomorphism: invertible, additive, and
    /// carrying the negacyclic product to the pointwise one.
    #[test]
    fn isomorphism(
        f in prop::collection::vec(any::<u64>(), DEGREE),
        g in prop::collection::vec(any::<u64>(), DEGREE),
    ) {
        let (f, g) = (poly(&f), poly(&g));
        let (nf, ng) = (NttMlDsa::from(f), NttMlDsa::from(g));
        prop_assert_eq!(PolyMlDsa::from(nf), f);
        prop_assert_eq!(NttMlDsa::from(f + g), nf + ng);
        prop_assert_eq!(PolyMlDsa::from(nf * ng), f.mul_schoolbook(&g));
    }
}

/// $\mathrm{RejNTTPoly}$ with $\mathrm{CoeffFromThreeBytes}$ (Algorithms 30
/// and 14) worked by hand: 0x01 0x00 0x80 has its top bit cleared and gives
/// 1; 0xff 0xff 0x7f gives $2^{23} - 1 \ge q$, rejected; 0x00 0xe0 0x7f gives
/// $q - 1$.
#[test]
fn rej_ntt_known_answers() {
    let stream = [0x01u8, 0x00, 0x80, 0xff, 0xff, 0x7f, 0x00, 0xe0, 0x7f];
    let mut bytes = stream.iter().cycle();
    let a = NttMlDsa::sample_uniform_vartime::<REJ_NTT_BITS, REJ_NTT_STRIDE, _>(
        || *bytes.next().unwrap(),
    );
    for (i, c) in a.coefficients().iter().enumerate() {
        let expected = [1, 8_380_416][i % 2];
        assert_eq!(u64::from(c), expected, "coefficient {i}");
    }
}
