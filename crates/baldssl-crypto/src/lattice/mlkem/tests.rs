//! ML-KEM's ring against FIPS 203: the tables of Appendix A as printed,
//! the order of $\zeta$, the transform's laws, compression against
//! equations 4.7 to 4.9 for every coefficient and width, the bit order of
//! Algorithm 5, and the samplers of Algorithms 7 and 8 worked by hand.

use baldssl_core::encoding::{Decodable, Encodable};
use baldssl_math::{
    algebra::{
        field::{FieldVartime, PrimeField},
        fp::Exponent,
        neutral::One,
    },
    lattice::{
        ntt::NttParams, rounding::Compressed, sample::SampleUniformVartime,
    },
};
use proptest::prelude::*;

use super::{
    FieldMlKem, MlKem, NttMlKem, PolyMlKem, SAMPLE_NTT_BITS, SAMPLE_NTT_STRIDE,
};
use crate::lattice::DEGREE;

/// $q = 3329$.
const Q: u64 = 3329;

/// $i < 128$, as the standard prints them.
const FIPS203_ZETAS: [u64; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786,
    3260, 569, 1746, 296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094,
    535, 2882, 2393, 2879, 1974, 821, 289, 331, 3253, 1756, 1197, 2304, 2277,
    2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435, 807, 452,
    1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17,
    2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156,
    3015, 3050, 1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437,
    2388, 733, 2337, 268, 641, 1584, 2298, 2037, 3220, 375, 2549, 2090, 1645,
    1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403, 1026, 1143,
    2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// $i < 128$, the table of Algorithm 11, as the standard prints them (signed).
const FIPS203_GAMMAS: [i64; 128] = [
    17, -17, 2761, -2761, 583, -583, 2649, -2649, 1637, -1637, 723, -723, 2288,
    -2288, 1100, -1100, 1409, -1409, 2662, -2662, 3281, -3281, 233, -233, 756,
    -756, 2156, -2156, 3015, -3015, 3050, -3050, 1703, -1703, 1651, -1651,
    2789, -2789, 1789, -1789, 1847, -1847, 952, -952, 1461, -1461, 2687, -2687,
    939, -939, 2308, -2308, 2437, -2437, 2388, -2388, 733, -733, 2337, -2337,
    268, -268, 641, -641, 1584, -1584, 2298, -2298, 2037, -2037, 3220, -3220,
    375, -375, 2549, -2549, 2090, -2090, 1645, -1645, 1063, -1063, 319, -319,
    2773, -2773, 757, -757, 2099, -2099, 561, -561, 2466, -2466, 2594, -2594,
    2804, -2804, 1092, -1092, 403, -403, 1026, -1026, 1143, -1143, 2150, -2150,
    2775, -2775, 886, -886, 1722, -1722, 1212, -1212, 1874, -1874, 1029, -1029,
    2110, -2110, 2935, -2935, 885, -885, 2154, -2154,
];

/// The tables are the standard's: Appendix A, both of them.
#[test]
fn tables_are_the_standards() {
    assert_eq!(MlKem::ZETAS[..128], FIPS203_ZETAS);
    let q = i64::try_from(Q).unwrap();
    let gammas: Vec<u64> = FIPS203_GAMMAS
        .iter()
        .map(|&g| u64::try_from(g.rem_euclid(q)).unwrap())
        .collect();
    assert_eq!(MlKem::GAMMAS[..128], gammas[..]);
}

/// $q = 13 \cdot 2^8 + 1$, and $\zeta = 17$ has order 256: $\zeta^{128} =
/// -1$ (section 4.3).
#[test]
fn modulus_and_root() {
    assert_eq!(FieldMlKem::MODULUS, [13 * (1 << 8) + 1]);
    let zeta = FieldMlKem::from_u64(MlKem::ZETA);
    assert_eq!(zeta.pow_vartime(&Exponent::from([128])), -FieldMlKem::one());
}

fn poly(words: &[u64]) -> PolyMlKem {
    PolyMlKem::from(core::array::from_fn(|i| FieldMlKem::from_u64(words[i])))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    /// The transform is a ring isomorphism: invertible, additive, and
    /// carrying the negacyclic product to the product ring's.
    #[test]
    fn isomorphism(
        f in prop::collection::vec(any::<u64>(), DEGREE),
        g in prop::collection::vec(any::<u64>(), DEGREE),
    ) {
        let (f, g) = (poly(&f), poly(&g));
        let (nf, ng) = (NttMlKem::from(f), NttMlKem::from(g));
        prop_assert_eq!(PolyMlKem::from(nf), f);
        prop_assert_eq!(NttMlKem::from(f + g), nf + ng);
        prop_assert_eq!(PolyMlKem::from(nf * ng), f.mul_schoolbook(&g));
    }
}

/// $\lceil a / b \rfloor$, halves up, by exact integer division.
fn round(a: u64, b: u64) -> u64 {
    (2 * a + b) / (2 * b)
}

/// For every $x < q$, $\mathrm{Compress}_D(x) = \lceil 2^D x / q \rfloor
/// \bmod 2^D$ (equation 4.7); for every $y < 2^D$, $\mathrm{Decompress}_D
/// (y) = \lceil q y / 2^D \rfloor$ (4.8) and compressing it gives $y$ (4.9).
fn exhaustive<const D: u32>() {
    let d = u64::from(D);
    for x in 0..Q {
        let mut c = [FieldMlKem::from_u64(0); DEGREE];
        c[0] = FieldMlKem::from_u64(x);
        let got = PolyMlKem::from(c).compress::<D>().values()[0];
        assert_eq!(
            u64::from(got),
            round(x << d, Q) % (1 << d),
            "Compress_{D}({x})"
        );
    }
    for y in 0..(1u16 << D) {
        let encoded = {
            let mut bits = vec![0u8; Compressed::<D, DEGREE>::BYTES];
            // y as the first value of D bits, least significant bit first.
            for b in 0..D {
                let bit = u8::try_from((y >> b) & 1).unwrap();
                bits[usize::try_from(b / 8).unwrap()] |= bit << (b % 8);
            }
            bits
        };
        let compressed = Compressed::<D, DEGREE>::decode(&encoded).unwrap();
        assert_eq!(compressed.values()[0], y);
        let back = compressed.decompress::<super::MlKemModulus>();
        let got = u64::from(&back.coefficients()[0]);
        assert_eq!(got, round(Q * u64::from(y), 1 << d), "Decompress_{D}({y})");
        assert_eq!(back.compress::<D>().values()[0], y, "section at {y}");
    }
}

#[test]
fn compression_is_the_standards() {
    exhaustive::<1>();
    exhaustive::<2>();
    exhaustive::<3>();
    exhaustive::<4>();
    exhaustive::<5>();
    exhaustive::<6>();
    exhaustive::<7>();
    exhaustive::<8>();
    exhaustive::<9>();
    exhaustive::<10>();
    exhaustive::<11>();
}

/// $\mathrm{ByteEncode}_{12}$ (Algorithm 5) is the canonical encoding at the
/// 12 bits of $q$, 384 bytes: 0xABC then 0x123 are 0xBC, 0x3A, 0x12; and a
/// coefficient of $q$ is refused (the modulus check of section 7.2).
#[test]
fn byte_encode_12() {
    assert_eq!(PolyMlKem::BYTES, 384);
    let mut c = [FieldMlKem::from_u64(0); DEGREE];
    c[0] = FieldMlKem::from_u64(0xabc);
    c[1] = FieldMlKem::from_u64(0x123);
    assert_eq!(PolyMlKem::from(c).encode()[..4], [0xbc, 0x3a, 0x12, 0]);
    let mut bytes = [0u8; 384];
    bytes[..2].copy_from_slice(&[0x01, 0x0d]);
    assert_eq!(
        PolyMlKem::decode(&bytes).err(),
        Some(baldssl_math::lattice::encoding::EncodingError::OutOfRange),
        "3329 is not below q"
    );
}

/// $\mathrm{SamplePolyCBD}_\eta$ (Algorithm 8) worked by hand at $\eta = 2$
/// and 3: zero and all-ones bytes give 0; bytes 0x01 at $\eta = 2$ make the
/// even coefficients 1 and the odd ones 0.
#[test]
fn cbd_known_answers() {
    let zero = PolyMlKem::from([FieldMlKem::from_u64(0); DEGREE]);
    assert_eq!(PolyMlKem::sample_cbd::<2, 128>(&[0; 128]), zero);
    assert_eq!(PolyMlKem::sample_cbd::<3, 192>(&[0xff; 192]), zero);
    let alternating = PolyMlKem::from(core::array::from_fn(|i| {
        FieldMlKem::from_u64(u64::from(i % 2 == 0))
    }));
    assert_eq!(PolyMlKem::sample_cbd::<2, 128>(&[0x01; 128]), alternating);
}

/// $\mathrm{SampleNTT}$ (Algorithm 7) worked by hand: 0x01 0x00 0x00 gives
/// the candidates 1 and 0; 0xff 0xff 0xff gives 4095 twice, rejected;
/// 0x00 0xd0 0x00 gives 0 and 13; 0x01 0x0d 0xd0 gives $1 + 256 \cdot 13 =
/// q$, rejected, and $0 + 16 \cdot 208 = 3328$.
#[test]
fn sample_ntt_known_answers() {
    let cases: [(&[u8], &[u64]); 2] = [
        (&[0xff, 0xff, 0xff, 0x01, 0x00, 0x00], &[1, 0]),
        (&[0x00, 0xd0, 0x00, 0x01, 0x0d, 0xd0], &[0, 13, 3328]),
    ];
    for (stream, expected) in cases {
        let mut bytes = stream.iter().cycle();
        let a = NttMlKem::sample_uniform_vartime::<
            SAMPLE_NTT_BITS,
            SAMPLE_NTT_STRIDE,
            _,
        >(|| *bytes.next().unwrap());
        for (i, c) in a.coefficients().iter().enumerate() {
            assert_eq!(
                u64::from(c),
                expected[i % expected.len()],
                "coefficient {i}"
            );
        }
    }
}
