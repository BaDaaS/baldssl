//! Compression against the rounding it defines, exhaustively for every
//! residue and every width of two moduli, and decompression as its section.

use proptest::prelude::*;

use super::Compressed;
use crate::{
    algebra::{
        field::PrimeField,
        fp::{Fp, Modulus, kernel::Portable},
    },
    lattice::{
        poly::Poly,
        test_params::{Q17, Q12289},
    },
};

/// $\lceil a / b \rfloor$, halves up, by exact integer division: the
/// definition, for the tests.
fn round(a: u128, b: u128) -> u128 {
    (2 * a + b) / (2 * b)
}

/// For every $x < q$, $\mathrm{Compress}_D(x) = \lceil 2^D x / q \rfloor
/// \bmod 2^D$; for every $y < 2^D$, $\mathrm{Decompress}_D(y) = \lceil q y
/// / 2^D \rfloor$ and compressing it gives $y$ back.
fn exhaustive<M, const D: u32>()
where
    M: Modulus<1>,
{
    let q = Fp::<M, 1>::MODULUS[0];
    for x in 0..q {
        let f = Poly::<Fp<M, 1>, 1>::from([Fp::from_u64(x)]);
        let got = f.compress::<D>().values()[0];
        let expected = round(u128::from(x) << D, u128::from(q)) % (1 << D);
        assert_eq!(u128::from(got), expected, "Compress_{D}({x}) mod {q}");
    }
    for y in 0..(1u16 << D) {
        let back = Compressed::<D, 1>([y]).decompress::<M>();
        let got = u64::from(&back.coefficients()[0]);
        let expected = round(u128::from(q) * u128::from(y), 1 << D);
        assert_eq!(u128::from(got), expected, "Decompress_{D}({y}) mod {q}");
        assert_eq!(back.compress::<D>().values()[0], y, "section at {y}");
    }
}

#[test]
fn every_width_of_17() {
    exhaustive::<Q17, 1>();
    exhaustive::<Q17, 2>();
    exhaustive::<Q17, 3>();
    exhaustive::<Q17, 4>();
}

#[test]
fn every_width_of_12289() {
    exhaustive::<Q12289, 1>();
    exhaustive::<Q12289, 2>();
    exhaustive::<Q12289, 3>();
    exhaustive::<Q12289, 4>();
    exhaustive::<Q12289, 5>();
    exhaustive::<Q12289, 6>();
    exhaustive::<Q12289, 7>();
    exhaustive::<Q12289, 8>();
    exhaustive::<Q12289, 9>();
    exhaustive::<Q12289, 10>();
    exhaustive::<Q12289, 11>();
    exhaustive::<Q12289, 12>();
    exhaustive::<Q12289, 13>();
}

/// $2^{31} - 1$, too large to check exhaustively.
enum Mersenne31 {}
impl crate::sealed::Sealed for Mersenne31 {}
impl Modulus<1> for Mersenne31 {
    const HEX: &'static str = "7fffffff";
    const NAME: &'static str = "2^31 - 1";
    type Kernel = Portable;
}

proptest! {
    /// A modulus of 31 bits, on random residues, at the widest width a
    /// compressed value holds.
    #[test]
    fn wide_modulus(x in 0u64..0x7fff_ffff) {
        let q = Fp::<Mersenne31, 1>::MODULUS[0];
        let f = Poly::<Fp<Mersenne31, 1>, 1>::from([Fp::from_u64(x)]);
        let got = f.compress::<16>().values()[0];
        let expected = round(u128::from(x) << 16, u128::from(q)) % (1 << 16);
        prop_assert_eq!(u128::from(got), expected);
    }
}
