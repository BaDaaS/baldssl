//! The decompositions against FIPS 204's algorithms written directly, on
//! every residue of two toy moduli, and the hint law as a property.

use proptest::prelude::*;

use super::Decomposition;
use crate::{
    algebra::{field::PrimeField, fp::Fp},
    lattice::{
        poly::Poly,
        rounding::Compressed,
        test_params::{Q17, Q12289},
    },
};

/// $\gamma_2 = 2$ modulo 17: $\alpha = 4$, $m = 4$ high parts.
enum Gamma17 {}
impl crate::sealed::Sealed for Gamma17 {}
impl Decomposition for Gamma17 {
    type Modulus = Q17;
    const GAMMA2: u64 = 2;
}

/// $\gamma_2 = 96$ modulo 12289: $\alpha = 192$, $m = 64$, six bits.
enum Gamma96 {}
impl crate::sealed::Sealed for Gamma96 {}
impl Decomposition for Gamma96 {
    type Modulus = Q12289;
    const GAMMA2: u64 = 96;
}

/// $\gamma_2 = 1536$ modulo 12289: $\alpha = 3072$, $m = 4$, two bits.
enum Gamma1536 {}
impl crate::sealed::Sealed for Gamma1536 {}
impl Decomposition for Gamma1536 {
    type Modulus = Q12289;
    const GAMMA2: u64 = 1536;
}

/// A residue as its centred integer, in $(-q/2, q/2]$.
fn centred(r: u64, q: u64) -> i64 {
    let r = i64::try_from(r).unwrap();
    let q = i64::try_from(q).unwrap();
    if r > q / 2 { r - q } else { r }
}

/// FIPS 204 Algorithm 36, as written: $(r_1, r_0)$ with $r_0$ centred.
fn decompose_reference(r: u64, q: u64, gamma2: u64) -> (u64, i64) {
    let alpha = i64::try_from(2 * gamma2).unwrap();
    let r_plus = i64::try_from(r).unwrap();
    let mut r0 = r_plus % alpha;
    if r0 > alpha / 2 {
        r0 -= alpha;
    }
    if r_plus - r0 == i64::try_from(q).unwrap() - 1 {
        (0, r0 - 1)
    } else {
        (u64::try_from((r_plus - r0) / alpha).unwrap(), r0)
    }
}

/// Every residue's decomposition is the reference's.
fn decompose_exhaustively<G, const HIGH: u32>()
where
    G: Decomposition,
{
    let q = Fp::<G::Modulus, 1>::MODULUS[0];
    for r in 0..q {
        let p = Poly::<Fp<G::Modulus, 1>, 1>::from([Fp::from_u64(r)]);
        let (high, low) = p.decompose::<G, HIGH>();
        let got = (
            u64::from(high.values()[0]),
            centred(u64::from(&low.coefficients()[0]), q),
        );
        assert_eq!(got, decompose_reference(r, q, G::GAMMA2), "r = {r}");
    }
}

#[test]
fn decompose_is_the_standards() {
    decompose_exhaustively::<Gamma17, 2>();
    decompose_exhaustively::<Gamma96, 6>();
    decompose_exhaustively::<Gamma1536, 2>();
}

/// FIPS 204 Algorithm 35, as written, and its law: $r = r_1 2^d + r_0$
/// with $-2^{d-1} < r_0 \le 2^{d-1}$, on every residue.
#[test]
fn power2round_is_the_standards() {
    let q = 12289;
    for r in 0..q {
        let p = Poly::<Fp<Q12289, 1>, 1>::from([Fp::from_u64(r)]);
        let (high, low) = p.power2round::<5, 9>();
        let r_plus = i64::try_from(r).unwrap();
        let mut r0 = r_plus % 32;
        if r0 > 16 {
            r0 -= 32;
        }
        let r1 = u64::try_from((r_plus - r0) / 32).unwrap();
        assert_eq!(u64::from(high.values()[0]), r1, "r = {r}");
        assert_eq!(centred(u64::from(&low.coefficients()[0]), q), r0);
    }
}

/// A polynomial of $\mathbb{Z}_{12289}$ of degree 8 from its coefficients.
fn poly(c: &[u64]) -> Poly<Fp<Q12289, 1>, 8> {
    Poly::from(core::array::from_fn(|i| Fp::from_u64(c[i])))
}

proptest! {
    /// $\mathrm{UseHint}(\mathrm{MakeHint}(z, r), r) =
    /// \mathrm{HighBits}(r + z)$ whenever $\lVert z \rVert_\infty \le
    /// \gamma_2$ (FIPS 204 section 7.4), at both decompositions.
    #[test]
    fn hints_recover_the_high_bits(
        r in prop::collection::vec(0u64..12289, 8),
        z96 in prop::collection::vec(-96i64..=96, 8),
        z1536 in prop::collection::vec(-1536i64..=1536, 8),
    ) {
        let r = poly(&r);
        let lift = |z: &[i64]| poly(&z.iter().map(|&v| u64::try_from(v.rem_euclid(12289)).unwrap()).collect::<Vec<_>>());
        let z = lift(&z96);
        let h = Poly::make_hint::<Gamma96, 6>(&z, &r);
        prop_assert_eq!(
            Poly::use_hint::<Gamma96, 6>(&h, &r),
            (r + z).high_bits::<Gamma96, 6>()
        );
        let z = lift(&z1536);
        let h = Poly::make_hint::<Gamma1536, 2>(&z, &r);
        prop_assert_eq!(
            Poly::use_hint::<Gamma1536, 2>(&h, &r),
            (r + z).high_bits::<Gamma1536, 2>()
        );
    }

    /// A hint of zero leaves the high part as it is.
    #[test]
    fn a_zero_hint_changes_nothing(r in prop::collection::vec(0u64..12289, 8)) {
        let r = poly(&r);
        prop_assert_eq!(
            Poly::use_hint::<Gamma96, 6>(&Compressed([0; 8]), &r),
            r.high_bits::<Gamma96, 6>()
        );
    }
}
