//! The generic transform on parameter sets of every depth and of two
//! degrees: the laws of a ring isomorphism as properties, against the
//! schoolbook product of the negacyclic ring, and the order of each root.

use proptest::prelude::*;

use super::{NttParams, NttPoly};
use crate::{
    algebra::{
        field::{Field, FieldVartime, PrimeField},
        fp::{Exponent, Fp},
        neutral::{One, Zero},
    },
    ct::ChoiceVartime,
    lattice::{
        poly::Poly,
        test_params::{FnDsa512, FnDsa1024, Linear17, Quadratic17, Quartic17},
    },
};

/// The polynomial of `P` from $N$ words, each reduced.
fn poly<P, const N: usize>(words: &[u64]) -> Poly<Fp<P::Modulus, 1>, N>
where
    P: NttParams<N>,
{
    Poly::from(core::array::from_fn(|i| Fp::from_u64(words[i])))
}

/// $X^k$.
fn monomial<P, const N: usize>(k: usize) -> Poly<Fp<P::Modulus, 1>, N>
where
    P: NttParams<N>,
{
    let mut c = [Fp::<P::Modulus, 1>::ZERO; N];
    c[k] = Fp::ONE;
    Poly::from(c)
}

/// $\zeta$ has order exactly $2^{L + 1}$: $\zeta^{2^L} = -1$.
fn root_order<P, const N: usize>()
where
    P: NttParams<N>,
{
    let zeta = Fp::<P::Modulus, 1>::from_u64(P::ZETA);
    let half = zeta.pow_vartime(&Exponent::from([1u64 << P::LAYERS]));
    assert_eq!(half, -Fp::<P::Modulus, 1>::one());
}

/// The laws of the transform of `P` on `f` and `g`: invertible, additive,
/// and carrying the negacyclic product to the product ring's.
fn isomorphism<P, const N: usize>(
    f: Poly<Fp<P::Modulus, 1>, N>,
    g: Poly<Fp<P::Modulus, 1>, N>,
) where
    P: NttParams<N>,
{
    let (nf, ng) = (NttPoly::<P, N>::from(f), NttPoly::<P, N>::from(g));
    assert_eq!(Poly::from(nf), f, "inverse after transform");
    assert_eq!(NttPoly::<P, N>::from(f + g), nf + ng, "additive");
    assert_eq!(NttPoly::<P, N>::from(f - g), nf - ng, "subtraction");
    assert_eq!(NttPoly::<P, N>::from(-f), -nf, "negation");
    assert_eq!(Poly::from(nf * ng), f.mul_schoolbook(&g), "products");
}

/// The boundaries: $X \cdot X^{N-1} = -1$; the transform of 1 is the
/// product ring's one; of 0, its zero; the largest coefficients go through.
fn boundaries<P, const N: usize>()
where
    P: NttParams<N>,
{
    root_order::<P, N>();
    let minus_one = -monomial::<P, N>(0);
    assert_eq!(
        monomial::<P, N>(1).mul_schoolbook(&monomial::<P, N>(N - 1)),
        minus_one
    );
    let one = NttPoly::<P, N>::from(monomial::<P, N>(0));
    let x = NttPoly::<P, N>::from(monomial::<P, N>(1));
    assert_eq!(one * x, x, "the transform of 1 is the identity");
    assert!(
        NttPoly::<P, N>::from(Poly::zero())
            .is_zero()
            .to_bool_vartime()
    );
    let top = Poly::from([-Fp::<P::Modulus, 1>::one(); N]);
    assert_eq!(Poly::from(NttPoly::<P, N>::from(top)), top);
    assert_eq!(
        Poly::from(NttPoly::<P, N>::from(top) * NttPoly::<P, N>::from(top)),
        top.mul_schoolbook(&top)
    );
}

#[test]
fn toy_boundaries() {
    boundaries::<Linear17, 8>();
    boundaries::<Quadratic17, 8>();
    boundaries::<Quartic17, 8>();
}

#[test]
fn fn_dsa_boundaries() {
    boundaries::<FnDsa512, 512>();
    boundaries::<FnDsa1024, 1024>();
}

/// With linear factors, the transform evaluates at the primitive roots of
/// order $2N$: the transform of $X$ is the list of the factors' constants.
#[test]
fn linear_factors_evaluate_at_the_roots() {
    let x = NttPoly::<Linear17, 8>::from(monomial::<Linear17, 8>(1));
    let roots: Vec<u64> = x.coefficients().iter().map(u64::from).collect();
    assert_eq!(roots[..], Linear17::GAMMAS[..]);
}

fn words(n: usize) -> impl Strategy<Value = Vec<u64>> {
    prop::collection::vec(any::<u64>(), n)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Every depth of the transform of $\mathbb{Z}_{17}\[X\]/(X^8 + 1)$ is a
    /// ring isomorphism: linear, quadratic and quartic factors.
    #[test]
    fn toy_isomorphisms(f in words(8), g in words(8)) {
        isomorphism::<Linear17, 8>(poly::<Linear17, 8>(&f), poly::<Linear17, 8>(&g));
        isomorphism::<Quadratic17, 8>(poly::<Quadratic17, 8>(&f), poly::<Quadratic17, 8>(&g));
        isomorphism::<Quartic17, 8>(poly::<Quartic17, 8>(&f), poly::<Quartic17, 8>(&g));
    }

    /// The negacyclic product is commutative, associative and distributes
    /// over addition.
    #[test]
    fn negacyclic_ring(f in words(8), g in words(8), h in words(8)) {
        let p = |w: &[u64]| poly::<Linear17, 8>(w);
        let (f, g, h) = (p(&f), p(&g), p(&h));
        prop_assert_eq!(f.mul_schoolbook(&g), g.mul_schoolbook(&f));
        prop_assert_eq!(
            f.mul_schoolbook(&g).mul_schoolbook(&h),
            f.mul_schoolbook(&g.mul_schoolbook(&h))
        );
        prop_assert_eq!(f.mul_schoolbook(&(g + h)), f.mul_schoolbook(&g) + f.mul_schoolbook(&h));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3))]

    /// FN-DSA's rings, of degrees 512 and 1024, with the same algorithm.
    #[test]
    fn fn_dsa_isomorphisms(f in words(1024), g in words(1024)) {
        isomorphism::<FnDsa512, 512>(poly::<FnDsa512, 512>(&f), poly::<FnDsa512, 512>(&g));
        isomorphism::<FnDsa1024, 1024>(poly::<FnDsa1024, 1024>(&f), poly::<FnDsa1024, 1024>(&g));
    }
}
