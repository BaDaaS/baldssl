//! Vectors and matrices over $R_q$: the transform commutes with their
//! operations, products in the image agree with schoolbook products, and
//! the transpose is the adjoint of the product.

use proptest::prelude::*;

use super::{Matrix, Vector};
use crate::{
    algebra::{field::PrimeField, fp::Fp, neutral::Zero},
    lattice::{
        ntt::NttPoly,
        poly::Poly,
        test_params::{Linear17, Q17, Quadratic17},
    },
};

type P8 = Poly<Fp<Q17, 1>, 8>;

fn poly(words: &[u64]) -> P8 {
    Poly::from(core::array::from_fn(|i| Fp::from_u64(words[i])))
}

/// The schoolbook inner product of coefficient polynomials.
fn dot_schoolbook<const K: usize>(a: &Vector<P8, K>, b: &Vector<P8, K>) -> P8 {
    a.entries()
        .iter()
        .zip(b.entries())
        .fold(P8::zero(), |acc, (x, y)| acc + x.mul_schoolbook(y))
}

fn words(n: usize) -> impl Strategy<Value = Vec<u64>> {
    prop::collection::vec(any::<u64>(), n)
}

proptest! {
    /// A $2 \times 3$ matrix times a vector of $R_q^3$, in the image of the
    /// transform with linear and with quadratic factors, is the schoolbook
    /// product; the inner product likewise; and $(A x) \cdot y = x \cdot
    /// (A^\top y)$.
    #[test]
    fn products_commute_with_the_transform(w in words(8 * 6 + 8 * 3 + 8 * 2)) {
        let p = |k: usize| poly(&w[8 * k..8 * k + 8]);
        let a: [[P8; 3]; 2] = [[p(0), p(1), p(2)], [p(3), p(4), p(5)]];
        let x = Vector::from([p(6), p(7), p(8)]);
        let y = Vector::from([p(9), p(10)]);
        let expected = Vector::from(a.map(|row| dot_schoolbook(&Vector::from(row), &x)));

        let a_hat: Matrix<NttPoly<Linear17, 8>, 2, 3> =
            Matrix::from(a.map(|row| row.map(NttPoly::from)));
        let x_hat = Vector::<NttPoly<Linear17, 8>, 3>::from(x);
        prop_assert_eq!(Vector::<P8, 2>::from(a_hat * x_hat), expected);

        let a_quad: Matrix<NttPoly<Quadratic17, 8>, 2, 3> =
            Matrix::from(a.map(|row| row.map(NttPoly::from)));
        prop_assert_eq!(
            Vector::<P8, 2>::from(a_quad * Vector::from(x)),
            expected
        );

        let y_hat = Vector::<NttPoly<Linear17, 8>, 2>::from(y);
        prop_assert_eq!(
            (a_hat * x_hat).dot(&y_hat),
            x_hat.dot(&(a_hat.transpose() * y_hat))
        );
        prop_assert_eq!(a_hat.transpose().transpose(), a_hat);
        prop_assert_eq!(Poly::from(x_hat.dot(&x_hat)), dot_schoolbook(&x, &x));
        prop_assert_eq!(
            Vector::<P8, 3>::from(x_hat + x_hat - x_hat),
            x
        );
    }
}
