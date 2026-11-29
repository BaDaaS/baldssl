//! The coefficient $a$ of $y^2 = x^3 + a x + b$, as a type: [`AMinus3`], as
//! the NIST curves have, or [`AZero`], as secp256k1 has. What depends on $a$
//! is here, so that the models are generic over it:
//!
//! - $a x$, in the equation of every model;
//! - the tangent's numerator $3 x^2 + a \delta^2$, in the Jacobian doubling
//!   (with $\delta = Z^2$) and in the affine law (with $\delta = 1$);
//! - the complete projective formulas of Renes, Costello and Batina,
//!   [*Complete addition formulas for prime order elliptic curves*][rcb]:
//!   Algorithms 4, 5 and 6 for $a = -3$, and 7, 8 and 9 for $a = 0$, both
//!   in the arrangement of RustCrypto's `primeorder` and `k256`.
//!
//! The formulas use $b_3 = 3 b$ through the curve's $b$; a curve's $a$ and
//! $b$ are fixed together by [`ShortWeierstrass`].
//!
//! [rcb]: https://eprint.iacr.org/2015/1060

// Arithmetic here is on field elements, whose operators are modular and
// cannot overflow; the single-letter and paired names (`yy_m_bzz3`) follow
// the formulas cited.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::many_single_char_names,
    clippy::similar_names
)]

use super::{
    affine::{Affine, b},
    projective::Projective,
};
use crate::algebra::{curve::ShortWeierstrass, field::Field};

/// The coefficient $a$, and the formulas that depend on it. Sealed: the
/// formulas are proved for these values only.
pub trait CoefficientA: crate::sealed::Sealed + 'static {
    /// $a$, for messages and tests.
    const VALUE: i64;

    /// $a x$.
    #[must_use]
    fn times<F>(x: F) -> F
    where
        F: Field;

    /// $3 x^2 + a \delta^2$, the numerator of the tangent's slope at a point
    /// with $x$ (weighted by $\delta$ in the Jacobian model).
    #[must_use]
    fn tangent<F>(x: F, delta: F) -> F
    where
        F: Field;

    /// $P + Q$, complete.
    #[must_use]
    fn add<C>(p: &Projective<C>, q: &Projective<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>;

    /// $P + Q$ with $Q$ affine and not the identity ($Z_Q = 1$), complete
    /// for every $P$.
    #[must_use]
    fn add_affine<C>(p: &Projective<C>, q: &Affine<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>;

    /// $2P$, complete.
    #[must_use]
    fn double<C>(p: &Projective<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>;
}

/// $a = -3$: P-256, P-384 and P-521.
pub enum AMinus3 {}
/// $a = 0$: secp256k1.
pub enum AZero {}

impl crate::sealed::Sealed for AMinus3 {}
impl crate::sealed::Sealed for AZero {}

impl CoefficientA for AMinus3 {
    const VALUE: i64 = -3;

    fn times<F>(x: F) -> F
    where
        F: Field,
    {
        -(x.double() + x)
    }

    /// $3 (x - \delta)(x + \delta)$, which is $3 x^2 - 3 \delta^2$ in one
    /// multiplication.
    fn tangent<F>(x: F, delta: F) -> F
    where
        F: Field,
    {
        let t = (x - delta) * (x + delta);
        t.double() + t
    }

    /// [Algorithm 4][rcb]; the step numbers are the paper's.
    ///
    /// [rcb]: https://eprint.iacr.org/2015/1060
    fn add<C>(p: &Projective<C>, q: &Projective<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>,
    {
        let b = b::<C>();
        let xx = p.x * q.x; // 1
        let yy = p.y * q.y; // 2
        let zz = p.z * q.z; // 3
        let xy_pairs = ((p.x + p.y) * (q.x + q.y)) - (xx + yy); // 4-8
        let yz_pairs = ((p.y + p.z) * (q.y + q.z)) - (yy + zz); // 9-13
        let xz_pairs = ((p.x + p.z) * (q.x + q.z)) - (xx + zz); // 14-18

        let bzz_part = xz_pairs - (b * zz); // 19, 20
        let bzz3_part = bzz_part.double() + bzz_part; // 21, 22
        let yy_m_bzz3 = yy - bzz3_part; // 23
        let yy_p_bzz3 = yy + bzz3_part; // 24

        let zz3 = zz.double() + zz; // 26, 27
        let bxz_part = (b * xz_pairs) - (zz3 + xx); // 25, 28, 29
        let bxz3_part = bxz_part.double() + bxz_part; // 30, 31
        let xx3_m_zz3 = xx.double() + xx - zz3; // 32, 33, 34

        Projective::new(
            (yy_p_bzz3 * xy_pairs) - (yz_pairs * bxz3_part), // 35, 39, 40
            (yy_p_bzz3 * yy_m_bzz3) + (xx3_m_zz3 * bxz3_part), // 36, 37, 38
            (yy_m_bzz3 * yz_pairs) + (xy_pairs * xx3_m_zz3), // 41, 42, 43
        )
    }

    /// [Algorithm 5][rcb]; the step numbers are the paper's.
    ///
    /// [rcb]: https://eprint.iacr.org/2015/1060
    fn add_affine<C>(p: &Projective<C>, q: &Affine<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>,
    {
        let b = b::<C>();
        let xx = p.x * q.x; // 1
        let yy = p.y * q.y; // 2
        let xy_pairs = ((p.x + p.y) * (q.x + q.y)) - (xx + yy); // 3-7
        let yz_pairs = (q.y * p.z) + p.y; // 8, 9
        let xz_pairs = (q.x * p.z) + p.x; // 10, 11

        let bz_part = xz_pairs - (b * p.z); // 12, 13
        let bz3_part = bz_part.double() + bz_part; // 14, 15
        let yy_m_bzz3 = yy - bz3_part; // 16
        let yy_p_bzz3 = yy + bz3_part; // 17

        let z3 = p.z.double() + p.z; // 19, 20
        let bxz_part = (b * xz_pairs) - (z3 + xx); // 18, 21, 22
        let bxz3_part = bxz_part.double() + bxz_part; // 23, 24
        let xx3_m_zz3 = xx.double() + xx - z3; // 25, 26, 27

        Projective::new(
            (yy_p_bzz3 * xy_pairs) - (yz_pairs * bxz3_part), // 28, 32, 33
            (yy_p_bzz3 * yy_m_bzz3) + (xx3_m_zz3 * bxz3_part), // 29, 30, 31
            (yy_m_bzz3 * yz_pairs) + (xy_pairs * xx3_m_zz3), // 34, 35, 36
        )
    }

    /// [Algorithm 6][rcb]; the step numbers are the paper's.
    ///
    /// [rcb]: https://eprint.iacr.org/2015/1060
    fn double<C>(p: &Projective<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>,
    {
        let b = b::<C>();
        let xx = p.x.square(); // 1
        let yy = p.y.square(); // 2
        let zz = p.z.square(); // 3
        let xy2 = (p.x * p.y).double(); // 4, 5
        let xz2 = (p.x * p.z).double(); // 6, 7

        let bzz_part = (b * zz) - xz2; // 8, 9
        let bzz3_part = bzz_part.double() + bzz_part; // 10, 11
        let yy_m_bzz3 = yy - bzz3_part; // 12
        let yy_p_bzz3 = yy + bzz3_part; // 13
        let y_frag = yy_p_bzz3 * yy_m_bzz3; // 14
        let x_frag = yy_m_bzz3 * xy2; // 15

        let zz3 = zz.double() + zz; // 16, 17
        let bxz2_part = (b * xz2) - (zz3 + xx); // 18, 19, 20
        let bxz6_part = bxz2_part.double() + bxz2_part; // 21, 22
        let xx3_m_zz3 = xx.double() + xx - zz3; // 23, 24, 25

        let y = y_frag + (xx3_m_zz3 * bxz6_part); // 26, 27
        let yz2 = (p.y * p.z).double(); // 28, 29
        let x = x_frag - (bxz6_part * yz2); // 30, 31
        let z = (yz2 * yy).double().double(); // 32, 33, 34
        Projective::new(x, y, z)
    }
}

/// $3 x$.
fn triple<F>(x: F) -> F
where
    F: Field,
{
    x.double() + x
}

impl CoefficientA for AZero {
    const VALUE: i64 = 0;

    fn times<F>(_x: F) -> F
    where
        F: Field,
    {
        F::ZERO
    }

    /// $3 x^2$: the term in $a$ vanishes.
    fn tangent<F>(x: F, _delta: F) -> F
    where
        F: Field,
    {
        triple(x.square())
    }

    /// [Algorithm 7][rcb], with the products of $b_3$ factored as in
    /// `k256`.
    ///
    /// [rcb]: https://eprint.iacr.org/2015/1060
    fn add<C>(p: &Projective<C>, q: &Projective<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>,
    {
        let b = b::<C>();
        let xx = p.x * q.x;
        let yy = p.y * q.y;
        let zz = p.z * q.z;
        let xy_pairs = ((p.x + p.y) * (q.x + q.y)) - (xx + yy);
        let yz_pairs = ((p.y + p.z) * (q.y + q.z)) - (yy + zz);
        let xz_pairs = ((p.x + p.z) * (q.x + q.z)) - (xx + zz);

        let bzz3 = triple(b * zz);
        let yy_m_bzz3 = yy - bzz3;
        let yy_p_bzz3 = yy + bzz3;
        let byz3 = triple(b * yz_pairs);
        let xx3 = triple(xx);
        let bxx9 = b * triple(xx3);

        Projective::new(
            (xy_pairs * yy_m_bzz3) - (byz3 * xz_pairs),
            (yy_p_bzz3 * yy_m_bzz3) + (bxx9 * xz_pairs),
            (yz_pairs * yy_p_bzz3) + (xx3 * xy_pairs),
        )
    }

    /// [Algorithm 8][rcb], arranged as in `k256`.
    ///
    /// [rcb]: https://eprint.iacr.org/2015/1060
    fn add_affine<C>(p: &Projective<C>, q: &Affine<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>,
    {
        let b = b::<C>();
        let xx = p.x * q.x;
        let yy = p.y * q.y;
        let xy_pairs = ((p.x + p.y) * (q.x + q.y)) - (xx + yy);
        let yz_pairs = (q.y * p.z) + p.y;
        let xz_pairs = (q.x * p.z) + p.x;

        let bzz3 = triple(b * p.z);
        let yy_m_bzz3 = yy - bzz3;
        let yy_p_bzz3 = yy + bzz3;
        let byz3 = triple(b * yz_pairs);
        let xx3 = triple(xx);
        let bxx9 = b * triple(xx3);

        Projective::new(
            (xy_pairs * yy_m_bzz3) - (byz3 * xz_pairs),
            (yy_p_bzz3 * yy_m_bzz3) + (bxx9 * xz_pairs),
            (yz_pairs * yy_p_bzz3) + (xx3 * xy_pairs),
        )
    }

    /// [Algorithm 9][rcb], arranged as in `k256`.
    ///
    /// [rcb]: https://eprint.iacr.org/2015/1060
    fn double<C>(p: &Projective<C>) -> Projective<C>
    where
        C: ShortWeierstrass<A = Self>,
    {
        let b = b::<C>();
        let yy = p.y.square();
        let zz = p.z.square();
        let xy2 = (p.x * p.y).double();

        let bzz3 = triple(b * zz);
        let bzz9 = triple(bzz3);
        let yy_m_bzz9 = yy - bzz9;
        let yy_p_bzz3 = yy + bzz3;
        let yy_zz8 = (yy * zz).double().double().double();
        let t = b * triple(yy_zz8);

        Projective::new(
            xy2 * yy_m_bzz9,
            (yy_m_bzz9 * yy_p_bzz3) + t,
            (yy * p.y * p.z).double().double().double(),
        )
    }
}
