//! The laws of the algebra traits, as generic checks the tests of every model
//! and instance call: each trait is a theory, each implementation a structure
//! that must satisfy it, and a failing check is a countermodel.
//!
//! Compiled for this crate's tests, and for other crates with the `testing`
//! feature. Each check panics on a violation: a failing law is a failing
//! test.

#![allow(
    clippy::panic,
    reason = "a violated law is reported by assert!, which panics: the \
              check runs inside a test, where a panic is a failure"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the operators are those of the structures under test (a field's \
              or a group's, modular, which cannot overflow); compiled for \
              other crates' tests, outside this crate's cfg(test)"
)]
#![allow(
    clippy::missing_panics_doc,
    reason = "every check panics exactly when its law is violated; the \
              module documentation says so once for all of them"
)]

use crate::{algebra::neutral::Zero, ct::ChoiceVartime};
use core::fmt::Debug;

use crate::{
    algebra::{
        curve::Curve,
        encoding::{Decodable, Encodable},
        field::Field,
        fp::{
            Fp, Modulus,
            kernel::{MontgomeryKernel, MontgomeryParams, Portable},
        },
        group::{Group, GroupVartime},
        model::{CurveModel, JacobianModel, ProjectiveModel},
        natural::{DivisionByZero, NaturalVartime, SemiringVartime},
    },
    bignum::modular::{
        Residue,
        kernel::{Portable as PortableResidue, ResidueKernel},
    },
};

/// The abelian group axioms for the constant-time group law, on three
/// points: associativity, commutativity, the identity, inverses,
/// `double = P + P`, `P - Q = P + (-Q)` and $-(-P) = P$.
#[expect(clippy::eq_op, reason = "P - P = O is one of the laws")]
pub fn group<G>(p: G, q: G, r: G)
where
    G: Group + PartialEq + Debug,
{
    let o = G::zero();
    assert_eq!((p + q) + r, p + (q + r), "associativity");
    assert_eq!(p + q, q + p, "commutativity");
    assert_eq!(p + o, p, "right identity");
    assert_eq!(o + p, p, "left identity");
    assert!((p + -p).is_zero().to_bool_vartime(), "inverse");
    assert!((p - p).is_zero().to_bool_vartime(), "p - p");
    assert_eq!(p.double(), p + p, "doubling");
    assert_eq!(p - q, p + -q, "subtraction");
    assert_eq!(-(-p), p, "involution");
    assert!(o.is_zero().to_bool_vartime(), "identity");
    assert_eq!(-o, o, "-O = O");
}

/// The same axioms for a variable-time group law.
pub fn group_vartime<G>(p: &G, q: &G, r: &G)
where
    G: GroupVartime + PartialEq + Debug,
{
    let o = G::zero();
    assert_eq!(
        p.add_vartime(q).add_vartime(r),
        p.add_vartime(&q.add_vartime(r)),
        "associativity"
    );
    assert_eq!(p.add_vartime(q), q.add_vartime(p), "commutativity");
    assert_eq!(p.add_vartime(&o), *p, "right identity");
    assert_eq!(o.add_vartime(p), *p, "left identity");
    assert!(p.sub_vartime(p).is_zero().to_bool_vartime(), "inverse");
    assert_eq!(p.double_vartime(), p.add_vartime(p), "doubling");
    assert_eq!(p.sub_vartime(q), p.add_vartime(&-*q), "subtraction");
}

/// The group of a model is closed on the curve: sums of points on the curve
/// are on the curve, and stay in the subgroup when both terms are in it.
pub fn closed<P>(p: P, q: P)
where
    P: ProjectiveModel + Debug,
{
    assert!((p + q).is_on_curve().to_bool_vartime(), "closure");
    if (p.is_in_prime_subgroup() & q.is_in_prime_subgroup()).to_bool_vartime() {
        assert!((p + q).is_in_prime_subgroup().to_bool_vartime(), "G closed");
    }
}

/// A projective model is isomorphic to the affine chart: the two maps are
/// mutually inverse on points, homomorphisms for the identity, the
/// generator and the opposite, and preserve both predicates.
pub fn projective_model<P>(p: &P)
where
    P: ProjectiveModel + PartialEq + Debug,
    P::Affine: PartialEq + Debug,
{
    let a = p.to_affine();
    assert_eq!(P::from_affine(&a), *p, "from_affine . to_affine");
    assert_eq!(P::from_affine(&a).to_affine(), a, "to_affine . from_affine");
    assert_eq!(P::zero().to_affine(), P::Affine::zero(), "identity");
    assert_eq!(
        P::generator().to_affine(),
        P::Affine::generator(),
        "generator"
    );
    assert_eq!((-*p).to_affine(), -a, "opposite");
    assert_eq!(
        p.is_on_curve().to_bool_vartime(),
        a.is_on_curve().to_bool_vartime(),
        "on the curve"
    );
    assert_eq!(
        p.is_in_prime_subgroup().to_bool_vartime(),
        a.is_in_prime_subgroup().to_bool_vartime(),
        "in the subgroup"
    );
}

/// The same for a Jacobian model.
pub fn jacobian_model<J>(p: &J)
where
    J: JacobianModel + PartialEq + Debug,
    J::Affine: PartialEq + Debug,
{
    let a = p.to_affine();
    assert_eq!(J::from_affine(&a), *p, "from_affine . to_affine");
    assert_eq!(J::from_affine(&a).to_affine(), a, "to_affine . from_affine");
    assert_eq!(J::zero().to_affine(), J::Affine::zero(), "identity");
    assert_eq!(
        J::generator().to_affine(),
        J::Affine::generator(),
        "generator"
    );
    assert_eq!((-*p).to_affine(), -a, "opposite");
    assert_eq!(
        p.is_in_prime_subgroup().to_bool_vartime(),
        a.is_in_prime_subgroup().to_bool_vartime(),
        "in the subgroup"
    );
}

/// The scalar multiplication is the $\mathbb{Z}$-module structure: it is a
/// homomorphism in the scalar, $(a + b) P = a P + b P$, compatible with the
/// product, $(a b) P = a (b P)$, and $1 P = P$, $0 P = O$.
pub fn module<P>(
    p: &P,
    a: &<P::Curve as Curve>::Scalar,
    b: &<P::Curve as Curve>::Scalar,
) where
    P: ProjectiveModel + PartialEq + Debug,
{
    type S<P> = <<P as CurveModel>::Curve as Curve>::Scalar;
    let mul = |k: &S<P>, x: &P| <P::Curve as Curve>::scalar_mul(x, k);
    assert_eq!(mul(&(*a + *b), p), mul(a, p) + mul(b, p), "additive");
    assert_eq!(mul(&(*a * *b), p), mul(a, &mul(b, p)), "compatible");
    assert_eq!(mul(&S::<P>::ONE, p), *p, "unit");
    assert!(mul(&S::<P>::ZERO, p).is_zero().to_bool_vartime(), "zero");
}

/// `decode . encode` is the identity: `encode` is a section, `decode` a
/// retraction.
pub fn round_trip<E>(x: &E)
where
    E: Encodable + Decodable + PartialEq + Debug,
{
    assert_eq!(
        E::decode_opt(x.encode().as_ref()).as_ref(),
        Some(x),
        "round trip"
    );
}

/// Canonicity: whatever `decode` accepts, `encode` gives back byte for byte,
/// so every value has exactly one accepted encoding. Stronger than the round
/// trip, which says nothing about the bytes `decode` accepts.
pub fn canonical<E>(bytes: &[u8])
where
    E: Encodable + Decodable,
{
    if let Ok(x) = E::decode(bytes) {
        assert_eq!(
            x.encode().as_ref(),
            bytes,
            "non-canonical encoding accepted"
        );
    }
}

/// Every model's encoding round-trips and is canonical, and every point it
/// decodes is on the curve.
pub fn encodings<P>(p: &P)
where
    P: CurveModel + PartialEq + Debug,
{
    round_trip(p);
    let bytes = p.encode();
    canonical::<P>(bytes.as_ref());
    let decoded = P::decode_opt(bytes.as_ref());
    assert!(decoded.is_some_and(|d| d.is_on_curve().to_bool_vartime()));
}

/// The commutative semiring axioms, on three elements: associativity and
/// commutativity of both operations, their neutral elements, distributivity,
/// the annihilation by zero, and `is_zero` holding exactly of zero.
pub fn semiring_vartime<S>(a: &S, b: &S, c: &S)
where
    S: SemiringVartime + Debug,
{
    let (zero, one) = (S::zero(), S::one());
    assert_eq!(
        a.add_vartime(b).add_vartime(c),
        a.add_vartime(&b.add_vartime(c)),
        "associativity of +"
    );
    assert_eq!(a.add_vartime(b), b.add_vartime(a), "commutativity of +");
    assert_eq!(a.add_vartime(&zero), *a, "0 neutral for +");
    assert_eq!(
        a.mul_vartime(b).mul_vartime(c),
        a.mul_vartime(&b.mul_vartime(c)),
        "associativity of *"
    );
    assert_eq!(a.mul_vartime(b), b.mul_vartime(a), "commutativity of *");
    assert_eq!(a.mul_vartime(&one), *a, "1 neutral for *");
    assert_eq!(
        a.mul_vartime(&b.add_vartime(c)),
        a.mul_vartime(b).add_vartime(&a.mul_vartime(c)),
        "distributivity"
    );
    assert_eq!(a.mul_vartime(&zero), zero, "0 annihilates");
    assert!(zero.is_zero().to_bool_vartime(), "is_zero(0)");
    assert_eq!(
        a.is_zero().to_bool_vartime(),
        *a == zero,
        "is_zero holds exactly of 0"
    );
}

/// The laws of the naturals beyond the semiring, on two elements and a
/// shift: $0 \ne 1$; the natural order, with subtraction its witness
/// (`(a + b) - b = a`, `a - b` present exactly when $b \le a$, and then
/// `(a - b) + b = a`); Euclidean division (refused by zero, otherwise
/// $a = q b + r$ with $r < b$); the shifts as multiplication and floor
/// division by $2^s$; and the binary representation (`bits` the least $k$
/// with $a < 2^k$, `bit_vartime(i)` the parity of $\lfloor a / 2^i \rfloor$).
pub fn natural_vartime<N>(a: &N, b: &N, s: usize)
where
    N: NaturalVartime + Debug,
{
    let (zero, one) = (N::zero(), N::one());
    let two = one.add_vartime(&one);
    assert_ne!(zero, one, "0 != 1");
    let sum = a.add_vartime(b);
    assert!(*a <= sum, "a <= a + b");
    assert_eq!(sum.sub_vartime_opt(b).as_ref(), Some(a), "(a + b) - b = a");
    match a.sub_vartime_opt(b) {
        Some(d) => {
            assert!(b <= a, "a - b present only for b <= a");
            assert_eq!(d.add_vartime(b), *a, "(a - b) + b = a");
        }
        None => assert!(a < b, "a - b absent only for a < b"),
    }
    let b_is_zero = b.is_zero().to_bool_vartime();
    match a.div_rem_vartime(b) {
        Ok((quotient, rem)) => {
            assert!(!b_is_zero, "division by zero refused");
            assert!(rem < *b, "r < b");
            let back = quotient.mul_vartime(b).add_vartime(&rem);
            assert_eq!(back, *a, "a = q b + r");
        }
        Err(DivisionByZero) => assert!(b_is_zero, "only zero is refused"),
    }
    let power = one.shl_vartime(s);
    assert_eq!(power.bits(), s + 1, "bits(2^s) = s + 1");
    assert_eq!(a.shl_vartime(s), a.mul_vartime(&power), "a << s = a 2^s");
    assert_eq!(a.shl_vartime(s).shr_vartime(s), *a, "(a << s) >> s = a");
    let floor = a.shr_vartime(s);
    assert!(floor.mul_vartime(&power) <= *a, "(a >> s) 2^s <= a");
    assert!(
        floor.add_vartime(&one).mul_vartime(&power) > *a,
        "a < ((a >> s) + 1) 2^s"
    );
    let len = a.bits();
    assert!(*a < one.shl_vartime(len), "a < 2^bits(a)");
    if let Some(below) = len.checked_sub(1) {
        assert!(one.shl_vartime(below) <= *a, "2^(bits(a) - 1) <= a");
    } else {
        assert_eq!(*a, zero, "bits(a) = 0 only for a = 0");
    }
    let parity = floor.rem_vartime(&two);
    assert_eq!(
        a.bit_vartime(s),
        parity == Ok(one),
        "bit s is the parity of a >> s"
    );
}

/// The laws of what follows from Euclidean division, on two elements: the
/// remainder is that of the division; the gcd is symmetric, divides both,
/// and leaves coprime cofactors (so it is the greatest common divisor);
/// and the inverse modulo $b$ is present exactly when $b \ne 0$ and
/// $\gcd(a, b) = 1$ (or $b = 1$), and is then the $x < b$ with
/// $a x \equiv 1$.
pub fn euclidean_vartime<N>(a: &N, b: &N)
where
    N: NaturalVartime + Debug,
{
    let (zero, one) = (N::zero(), N::one());
    assert_eq!(
        a.rem_vartime(b),
        a.div_rem_vartime(b).map(|(_, rem)| rem),
        "rem is the remainder of the division"
    );
    let g = a.gcd_vartime(b);
    assert_eq!(g, b.gcd_vartime(a), "gcd is symmetric");
    assert_eq!(a.gcd_vartime(&zero), *a, "gcd(a, 0) = a");
    match (a.div_rem_vartime(&g), b.div_rem_vartime(&g)) {
        (Ok((qa, ra)), Ok((qb, rb))) => {
            assert!(ra == zero && rb == zero, "gcd divides both");
            assert_eq!(qa.gcd_vartime(&qb), one, "coprime cofactors");
        }
        _ => assert!(*a == zero && *b == zero, "gcd = 0 only for gcd(0, 0)"),
    }
    let coprime = g == one || *b == one;
    match a.inverse_mod_vartime_opt(b) {
        Some(x) => {
            assert!(coprime, "inverse only when coprime");
            assert!(x < *b, "x < m");
            assert_eq!(
                a.mul_vartime(&x).rem_vartime(b),
                one.rem_vartime(b),
                "a x = 1 mod m"
            );
        }
        None => {
            assert!(*b == zero || !coprime, "an inverse exists when coprime");
        }
    }
}

/// A kernel of a prime field's arithmetic computes what the reference
/// kernel computes: `K`'s multiplication, addition and subtraction of the
/// Montgomery forms of `a` and `b` equal [`Portable`]'s, for the modulus
/// `M`. Every kernel other than [`Portable`] runs this on random elements and
/// on the boundaries $0$, $1$ and $p - 1$, so that the field's laws, checked
/// on [`Portable`], hold for it too.
pub fn montgomery_kernel<K, M, const N: usize>(a: Fp<M, N>, b: Fp<M, N>)
where
    K: MontgomeryKernel<N>,
    M: Modulus<N>,
{
    let params = MontgomeryParams::of::<M>();
    let (x, y) = (a.mont(), b.mont());
    assert_eq!(
        K::mul(&params, x, y),
        <Portable as MontgomeryKernel<N>>::mul(&params, x, y),
        "{}: mul",
        M::NAME
    );
    assert_eq!(
        K::add(&params, x, y),
        <Portable as MontgomeryKernel<N>>::add(&params, x, y),
        "{}: add",
        M::NAME
    );
    assert_eq!(
        K::sub(&params, x, y),
        <Portable as MontgomeryKernel<N>>::sub(&params, x, y),
        "{}: sub",
        M::NAME
    );
}

/// A kernel of the residues' arithmetic computes what the reference kernel
/// computes: `K`'s multiplication, addition and subtraction of the
/// Montgomery forms of `x` and `y`, residues of one modulus, equal
/// [`PortableResidue`]'s. Every kernel other than the reference runs this on
/// random residues and on the boundaries $0$, $1$ and $n - 1$, so that the
/// ring laws, checked on the reference, hold for it too.
pub fn residue_kernel<K>(x: &Residue<'_, K>, y: &Residue<'_, K>)
where
    K: ResidueKernel,
{
    let (x_limbs, n, n_prime) = x.kernel_inputs();
    let (y_limbs, n_y, _) = y.kernel_inputs();
    assert_eq!(n, n_y, "residues of one modulus");
    assert_eq!(
        K::mul(n, n_prime, x_limbs, y_limbs),
        PortableResidue::mul(n, n_prime, x_limbs, y_limbs),
        "residues: mul"
    );
    assert_eq!(
        K::add(n, x_limbs, y_limbs),
        PortableResidue::add(n, x_limbs, y_limbs),
        "residues: add"
    );
    assert_eq!(
        K::sub(n, x_limbs, y_limbs),
        PortableResidue::sub(n, x_limbs, y_limbs),
        "residues: sub"
    );
}
