//! What a curve is, independently of how its points are represented: its
//! fields, its equation's coefficients, its base point and its cofactor.
//!
//! An elliptic curve $E$ over $\mathbb{F}_p$ is given by an equation; its
//! points over $\mathbb{F}_p$ form a finite abelian group $E(\mathbb{F}_p)$ of
//! order $h \ell$, with $\ell$ prime and $h$ the *cofactor*. The base point
//! generates the subgroup $G$ of order $\ell$, the group the cryptography
//! uses; when $h > 1$, $E(\mathbb{F}_p) = G \oplus T$ with $T$ the small
//! torsion (orders dividing $h$), whose points satisfy the equation without
//! being in $G$.
//!
//! [`Curve`] is the data every curve has; [`ShortWeierstrass`] and
//! [`TwistedEdwards`] refine it with the coefficients of their equation.
//! The models in `crate::models` are generic over these traits, and the
//! instances in `crate::instances` implement them.

use crate::{
    algebra::{
        field::{PrimeField, PrimeFieldVartime, Sqrt},
        group::{Group, ladder},
        model::{CurveModel, ProjectiveModel},
    },
    ct::{Choice, CtOptionVartime},
    models::{
        edwards::coefficient::EdwardsA, weierstrass::coefficient::CoefficientA,
    },
};

/// A curve: its fields, its base point and its cofactor.
pub trait Curve: crate::sealed::Sealed + 'static {
    /// The base field $\mathbb{F}_p$ of the coordinates.
    type Base: PrimeField;
    /// The scalar field $\mathbb{F}_\ell$, $\ell$ the order of the base point.
    type Scalar: PrimeFieldVartime;
    /// The name OpenSSL uses.
    const NAME: &'static str;
    /// The cofactor $h = |E(\mathbb{F}_p)| / \ell$.
    const COFACTOR: u64;
    /// The base point's $x$, big-endian hexadecimal.
    const GX: &'static str;
    /// The base point's $y$, big-endian hexadecimal.
    const GY: &'static str;

    /// $k P$ for a scalar $k \in \mathbb{F}_\ell$, constant time. The
    /// default is [`ladder`]; an instance may override it with a faster
    /// algorithm for the same map.
    #[must_use]
    fn scalar_mul<P>(point: &P, k: &Self::Scalar) -> P
    where
        P: CurveModel<Curve = Self> + Group,
    {
        Self::scalar_mul_bytes(point, &k.to_bytes_be())
    }

    /// $k P$ for an integer $k$ given big-endian, not necessarily reduced
    /// modulo $\ell$ (EdDSA's clamped secret scalars are not, and on a point
    /// outside $G$ the reduction would change the result). Constant time.
    #[must_use]
    fn scalar_mul_bytes<P>(point: &P, k_be: &[u8]) -> P
    where
        P: CurveModel<Curve = Self> + Group,
    {
        ladder(point, k_be)
    }

    /// Whether a point is on the curve and in the subgroup $G$ of prime order
    /// $\ell$. Each instance implements it: with cofactor 1 it is
    /// [`CurveModel::is_on_curve`] (by Lagrange every point is in $G$);
    /// otherwise $E(\mathbb{F}_p) = G \oplus T$ and the instance decides
    /// membership of $G = \ker [\ell]$.
    fn is_in_prime_subgroup<P>(point: &P) -> Choice
    where
        P: ProjectiveModel<Curve = Self>;
}

/// Sealed through [`Curve`].
///
/// A short Weierstrass curve $y^2 = x^3 + a x + b$, its $a$ a type
/// ([`CoefficientA`]): $-3$, as the NIST curves have, or $0$, as secp256k1
/// has, each with its formulas. Its base field has square roots, for
/// decoding compressed points.
pub trait ShortWeierstrass: Curve<Base: Sqrt> {
    /// The coefficient $a$.
    type A: CoefficientA;
    /// The constant $b$, big-endian hexadecimal.
    const B: &'static str;
}

/// Sealed through [`Curve`].
///
/// A twisted Edwards curve $a x^2 + y^2 = 1 + d x^2 y^2$, its $a$ a type
/// ([`EdwardsA`]): $-1$, as edwards25519 has, or $1$, as edwards448 has.
pub trait TwistedEdwards: Curve<Base: Sqrt> {
    /// The coefficient $a$.
    type A: EdwardsA;
    /// The constant $d$, big-endian hexadecimal.
    const D: &'static str;
}

/// Decodes a big-endian hexadecimal constant into a field element; `None`
/// if it is not a canonical element. The instances' constants are checked
/// by their tests, so callers may treat `None` as unreachable.
pub(crate) fn element_opt<F>(hex: &str) -> Option<F>
where
    F: PrimeField,
{
    let digits = hex.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let s = core::str::from_utf8(pair).ok()?;
        bytes.push(u8::from_str_radix(s, 16).ok()?);
    }
    F::from_be_digits(&bytes).into_vartime_opt()
}

/// [`element_opt`], with zero for a constant that is not canonical (which the
/// instances' tests rule out).
pub(crate) fn constant<F>(hex: &str) -> F
where
    F: PrimeField,
{
    // The instances' tests check every constant, so zero is never taken.
    element_opt(hex).unwrap_or(F::ZERO)
}
