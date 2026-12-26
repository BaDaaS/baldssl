//! Field arithmetic against an independent reference: schoolbook big
//! integers with bitwise long division, too slow for use but simple enough
//! to check by reading. Every operation of [`Fp`] is compared with it on
//! random elements of each of the eight fields, plus the field axioms and
//! the boundary values $0$, $1$, $p - 1$ and the non-canonical encodings.

// The reference truncates u128 products to their low word on purpose, and
// `a - a` is one of the laws under test.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::eq_op
)]

use crate::{
    algebra::field::FieldVartime,
    ct::{ChoiceVartime, CtOptionVartime},
};
use baldssl_core::num::{low_u64, u32_to_usize};
use proptest::prelude::*;

use super::{
    Exponent, Fp, Modulus,
    kernel::{MontgomeryKernel, MontgomeryParams, Portable},
};
use crate::{
    algebra::{
        field::{Field, PrimeField},
        laws,
        neutral::{One, Zero},
    },
    ct::{CtEq, CtSelect, CtSwap},
    instances::{
        curve448::{Curve448Base, Ed448Scalar},
        edwards25519::{Curve25519Base, Ed25519Scalar},
        p256::{P256Base, P256Scalar},
        p384::{P384Base, P384Scalar},
        p521::{P521Base, P521Scalar},
        secp256k1::{Secp256k1Base, Secp256k1Scalar},
    },
};

/// $17$, a prime of one limb with roots of unity of order 16.
enum Prime17 {}
impl crate::sealed::Sealed for Prime17 {}
impl Modulus<1> for Prime17 {
    const HEX: &'static str = "11";
    const NAME: &'static str = "17";
    type Kernel = Portable;
}

/// $12289 = 3 \cdot 2^{12} + 1$, a prime of one limb with roots of unity of
/// order $2^{12}$.
enum Prime12289 {}
impl crate::sealed::Sealed for Prime12289 {}
impl Modulus<1> for Prime12289 {
    const HEX: &'static str = "3001";
    const NAME: &'static str = "12289";
    type Kernel = Portable;
}

/// $2^{31} - 1$, a Mersenne prime of one limb.
enum Mersenne31 {}
impl crate::sealed::Sealed for Mersenne31 {}
impl Modulus<1> for Mersenne31 {
    const HEX: &'static str = "7fffffff";
    const NAME: &'static str = "2^31 - 1";
    type Kernel = Portable;
}

/// A natural number, little-endian 64-bit limbs without leading zeros.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Nat(Vec<u64>);

/// Numeric order: more limbs is larger (no leading zeros), then the most
/// significant limb first. A derived order would compare the least
/// significant limb first.
impl Ord for Nat {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

impl PartialOrd for Nat {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Nat {
    fn normalized(mut v: Vec<u64>) -> Self {
        while v.last() == Some(&0) {
            v.pop();
        }
        Nat(v)
    }

    pub(crate) fn from_u64(v: u64) -> Self {
        Self::normalized(vec![v])
    }

    pub(crate) fn from_hex(hex: &str) -> Self {
        let digits: Vec<u8> = hex
            .bytes()
            .rev()
            .map(|c| u8::try_from(char::from(c).to_digit(16).unwrap()).unwrap())
            .collect();
        let limbs = digits
            .chunks(16)
            .map(|chunk| {
                chunk
                    .iter()
                    .enumerate()
                    .fold(0u64, |acc, (i, &d)| acc | (u64::from(d) << (4 * i)))
            })
            .collect();
        Self::normalized(limbs)
    }

    fn from_decimal(s: &str) -> Self {
        s.bytes().fold(Nat(vec![]), |acc, c| {
            acc.mul(&Nat::from_u64(10))
                .add(&Nat::from_u64(u64::from(c - b'0')))
        })
    }

    pub(crate) fn from_bytes_be(bytes: &[u8]) -> Self {
        let limbs = bytes
            .rchunks(8)
            .map(|chunk| {
                chunk.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
            })
            .collect();
        Self::normalized(limbs)
    }

    pub(crate) fn to_bytes_be(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, byte) in out.iter_mut().rev().enumerate() {
            *byte = self.0.get(i / 8).map_or(0, |l| l.to_le_bytes()[i % 8]);
        }
        out
    }

    fn pow2(k: usize) -> Self {
        let mut v = vec![0u64; k / 64 + 1];
        v[k / 64] = 1 << (k % 64);
        Self::normalized(v)
    }

    pub(crate) fn add(&self, other: &Self) -> Self {
        let n = self.0.len().max(other.0.len()) + 1;
        let mut out = vec![0u64; n];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let s = u128::from(*self.0.get(i).unwrap_or(&0))
                + u128::from(*other.0.get(i).unwrap_or(&0))
                + carry;
            *slot = low_u64(s);
            carry = s >> 64;
        }
        Self::normalized(out)
    }

    /// `self - other`, which must not be negative.
    pub(crate) fn sub(&self, other: &Self) -> Self {
        assert!(self >= other, "negative difference");
        let mut out = vec![0u64; self.0.len()];
        let mut borrow = 0i128;
        for (i, slot) in out.iter_mut().enumerate() {
            let d = i128::from(self.0[i])
                - i128::from(*other.0.get(i).unwrap_or(&0))
                - borrow;
            borrow = i128::from(d < 0);
            *slot = u64::try_from(d + (borrow << 64)).unwrap();
        }
        Self::normalized(out)
    }

    pub(crate) fn mul(&self, other: &Self) -> Self {
        let mut out = vec![0u64; self.0.len() + other.0.len() + 1];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in other.0.iter().enumerate() {
                let t = u128::from(out[i + j])
                    + u128::from(a) * u128::from(b)
                    + carry;
                out[i + j] = low_u64(t);
                carry = t >> 64;
            }
            out[i + other.0.len()] = u64::try_from(carry).unwrap();
        }
        Self::normalized(out)
    }

    fn bit(&self, i: usize) -> bool {
        self.0.get(i / 64).is_some_and(|l| (l >> (i % 64)) & 1 == 1)
    }

    fn bits(&self) -> usize {
        self.0.last().map_or(0, |l| {
            (self.0.len() - 1) * 64 + 64 - u32_to_usize(l.leading_zeros())
        })
    }

    /// `self mod m`, by long division one bit at a time.
    pub(crate) fn rem(&self, m: &Self) -> Self {
        let mut r = Nat(vec![]);
        for i in (0..self.bits()).rev() {
            r = r.add(&r);
            if self.bit(i) {
                r = r.add(&Nat::from_u64(1));
            }
            if r >= *m {
                r = r.sub(m);
            }
        }
        r
    }
}

fn modulus<M, const N: usize>() -> Nat
where
    M: Modulus<N>,
{
    Nat::from_hex(M::HEX)
}

fn element<M, const N: usize>(value: &Nat) -> Fp<M, N>
where
    M: Modulus<N>,
{
    let (x, valid) =
        Fp::<M, N>::from_bytes_be(&value.to_bytes_be(Fp::<M, N>::BYTES))
            .into_parts();
    assert!(valid.to_bool_vartime(), "{} not below the modulus", M::NAME);
    x
}

fn value<M, const N: usize>(x: &Fp<M, N>) -> Nat
where
    M: Modulus<N>,
{
    Nat::from_bytes_be(&x.to_bytes_be())
}

/// Each modulus equals its defining formula.
#[test]
fn moduli_match_their_definitions() {
    let one = Nat::from_u64(1);
    let p256 = Nat::pow2(256)
        .sub(&Nat::pow2(224))
        .add(&Nat::pow2(192))
        .add(&Nat::pow2(96))
        .sub(&one);
    assert_eq!(modulus::<P256Base, 4>(), p256);
    let p384 = Nat::pow2(384)
        .sub(&Nat::pow2(128))
        .sub(&Nat::pow2(96))
        .add(&Nat::pow2(32))
        .sub(&one);
    assert_eq!(modulus::<P384Base, 6>(), p384);
    assert_eq!(modulus::<P521Base, 9>(), Nat::pow2(521).sub(&one));
    // SEC 2 section 2.4.1: p = 2^256 - 2^32 - 977.
    let k1 = Nat::pow2(256).sub(&Nat::pow2(32)).sub(&Nat::from_u64(977));
    assert_eq!(modulus::<Secp256k1Base, 4>(), k1);
    // RFC 7748 section 4.2: p = 2^448 - 2^224 - 1.
    let p448 = Nat::pow2(448).sub(&Nat::pow2(224)).sub(&one);
    assert_eq!(modulus::<Curve448Base, 7>(), p448);
    // RFC 8032 section 5.2: L = 2^446 - 138180...503885.
    let l448 = Nat::pow2(446).sub(&Nat::from_decimal(
        "13818066809895115352007386748515426880336692474882178609894547503885",
    ));
    assert_eq!(modulus::<Ed448Scalar, 7>(), l448);
    assert_eq!(
        modulus::<Curve25519Base, 4>(),
        Nat::pow2(255).sub(&Nat::from_u64(19))
    );
    let l = Nat::pow2(252)
        .add(&Nat::from_decimal("27742317777372353535851937790883648493"));
    assert_eq!(modulus::<Ed25519Scalar, 4>(), l);
}

/// Bit lengths and encoding lengths.
#[test]
fn sizes() {
    assert_eq!(
        (Fp::<P256Base, 4>::BITS, Fp::<P256Base, 4>::BYTES),
        (256, 32)
    );
    assert_eq!(
        (Fp::<P384Scalar, 6>::BITS, Fp::<P384Scalar, 6>::BYTES),
        (384, 48)
    );
    assert_eq!(
        (Fp::<P521Base, 9>::BITS, Fp::<P521Base, 9>::BYTES),
        (521, 66)
    );
    assert_eq!(
        (
            Fp::<Curve25519Base, 4>::BITS,
            Fp::<Curve25519Base, 4>::BYTES
        ),
        (255, 32)
    );
    assert_eq!(
        (Fp::<Ed25519Scalar, 4>::BITS, Fp::<Ed25519Scalar, 4>::BYTES),
        (253, 32)
    );
}

/// The boundary values, and the encodings that must be rejected.
fn boundaries<M, const N: usize>()
where
    M: Modulus<N>,
{
    type F<M, const N: usize> = Fp<M, N>;
    let p = modulus::<M, N>();
    let p_minus_1 = p.sub(&Nat::from_u64(1));
    assert_eq!(value(&F::<M, N>::ZERO), Nat(vec![]));
    assert_eq!(value(&F::<M, N>::ONE), Nat::from_u64(1));
    assert_eq!(F::<M, N>::zero(), F::<M, N>::ZERO, "zero() is ZERO");
    assert_eq!(F::<M, N>::one(), F::<M, N>::ONE, "one() is ONE");
    assert_eq!(F::<M, N>::from_u64(7), element(&Nat::from_u64(7)));
    let top = element::<M, N>(&p_minus_1);
    assert_eq!(top + F::<M, N>::ONE, F::<M, N>::ZERO);
    assert_eq!(-F::<M, N>::ONE, top);
    assert_eq!(top * top, F::<M, N>::ONE, "(-1)^2 = 1");
    assert_eq!(F::<M, N>::ZERO.invert(), F::<M, N>::ZERO);
    assert!(F::<M, N>::ZERO.is_zero().to_bool_vartime());
    assert!(!F::<M, N>::ONE.is_zero().to_bool_vartime());
    for bad in [p.clone(), p.add(&Nat::from_u64(1))] {
        let (x, valid) =
            F::<M, N>::from_bytes_be(&bad.to_bytes_be(F::<M, N>::BYTES))
                .into_parts();
        assert!(!valid.to_bool_vartime(), "{}: accepted p or p + 1", M::NAME);
        assert_eq!(x, F::<M, N>::ZERO);
        let mut le = bad.to_bytes_be(F::<M, N>::BYTES);
        le.reverse();
        assert!(!F::<M, N>::from_bytes_le(&le).is_some().to_bool_vartime());
    }
    assert!(
        !F::<M, N>::from_bytes_le(&[0u8; 3])
            .is_some()
            .to_bool_vartime()
    );
    // -1 = p - 1 is even, 1 is odd.
    assert!(!top.is_odd().to_bool_vartime());
    assert!(F::<M, N>::ONE.is_odd().to_bool_vartime());
    let all_ones = vec![0xffu8; F::<M, N>::BYTES];
    assert!(
        !F::<M, N>::from_bytes_be(&all_ones)
            .is_some()
            .to_bool_vartime()
    );
    assert!(
        !F::<M, N>::from_bytes_be(&[0u8; 3])
            .is_some()
            .to_bool_vartime()
    );
}

#[test]
fn boundary_values() {
    boundaries::<P256Base, 4>();
    boundaries::<P256Scalar, 4>();
    boundaries::<P384Base, 6>();
    boundaries::<P384Scalar, 6>();
    boundaries::<P521Base, 9>();
    boundaries::<P521Scalar, 9>();
    boundaries::<Curve25519Base, 4>();
    boundaries::<Ed25519Scalar, 4>();
    boundaries::<Secp256k1Base, 4>();
    boundaries::<Secp256k1Scalar, 4>();
    boundaries::<Curve448Base, 7>();
    boundaries::<Ed448Scalar, 7>();
}

/// The exponentiations of `a`, with exponents taken from `b`: the laws of
/// the variable-time one, and the constant-time one equal to it.
fn exponentiations<M, const N: usize>(a: Fp<M, N>, b: Fp<M, N>)
where
    M: Modulus<N>,
{
    // The exponentiation's laws, a^0 = 1 and a^(e + 1) = a^e a, for an
    // exponent taken from b's low limb (below 2^64 - 1, so e + 1 fits).
    let mut e = [0u64; N];
    e[0] = b.canonical()[0] >> 1;
    let mut e_plus_1 = e;
    e_plus_1[0] += 1;
    assert_eq!(
        a.pow_vartime(&Exponent::from([0u64; N])),
        Fp::ONE,
        "{} a^0",
        M::NAME
    );
    assert_eq!(
        a.pow_vartime(&Exponent::from(e_plus_1)),
        a.pow_vartime(&Exponent::from(e)) * a,
        "{} a^(e+1)",
        M::NAME
    );

    // The constant-time exponentiation equals the variable-time one on a
    // full-width exponent (every limb of b), on 0 and 1, and gives Fermat's
    // a^(p-1) = 1 and the inverse a^(p-2) = a^-1 (a != 0).
    let full = Exponent::from(b.canonical());
    assert_eq!(a.pow_ct(&full), a.pow_vartime(&full), "{} pow_ct", M::NAME);
    let mut one_exponent = [0u64; N];
    one_exponent[0] = 1;
    assert_eq!(
        a.pow_ct(&Exponent::from([0u64; N])),
        Fp::ONE,
        "{} a^0",
        M::NAME
    );
    assert_eq!(
        a.pow_ct(&Exponent::from(one_exponent)),
        a,
        "{} a^1",
        M::NAME
    );
    let p_minus_2 = Exponent::from(super::Consts::<M, N>::P_MINUS_2);
    let mut p_minus_1_limbs = super::Consts::<M, N>::P_MINUS_2;
    p_minus_1_limbs[0] += 1;
    let p_minus_1 = Exponent::from(p_minus_1_limbs);
    if a != Fp::ZERO {
        assert_eq!(a.pow_ct(&p_minus_1), Fp::ONE, "{} Fermat", M::NAME);
        assert_eq!(a.pow_ct(&p_minus_2) * a, Fp::ONE, "{} inverse", M::NAME);
    }
    assert_eq!(a.pow_ct(&p_minus_1), a.pow_vartime(&p_minus_1));
}

/// Every operation agrees with the reference on `a` and `b`, given as
/// arbitrary bytes reduced modulo `p`; and the field axioms hold.
fn agrees<M, const N: usize>(a_bytes: &[u8], b_bytes: &[u8])
where
    M: Modulus<N>,
{
    let p = modulus::<M, N>();
    let (ra, rb) = (
        Nat::from_bytes_be(a_bytes).rem(&p),
        Nat::from_bytes_be(b_bytes).rem(&p),
    );
    let (a, b) = (element::<M, N>(&ra), element::<M, N>(&rb));

    exponentiations(a, b);

    assert_eq!(value(&(a + b)), ra.add(&rb).rem(&p), "{} add", M::NAME);
    assert_eq!(
        value(&(a - b)),
        ra.add(&p).sub(&rb).rem(&p),
        "{} sub",
        M::NAME
    );
    assert_eq!(value(&(a * b)), ra.mul(&rb).rem(&p), "{} mul", M::NAME);
    assert_eq!(
        value(&a.square()),
        ra.mul(&ra).rem(&p),
        "{} square",
        M::NAME
    );
    assert_eq!(value(&-a), p.sub(&ra).rem(&p), "{} neg", M::NAME);
    assert_eq!(a.double(), a + a);
    assert_eq!(
        a.to_bytes_be(),
        ra.to_bytes_be(Fp::<M, N>::BYTES),
        "{} bytes",
        M::NAME
    );
    // The little-endian codec is the big-endian one composed with reversal,
    // and decodes what it encodes.
    let mut le = ra.to_bytes_be(Fp::<M, N>::BYTES);
    le.reverse();
    assert_eq!(a.to_bytes_le(), le, "{} le bytes", M::NAME);
    let (back, ok) = Fp::<M, N>::from_bytes_le(&le).into_parts();
    assert!(
        ok.to_bool_vartime() && back == a,
        "{} le round trip",
        M::NAME
    );
    // Parity is that of the representative, and negation flips it on the
    // nonzero elements, p being odd.
    assert_eq!(a.is_odd().to_bool_vartime(), ra.bit(0), "{} odd", M::NAME);
    if ra != Nat(vec![]) {
        assert_ne!(
            (-a).is_odd().to_bool_vartime(),
            a.is_odd().to_bool_vartime(),
            "{} odd of -a",
            M::NAME
        );
    }

    // Ring axioms.
    assert_eq!(a + b, b + a);
    assert_eq!(a * b, b * a);
    assert_eq!((a + b) * a, a * a + b * a, "distributivity");
    assert_eq!(a - a, Fp::ZERO);
    assert_eq!(a * Fp::ONE, a);
    // Inverses. An inverse is unique, and the product is checked against
    // the reference above, so a * a^-1 = 1 proves a^-1 correct.
    let inv = a.invert();
    if ra == Nat(vec![]) {
        assert_eq!(inv, Fp::ZERO);
    } else {
        assert_eq!(a * inv, Fp::ONE, "{} invert", M::NAME);
    }
    // Constant-time helpers.
    assert_eq!(a.ct_eq(&b).to_bool_vartime(), ra == rb);
    assert_eq!(Fp::select(&a, &b, crate::ct::Choice::TRUE), b);
    assert_eq!(Fp::select(&a, &b, crate::ct::Choice::FALSE), a);
    // The swap selection gives (`CtSwap`): it exchanges under TRUE, keeps
    // under FALSE, and twice under one choice is the identity.
    for (choice, expected) in [
        (crate::ct::Choice::FALSE, (a, b)),
        (crate::ct::Choice::TRUE, (b, a)),
    ] {
        let (mut x, mut y) = (a, b);
        x.swap_ct(&mut y, choice);
        assert_eq!((x, y), expected);
        x.swap_ct(&mut y, choice);
        assert_eq!((x, y), (a, b));
    }
}

/// `from_be_digits` on one element, given as `bytes` reduced modulo `p`: its
/// minimal digits, and those digits with leading zeros up to the field's
/// length, give it back; `p` and the digits of `p + k` that fit are refused,
/// as is one digit more than the field has bytes.
fn digits<M, const N: usize>(bytes: &[u8])
where
    M: Modulus<N>,
{
    type F<M, const N: usize> = Fp<M, N>;
    let x = F::<M, N>::from_le_bytes_mod_order(bytes);
    let full = x.to_bytes_be();
    let first = full.iter().position(|&b| b != 0).unwrap_or(full.len());
    let minimal = &full[first..];
    for zeros in 0..=first {
        let mut padded = vec![0u8; zeros];
        padded.extend_from_slice(minimal);
        assert_eq!(
            F::<M, N>::from_be_digits(&padded).into_vartime_opt(),
            Some(x),
            "{}: {zeros} leading zeros",
            M::NAME
        );
    }
    let mut longer = vec![0u8];
    longer.extend_from_slice(&full);
    assert!(
        F::<M, N>::from_be_digits(&longer)
            .into_vartime_opt()
            .is_none(),
        "{}: more digits than bytes",
        M::NAME
    );
    let p = modulus::<M, N>();
    for k in 0..4 {
        let at = p.add(&Nat::from_u64(k)).to_bytes_be(F::<M, N>::BYTES);
        if at.len() == F::<M, N>::BYTES {
            assert!(
                F::<M, N>::from_be_digits(&at).into_vartime_opt().is_none(),
                "{}: p + {k}",
                M::NAME
            );
        }
    }
}

/// The edges of `from_be_digits`: no digits is zero, and `p - 1` is the
/// largest accepted.
#[test]
fn digits_edges() {
    type F = Fp<P256Scalar, 4>;
    assert_eq!(F::from_be_digits(&[]).into_vartime_opt(), Some(F::ZERO));
    let p_minus_1 = modulus::<P256Scalar, 4>()
        .sub(&Nat::from_u64(1))
        .to_bytes_be(F::BYTES);
    assert_eq!(
        F::from_be_digits(&p_minus_1).into_vartime_opt(),
        Some(-F::ONE)
    );
}

/// The kernel of `M` agrees with the reference kernel on the elements
/// `bytes_a` and `bytes_b` (reduced modulo `p`), and on every pair of the
/// boundaries $0$, $1$ and $p - 1$.
fn kernel_agrees<M, const N: usize>(bytes_a: &[u8], bytes_b: &[u8])
where
    M: Modulus<N>,
{
    type F<M, const N: usize> = Fp<M, N>;
    let a = F::<M, N>::from_le_bytes_mod_order(bytes_a);
    let b = F::<M, N>::from_le_bytes_mod_order(bytes_b);
    laws::montgomery_kernel::<M::Kernel, M, N>(a, b);
    let edges = [F::<M, N>::ZERO, F::<M, N>::ONE, -F::<M, N>::ONE, a];
    for x in edges {
        for y in edges {
            laws::montgomery_kernel::<M::Kernel, M, N>(x, y);
        }
    }
}

/// A kernel that is wrong in one place: its addition flips the low bit of
/// the reference's. It is what a faulty assembly kernel looks like to
/// [`laws::montgomery_kernel`], which must refuse it.
struct WrongAdd;

impl crate::sealed::Sealed for WrongAdd {}

impl crate::ct::ConstantTime for WrongAdd {}

impl<const N: usize> MontgomeryKernel<N> for WrongAdd {
    fn mul(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N] {
        <Portable as MontgomeryKernel<N>>::mul(params, a, b)
    }

    fn add(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N] {
        let mut out = <Portable as MontgomeryKernel<N>>::add(params, a, b);
        out[0] ^= 1;
        out
    }

    fn sub(
        params: &MontgomeryParams<N>,
        a: &[u64; N],
        b: &[u64; N],
    ) -> [u64; N] {
        <Portable as MontgomeryKernel<N>>::sub(params, a, b)
    }
}

/// The check of a kernel refuses one that differs from the reference.
#[test]
#[should_panic(expected = "P-256 base: add")]
fn a_wrong_kernel_is_refused() {
    type F = Fp<P256Base, 4>;
    laws::montgomery_kernel::<WrongAdd, P256Base, 4>(F::ONE, F::ONE);
}

/// The bits of `bytes`, most significant first.
fn bit_string(bytes: &[u8]) -> Vec<bool> {
    bytes
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1 == 1))
        .collect()
}

/// `bits2int`'s law, against a reference on bit strings: the result is
/// [`PrimeField::BYTES`] bytes long, has at most [`PrimeField::BITS`]
/// significant bits, and they are the input's leading bits (all of them
/// when the input is shorter).
fn bits2int_law<M, const N: usize>(bytes: &[u8])
where
    M: Modulus<N>,
{
    let qlen = u32_to_usize(Fp::<M, N>::BITS);
    let out = Fp::<M, N>::bits2int(bytes);
    assert_eq!(out.len(), Fp::<M, N>::BYTES, "{} length", M::NAME);
    let input = bit_string(bytes);
    let kept: Vec<bool> = input.iter().copied().take(qlen).collect();
    let got = bit_string(&out);
    let (high, low) = got.split_at(got.len() - kept.len());
    assert!(high.iter().all(|&b| !b), "{} leading zeros", M::NAME);
    assert_eq!(low, kept.as_slice(), "{} leading bits", M::NAME);
}

fn bytes(len: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), len)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Every modulus's kernel agrees with the reference kernel.
    #[test]
    fn kernels_agree(a in bytes(72), b in bytes(72)) {
        kernel_agrees::<P256Base, 4>(&a, &b);
        kernel_agrees::<P256Scalar, 4>(&a, &b);
        kernel_agrees::<P384Base, 6>(&a, &b);
        kernel_agrees::<P384Scalar, 6>(&a, &b);
        kernel_agrees::<P521Base, 9>(&a, &b);
        kernel_agrees::<P521Scalar, 9>(&a, &b);
        kernel_agrees::<Curve25519Base, 4>(&a, &b);
        kernel_agrees::<Ed25519Scalar, 4>(&a, &b);
        kernel_agrees::<Secp256k1Base, 4>(&a, &b);
        kernel_agrees::<Secp256k1Scalar, 4>(&a, &b);
        kernel_agrees::<Curve448Base, 7>(&a, &b);
        kernel_agrees::<Ed448Scalar, 7>(&a, &b);
    }

    /// Digits round-trip, for every modulus.
    /// `bits2int` on scalar fields with 0, 2, 3 and 7 spare bits (P-256,
    /// edwards448, edwards25519, P-521), on inputs shorter and longer than
    /// the field.
    #[test]
    fn bits2int(a in prop::collection::vec(any::<u8>(), 0..80)) {
        bits2int_law::<P256Scalar, 4>(&a);
        bits2int_law::<Ed448Scalar, 7>(&a);
        bits2int_law::<Ed25519Scalar, 4>(&a);
        bits2int_law::<P521Scalar, 9>(&a);
    }

    #[test]
    fn digits_round_trip(a in bytes(72)) {
        digits::<P256Base, 4>(&a);
        digits::<P256Scalar, 4>(&a);
        digits::<P384Base, 6>(&a);
        digits::<P384Scalar, 6>(&a);
        digits::<P521Base, 9>(&a);
        digits::<P521Scalar, 9>(&a);
        digits::<Curve25519Base, 4>(&a);
        digits::<Ed25519Scalar, 4>(&a);
        digits::<Secp256k1Base, 4>(&a);
        digits::<Secp256k1Scalar, 4>(&a);
        digits::<Curve448Base, 7>(&a);
        digits::<Ed448Scalar, 7>(&a);
    }

    #[test]
    fn p256(a in bytes(40), b in bytes(40)) {
        agrees::<P256Base, 4>(&a, &b);
        agrees::<P256Scalar, 4>(&a, &b);
    }

    #[test]
    fn p384(a in bytes(56), b in bytes(56)) {
        agrees::<P384Base, 6>(&a, &b);
        agrees::<P384Scalar, 6>(&a, &b);
    }

    #[test]
    fn p521(a in bytes(72), b in bytes(72)) {
        agrees::<P521Base, 9>(&a, &b);
        agrees::<P521Scalar, 9>(&a, &b);
    }

    #[test]
    fn secp256k1(a in bytes(40), b in bytes(40)) {
        agrees::<Secp256k1Base, 4>(&a, &b);
        agrees::<Secp256k1Scalar, 4>(&a, &b);
    }

    #[test]
    fn curve448(a in bytes(64), b in bytes(64)) {
        agrees::<Curve448Base, 7>(&a, &b);
        agrees::<Ed448Scalar, 7>(&a, &b);
    }

    /// Fields of one limb, as the lattices' coefficients are: the
    /// arithmetic holds for small primes too.
    #[test]
    fn one_limb(a in bytes(16), b in bytes(16)) {
        agrees::<Prime17, 1>(&a, &b);
        agrees::<Prime12289, 1>(&a, &b);
        agrees::<Mersenne31, 1>(&a, &b);
    }

    #[test]
    fn curve25519(a in bytes(40), b in bytes(40)) {
        agrees::<Curve25519Base, 4>(&a, &b);
        agrees::<Ed25519Scalar, 4>(&a, &b);
    }

    /// Values near the top of the range, where the final conditional
    /// subtractions matter: p - 1 - k for small k.
    #[test]
    fn near_the_modulus(k in 0u64..1000) {
        fn near<M, const N: usize>(k: u64)
where
    M: Modulus<N>,
{
            let p = modulus::<M, N>();
            let a = p.sub(&Nat::from_u64(1 + k));
            let bytes = a.to_bytes_be(Fp::<M, N>::BYTES);
            agrees::<M, N>(&bytes, &bytes);
        }
        near::<P256Base, 4>(k);
        near::<P384Base, 6>(k);
        near::<P521Base, 9>(k);
        near::<Curve25519Base, 4>(k);
        near::<Ed25519Scalar, 4>(k);
        near::<Secp256k1Base, 4>(k);
        near::<Secp256k1Scalar, 4>(k);
        near::<Curve448Base, 7>(k);
    }
}
