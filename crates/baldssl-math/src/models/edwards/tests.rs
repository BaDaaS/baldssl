//! The Edwards models on edwards25519, against the curve's definitions and
//! the affine addition law.

// The carry addition truncates to bytes on purpose.
#![allow(clippy::cast_possible_truncation)]

use crate::{
    algebra::{field::FieldVartime, fp::Exponent},
    ct::ChoiceVartime,
};
use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{
    affine::{Affine as AffineOf, DecodingRules},
    d,
    extended::Extended as ExtendedOf,
};
use crate::{
    algebra::{
        curve::Curve,
        encoding::{Decodable, Encodable, InvalidEncoding},
        field::{Field, PrimeField, Sqrt},
        group::Group,
        laws,
        model::{AffineModel, CurveModel, ProjectiveModel},
        neutral::Zero,
    },
    instances::{
        Edwards25519,
        edwards25519::{Field25519, ScalarEd25519},
    },
};

type Affine = AffineOf<Edwards25519>;
type Extended = ExtendedOf<Edwards25519>;

/// $k B$ for $k$ given little-endian.
fn mul_le(k: &[u8]) -> Extended {
    let mut be = k.to_vec();
    be.reverse();
    Edwards25519::scalar_mul_bytes(&Extended::generator(), &be)
}

fn f(v: u64) -> Field25519 {
    Field25519::from_u64(v)
}

/// The affine twisted Edwards law for $a = -1$ ([Bernstein, Birkner, Joye,][bbjlp]
/// Lange and Peters, *Twisted Edwards curves*, AFRICACRYPT 2008):
/// $x_3 = (x_1 y_2 + y_1 x_2) / (1 + d x_1 x_2 y_1 y_2)$,
/// $y_3 = (y_1 y_2 + x_1 x_2) / (1 - d x_1 x_2 y_1 y_2)$. It is complete, so
/// it covers doubling and the identity as well.
///
/// [bbjlp]: https://eprint.iacr.org/2008/013
fn reference_add(p: &Affine, q: &Affine) -> Affine {
    let (x1, y1) = p.coordinates_opt().unwrap();
    let (x2, y2) = q.coordinates_opt().unwrap();
    let t = d::<Edwards25519>() * x1 * x2 * y1 * y2;
    let x3 = (x1 * y2 + y1 * x2) * (Field25519::ONE + t).invert();
    let y3 = (y1 * y2 + x1 * x2) * (Field25519::ONE - t).invert();
    let (r, on_curve) = Affine::from_coordinates(x3, y3).into_parts();
    assert!(on_curve.to_bool_vartime(), "reference left the curve");
    r
}

#[test]
fn constants() {
    // d = -121665 / 121666, and B has y = 4/5, x even, and order l.
    assert_eq!(d::<Edwards25519>(), -f(121_665) * f(121_666).invert());
    let b = Affine::generator();
    assert_eq!(b.coordinates_opt().unwrap().1, f(4) * f(5).invert());
    assert_eq!(
        b.coordinates_opt().unwrap().0.to_bytes_be()[31] & 1,
        0,
        "x even"
    );
    assert!(b.is_on_curve().to_bool_vartime());
    assert!(
        !Affine::from_coordinates(f(1), f(1))
            .is_some()
            .to_bool_vartime()
    );
    let lb = Edwards25519::scalar_mul_bytes(
        &Extended::generator(),
        &ScalarEd25519::modulus_be(),
    );
    assert_eq!(lb, Extended::zero(), "l B = O");
    // d is not a square (Euler's criterion), which makes the addition
    // complete: d^((p-1)/2) = -1.
    let mut exponent = [u64::MAX; 4];
    exponent[0] = 0xffff_ffff_ffff_fff6; // (p - 1) / 2 = 2^254 - 10
    exponent[3] = 0x3fff_ffff_ffff_ffff;
    assert_eq!(
        d::<Edwards25519>().pow_vartime(&Exponent::from(exponent)),
        -Field25519::ONE
    );
}

#[test]
fn small_multiples() {
    let b = Affine::generator();
    let mut acc = Extended::zero();
    let mut expected = Affine::zero();
    for k in 1..=16u8 {
        acc = acc + Extended::generator();
        expected = reference_add(&expected, &b);
        assert_eq!(Affine::from(acc), expected, "{k}B by addition");
        assert_eq!(Affine::from(mul_le(&[k])), expected, "{k}B by mul");
        assert_eq!(
            Affine::from(acc.double()),
            reference_add(&expected, &expected),
            "2({k}B)"
        );
    }
    let o = Extended::zero();
    assert_eq!((o + Extended::generator()), Extended::generator());
    assert_eq!(o.double(), o);
    let minus_b = Extended::from(-b);
    assert_eq!((Extended::generator() + minus_b), o);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Addition and doubling agree with the affine law on random points, and
    /// the scalar multiplication is additive.
    #[test]
    fn laws(a in prop::collection::vec(any::<u8>(), 32), b in prop::collection::vec(any::<u8>(), 32)) {
        let p = mul_le(&a);
        let q = mul_le(&b);
        let (ap, aq) = (Affine::from(p), Affine::from(q));
        prop_assert!(ap.is_on_curve().to_bool_vartime());
        prop_assert_eq!(Affine::from(p + q), reference_add(&ap, &aq));
        prop_assert_eq!(Affine::from(p.double()), reference_add(&ap, &ap));
        // (a + b) B = a B + b B, over the integers (little-endian, with carry).
        let mut sum = vec![0u8; 33];
        let mut carry = 0u16;
        for i in 0..32 {
            let s = u16::from(a[i]) + u16::from(b[i]) + carry;
            sum[i] = s.to_le_bytes()[0];
            carry = s >> 8;
        }
        sum[32] = u8::try_from(carry).unwrap();
        prop_assert_eq!(mul_le(&sum), p + q);
    }
}

/// A canonical scalar from 32 bytes, when they encode one.
fn scalar_opt(bytes: &[u8]) -> Option<ScalarEd25519> {
    let mut be = bytes.to_vec();
    be.reverse();
    if let Some(top) = be.first_mut() {
        *top &= 0x0f;
    }
    let (s, ok) = ScalarEd25519::from_bytes_be(&be).into_parts();
    ok.to_bool_vartime().then_some(s)
}

/// $\sqrt{-1} = 2^{(p - 1) / 4}$: 2 is not a square modulo $p$, as
/// $p \equiv 5 \pmod 8$, so $2^{(p - 1)/2} = -1$.
fn sqrt_minus_one() -> Field25519 {
    // (p - 1) / 4 = 2^253 - 5, little-endian limbs.
    let exponent = [
        0xffff_ffff_ffff_fffb,
        u64::MAX,
        u64::MAX,
        0x1fff_ffff_ffff_ffff,
    ];
    f(2).pow_vartime(&Exponent::from(exponent))
}

/// The torsion: points on the curve that are not in the subgroup of order
/// $\ell$. Being on the variety and being in $G = \ker [\ell]$ differ, by the
/// cofactor 8: $E(\mathbb{F}_p) = G \oplus T$ with $T$ cyclic of order 8.
#[test]
fn torsion_is_on_the_curve_but_not_in_the_subgroup() {
    let i = sqrt_minus_one();
    assert_eq!(i.square(), -Field25519::ONE);
    let order_2 = Affine::from_coordinates(Field25519::ZERO, -Field25519::ONE)
        .into_parts();
    let order_4 = Affine::from_coordinates(i, Field25519::ZERO).into_parts();
    for (name, (t, on_curve)) in [("order 2", order_2), ("order 4", order_4)] {
        assert!(on_curve.to_bool_vartime(), "{name} on the curve");
        assert!(!t.is_zero().to_bool_vartime());
        assert!(
            !t.is_in_prime_subgroup().to_bool_vartime(),
            "{name} not in G"
        );
        let e = Extended::from(t);
        assert!(e.is_on_curve().to_bool_vartime());
        assert!(!e.is_in_prime_subgroup().to_bool_vartime());
        // B + T is on the curve, and not in G either: G is a subgroup.
        let shifted = Extended::generator() + e;
        assert!(shifted.is_on_curve().to_bool_vartime());
        assert!(
            !shifted.is_in_prime_subgroup().to_bool_vartime(),
            "B + {name}"
        );
        // [8] T = O: the torsion is killed by the cofactor.
        assert!(
            Edwards25519::scalar_mul_bytes(&e, &[8])
                .is_zero()
                .to_bool_vartime()
        );
    }
    let (two_t, _) = order_2;
    assert!(Extended::from(two_t).double().is_zero().to_bool_vartime());
    assert!(
        Extended::generator()
            .is_in_prime_subgroup()
            .to_bool_vartime()
    );
    assert!(Extended::zero().is_in_prime_subgroup().to_bool_vartime());
}

/// A point off the curve is neither on the curve nor in the subgroup.
#[test]
fn off_curve() {
    let b = Affine::generator();
    let (x, y) = b.coordinates_opt().unwrap();
    let off = Extended::new(
        x,
        y + Field25519::ONE,
        Field25519::ONE,
        x * (y + Field25519::ONE),
    );
    assert!(!off.is_on_curve().to_bool_vartime());
    assert!(!off.is_in_prime_subgroup().to_bool_vartime());
    // T must equal X Y / Z.
    let bad_t = Extended::new(x, y, Field25519::ONE, x);
    assert!(!bad_t.is_on_curve().to_bool_vartime());
}

/// The encoding of the base point given in [RFC 8032, section 5.1][rfc8032-5.1]
/// ($y = 4/5$, $x$ even): `58` followed by 31 bytes `66`.
///
/// [rfc8032-5.1]: https://www.rfc-editor.org/rfc/rfc8032#section-5.1
#[test]
fn golden_encoding() {
    let mut expected = vec![0x66u8; 32];
    expected[0] = 0x58;
    assert_eq!(Affine::generator().encode(), expected);
    assert_eq!(Extended::generator().to_affine().encode(), expected);
    // The identity (0, 1): y = 1, x even.
    let mut one = vec![0u8; 32];
    one[0] = 1;
    assert_eq!(Affine::zero().encode(), one);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// The group axioms and the isomorphism with the affine chart, on random
    /// multiples of B, and on points shifted by torsion (outside G).
    #[test]
    fn group_and_model_laws(
        a in prop::collection::vec(any::<u8>(), 32),
        b in prop::collection::vec(any::<u8>(), 32),
        c in prop::collection::vec(any::<u8>(), 32),
    ) {
        let (p, q, r) = (mul_le(&a), mul_le(&b), mul_le(&c));
        laws::group(p, q, r);
        laws::projective_model(&p);
        laws::projective_model(&(p + q));
        prop_assert!(p.is_in_prime_subgroup().to_bool_vartime());
        let (t, _) = Affine::from_coordinates(Field25519::ZERO, -Field25519::ONE).into_parts();
        let shifted = p + Extended::from(t);
        laws::group(shifted, q, r);
        laws::projective_model(&shifted);
        laws::closed(p, q);
        laws::closed(shifted, q);
        laws::encodings(&p);
        laws::encodings(&p.to_affine());
        laws::encodings(&shifted.to_affine());
        let (Some(ka), Some(kb)) = (scalar_opt(&a), scalar_opt(&b)) else {
            return Ok(());
        };
        laws::module(&p, &ka, &kb);
        prop_assert!(!shifted.is_in_prime_subgroup().to_bool_vartime());
        // [l] P = O on G.
        prop_assert!(Edwards25519::scalar_mul_bytes(&p, &ScalarEd25519::modulus_be()).is_zero().to_bool_vartime());
    }
}

/// The square root of the base field: $p \equiv 5 \pmod 8$ (the case it
/// implements), it is a root exactly on the squares, and the non-squares are
/// recognised (Euler's criterion: $a^{(p-1)/2} = -1$).
#[test]
fn square_roots() {
    let p = Field25519::modulus();
    assert_eq!(p[0] % 8, 5, "p = 5 mod 8");
    // (p - 1) / 2 = 2^254 - 10.
    let half = [
        0xffff_ffff_ffff_fff6,
        u64::MAX,
        u64::MAX,
        0x3fff_ffff_ffff_ffff,
    ];
    for v in 0..200u64 {
        let a = f(v);
        let (r, is_square) = a.sqrt().into_parts();
        let euler_square = a.is_zero().to_bool_vartime()
            || a.pow_vartime(&Exponent::from(half)) == Field25519::ONE;
        assert_eq!(is_square.to_bool_vartime(), euler_square, "{v}");
        if euler_square {
            assert_eq!(r.square(), a, "sqrt({v})^2");
        }
    }
    assert_eq!(sqrt_minus_one().square(), -Field25519::ONE);
    let (r, ok) = (-Field25519::ONE).sqrt().into_parts();
    assert!(ok.to_bool_vartime());
    assert_eq!(r.square(), -Field25519::ONE);
}

/// [RFC 8032, section 5.1.3][rfc8032-5.1.3] decoding: the base point and the
/// identity decode to themselves; the small-order points decode (RFC 8032
/// accepts them) but are not in $G$; and each rejection rule rejects.
///
/// [rfc8032-5.1.3]: https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3
#[test]
fn decoding() {
    let mut base = vec![0x66u8; 32];
    base[0] = 0x58;
    assert_eq!(Affine::decode(&base), Ok(Affine::generator()));
    assert_eq!(
        Extended::from(Affine::decode(&base).unwrap()),
        Extended::generator()
    );
    let mut one = vec![0u8; 32];
    one[0] = 1;
    assert_eq!(Affine::decode(&one), Ok(Affine::zero()));

    // (0, -1), of order 2: y = p - 1, x = 0, sign 0.
    let mut minus_one =
        hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    let t = Affine::decode(&minus_one).expect("(0, -1)");
    assert!(t.is_on_curve().to_bool_vartime());
    assert!(!t.is_in_prime_subgroup().to_bool_vartime());
    // ... but x = 0 with the sign bit set is the one non-canonical sign.
    minus_one[31] |= 0x80;
    assert_eq!(
        Affine::decode(&minus_one),
        Err(InvalidEncoding),
        "x = 0, sign 1"
    );
    one[31] |= 0x80;
    assert_eq!(
        Affine::decode(&one),
        Err(InvalidEncoding),
        "identity with sign 1"
    );

    // The sign bit selects -x.
    let mut neg_base = base.clone();
    neg_base[31] ^= 0x80;
    assert_eq!(Affine::decode(&neg_base), Ok(-Affine::generator()));

    // y = p (not below p) is rejected, though it is 0 modulo p.
    let p_le =
        hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert_eq!(Affine::decode(&p_le), Err(InvalidEncoding), "y = p");
    // y = 2: (4 - 1) / (4 d + 1) is not a square.
    let mut two = vec![0u8; 32];
    two[0] = 2;
    assert_eq!(Affine::decode(&two), Err(InvalidEncoding), "no square root");
    // Wrong lengths.
    assert_eq!(Affine::decode(&base[..31]), Err(InvalidEncoding));
    assert_eq!(
        Affine::decode(&[base.as_slice(), &[0]].concat()),
        Err(InvalidEncoding)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Canonicity of the RFC 8032 decoding over arbitrary 32-byte strings:
    /// whatever decodes re-encodes to the same bytes, and is on the curve.
    #[test]
    fn decoding_is_canonical(bytes in prop::collection::vec(any::<u8>(), 32)) {
        laws::canonical::<Affine>(&bytes);
        if let Ok(p) = Affine::decode(&bytes) {
            prop_assert!(p.is_on_curve().to_bool_vartime());
        }
    }
}

/// The public keys of [RFC 8032, section 7.1][rfc8032-7.1] (TEST 1, 2, 3,
/// 1024 and SHA(abc)), little-endian: each decodes to a point of the prime
/// subgroup and re-encodes to the same bytes.
///
/// [rfc8032-7.1]: https://www.rfc-editor.org/rfc/rfc8032#section-7.1
const RFC8032_PUBLIC_KEYS: [&str; 5] = [
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
];

#[test]
fn rfc8032_public_keys() {
    for key in RFC8032_PUBLIC_KEYS {
        let point = Affine::decode(&hex(key)).expect(key);
        assert!(point.is_in_prime_subgroup().to_bool_vartime(), "{key}");
        assert_eq!(point.encode(), hex(key), "re-encodes");
    }
}

/// The cofactor of edwards25519: $E(\mathbb{F}_p) \cong G \oplus T$ with $T$
/// cyclic of order 8.
const COFACTOR: u8 = 8;

/// A generator of the torsion $T$: $[\ell] Q$ for the first point $Q$, by
/// increasing $y$, whose $[\ell] Q$ has order 8. $[\ell]$ kills $G$, so
/// $[\ell] Q$ lies in $T$.
fn torsion_generator() -> Extended {
    let ell = ScalarEd25519::modulus_be();
    for y in 2..u8::MAX {
        let mut bytes = vec![0u8; 32];
        bytes[0] = y;
        let Ok(q) = Affine::decode(&bytes) else {
            continue;
        };
        let t = Edwards25519::scalar_mul_bytes(&Extended::from(q), &ell);
        if !Edwards25519::scalar_mul_bytes(&t, &[4])
            .is_zero()
            .to_bool_vartime()
        {
            return t;
        }
    }
    panic!("no point of order 8 below y = 255");
}

/// The order of a point of the torsion: the least $n$ in 1, 2, 4, 8 with
/// $[n] P = O$.
fn torsion_order(p: &Extended) -> u8 {
    [1u8, 2, 4, COFACTOR]
        .into_iter()
        .find(|&n| {
            Edwards25519::scalar_mul_bytes(p, &[n])
                .is_zero()
                .to_bool_vartime()
        })
        .unwrap()
}

/// The eight small-order points, each with both sign bits, against
/// [RFC 8032, section 5.1.3][rfc8032-5.1.3]: the decoding accepts every
/// point of the curve, so each small-order point decodes to itself and,
/// with the sign bit flipped, to its negative; the two with $x = 0$ (the
/// identity and $(0, -1)$) are their own negatives, and with the sign bit
/// set they are the one non-canonical sign, rejected. None is in $G$ but
/// the identity. The mixed-order points $B + T$ decode too, outside $G$,
/// and $[\ell] (B + T) = [\ell] T$ recovers their torsion part.
///
/// [rfc8032-5.1.3]: https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3
#[test]
fn small_order_points() {
    let generator = torsion_generator();
    let ell = ScalarEd25519::modulus_be();
    let mut point = Extended::zero();
    let mut orders = Vec::new();
    for _ in 0..COFACTOR {
        let affine = point.to_affine();
        let encoding = affine.encode();
        assert_eq!(Affine::decode(&encoding), Ok(affine));
        let mut flipped = encoding.clone();
        flipped[31] ^= 0x80;
        let (x, _) = affine.coordinates_opt().unwrap();
        if x.is_zero().to_bool_vartime() {
            assert_eq!(Affine::decode(&flipped), Err(InvalidEncoding));
        } else {
            assert_eq!(Affine::decode(&flipped), Ok(-affine));
        }
        let order = torsion_order(&point);
        assert_eq!(
            point.is_in_prime_subgroup().to_bool_vartime(),
            order == 1,
            "only the identity of T is in G"
        );
        orders.push(order);
        let mixed = (Extended::generator() + point).to_affine();
        let decoded = Affine::decode(&mixed.encode()).expect("B + T decodes");
        assert_eq!(
            decoded.is_in_prime_subgroup().to_bool_vartime(),
            order == 1
        );
        let torsion_part =
            Edwards25519::scalar_mul_bytes(&Extended::from(decoded), &ell);
        assert_eq!(
            torsion_part,
            Edwards25519::scalar_mul_bytes(&point, &ell),
            "[l] (B + T) = [l] T"
        );
        point = point + generator;
    }
    orders.sort_unstable();
    // A cyclic group of order 8: phi(d) elements of each order d | 8.
    assert_eq!(orders, [1, 2, 4, 4, 8, 8, 8, 8]);
    assert!(point.is_zero().to_bool_vartime(), "[8] T = O");
}

/// Every non-canonical $y$, the 19 values $p, \dots, p + 18$ below $2^{255}$,
/// with both sign bits: [RFC 8032, section 5.1.3][rfc8032-5.1.3] rejects
/// each ("if the resulting value is >= p, decoding fails"), and OpenSSL's
/// rules read it as $y - p$, the point of $y - p$ when there is one.
///
/// [rfc8032-5.1.3]: https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3
#[test]
fn non_canonical_y() {
    let p_le =
        hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    for k in 0..=18u8 {
        for sign in [0, 0x80] {
            let mut bytes = p_le.clone();
            bytes[0] += k;
            bytes[31] |= sign;
            let mut reduced = vec![0u8; 32];
            reduced[0] = k;
            reduced[31] |= sign;
            assert_eq!(
                Affine::decode(&bytes),
                Err(InvalidEncoding),
                "y = p + {k}"
            );
            assert_eq!(
                Affine::decode_with(&bytes, DecodingRules::OpenSsl),
                Affine::decode_with(&reduced, DecodingRules::OpenSsl),
                "y = p + {k} read as {k}"
            );
        }
    }
}

/// The length of the extended encoding: four coordinates of 32 bytes.
const EXTENDED_LEN: usize = 128;

/// The decoding of the extended coordinates: the encoding of $B$ and of a
/// rescaled $B$ decode; a coordinate of $p$ or more, $Z = 0$ (with every
/// other equation holding, as $(0 : 0 : 0 : 0)$ does), $T \neq XY/Z$ and a
/// wrong length are rejected.
#[test]
fn extended_decoding() {
    let b = Extended::generator();
    let encoding = b.encode();
    assert_eq!(encoding.len(), EXTENDED_LEN);
    assert_eq!(Extended::decode(&encoding), Ok(b));
    let (x, y) = Affine::generator().coordinates_opt().unwrap();
    let lambda = f(3);
    let scaled = Extended::new(lambda * x, lambda * y, lambda, lambda * x * y);
    let decoded = Extended::decode(&scaled.encode()).expect("rescaled");
    assert_eq!(decoded.to_affine(), Affine::generator());

    let p_be = Field25519::modulus_be();
    for coordinate in 0..4 {
        let mut bytes = encoding.clone();
        bytes[coordinate * 32..(coordinate + 1) * 32].copy_from_slice(&p_be);
        assert_eq!(
            Extended::decode(&bytes),
            Err(InvalidEncoding),
            "coordinate {coordinate} = p"
        );
    }
    let zero = Field25519::ZERO;
    for (name, point) in [
        ("(0 : 0 : 0 : 0)", Extended::new(zero, zero, zero, zero)),
        ("T != XY/Z", Extended::new(x, y, Field25519::ONE, y)),
    ] {
        assert_eq!(
            Extended::decode(&point.encode()),
            Err(InvalidEncoding),
            "{name}"
        );
    }
    assert_eq!(Extended::decode(&encoding[1..]), Err(InvalidEncoding));
    assert_eq!(
        Extended::decode(&[encoding.as_slice(), &[0]].concat()),
        Err(InvalidEncoding)
    );
}
