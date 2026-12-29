//! The Edwards models on edwards448 ($a = 1$), against the curve's
//! definitions and the affine addition law.

use crate::{
    algebra::{field::FieldVartime, fp::Exponent, neutral::Zero},
    ct::ChoiceVartime,
};
use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{affine::Affine as AffineOf, d, extended::Extended as ExtendedOf};
use crate::{
    algebra::{
        curve::Curve,
        encoding::{Decodable, Encodable, InvalidEncoding},
        field::{Field, PrimeField},
        group::Group,
        laws,
        model::{AffineModel, CurveModel},
    },
    instances::{Edwards448, curve448::Field448},
};

type Affine = AffineOf<Edwards448>;
type Extended = ExtendedOf<Edwards448>;

/// The length of an encoding, 57 bytes: 455 bits of $y$, the sign of $x$
/// in the top bit ([RFC 8032, section 5.2.2][rfc8032-5.2.2]).
///
/// [rfc8032-5.2.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.2
const ENCODING_LEN: usize = 57;

/// $k B$ for $k$ given little-endian.
fn mul_le(k: &[u8]) -> Extended {
    let mut be = k.to_vec();
    be.reverse();
    Edwards448::scalar_mul_bytes(&Extended::generator(), &be)
}

/// The affine Edwards law for $a = 1$ (Bernstein and Lange, *Faster
/// addition and doubling on elliptic curves*, ASIACRYPT 2007): with
/// $t = d x_1 x_2 y_1 y_2$, $x_3 = (x_1 y_2 + y_1 x_2) / (1 + t)$ and
/// $y_3 = (y_1 y_2 - x_1 x_2) / (1 - t)$. It is complete, so it covers
/// doubling and the identity as well.
fn reference_add(p: &Affine, q: &Affine) -> Affine {
    let (x1, y1) = p.coordinates_opt().unwrap();
    let (x2, y2) = q.coordinates_opt().unwrap();
    let t = d::<Edwards448>() * x1 * x2 * y1 * y2;
    let x3 = (x1 * y2 + y1 * x2) * (Field448::ONE + t).invert();
    let y3 = (y1 * y2 - x1 * x2) * (Field448::ONE - t).invert();
    let (r, on_curve) = Affine::from_coordinates(x3, y3).into_parts();
    assert!(on_curve.to_bool_vartime(), "reference left the curve");
    r
}

/// $d = -39081$, not a square (Euler's criterion: $d^{(p-1)/2} = -1$), which
/// makes the addition complete; the base point is on the curve, of order
/// $L$, and not of order 2 or 4.
#[test]
fn constants() {
    assert_eq!(d::<Edwards448>(), -Field448::from_u64(39_081));
    let mut half = Field448::modulus_be();
    // (p - 1) / 2, by a right shift of p (odd) by one bit.
    let mut carry = 0u8;
    for byte in &mut half {
        let next = *byte & 1;
        *byte = (*byte >> 1) | (carry << 7);
        carry = next;
    }
    let exponent: [u64; 7] = core::array::from_fn(|i| {
        let start = half.len() - 8 * (i + 1);
        u64::from_be_bytes(half[start..start + 8].try_into().unwrap())
    });
    assert_eq!(
        d::<Edwards448>().pow_vartime(&Exponent::from(exponent)),
        -Field448::ONE
    );
    let b = Affine::generator();
    assert!(b.is_on_curve().to_bool_vartime());
    assert!(b.is_in_prime_subgroup().to_bool_vartime());
    let order = <Edwards448 as Curve>::Scalar::modulus_be();
    assert!(
        Edwards448::scalar_mul_bytes(&Extended::generator(), &order)
            .is_zero()
            .to_bool_vartime()
    );
    for small in [2u8, 4] {
        assert!(
            !Edwards448::scalar_mul_bytes(&Extended::generator(), &[small])
                .is_zero()
                .to_bool_vartime()
        );
    }
}

/// $(0, -1)$ has order 2: on the curve, but not in the prime subgroup; it
/// decodes, as RFC 8032 accepts small-order points.
#[test]
fn torsion() {
    let (t, on_curve) =
        Affine::from_coordinates(Field448::ZERO, -Field448::ONE).into_parts();
    assert!(on_curve.to_bool_vartime());
    assert!(!t.is_in_prime_subgroup().to_bool_vartime());
    assert!(
        Extended::from(t).double().is_zero().to_bool_vartime(),
        "order 2"
    );
    assert_eq!(Affine::decode(&t.encode()), Ok(t));
}

/// The encoding's rejections: a wrong length, a $y$ of $p$ or more, the
/// sign bit set with $x = 0$, and any of the last byte's 7 low bits set.
#[test]
fn decoding() {
    let b = Affine::generator().encode();
    assert_eq!(b.len(), ENCODING_LEN);
    assert_eq!(Affine::decode(&b), Ok(Affine::generator()));
    assert_eq!(Affine::decode(&b[..56]), Err(InvalidEncoding));
    // y = p, little-endian, with a zero last byte.
    let mut p = Field448::modulus_be();
    p.reverse();
    p.push(0);
    assert_eq!(Affine::decode(&p), Err(InvalidEncoding));
    // The identity (0, 1) with the sign bit set.
    let mut identity = Affine::zero().encode();
    identity[56] |= 0x80;
    assert_eq!(Affine::decode(&identity), Err(InvalidEncoding));
    for bit in 0..7 {
        let mut stray = b.clone();
        stray[56] |= 1 << bit;
        assert_eq!(Affine::decode(&stray), Err(InvalidEncoding), "bit {bit}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    /// Addition and doubling agree with the affine law on random points,
    /// the scalar multiplication is additive, and the encoding is
    /// canonical and round-trips.
    #[test]
    fn edwards448_laws(
        a in prop::collection::vec(any::<u8>(), 56),
        b in prop::collection::vec(any::<u8>(), 56),
    ) {
        let p = mul_le(&a);
        let q = mul_le(&b);
        let (ap, aq) = (Affine::from(p), Affine::from(q));
        prop_assert!(ap.is_on_curve().to_bool_vartime());
        prop_assert_eq!(Affine::from(p + q), reference_add(&ap, &aq));
        prop_assert_eq!(Affine::from(p.double()), reference_add(&ap, &ap));
        prop_assert_eq!(Affine::from(p - p), Affine::zero());
        // (a + b) B = a B + b B, over the integers (little-endian, carry).
        let mut sum = vec![0u8; 57];
        let mut carry = 0u16;
        for i in 0..56 {
            let s = u16::from(a[i]) + u16::from(b[i]) + carry;
            sum[i] = s.to_le_bytes()[0];
            carry = s >> 8;
        }
        sum[56] = u8::try_from(carry).unwrap();
        prop_assert_eq!(mul_le(&sum), p + q);
        let enc = ap.encode();
        prop_assert_eq!(enc.len(), ENCODING_LEN);
        prop_assert_eq!(Affine::decode(&enc), Ok(ap));
        laws::canonical::<Affine>(&enc);
    }
}

/// The public keys of [RFC 8032, section 7.4][rfc8032-7.4] (Blank,
/// 1 octet, 11, 12, 13, 64, 256 and 1023 octets), little-endian: each
/// decodes to a point of the prime subgroup and re-encodes to the same
/// bytes.
///
/// [rfc8032-7.4]: https://www.rfc-editor.org/rfc/rfc8032#section-7.4
const RFC8032_PUBLIC_KEYS: [&str; 8] = [
    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
    "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
    "dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e365fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400",
    "3ba16da0c6f2cc1f30187740756f5e798d6bc5fc015d7c63cc9510ee3fd44adc24d8e968b6e46e6f94d19b945361726bd75e149ef09817f580",
    "b3da079b0aa493a5772029f0467baebee5a8112d9d3a22532361da294f7bb3815c5dc59e176b4d9f381ca0938e13c6c07b174be65dfa578e80",
    "df9705f58edbab802c7f8363cfe5560ab1c6132c20a9f1dd163483a26f8ac53a39d6808bf4a1dfbd261b099bb03b3fb50906cb28bd8a081f00",
    "79756f014dcfe2079f5dd9e718be4171e2ef2486a08f25186f6bff43a9936b9bfe12402b08ae65798a3d81e22e9ec80e7690862ef3d4ed3a00",
    "a81b2e8a70a5ac94ffdbcc9badfc3feb0801f258578bb114ad44ece1ec0e799da08effb81c5d685c0c56f64eecaef8cdf11cc38737838cf400",
];

#[test]
fn rfc8032_public_keys() {
    for key in RFC8032_PUBLIC_KEYS {
        let point = Affine::decode(&hex(key)).expect(key);
        assert!(point.is_in_prime_subgroup().to_bool_vartime(), "{key}");
        assert_eq!(point.encode(), hex(key), "re-encodes");
    }
}

/// The points of order dividing 4, the torsion of edwards448 (cofactor 4):
/// $(0, 1)$, $(0, -1)$ and $(\pm 1, 0)$. [RFC 8032, section
/// 5.2.3][rfc8032-5.2.3] accepts each, with either sign bit where
/// $x \neq 0$, and rejects the sign bit set where $x = 0$; none but the
/// identity is in $G$.
///
/// [rfc8032-5.2.3]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.3
#[test]
fn small_order_points() {
    let (zero, one) = (Field448::ZERO, Field448::ONE);
    for (name, x, y, order) in [
        ("(0, 1)", zero, one, 1u8),
        ("(0, -1)", zero, -one, 2),
        ("(1, 0)", one, zero, 4),
        ("(-1, 0)", -one, zero, 4),
    ] {
        let (point, on_curve) = Affine::from_coordinates(x, y).into_parts();
        assert!(on_curve.to_bool_vartime(), "{name}");
        let extended = Extended::from(point);
        let killed = |n: u8| {
            Edwards448::scalar_mul_bytes(&extended, &[n])
                .is_zero()
                .to_bool_vartime()
        };
        assert!(killed(order), "{name} has order dividing {order}");
        assert!(order == 1 || !killed(order / 2), "{name} has order {order}");
        assert_eq!(
            point.is_in_prime_subgroup().to_bool_vartime(),
            order == 1,
            "{name}"
        );
        let encoding = point.encode();
        assert_eq!(Affine::decode(&encoding), Ok(point), "{name}");
        let mut flipped = encoding;
        flipped[ENCODING_LEN - 1] ^= 0x80;
        let expected = if x.is_zero().to_bool_vartime() {
            Err(InvalidEncoding)
        } else {
            Ok(-point)
        };
        assert_eq!(Affine::decode(&flipped), expected, "{name}, flipped");
    }
}

/// `bytes`, a little-endian integer, plus `k`, carrying through every byte
/// (the sum stays below $2^{8 \cdot 57}$ here).
fn add_le(bytes: &[u8], k: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let mut carry = u16::from(k);
    for b in &mut out {
        let sum = u16::from(*b) + carry;
        let [low, high] = sum.to_le_bytes();
        *b = low;
        carry = u16::from(high);
    }
    out
}

/// Non-canonical $y$ below $2^{448}$, with both sign bits: $p + k$ for
/// $k$ up to 32, and $2^{448} - 1$. [RFC 8032, section 5.2.3][rfc8032-5.2.3]
/// rejects each ("if the resulting value is >= p, decoding fails").
///
/// [rfc8032-5.2.3]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.3
#[test]
fn non_canonical_y() {
    let mut p = Field448::modulus_be();
    p.reverse();
    p.push(0);
    let mut encodings: Vec<Vec<u8>> =
        (0..=32u8).map(|k| add_le(&p, k)).collect();
    let mut all_ones = vec![0xffu8; ENCODING_LEN];
    all_ones[ENCODING_LEN - 1] = 0;
    encodings.push(all_ones);
    for bytes in encodings {
        for sign in [0, 0x80] {
            let mut signed = bytes.clone();
            signed[ENCODING_LEN - 1] |= sign;
            assert_eq!(Affine::decode(&signed), Err(InvalidEncoding));
        }
    }
}
