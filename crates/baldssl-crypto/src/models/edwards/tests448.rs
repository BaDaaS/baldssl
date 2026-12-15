//! The Edwards models on edwards448 ($a = 1$), against the curve's
//! definitions and the affine addition law.

use crate::{
    algebra::{field::FieldVartime, fp::Exponent},
    ct::ChoiceVartime,
};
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
            .is_identity()
            .to_bool_vartime()
    );
    for small in [2u8, 4] {
        assert!(
            !Edwards448::scalar_mul_bytes(&Extended::generator(), &[small])
                .is_identity()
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
        Extended::from(t).double().is_identity().to_bool_vartime(),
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
    let mut identity = Affine::identity().encode();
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
        prop_assert_eq!(Affine::from(p - p), Affine::identity());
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
