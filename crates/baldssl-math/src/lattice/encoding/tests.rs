//! The bit-packed encodings: their bit order, their canonicity, and their
//! rejections, at two moduli and two degrees.

use baldssl_core::encoding::{Decodable, Encodable};
use proptest::prelude::*;

use super::EncodingError;
use crate::{
    algebra::{field::PrimeField, fp::Fp},
    lattice::{
        poly::Poly,
        rounding::Compressed,
        test_params::{Q17, Q12289},
    },
};

/// Least significant bit first, into bytes least significant bit first:
/// 1, 2, 3 at 4 bits are 0x21, 0x03; at 17 (5 bits) the coefficients
/// 16, 1, 0, ... are 0x30, 0x00, ...
#[test]
fn bit_order() {
    let c = Compressed::<4, 4>([1, 2, 3, 0]);
    assert_eq!(c.encode(), [0x21, 0x03]);
    let mut v = [Fp::<Q17, 1>::from_u64(0); 8];
    v[0] = Fp::from_u64(16);
    v[1] = Fp::from_u64(1);
    assert_eq!(Poly::from(v).encode(), [0x30, 0, 0, 0, 0]);
}

/// A coefficient of $q$ or more, and a wrong length, are refused.
#[test]
fn rejections() {
    // 17 as the first coefficient of 5 bits.
    assert_eq!(
        Poly::<Fp<Q17, 1>, 8>::decode(&[0x11, 0, 0, 0, 0]),
        Err(EncodingError::OutOfRange)
    );
    assert!(Poly::<Fp<Q17, 1>, 8>::decode(&[0x10, 0, 0, 0, 0]).is_ok());
    assert_eq!(
        Poly::<Fp<Q17, 1>, 8>::decode(&[0; 4]),
        Err(EncodingError::Length {
            expected: 5,
            actual: 4
        })
    );
    assert_eq!(
        Compressed::<10, 256>::decode(&[0; 321]),
        Err(EncodingError::Length {
            expected: 320,
            actual: 321
        })
    );
}

/// The lenient reader takes each 5-bit value modulo 17 where the canonical
/// one refuses a value of 17 or more, and checks the length as it does.
#[test]
fn reduced_where_canonical_refuses() {
    let bytes = [0x11, 0x1f, 0, 0, 0];
    assert_eq!(
        Poly::<Fp<Q17, 1>, 8>::decode(&bytes),
        Err(EncodingError::OutOfRange)
    );
    let lenient = Poly::<Fp<Q17, 1>, 8>::decode_reduced(&bytes);
    // Bits 0 to 4 are 17, so 0; bits 5 to 9 are the first byte's top three
    // (0) and the second's low two (3), 24, so 7; bits 10 to 14 are 7.
    let mut expected = [Fp::<Q17, 1>::from_u64(0); 8];
    expected[1] = Fp::from_u64(7);
    expected[2] = Fp::from_u64(7);
    assert_eq!(lenient, Ok(Poly::from(expected)));
    assert_eq!(
        Poly::<Fp<Q17, 1>, 8>::decode_reduced(&[0; 4]),
        Err(EncodingError::Length {
            expected: 5,
            actual: 4
        })
    );
}

proptest! {
    /// The encoding of $\mathbb{Z}_{12289}\[X\]/(X^{512} + 1)$ at 14 bits is
    /// canonical: decode inverts encode, and every accepted encoding encodes
    /// back to itself.
    #[test]
    fn canonical(
        c in prop::collection::vec(0u64..12289, 512),
        bytes in prop::collection::vec(any::<u8>(), 896),
    ) {
        let f = Poly::<Fp<Q12289, 1>, 512>::from(core::array::from_fn(|i| Fp::from_u64(c[i])));
        prop_assert_eq!(Poly::<Fp<Q12289, 1>, 512>::decode(&f.encode()), Ok(f));
        prop_assert_eq!(Poly::<Fp<Q12289, 1>, 512>::decode_reduced(&f.encode()), Ok(f));
        if let Ok(g) = Poly::<Fp<Q12289, 1>, 512>::decode(&bytes) {
            prop_assert_eq!(Poly::<Fp<Q12289, 1>, 512>::decode_reduced(&bytes), Ok(g));
            prop_assert_eq!(g.encode(), bytes);
        }
    }

    /// A compressed polynomial's encoding is a bijection with the strings
    /// of $N D / 8$ bytes.
    #[test]
    fn compressed_bijection(bytes in prop::collection::vec(any::<u8>(), 320)) {
        let c = Compressed::<10, 256>::decode(&bytes).unwrap();
        prop_assert_eq!(c.encode(), bytes.clone());
        let c5 = Compressed::<5, 8>::decode(&bytes[..5]).unwrap();
        prop_assert_eq!(&c5.encode()[..], &bytes[..5]);
    }
}
