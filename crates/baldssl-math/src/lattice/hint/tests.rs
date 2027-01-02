//! The hint encoding: its layout, its canonicity, and each rejection rule.

use proptest::prelude::*;

use crate::lattice::{
    encoding::EncodingError, module::Vector, rounding::Compressed,
};

/// Two polynomials of degree 8, at most 4 ones.
type Hints = Vector<Compressed<1, 8>, 2>;

/// Ones at 1 and 6 of the first polynomial and 2 of the second: positions
/// 1, 6, 2, a zero of padding, and the counts 2, 3.
#[test]
fn layout() {
    let h = Hints::from([
        Compressed([0, 1, 0, 0, 0, 0, 1, 0]),
        Compressed([0, 0, 1, 0, 0, 0, 0, 0]),
    ]);
    assert_eq!(h.pack_hints(4), Ok(vec![1, 6, 2, 0, 2, 3]));
    assert_eq!(Hints::unpack_hints(&[1, 6, 2, 0, 2, 3], 4), Ok(h));
    assert_eq!(h.pack_hints(2), Err(EncodingError::Malformed));
}

/// Every rule of FIPS 204 Algorithm 21.
#[test]
fn rejections() {
    let malformed = Err(EncodingError::Malformed);
    // A count above omega.
    assert_eq!(Hints::unpack_hints(&[1, 6, 2, 0, 2, 5], 4), malformed);
    // A decreasing count.
    assert_eq!(Hints::unpack_hints(&[1, 6, 2, 0, 3, 2], 4), malformed);
    // Positions not strictly increasing within a polynomial.
    assert_eq!(Hints::unpack_hints(&[6, 1, 2, 0, 2, 3], 4), malformed);
    assert_eq!(Hints::unpack_hints(&[1, 1, 2, 0, 2, 3], 4), malformed);
    // Padding that is not zero.
    assert_eq!(Hints::unpack_hints(&[1, 6, 2, 7, 2, 3], 4), malformed);
    // A position beyond the degree.
    assert_eq!(Hints::unpack_hints(&[1, 9, 2, 0, 2, 3], 4), malformed);
    assert_eq!(
        Hints::unpack_hints(&[0; 5], 4),
        Err(EncodingError::Length {
            expected: 6,
            actual: 5
        })
    );
}

proptest! {
    /// Canonical: unpacking inverts packing, and whatever unpacks packs back
    /// to itself.
    #[test]
    fn canonical(
        bits in prop::collection::vec(prop::bool::weighted(0.2), 16),
        bytes in prop::collection::vec(0u8..9, 6),
    ) {
        let h = Hints::from(core::array::from_fn(|i| {
            Compressed(core::array::from_fn(|j| u16::from(bits[8 * i + j])))
        }));
        if h.hint_count() <= 4 {
            prop_assert_eq!(Hints::unpack_hints(&h.pack_hints(4).unwrap(), 4), Ok(h));
        }
        if let Ok(g) = Hints::unpack_hints(&bytes, 4) {
            prop_assert_eq!(g.pack_hints(4), Ok(bytes));
        }
    }
}
