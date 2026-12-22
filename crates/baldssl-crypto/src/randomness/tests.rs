//! The sources of [`Randomness`]: a seed determines a seeded source's bytes,
//! and the operating system's differ from draw to draw.

use proptest::prelude::*;

use super::{Randomness, SeededRandomness};

/// `len` bytes from `source`.
fn drawn(source: &mut impl Randomness, len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    source.fill(&mut bytes).unwrap();
    bytes
}

proptest! {
    /// The same seed gives the same bytes; another seed, others.
    #[test]
    fn seeded_is_a_function_of_its_seed(
        seed in any::<[u8; 32]>(),
        other in any::<[u8; 32]>(),
        len in 16usize..256,
    ) {
        let a = drawn(&mut SeededRandomness::new(&seed).unwrap(), len);
        let b = drawn(&mut SeededRandomness::new(&seed).unwrap(), len);
        prop_assert_eq!(&a, &b);
        if seed != other {
            let c = drawn(&mut SeededRandomness::new(&other).unwrap(), len);
            prop_assert_ne!(a, c);
        }
    }
}

/// A fill longer than one DRBG request (2^16 bytes) is served whole, and
/// its parts are not repeated.
#[test]
fn seeded_long_fill() {
    let bytes = drawn(&mut SeededRandomness::new(&[7; 32]).unwrap(), 1 << 17);
    let (first, second) = bytes.split_at(1 << 16);
    assert_ne!(first, second);
}

/// Sources of different numbers give different streams.
#[test]
fn numbered_streams_differ() {
    assert_ne!(
        drawn(&mut SeededRandomness::numbered(1), 32),
        drawn(&mut SeededRandomness::numbered(2), 32)
    );
}
