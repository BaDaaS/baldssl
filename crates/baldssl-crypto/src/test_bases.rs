//! A reproducible source of randomness for the tests of key generation:
//! HMAC_DRBG over SHA-256, seeded with a 32-byte seed, so that a case is
//! reproducible from its seed and the known answers pinned on it stay
//! fixed.

use crate::{
    drbg::{
        AdditionalInput, Drbg, DrbgError, Entropy, HmacDrbg, Nonce,
        Personalization,
    },
    hash::Sha256,
};

/// The nonce of the generator of bases: fixed, as the seed alone varies the
/// bases from one case to the next.
const BASES_NONCE: [u8; 16] = [0; 16];

/// A source of bases for the tests: HMAC_DRBG over SHA-256 seeded with
/// `seed`, so that a case is reproducible from its seed.
pub(crate) fn bases(
    seed: [u8; 32],
) -> impl FnMut(&mut [u8]) -> Result<(), DrbgError> {
    let mut drbg = {
        let personalization: &[u8] = &[];
        HmacDrbg::<Sha256>::new(
            Entropy(&seed),
            Nonce(&BASES_NONCE),
            Personalization(personalization),
        )
        .unwrap()
    };
    move |buf: &mut [u8]| {
        let additional: &[u8] = &[];
        drbg.generate(buf, AdditionalInput(additional))
    }
}

/// A seed for [`bases`] made from a counter, big-endian in the first eight
/// bytes, for the tests that draw many generations in a row.
pub(crate) fn counter_seed(i: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed.iter_mut()
        .zip(i.to_be_bytes())
        .for_each(|(s, b)| *s = b);
    seed
}
