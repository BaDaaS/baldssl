//! The probable-prime test against `openssl prime`, its table and its
//! parameters against OpenSSL's source, and its laws against trial division
//! on small numbers.

use proptest::prelude::*;

use super::{
    MIN_ROUNDS, MIN_ROUNDS_LARGE, MORE_ROUNDS_ABOVE_BITS, NUMPRIMES, Primality,
    PrimalityVartime, SMALL_PRIMES, miller_rabin_rounds, trial_divisions,
};
use crate::{
    bignum::{BigUint, BigUintVartime},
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
fn bases(seed: [u8; 32]) -> impl FnMut(&mut [u8]) -> Result<(), DrbgError> {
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

/// `2^e - c`.
fn pow2_minus(e: usize, c: u64) -> BigUint {
    let one = BigUint::from(1u64);
    let c = BigUint::from(c);
    one.shl_vartime(e).sub_vartime_opt(&c).unwrap()
}

/// Composites `openssl prime` (3.5.9 and 4.1.0) calls not prime: 0, 1,
/// small composites, Carmichael numbers (which fool Fermat's test for every
/// base coprime to them), strong pseudoprimes to the bases 2 (2047, 3277,
/// 4033, 4681), 2 and 3 (1373653), 2, 3 and 5 (25326001), 2 to 7
/// (3215031751), 2 to 11 (2152302898747), 2 to 13 (3474749660383), 2 to 17
/// (341550071728321), 2 to 23 (3825123056546413051) and 2 to 37
/// (318665857834031151167461), and large composites.
fn known_composites() -> Vec<BigUint> {
    let words = [
        0u64,
        1,
        4,
        9,
        15,
        561,
        1105,
        1729,
        2465,
        2821,
        6601,
        8911,
        2047,
        3277,
        4033,
        4681,
        1_373_653,
        25_326_001,
        3_215_031_751,
        2_152_302_898_747,
        3_474_749_660_383,
        341_550_071_728_321,
        3_825_123_056_546_413_051,
    ];
    let pseudoprime_to_37 = BigUint::from(318_665_857_834_031_151_167_461u128);
    // 2^521 + 1.
    let fermat_like = {
        let one = BigUint::from(1u64);
        one.shl_vartime(521).add_vartime(&one)
    };
    // The product of the Mersenne primes 2^89 - 1 and 2^107 - 1.
    let mersenne_product = {
        let m89 = pow2_minus(89, 1);
        let m107 = pow2_minus(107, 1);
        m89.mul_vartime(&m107)
    };
    // The square of 17881, the first prime beyond the table.
    let square = {
        let p = BigUint::from(17_881u64);
        p.mul_vartime(&p)
    };
    words
        .into_iter()
        .map(BigUint::from)
        .chain([
            pseudoprime_to_37,
            pow2_minus(67, 1),
            fermat_like,
            mersenne_product,
            square,
        ])
        .collect()
}

/// Primes below 2^64 `openssl prime` (3.5.9 and 4.1.0) calls prime: 2, 3,
/// primes of the table and beyond it.
const KNOWN_WORD_PRIMES: [u64; 7] = [2, 3, 5, 7, 17_863, 17_881, 2_147_483_647];

/// Large primes `openssl prime` (3.5.9 and 4.1.0) calls prime: the Mersenne
/// primes 2^127 - 1, 2^521 - 1, 2^607 - 1 and 2^1279 - 1, and 2^255 - 19.
fn known_large_primes() -> [BigUint; 5] {
    [
        pow2_minus(127, 1),
        pow2_minus(255, 19),
        pow2_minus(521, 1),
        pow2_minus(607, 1),
        pow2_minus(1279, 1),
    ]
}

/// The primes just above the table's last, 17863: a product of two of them
/// has no factor in the table, so only Miller-Rabin can call it composite.
const PRIMES_BEYOND_TABLE: [u64; 20] = [
    17_881, 17_891, 17_903, 17_909, 17_911, 17_921, 17_923, 17_929, 17_939,
    17_957, 17_959, 17_971, 17_977, 17_981, 17_987, 17_989, 18_013, 18_041,
    18_043, 18_047,
];

/// The candidates below 5 on which Miller-Rabin has no base in
/// $[2, n - 2]$ or does not apply, with their verdicts.
const BELOW_FIVE: [(u64, Primality); 5] = [
    (0, Primality::Composite),
    (1, Primality::Composite),
    (2, Primality::ProbablyPrime),
    (3, Primality::ProbablyPrime),
    (4, Primality::Composite),
];

/// Trial division, the reference for small numbers.
fn is_prime_reference(n: u32) -> bool {
    n >= 2 && (2..=n.isqrt()).all(|d| !n.is_multiple_of(d))
}

/// The verdict trial division gives on `n`.
fn reference_verdict(n: u32) -> Primality {
    if is_prime_reference(n) {
        Primality::ProbablyPrime
    } else {
        Primality::Composite
    }
}

/// The table is OpenSSL's ([`crypto/bn/bn_prime.h`][bn_prime_h]): 2048
/// primes, increasing, from 2 to 17863.
///
/// [bn_prime_h]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.h
#[test]
fn table_is_openssls() {
    let len = SMALL_PRIMES.len();
    let first = SMALL_PRIMES.get(..6).unwrap();
    let last = SMALL_PRIMES.last().copied();
    let increasing = SMALL_PRIMES.windows(2).all(|w| w[0] < w[1]);
    let exp_len = 2048;
    let exp_first = [2, 3, 5, 7, 11, 13];
    let exp_last = Some(17_863);
    assert_eq!(len, exp_len);
    assert_eq!(NUMPRIMES, exp_len);
    assert_eq!(first, exp_first);
    assert_eq!(last, exp_last);
    assert!(increasing);
}

/// The rounds on each side of OpenSSL's boundary (`bn_mr_min_checks`).
#[test]
fn rounds_at_the_boundary() {
    let at = miller_rabin_rounds(MORE_ROUNDS_ABOVE_BITS);
    let above = miller_rabin_rounds(MORE_ROUNDS_ABOVE_BITS + 1);
    let exp_boundary = 2048;
    let exp_at = 64;
    let exp_above = 128;
    assert_eq!(MORE_ROUNDS_ABOVE_BITS, exp_boundary);
    assert_eq!(at, exp_at);
    assert_eq!(MIN_ROUNDS, exp_at);
    assert_eq!(above, exp_above);
    assert_eq!(MIN_ROUNDS_LARGE, exp_above);
}

/// The trial divisions on each side of every step of OpenSSL's
/// `calc_trial_divisions`.
#[test]
fn trial_divisions_at_the_steps() {
    let sizes = [512, 513, 1024, 1025, 2048, 2049, 4096, 4097];
    let divisions = sizes.map(trial_divisions);
    let exp_divisions = [64, 128, 128, 384, 384, 1024, 1024, 2048];
    assert_eq!(divisions, exp_divisions);
}

proptest! {
    /// Every known composite is composite, whatever the bases.
    #[test]
    fn known_composites_are_composite(seed in any::<[u8; 32]>()) {
        for n in known_composites() {
            let verdict = n.check_prime_vartime(bases(seed)).unwrap();
            let exp_verdict = Primality::Composite;
            prop_assert_eq!(verdict, exp_verdict, "{:?}", n);
        }
    }

    /// Every known prime below 2^64 is probably prime, whatever the bases:
    /// the first law.
    #[test]
    fn known_word_primes_are_probably_prime(seed in any::<[u8; 32]>()) {
        for p in KNOWN_WORD_PRIMES {
            let n = BigUint::from(p);
            let verdict = n.check_prime_vartime(bases(seed)).unwrap();
            let exp_verdict = Primality::ProbablyPrime;
            prop_assert_eq!(verdict, exp_verdict, "{}", p);
        }
    }

    /// The test agrees with trial division on every number below 2^32 it
    /// draws, whatever the bases.
    #[test]
    fn agrees_with_trial_division(n in any::<u32>(), seed in any::<[u8; 32]>()) {
        let candidate = BigUint::from(n);
        let verdict = candidate.check_prime_vartime(bases(seed)).unwrap();
        let exp_verdict = reference_verdict(n);
        prop_assert_eq!(verdict, exp_verdict, "{}", n);
    }

    /// Miller-Rabin alone, without trial division, agrees with trial
    /// division on every number below 2^32 it draws, whatever the bases.
    #[test]
    fn miller_rabin_agrees_with_trial_division(
        n in any::<u32>(),
        seed in any::<[u8; 32]>(),
    ) {
        let candidate = BigUint::from(n);
        let verdict = candidate
            .miller_rabin_vartime(MIN_ROUNDS, bases(seed))
            .unwrap();
        let exp_verdict = reference_verdict(n);
        prop_assert_eq!(verdict, exp_verdict, "{}", n);
    }

    /// Miller-Rabin decides the candidates below 5, where $[2, n - 2]$ has
    /// no base for an odd one, without drawing: it ends, and calls 2 and 3
    /// prime.
    #[test]
    fn miller_rabin_below_five(seed in any::<[u8; 32]>()) {
        for (n, exp_verdict) in BELOW_FIVE {
            let candidate = BigUint::from(n);
            let verdict = candidate
                .miller_rabin_vartime(MIN_ROUNDS, bases(seed))
                .unwrap();
            prop_assert_eq!(verdict, exp_verdict, "{}", n);
        }
    }

    /// A product of two primes beyond the table is composite.
    #[test]
    fn products_beyond_the_table_are_composite(
        p in prop::sample::select(&PRIMES_BEYOND_TABLE[..]),
        q in prop::sample::select(&PRIMES_BEYOND_TABLE[..]),
        seed in any::<[u8; 32]>(),
    ) {
        let n = {
            let p = BigUint::from(p);
            let q = BigUint::from(q);
            p.mul_vartime(&q)
        };
        let verdict = n.check_prime_vartime(bases(seed)).unwrap();
        let exp_verdict = Primality::Composite;
        prop_assert_eq!(verdict, exp_verdict);
    }
}

proptest! {
    // A case runs MIN_ROUNDS rounds on each of the large primes, about 3 s
    // in a debug build for 2^1279 - 1 alone.
    #![proptest_config(ProptestConfig::with_cases(4))]

    /// Every known large prime is probably prime, whatever the bases: the
    /// first law.
    #[test]
    fn known_large_primes_are_probably_prime(seed in any::<[u8; 32]>()) {
        for n in known_large_primes() {
            let verdict = n.check_prime_vartime(bases(seed)).unwrap();
            let exp_verdict = Primality::ProbablyPrime;
            prop_assert_eq!(verdict, exp_verdict, "{:?}", n);
        }
    }
}
