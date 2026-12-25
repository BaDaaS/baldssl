//! The probable-prime test against `openssl prime`, its table and its
//! parameters against OpenSSL's source, and its laws against trial division
//! on small numbers; prime generation against the primes
//! `openssl prime -generate` reaches, and its sizes, primality and safety
//! as properties.

use core::convert::Infallible;

use proptest::prelude::*;

use super::{
    Bottom, Candidate, GenerateError, MIN_ROUNDS, MIN_ROUNDS_LARGE,
    MORE_ROUNDS_ABOVE_BITS, NUMPRIMES, Primality, PrimalityVartime,
    PrimeGenerationVartime, PrimeKind, RandomBits, SMALL_PRIMES, Sieve, Top,
    TrialDivision, miller_rabin_rounds,
    progress::{Step, candidates_opt},
    trial_divisions,
};
use crate::{
    algebra::{
        natural::{NaturalVartime, SemiringVartime},
        neutral::Zero,
    },
    bignum::BigUint,
    ct::ChoiceVartime,
};

/// SplitMix64's increment, the golden ratio's fractional part times 2^64,
/// from its reference implementation, <https://prng.di.unimi.it/splitmix64.c>.
const SPLITMIX_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// SplitMix64's first finalizing multiplier, from the same source.
const SPLITMIX_MUL_1: u64 = 0xbf58_476d_1ce4_e5b9;

/// SplitMix64's second finalizing multiplier, from the same source.
const SPLITMIX_MUL_2: u64 = 0x94d0_49bb_1331_11eb;

/// SplitMix64's finalizer, a bijection of the 64-bit words that mixes every
/// input bit into every output bit, as its reference implementation
/// computes it.
fn splitmix64_mix(z: u64) -> u64 {
    let z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX_MUL_1);
    let z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX_MUL_2);
    z ^ (z >> 31)
}

/// The rotation of xoshiro256**'s output (`rotl(s[1] * 5, 7) * 9`), from
/// its reference implementation, <https://prng.di.unimi.it/xoshiro256starstar.c>.
const XOSHIRO_OUTPUT_ROTATION: u32 = 7;

/// The first multiplier of xoshiro256**'s output, from the same source.
const XOSHIRO_OUTPUT_MUL_1: u64 = 5;

/// The second multiplier of xoshiro256**'s output, from the same source.
const XOSHIRO_OUTPUT_MUL_2: u64 = 9;

/// The shift of xoshiro256**'s state update (`t = s[1] << 17`), from the
/// same source.
const XOSHIRO_STATE_SHIFT: u32 = 17;

/// The rotation of xoshiro256**'s state update (`s[3] = rotl(s[3], 45)`),
/// from the same source.
const XOSHIRO_STATE_ROTATION: u32 = 45;

/// A source of bases for the tests: xoshiro256** (Blackman and Vigna,
/// [*Scrambled linear pseudorandom number generators*][xoshiro], 2021),
/// seeded with SplitMix64 as the authors recommend: the state's words are
/// SplitMix64's successive outputs, each also mixing in the next of the
/// seed's four little-endian words, so that every word of the state depends
/// on the seed's first word (a counter seed, mostly zeros, would otherwise
/// give every seed the same first output). Each step is a bijection of the
/// word mixed in, so distinct seeds give distinct states, and a case is
/// reproducible from its seed. Its output is statistically uniform, which
/// is all the tests ask of their bases; it is not a cryptographic generator,
/// and no code outside the tests uses it. A state of zero, which the
/// generator never leaves, starts from one instead.
///
/// [xoshiro]: https://doi.org/10.1145/3460772
pub(crate) fn bases(
    seed: [u8; 32],
) -> impl FnMut(&mut [u8]) -> Result<(), Infallible> {
    let mut state = [0u64; 4];
    let mut acc = 0u64;
    state
        .iter_mut()
        .zip(seed.as_chunks::<8>().0)
        .for_each(|(word, bytes)| {
            let raw = u64::from_le_bytes(*bytes);
            acc = splitmix64_mix(acc.wrapping_add(SPLITMIX_GAMMA) ^ raw);
            *word = acc;
        });
    if state == [0; 4] {
        state[0] = 1;
    }
    move |buf: &mut [u8]| {
        for chunk in buf.chunks_mut(8) {
            let output = state[1]
                .wrapping_mul(XOSHIRO_OUTPUT_MUL_1)
                .rotate_left(XOSHIRO_OUTPUT_ROTATION)
                .wrapping_mul(XOSHIRO_OUTPUT_MUL_2);
            let t = state[1] << XOSHIRO_STATE_SHIFT;
            state[2] ^= state[0];
            state[3] ^= state[1];
            state[1] ^= state[2];
            state[0] ^= state[3];
            state[2] ^= t;
            state[3] = state[3].rotate_left(XOSHIRO_STATE_ROTATION);
            chunk
                .iter_mut()
                .zip(output.to_le_bytes())
                .for_each(|(b, o)| *b = o);
        }
        Ok(())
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

/// A seed for [`bases`] made from a counter, big-endian in the first eight
/// bytes, for the tests that draw many generations in a row.
pub(crate) fn counter_seed(i: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed.iter_mut()
        .zip(i.to_be_bytes())
        .for_each(|(s, b)| *s = b);
    seed
}

/// A prime generated with the bases of `seed`.
fn generate(bits: usize, kind: PrimeKind, seed: [u8; 32]) -> BigUint {
    BigUint::generate_prime_vartime(bits, kind, bases(seed), &mut ()).unwrap()
}

/// The sizes OpenSSL refuses, with its error (`openssl prime -generate`
/// prints "Failed to generate prime." for each), and a failing randomness.
#[test]
fn generation_errors() {
    let refused = [
        (0, PrimeKind::Any),
        (1, PrimeKind::Any),
        (0, PrimeKind::Safe),
        (1, PrimeKind::Safe),
        (2, PrimeKind::Safe),
        (4, PrimeKind::Safe),
        (5, PrimeKind::Safe),
    ];
    for (bits, kind) in refused {
        let result = {
            let seed = counter_seed(1);
            BigUint::generate_prime_vartime(bits, kind, bases(seed), &mut ())
        };
        let exp_result = Err(GenerateError::BitsTooSmall);
        assert_eq!(result, exp_result, "{bits} {kind:?}");
    }
    let message = GenerateError::<Infallible>::BitsTooSmall.to_string();
    assert_eq!(message, "bits too small");
    let result = {
        let bits = 64;
        let failing = |_: &mut [u8]| Err::<(), _>("no entropy");
        BigUint::generate_prime_vartime(bits, PrimeKind::Any, failing, &mut ())
    };
    let exp_result = Err(GenerateError::Random("no entropy"));
    assert_eq!(result, exp_result);
}

/// The draws per size of [`reachable_primes_are_openssls`], as many as the
/// runs of `openssl prime -generate` that gave its lists.
const REACHABILITY_DRAWS: u64 = 300;

/// The primes OpenSSL 3.5.9 can give at the smallest sizes, as 300 runs of
/// `openssl prime -generate -bits N` (with `-safe` for the second list)
/// gave them: baldssl reaches exactly these. With the top two bits set, a
/// prime of 2 or 3 bits is 3 or 7, always, and 4 bits give only 13. A layout
/// that set only the top bit, or a sieve that skipped a step, would reach
/// others.
#[test]
fn reachable_primes_are_openssls() {
    let cases: [(usize, PrimeKind, &[u64]); 12] = [
        (2, PrimeKind::Any, &[3]),
        (3, PrimeKind::Any, &[7]),
        (4, PrimeKind::Any, &[13]),
        (5, PrimeKind::Any, &[29, 31]),
        (6, PrimeKind::Any, &[53, 59, 61]),
        (7, PrimeKind::Any, &[97, 101, 103, 107, 109, 113, 127]),
        (
            8,
            PrimeKind::Any,
            &[193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251],
        ),
        (3, PrimeKind::Safe, &[7]),
        (6, PrimeKind::Safe, &[59]),
        (7, PrimeKind::Safe, &[107]),
        (8, PrimeKind::Safe, &[227]),
        (9, PrimeKind::Safe, &[467, 479, 503]),
    ];
    for (bits, kind, exp_seen) in cases {
        let seen: Vec<u64> = {
            let mut seen: Vec<u64> = (0..REACHABILITY_DRAWS)
                .map(|i| generate(bits, kind, counter_seed(i)))
                .map(|p| u64::try_from(&p).unwrap())
                .collect();
            seen.sort_unstable();
            seen.dedup();
            seen
        };
        assert_eq!(seen, exp_seen, "{bits} {kind:?}");
    }
}

/// A 1024-bit prime and a 128-bit safe prime pass an independent test,
/// with other bases.
#[test]
fn larger_primes() {
    let p = generate(1024, PrimeKind::Any, counter_seed(7));
    assert_eq!(p.bits(), 1024);
    let verdict = p.check_prime_vartime(bases(counter_seed(8))).unwrap();
    assert_eq!(verdict, Primality::ProbablyPrime);
    let p = generate(128, PrimeKind::Safe, counter_seed(7));
    assert_eq!(p.bits(), 128);
    let q = p.shr_vartime(1);
    let verdict = q.check_prime_vartime(bases(counter_seed(8))).unwrap();
    assert_eq!(verdict, Primality::ProbablyPrime);
}

/// The inverse of a seed, for an independent draw of bases.
fn other_seed(seed: [u8; 32]) -> [u8; 32] {
    seed.map(|b| !b)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// `bnrand`'s layout: exactly `bits` bits, the top two set, and the
    /// kind's low bits set (bit 0, and bit 1 for a safe prime; bit 1 is
    /// random otherwise).
    #[test]
    fn candidate_layout(
        bits in 2usize..200,
        safe in any::<bool>(),
        seed in any::<[u8; 32]>(),
    ) {
        let kind = if safe { PrimeKind::Safe } else { PrimeKind::Any };
        let n = BigUint::random_candidate_vartime(bits, kind, &mut bases(seed))
            .unwrap();
        prop_assert_eq!(n.bits(), bits);
        prop_assert!(n.bit_vartime(bits - 1) && n.bit_vartime(bits - 2));
        prop_assert!(n.bit_vartime(0));
        prop_assert!(!safe || n.bit_vartime(1));
    }

    /// A generated prime has the size asked for and passes an independent
    /// test, with other bases.
    #[test]
    fn generated_primes_are_prime(bits in 2usize..=160, seed in any::<[u8; 32]>()) {
        let p = generate(bits, PrimeKind::Any, seed);
        prop_assert_eq!(p.bits(), bits);
        let verdict = p.check_prime_vartime(bases(other_seed(seed))).unwrap();
        prop_assert_eq!(verdict, Primality::ProbablyPrime);
    }

    /// A safe prime `p` is 3 mod 4 and has `(p - 1) / 2` prime.
    #[test]
    fn safe_primes_are_safe(bits in 6usize..=48, seed in any::<[u8; 32]>()) {
        let p = generate(bits, PrimeKind::Safe, seed);
        prop_assert_eq!(p.bits(), bits);
        prop_assert!(p.bit_vartime(0) && p.bit_vartime(1));
        let q = p.shr_vartime(1);
        for n in [&p, &q] {
            let verdict = n.check_prime_vartime(bases(other_seed(seed))).unwrap();
            prop_assert_eq!(verdict, Primality::ProbablyPrime);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// `bnrand`'s top modes: with the top two bits, exactly `bits` bits and
    /// both set; with the top one, exactly `bits`; with none, at most. The
    /// bottom bit is set when asked.
    #[test]
    fn random_bits_layouts(bits in 2usize..200, seed in any::<[u8; 32]>()) {
        let mut fill = bases(seed);
        let two = BigUint::random_bits(bits, Top::Two, Bottom::Odd, &mut fill)
            .unwrap();
        prop_assert_eq!(two.bits(), bits);
        prop_assert!(two.bit_vartime(bits - 1) && two.bit_vartime(bits - 2));
        prop_assert!(two.bit_vartime(0));
        let one = BigUint::random_bits(bits, Top::One, Bottom::Any, &mut fill)
            .unwrap();
        prop_assert_eq!(one.bits(), bits);
        let any = BigUint::random_bits(bits, Top::Any, Bottom::Any, &mut fill)
            .unwrap();
        prop_assert!(any.bits() <= bits);
    }
}

/// Zero bits give zero, whatever the modes.
#[test]
fn random_bits_of_nothing() {
    let mut fill = bases(counter_seed(0));
    let zero =
        BigUint::random_bits(0, Top::Any, Bottom::Odd, &mut fill).unwrap();
    assert!(zero.is_zero().to_bool_vartime());
}

/// The parts of `word` between the steps `is_separator` accepts, the last
/// one after the last separator, which may be empty.
pub(crate) fn split<F>(word: &[Step], is_separator: F) -> Vec<&[Step]>
where
    F: FnMut(&Step) -> bool,
{
    word.split(is_separator).collect()
}

/// A [`Step::Round`] for each round of Miller-Rabin passed: every one on a
/// prime, and on a composite none after the first that fails; trial
/// division passed adds one before them.
#[test]
fn rounds_passed() {
    // 2^61 - 1, a Mersenne prime, and 2^61 - 1 times 2^31 - 1.
    let prime = BigUint::from((1u64 << 61) - 1);
    let composite = BigUint::from(((1u128 << 61) - 1) * ((1u128 << 31) - 1));
    let rounds = 10;
    for (n, trial, expected) in [
        (&prime, TrialDivision::Skipped, rounds),
        (&prime, TrialDivision::Performed, rounds + 1),
        (&composite, TrialDivision::Performed, 1),
        (&composite, TrialDivision::Skipped, 0),
    ] {
        let mut steps = Vec::new();
        let verdict = n
            .is_prime_int_vartime(
                rounds,
                trial,
                bases(counter_seed(9)),
                &mut steps,
            )
            .unwrap();
        let passed = matches!(verdict, Primality::ProbablyPrime);
        assert_eq!(passed, *n == prime);
        if passed {
            assert_eq!(steps, vec![Step::Round; expected], "{trial:?}");
        } else {
            // A composite stops at its first witness, almost surely the
            // first base.
            assert!(steps.len() <= expected, "{trial:?}");
        }
    }
    // A factor found by trial division: no step.
    let mut steps = Vec::new();
    let three_times = BigUint::from(3u64 * ((1u64 << 61) - 1));
    let verdict = three_times.is_prime_int_vartime(
        rounds,
        TrialDivision::Performed,
        bases(counter_seed(9)),
        &mut steps,
    );
    assert_eq!(verdict, Ok(Primality::Composite));
    assert_eq!(steps, []);
}

proptest! {
    /// A generated prime reports a candidate for each one tested, each
    /// with the rounds it passed, all of them on the last, and nothing
    /// else; reporting does not change the prime.
    #[test]
    fn generation_steps(bits in 16usize..=160, seed in any::<[u8; 32]>()) {
        let mut steps = Vec::new();
        let p = BigUint::generate_prime_vartime(bits, PrimeKind::Any, bases(seed), &mut steps)
            .unwrap();
        prop_assert_eq!(&p, &generate(bits, PrimeKind::Any, seed));
        let rounds = candidates_opt(&steps).unwrap();
        let (last, earlier) = rounds.split_last().unwrap();
        prop_assert_eq!(*last, miller_rabin_rounds(bits));
        prop_assert!(earlier.iter().all(|r| *r < miller_rabin_rounds(bits)));
    }

    /// A safe prime: after its last candidate, a round on `p`, a round on
    /// `(p - 1) / 2` and a [`Step::Found`], as many times as the rounds.
    #[test]
    fn safe_generation_steps(bits in 6usize..=48, seed in any::<[u8; 32]>()) {
        let mut steps = Vec::new();
        BigUint::generate_prime_vartime(bits, PrimeKind::Safe, bases(seed), &mut steps)
            .unwrap();
        let last = steps.iter().rposition(|s| matches!(s, Step::Candidate)).unwrap();
        let tail = steps.get(last + 1..).unwrap();
        let expected = [Step::Round, Step::Round, Step::Found]
            .repeat(miller_rabin_rounds(bits));
        prop_assert_eq!(tail, expected.as_slice());
    }
}
