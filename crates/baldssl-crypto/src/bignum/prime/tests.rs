//! The probable-prime test against `openssl prime`, its table against
//! OpenSSL's, and against trial division on small numbers.

use core::convert::Infallible;

use proptest::prelude::*;

use super::{
    Bottom, GenerateError, NUMPRIMES, Primality, PrimeKind, SMALL_PRIMES, Top,
    bnrand, check_prime_vartime, generate_prime_vartime, miller_rabin_rounds,
};
use crate::{
    algebra::natural::{NaturalVartime, SemiringVartime},
    bignum::BigUint,
};

/// A deterministic source of bases for the tests (xorshift64): the test's
/// verdict on a composite must not depend on its bases, and on a prime it
/// cannot.
fn bases(seed: u64) -> impl FnMut(&mut [u8]) -> Result<(), Infallible> {
    let mut state = seed | 1;
    move |buf: &mut [u8]| {
        for byte in buf.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state.to_le_bytes()[0];
        }
        Ok(())
    }
}

fn check(n: &BigUint) -> Primality {
    check_prime_vartime(n, bases(0x5eed)).unwrap()
}

/// `2^e - c`, `2^e + c`.
fn pow2_minus(e: usize, c: u64) -> BigUint {
    BigUint::from_u64(1)
        .shl_vartime(e)
        .sub_vartime_opt(&BigUint::from_u64(c))
        .unwrap()
}

/// The table is OpenSSL's: 2048 primes, from 2 to 17863
/// (`crypto/bn/bn_prime.h`), increasing.
#[test]
fn table() {
    assert_eq!(SMALL_PRIMES.len(), NUMPRIMES);
    assert_eq!(SMALL_PRIMES[..6], [2, 3, 5, 7, 11, 13]);
    assert_eq!(SMALL_PRIMES[NUMPRIMES - 1], 17_863);
    assert!(SMALL_PRIMES.windows(2).all(|w| w[0] < w[1]));
}

/// OpenSSL's rounds (`bn_mr_min_checks`).
#[test]
fn rounds() {
    assert_eq!(miller_rabin_rounds(2048), 64);
    assert_eq!(miller_rabin_rounds(2049), 128);
}

/// Numbers `openssl prime` (3.5.9 and 4.1.0) calls not prime: Carmichael
/// numbers (which fool Fermat's test for every base coprime to them),
/// strong pseudoprimes to the bases 2 (2047, 3277, 4033, 4681), 2 and 3
/// (1373653), 2, 3 and 5 (25326001), 2 to 7 (3215031751), 2 to 11
/// (2152302898747), 2 to 13 (3474749660383), 2 to 17 (341550071728321),
/// 2 to 37 (318665857834031151167461), and large composites.
#[test]
fn composites() {
    for v in [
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
    ] {
        assert_eq!(check(&BigUint::from_u64(v)), Primality::Composite, "{v}");
    }
    let big = BigUint::from(318_665_857_834_031_151_167_461u128);
    assert_eq!(check(&big), Primality::Composite);
    let m89 = pow2_minus(89, 1);
    let m107 = pow2_minus(107, 1);
    for composite in [
        pow2_minus(67, 1),
        BigUint::from_u64(1)
            .shl_vartime(521)
            .add_vartime(&BigUint::from_u64(1)),
        m89.mul_vartime(&m107),
        // A square of a prime beyond the table.
        BigUint::from_u64(17_881).mul_vartime(&BigUint::from_u64(17_881)),
    ] {
        assert_eq!(check(&composite), Primality::Composite, "{composite:?}");
    }
}

/// Numbers `openssl prime` calls prime: 2, 3, the table's primes, and
/// Mersenne and other primes of up to 1279 bits.
#[test]
fn primes() {
    for v in [2u64, 3, 5, 7, 17_863, 17_881, 2_147_483_647] {
        assert_eq!(
            check(&BigUint::from_u64(v)),
            Primality::ProbablyPrime,
            "{v}"
        );
    }
    for p in [
        pow2_minus(127, 1),
        pow2_minus(255, 19),
        pow2_minus(521, 1),
        pow2_minus(607, 1),
        pow2_minus(1279, 1),
    ] {
        assert_eq!(check(&p), Primality::ProbablyPrime, "{p:?}");
    }
}

/// Trial division, the reference for small numbers.
fn is_prime_reference(n: u32) -> bool {
    n >= 2 && (2..=n.isqrt()).all(|d| !n.is_multiple_of(d))
}

proptest! {
    /// The test agrees with trial division on every number below 2^32 it
    /// draws, whatever the bases.
    #[test]
    fn agrees_with_trial_division(n in any::<u32>(), seed in any::<u64>()) {
        let verdict = check_prime_vartime(&BigUint::from_u64(u64::from(n)), bases(seed)).unwrap();
        prop_assert_eq!(verdict == Primality::ProbablyPrime, is_prime_reference(n), "{}", n);
    }

    /// A product of two primes above the table's last is composite: only
    /// Miller-Rabin can tell.
    #[test]
    fn products_are_composite(i in 0usize..20, j in 0usize..20, seed in any::<u64>()) {
        let primes = [17_881u64, 17_891, 17_903, 17_909, 17_911, 17_921, 17_923,
            17_929, 17_939, 17_957, 17_959, 17_971, 17_977, 17_981, 17_987,
            17_989, 18_013, 18_041, 18_043, 18_047];
        let n = BigUint::from_u64(primes[i]).mul_vartime(&BigUint::from_u64(primes[j]));
        prop_assert_eq!(check_prime_vartime(&n, bases(seed)).unwrap(), Primality::Composite);
    }
}

fn generate(bits: usize, kind: PrimeKind, seed: u64) -> BigUint {
    generate_prime_vartime(bits, kind, bases(seed)).unwrap()
}

/// The sizes OpenSSL refuses, with its error (`openssl prime -generate`
/// prints "Failed to generate prime." for each).
#[test]
fn generation_errors() {
    for (bits, kind) in [
        (0, PrimeKind::Any),
        (1, PrimeKind::Any),
        (0, PrimeKind::Safe),
        (1, PrimeKind::Safe),
        (2, PrimeKind::Safe),
        (4, PrimeKind::Safe),
        (5, PrimeKind::Safe),
    ] {
        assert_eq!(
            generate_prime_vartime(bits, kind, bases(1)),
            Err(GenerateError::BitsTooSmall),
            "{bits} {kind:?}"
        );
    }
    assert_eq!(
        GenerateError::<Infallible>::BitsTooSmall.to_string(),
        "bits too small"
    );
    let failing = |_: &mut [u8]| Err("no entropy");
    assert_eq!(
        generate_prime_vartime(64, PrimeKind::Any, failing),
        Err(GenerateError::Random("no entropy"))
    );
}

/// The primes OpenSSL 3.5.9 can give for the smallest sizes, as 300 runs of
/// `openssl prime -generate -bits N` (with `-safe` for the second list)
/// gave them: baldssl reaches exactly these. The top two bits are set, so a
/// prime of 2 or 3 bits is 3 or 7, always, and 4 bits give only 13.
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
    for (bits, kind, expected) in cases {
        let mut seen: Vec<u64> = (0..300u64)
            .filter_map(|seed| generate(bits, kind, seed).to_u128_opt())
            .filter_map(|v| u64::try_from(v).ok())
            .collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, expected, "{bits} {kind:?}");
    }
}

/// A 1024-bit prime and a 128-bit safe prime pass an independent test.
#[test]
fn larger_primes() {
    let p = generate(1024, PrimeKind::Any, 7);
    assert_eq!(p.bits(), 1024);
    assert_eq!(
        check_prime_vartime(&p, bases(8)),
        Ok(Primality::ProbablyPrime)
    );
    let p = generate(128, PrimeKind::Safe, 7);
    assert_eq!(p.bits(), 128);
    let q = p.shr_vartime(1);
    assert_eq!(
        check_prime_vartime(&q, bases(8)),
        Ok(Primality::ProbablyPrime)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// `bnrand`'s layouts: with the top two bits, exactly `bits` bits, both
    /// set, and odd; with the top one, exactly `bits`; with none, at most.
    #[test]
    fn random_odd_layout(bits in 2usize..200, seed in any::<u64>()) {
        let mut fill = bases(seed);
        let n = bnrand::<_, Infallible>(bits, Top::Two, Bottom::Odd, &mut fill).unwrap();
        prop_assert_eq!(n.bits(), bits);
        prop_assert!(n.bit_vartime(bits - 1) && n.bit_vartime(bits - 2));
        prop_assert!(n.bit_vartime(0));
        let one = bnrand::<_, Infallible>(bits, Top::One, Bottom::Any, &mut fill).unwrap();
        prop_assert_eq!(one.bits(), bits);
        let any = bnrand::<_, Infallible>(bits, Top::Any, Bottom::Any, &mut fill).unwrap();
        prop_assert!(any.bits() <= bits);
    }

    /// A generated prime has the size asked for and passes an independent
    /// test, with other bases.
    #[test]
    fn generated_primes_are_prime(bits in 2usize..=160, seed in any::<u64>()) {
        let p = generate(bits, PrimeKind::Any, seed);
        prop_assert_eq!(p.bits(), bits);
        prop_assert_eq!(check_prime_vartime(&p, bases(!seed)), Ok(Primality::ProbablyPrime));
    }

    /// A safe prime `p` has `(p - 1) / 2` prime, and is 3 mod 4.
    #[test]
    fn safe_primes_are_safe(bits in 6usize..=48, seed in any::<u64>()) {
        let p = generate(bits, PrimeKind::Safe, seed);
        prop_assert_eq!(p.bits(), bits);
        prop_assert!(p.bit_vartime(0) && p.bit_vartime(1));
        for n in [&p, &p.shr_vartime(1)] {
            prop_assert_eq!(check_prime_vartime(n, bases(!seed)), Ok(Primality::ProbablyPrime));
        }
    }
}
