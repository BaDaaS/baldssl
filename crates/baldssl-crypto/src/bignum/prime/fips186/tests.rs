//! The FIPS 186-5 primes against NIST's ACVP vector, OpenSSL's errors, and
//! the conditions the primes must meet.

use core::convert::Infallible;

use proptest::prelude::*;

use super::{
    INV_SQRT_2, PrimePair, RsaPrimesError, Seeds, far_apart, prime_pair,
    random_below, rsa_primes_vartime,
};
use crate::{
    algebra::natural::{NaturalVartime, SemiringVartime},
    bignum::{
        BigUint,
        prime::{Primality, check_prime_vartime},
    },
};

/// A deterministic source of randomness (xorshift64).
fn stream(seed: u64) -> impl FnMut(&mut [u8]) -> Result<(), Infallible> {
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

fn from_hex(h: &str) -> BigUint {
    let bytes: Vec<u8> = (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect();
    BigUint::from_be_bytes(&bytes)
}

/// An ACVP RSA key-generation test case.
struct Vector {
    e: &'static str,
    xp: &'static str,
    xp1: &'static str,
    xp2: &'static str,
    xq: &'static str,
    xq1: &'static str,
    xq2: &'static str,
    p1: &'static str,
    p2: &'static str,
    q1: &'static str,
    q2: &'static str,
    p: &'static str,
    q: &'static str,
    n: &'static str,
}

/// The RSA key-generation vector of NIST's ACVP that OpenSSL tests its
/// FIPS provider with (`rsa_keygen0` in `test/acvp_test.inc`, 3.5.9): a
/// 2048-bit key, its seeds, and the auxiliary primes and primes they give.
const ACVP: Vector = Vector {
    e: "010001",
    xp: concat!(
        "cf721b9afd0d221a7450972276d8c0c2fd088105dd18219996d65c79e30281d7",
        "0e3f3b34da61c92d8486621e3d5dbf922ecd353d6eb95916c9825041304567aa",
        "b7beecea4b9ea0c305b388d44cacebe403c6cacbd9d34ef67f2c271e086cc2d6",
        "451f84e43c9719deb855af0ecf9eb09c20d31fa8d752c2951c8015424d4f1916",
    ),
    xp1: "ac5f7f6e333e973ab31744a90f7a5470270693d549de9183bc8a7b95",
    xp2: "0bf6e8795a81ae901da438749c0e6fe003cfc453163217f7095fd9",
    xq: concat!(
        "feabf27c164af08d31c60a82e2aebb037e7b204e64b016ad3c011ad354bf2ba4",
        "029ec30d603d1fb9c00de69768bb8c81d5c154960f99f0a8a2f3c68eecbc3117",
        "709824a33651a854bd9a89996e575ed03986c3a31bc7cfc44f47259e2c79e12c",
        "cce463f40284f8f6a15c9314f2685f3a902f4e5ef91605cf2163cafab00802c0",
    ),
    xq1: concat!(
        "9b02d4baf0aa14996dc0b7a5e1d370b65aa29b59d58c1e9f3f9adeeb9e9c61d6",
        "5ae1",
    ),
    xq2: "068153fda87ba38590152c97b2a01748b07f0a016d",
    p1: "ac5f7f6e333e973ab31744a90f7a5470270693d549de9183bc8a7bc3",
    p2: "0bf6e8795a81ae901da438749c0e6fe003cfc453163217f7095fd9",
    q1: concat!(
        "9b02d4baf0aa14996dc0b7a5e1d370b65aa29b59d58c1e9f3f9adeeb9e9c61d6",
        "5d47",
    ),
    q2: "068153fda87ba38590152c97b2a01748b07f0a018f",
    p: concat!(
        "cf721b9afd0d221a7450972276d8c0c2fd088105dd18219996d65c79e30281d7",
        "0e3f3b34da61c92d8486621e3d5dbf922ecd353d6eb95916c9825041304567aa",
        "b7beecea4b9ea0c305bc4c01a54bbda420b520d5596f825c8f4fe03a4e7efe44",
        "f33cc00e142b32e6288b638700c3534a5b717a5b2840c418b6770bab59a4967d",
    ),
    q: concat!(
        "feabf27c164af08d31c60a82e2aebb037e7b204e64b016ad3c011ad354bf2ba4",
        "029ec30d603d1fb9c00de69768bb8c81d5c154960f99f0a8a2f3c68eecbc3117",
        "709824a33651a854c444ddf77eda474a67445d4e75f04d0068e14aec1f45f9e6",
        "ca3895486fdc9d1ba34bfd084b54cdeb3def33116ecee45defa9585c874dc8cf",
    ),
    n: concat!(
        "ce5e8d1aa3087a2db44948f006b6feba2f397c7be05d092d574e54609ce5084b",
        "e11a73c15e2fb646d781cabc98d2f9ef1c928c8d99852852d6d5ab707e9ea987",
        "82c89564ebf06c0f3fe902292e6da1ecbfdc23df824fab398dccac215114f8ef",
        "ec738086a3cf8fd5cf221fcc232fbacbf617cd3a1fd984b988a7780faac90401",
        "20725d2afe5bdd165aed83029639463730c10d87c2c83338ed3572e529f81f23",
        "60e12a5b1d6b533f07c4d9bb040c5c3f0bc4d4619694f10f4a49acded2e842b3",
        "4a0b647a325f2b5b0f8b8be033233464f8b57f6960b871e9ff9242b1f723a8a7",
        "92043d6bfff7abbb141f4c1097d56b7112fd93a04a3b757240961c5f40405713",
    ),
};

fn seeds(x: &str, x1: &str, x2: &str) -> Seeds {
    Seeds {
        x: Some(from_hex(x)),
        x1: Some(from_hex(x1)),
        x2: Some(from_hex(x2)),
    }
}

fn acvp_seeds() -> (Seeds, Seeds) {
    (
        seeds(ACVP.xp, ACVP.xp1, ACVP.xp2),
        seeds(ACVP.xq, ACVP.xq1, ACVP.xq2),
    )
}

/// The known answer: from the vector's seeds, the auxiliary primes, the
/// primes and the modulus are NIST's.
#[test]
fn acvp_vector() {
    let (sp, sq) = acvp_seeds();
    let (p, q) =
        prime_pair(2048, &from_hex(ACVP.e), &sp, &sq, &mut stream(1)).unwrap();
    assert_eq!(p.p1, from_hex(ACVP.p1));
    assert_eq!(p.p2, from_hex(ACVP.p2));
    assert_eq!(q.p1, from_hex(ACVP.q1));
    assert_eq!(q.p2, from_hex(ACVP.q2));
    assert_eq!(p.p, from_hex(ACVP.p));
    assert_eq!(q.p, from_hex(ACVP.q));
    assert_eq!(p.p.mul_vartime(&q.p), from_hex(ACVP.n));
}

/// The bottom of `X`'s range: `ceil(2^256 / sqrt(2))`, the integer just
/// above `2^255.5`, so `(c - 1)^2 < 2^511 < c^2`.
#[test]
fn inverse_square_root_of_two() {
    let c = BigUint::from_be_bytes(&INV_SQRT_2);
    let below = c.sub_vartime_opt(&BigUint::from_u64(1)).unwrap();
    let bound = BigUint::from_u64(1).shl_vartime(511);
    assert!(below.mul_vartime(&below) < bound);
    assert!(c.mul_vartime(&c) > bound);
}

/// `|a - b| > 2^(nbits/2 - 100)`, at the boundary: for 2048 bits, a
/// difference of `2^924` is not enough, one more is; zero is not.
#[test]
fn distance_boundary() {
    let a = BigUint::from_u64(1).shl_vartime(1000);
    let at = BigUint::from_u64(1).shl_vartime(924);
    let one = BigUint::from_u64(1);
    assert!(!far_apart(&a, &a, 2048));
    assert!(!far_apart(&a, &a.add_vartime(&at), 2048));
    assert!(!far_apart(&a.add_vartime(&at), &a, 2048));
    assert!(far_apart(&a, &a.add_vartime(&at).add_vartime(&one), 2048));
    assert!(far_apart(&a.add_vartime(&at).add_vartime(&one), &a, 2048));
}

/// Each error, where OpenSSL raises it, with its reason string.
#[test]
fn errors() {
    let e = BigUint::from_u64(65_537);
    let primes = |nbits, e: &BigUint| rsa_primes_vartime(nbits, e, stream(3));
    assert_eq!(primes(2047, &e), Err(RsaPrimesError::KeySizeTooSmall));
    for bad in [0u64, 1, 65_536] {
        assert_eq!(
            primes(2048, &BigUint::from_u64(bad)),
            Err(RsaPrimesError::PubExponentOutOfRange),
            "{bad}"
        );
    }
    let (sp, sq) = acvp_seeds();
    let run = |sp: &Seeds, sq: &Seeds, e: &BigUint| {
        prime_pair(2048, e, sp, sq, &mut stream(4)).map(|_| ())
    };
    // The same auxiliary prime twice: 2 p1 has no inverse modulo p1.
    let twice = seeds(ACVP.xp, ACVP.xp1, ACVP.xp1);
    assert_eq!(run(&twice, &sq, &e), Err(RsaPrimesError::NoInverse));
    // e = p1 divides every Y - 1, as Y = 1 mod 2 p1: no candidate is
    // coprime to it.
    let p1 = from_hex(ACVP.p1);
    assert_eq!(run(&sp, &sq, &p1), Err(RsaPrimesError::NoPrimeCandidate));
    // q seeded as p: X and the primes coincide, and fixed seeds cannot move.
    assert_eq!(run(&sp, &sp, &e), Err(RsaPrimesError::SeedFailed));
    // A draw of X that never falls in the range: the range of a 2048-bit
    // key is 1024 bits, 128 bytes, always drawn as all ones.
    let mut ones = {
        let mut rest = stream(5);
        move |buf: &mut [u8]| {
            if buf.len() == 128 {
                buf.fill(u8::MAX);
                Ok(())
            } else {
                rest(buf)
            }
        }
    };
    let unseeded_x = Seeds {
        x: None,
        ..seeds(ACVP.xp, ACVP.xp1, ACVP.xp2)
    };
    assert_eq!(
        prime_pair(2048, &e, &unseeded_x, &sq, &mut ones).map(|_| ()),
        Err(RsaPrimesError::TooManyIterations)
    );
    let failing = |_: &mut [u8]| Err("no entropy");
    assert_eq!(
        rsa_primes_vartime(2048, &e, failing),
        Err(RsaPrimesError::Random("no entropy"))
    );
    for (error, message) in [
        (RsaPrimesError::KeySizeTooSmall, "key size too small"),
        (
            RsaPrimesError::PubExponentOutOfRange,
            "pub exponent out of range",
        ),
        (RsaPrimesError::NoInverse, "no inverse"),
        (RsaPrimesError::NoPrimeCandidate, "no prime candidate"),
        (RsaPrimesError::TooManyIterations, "too many iterations"),
        (RsaPrimesError::SeedFailed, "the seeds give no primes"),
        (RsaPrimesError::Random("x"), "x"),
    ] {
        assert_eq!(error.to_string(), message);
    }
}

/// The conditions on a generated pair: `p` and `q` have half the key's
/// bits, are probable primes by an independent test, are far apart,
/// `p - 1` is coprime to `e`, and `p q` has exactly the key's bits.
#[test]
fn generated_pair() {
    let e = BigUint::from_u64(65_537);
    let one = BigUint::from_u64(1);
    let PrimePair { p, q } = rsa_primes_vartime(2048, &e, stream(6)).unwrap();
    for prime in [&p, &q] {
        assert_eq!(prime.bits(), 1024);
        assert_eq!(
            check_prime_vartime(prime, stream(7)),
            Ok(Primality::ProbablyPrime)
        );
        assert_eq!(prime.sub_vartime_opt(&one).unwrap().gcd_vartime(&e), one);
    }
    assert!(far_apart(&p, &q, 2048));
    assert_eq!(p.mul_vartime(&q).bits(), 2048);
}

/// The auxiliary primes divide `p - 1` and `p + 1`, on the vector and on a
/// generated prime.
#[test]
fn auxiliary_primes_divide() {
    let e = BigUint::from_u64(65_537);
    let one = BigUint::from_u64(1);
    let (sp, sq) = acvp_seeds();
    let (p, _) = prime_pair(2048, &e, &sp, &sq, &mut stream(8)).unwrap();
    let unseeded = Seeds::default();
    let (g, _) =
        prime_pair(2048, &e, &unseeded, &unseeded, &mut stream(9)).unwrap();
    for d in [p, g] {
        let minus = d.p.sub_vartime_opt(&one).unwrap();
        assert!(minus.rem_vartime_opt(&d.p1).unwrap().is_zero());
        assert!(
            d.p.add_vartime(&one)
                .rem_vartime_opt(&d.p2)
                .unwrap()
                .is_zero()
        );
    }
}

proptest! {
    /// `bnrand_range` gives a value below the range, for ranges of both
    /// shapes (`100...` and the others).
    #[test]
    fn below_the_range(range in 1u64.., seed in any::<u64>()) {
        let range = BigUint::from_u64(range);
        let r = random_below::<_, Infallible>(&range, &mut stream(seed)).unwrap();
        prop_assert!(r < range);
    }
}
