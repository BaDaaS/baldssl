//! The primes of an RSA key, as OpenSSL generates them for keys of at least
//! 2048 bits with a public exponent above `2^16`
//! (`ossl_rsa_fips186_4_gen_prob_primes`, `crypto/rsa/rsa_sp800_56b_gen.c`,
//! and `crypto/bn/bn_rsa_fips186_4.c`): the probable primes with
//! conditions of [FIPS 186-5][fips186-5], appendix A.1.6, built on the
//! construction of appendix B.9.
//!
//! Each prime `p` of `nlen / 2` bits comes with two auxiliary primes `p1`
//! and `p2` (at least 141 bits for a 2048-bit key) such that `p1` divides
//! `p - 1` and `p2` divides `p + 1`, which defeats Pollard's `p - 1` and
//! Williams' `p + 1` factoring methods. By the Chinese remainder theorem,
//! `R = 1 mod 2 p1` and `R = -1 mod p2` fixes `p` modulo `2 p1 p2`; the
//! search starts at a random `X` in `[sqrt(2) 2^(nlen/2 - 1), 2^(nlen/2))`,
//! so that `p q` has exactly `nlen` bits, and steps by `2 p1 p2` until
//! `gcd(p - 1, e) = 1` and `p` is a probable prime. Then `p` and `q`, and
//! their seeds `X`, are at least `2^(nlen/2 - 100)` apart.
//!
//! Generation is **variable time**, as OpenSSL's: it branches on the
//! candidates, and its arithmetic is the schoolbook `_vartime` one. The
//! exponentiations of the primality test are constant time.
//!
//! [fips186-5]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf

#![allow(
    clippy::arithmetic_side_effects,
    reason = "sizes in bits are bounded by the key size, at most usize"
)]

use super::{Bottom, Primality, Top, TrialDivision, bnrand, is_prime_int};
use crate::{
    algebra::natural::{NaturalVartime, SemiringVartime},
    bignum::BigUint,
};

/// The smallest key OpenSSL generates this way, in bits
/// (`RSA_FIPS1864_MIN_KEYGEN_KEYSIZE`, `crypto/rsa/rsa_sp800_56b_gen.c`).
pub const MIN_KEY_BITS: usize = 2048;

/// The key size from which the tables below take their 3072-bit row.
const KEY_BITS_3072: usize = 3072;
/// The key size from which they take their 4096-bit row.
const KEY_BITS_4096: usize = 4096;

/// A value of FIPS 186-5's tables for a key of `nlen` bits, by its rows for
/// 2048, 3072 and 4096 bits; `nlen` is at least [`MIN_KEY_BITS`].
const fn by_key_size(nlen: usize, row: [usize; 3]) -> usize {
    let [k2048, k3072, k4096] = row;
    if nlen >= KEY_BITS_4096 {
        k4096
    } else if nlen >= KEY_BITS_3072 {
        k3072
    } else {
        k2048
    }
}

/// Rounds of Miller-Rabin for an auxiliary prime (FIPS 186-5 table B.1;
/// `bn_rsa_fips186_5_aux_prime_MR_rounds`).
const AUX_PRIME_ROUNDS: [usize; 3] = [38, 41, 44];
/// Rounds for a prime `p` or `q` (table B.1;
/// `bn_rsa_fips186_5_prime_MR_rounds`).
const PRIME_ROUNDS: [usize; 3] = [5, 5, 4];
/// The size of an auxiliary prime's seed, in bits (table A.1;
/// `bn_rsa_fips186_5_aux_prime_min_size`).
const AUX_PRIME_BITS: [usize; 3] = [141, 171, 201];
/// The largest sum of the sizes of `p1` and `p2`, in bits, for probable
/// primes (table A.1;
/// `bn_rsa_fips186_5_aux_prime_max_sum_size_for_prob_primes`).
const AUX_PRIME_MAX_SUM_BITS: [usize; 3] = [1007, 1518, 2030];

/// `ceil(2^256 / sqrt(2))`, big-endian, 32 bytes: OpenSSL's
/// `ossl_bn_inv_sqrt_2`, the first 256 bits of `1 / sqrt(2)` rounded up,
/// whose shift is the bottom of the range `X` is drawn from.
const INV_SQRT_2: [u8; 32] = [
    0xb5, 0x04, 0xf3, 0x33, 0xf9, 0xde, 0x64, 0x84, 0x59, 0x7d, 0x89, 0xb3,
    0x75, 0x4a, 0xbe, 0x9f, 0x1d, 0x6f, 0x60, 0xba, 0x89, 0x3b, 0xa8, 0x4c,
    0xed, 0x17, 0xac, 0x85, 0x83, 0x33, 0x99, 0x16,
];

/// The candidates tried for one `X`, per bit of the prime: FIPS 186-5
/// appendix B.9, step 9 (`imax = 20 * nlen / 2`).
const CANDIDATES_PER_BIT: usize = 20;

/// How much closer than `2^(nlen/2)` two primes, or their seeds, may not
/// be: FIPS 186-5 appendix A.1.6 step 6, `|p - q| > 2^(nlen/2 - 100)`.
const DISTANCE_SLACK_BITS: usize = 100;

/// The draws `bnrand_range` makes before giving up (`count = 100`,
/// `crypto/bn/bn_rand.c`).
const RANGE_DRAWS: usize = 100;

/// Why no primes were generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaPrimesError<E> {
    /// The key is below [`MIN_KEY_BITS`] (`RSA_R_KEY_SIZE_TOO_SMALL`).
    KeySizeTooSmall,
    /// The public exponent is even or below 3
    /// (`RSA_R_PUB_EXPONENT_OUT_OF_RANGE`), as the default provider's
    /// `ossl_rsa_check_public_exponent` refuses it.
    PubExponentOutOfRange,
    /// `2 p1` has no inverse modulo `p2` (`BN_R_NO_INVERSE`): the
    /// auxiliary primes are not coprime, which only seeds can give.
    NoInverse,
    /// No prime among `20 nlen / 2` candidates (`BN_R_NO_PRIME_CANDIDATE`).
    NoPrimeCandidate,
    /// `bnrand_range` found no value in 100 draws
    /// (`BN_R_TOO_MANY_ITERATIONS`).
    TooManyIterations,
    /// The seeds given give no primes: the auxiliary primes are too large
    /// together, the candidate outgrows its size, or `p` and `q` are too
    /// close. OpenSSL raises no error of its own here, and loops for ever on
    /// the last, as fixed seeds give the same `q` again.
    SeedFailed,
    /// The randomness failed.
    Random(E),
}

impl<E> core::fmt::Display for RsaPrimesError<E>
where
    E: core::fmt::Display,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // OpenSSL's reason strings (`crypto/rsa/rsa_err.c`,
        // `crypto/bn/bn_err.c`), where it has one.
        match self {
            RsaPrimesError::KeySizeTooSmall => {
                f.write_str("key size too small")
            }
            RsaPrimesError::PubExponentOutOfRange => {
                f.write_str("pub exponent out of range")
            }
            RsaPrimesError::NoInverse => f.write_str("no inverse"),
            RsaPrimesError::NoPrimeCandidate => {
                f.write_str("no prime candidate")
            }
            RsaPrimesError::TooManyIterations => {
                f.write_str("too many iterations")
            }
            RsaPrimesError::SeedFailed => {
                f.write_str("the seeds give no primes")
            }
            RsaPrimesError::Random(e) => e.fmt(f),
        }
    }
}

/// The primes `p` and `q` of an RSA key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimePair {
    /// `p`.
    pub p: BigUint,
    /// `q`.
    pub q: BigUint,
}

/// The seeds of one prime, each drawn at random when absent: `Xp` and the
/// auxiliary seeds `Xp1` and `Xp2` of FIPS 186-5 appendix A.1.6, which
/// test vectors give.
#[derive(Debug, Clone, Default)]
pub(crate) struct Seeds {
    /// `Xp`, the start of the search for `p`.
    pub(crate) x: Option<BigUint>,
    /// `Xp1`, the start of the search for `p1`.
    pub(crate) x1: Option<BigUint>,
    /// `Xp2`, the start of the search for `p2`.
    pub(crate) x2: Option<BigUint>,
}

impl Seeds {
    /// Whether every seed is given, so that the prime is determined.
    fn is_complete(&self) -> bool {
        self.x.is_some() && self.x1.is_some() && self.x2.is_some()
    }
}

/// A prime, with what it was derived from.
#[derive(Debug, Clone)]
pub(crate) struct Derived {
    /// The prime.
    pub(crate) p: BigUint,
    /// The seed `X` its search started from.
    pub(crate) x: BigUint,
    /// The auxiliary prime dividing `p - 1`.
    #[allow(
        dead_code,
        reason = "an output of the ACVP test, as OpenSSL's p1 for its own"
    )]
    pub(crate) p1: BigUint,
    /// The auxiliary prime dividing `p + 1`.
    #[allow(
        dead_code,
        reason = "an output of the ACVP test, as OpenSSL's p2 for its own"
    )]
    pub(crate) p2: BigUint,
}

/// The primes of an RSA key of `nbits` bits and public exponent `e`, as
/// OpenSSL generates them for `genpkey -algorithm RSA` with at least 2048
/// bits and `e` above `2^16`: see the module documentation. Variable time.
///
/// # Errors
///
/// [`RsaPrimesError::KeySizeTooSmall`] below 2048 bits,
/// [`RsaPrimesError::PubExponentOutOfRange`] for an even `e` or one below
/// 3, [`RsaPrimesError::TooManyIterations`] and
/// [`RsaPrimesError::NoPrimeCandidate`] as OpenSSL (with probability below
/// `2^-100` for a working source), and [`RsaPrimesError::Random`].
pub fn rsa_primes_vartime<F, E>(
    nbits: usize,
    e: &BigUint,
    mut fill: F,
) -> Result<PrimePair, RsaPrimesError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let (p, q) =
        prime_pair(nbits, e, &Seeds::default(), &Seeds::default(), &mut fill)?;
    Ok(PrimePair { p: p.p, q: q.p })
}

/// [`rsa_primes_vartime`] with seeds: `ossl_rsa_fips186_4_gen_prob_primes`
/// (FIPS 186-5 appendix A.1.6).
pub(crate) fn prime_pair<F, E>(
    nbits: usize,
    e: &BigUint,
    seeds_p: &Seeds,
    seeds_q: &Seeds,
    fill: &mut F,
) -> Result<(Derived, Derived), RsaPrimesError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    if nbits < MIN_KEY_BITS {
        return Err(RsaPrimesError::KeySizeTooSmall);
    }
    if !e.bit_vartime(0) || *e <= BigUint::from_u64(1) {
        return Err(RsaPrimesError::PubExponentOutOfRange);
    }
    let p = probable_prime(nbits, e, seeds_p, fill)?;
    loop {
        let q = probable_prime(nbits, e, seeds_q, fill)?;
        if far_apart(&p.x, &q.x, nbits) && far_apart(&p.p, &q.p, nbits) {
            return Ok((p, q));
        }
        if seeds_q.is_complete() {
            return Err(RsaPrimesError::SeedFailed);
        }
    }
}

/// `|a - b| > 2^(nbits/2 - 100)`, as `ossl_rsa_check_pminusq_diff` tests
/// it: the difference minus one has more than `nbits/2 - 100` bits.
fn far_apart(a: &BigUint, b: &BigUint, nbits: usize) -> bool {
    let diff = a
        .sub_vartime_opt(b)
        .or_else(|| b.sub_vartime_opt(a))
        .unwrap_or_default();
    let bound = (nbits / 2).saturating_sub(DISTANCE_SLACK_BITS);
    // A zero difference has no predecessor, and is not far.
    diff.sub_vartime_opt(&BigUint::from_u64(1))
        .is_some_and(|d| d.bits() > bound)
}

/// One prime with its auxiliary primes:
/// `ossl_bn_rsa_fips186_4_gen_prob_primes` (FIPS 186-5 appendix A.1.6,
/// steps 4 and 5).
fn probable_prime<F, E>(
    nlen: usize,
    e: &BigUint,
    seeds: &Seeds,
    fill: &mut F,
) -> Result<Derived, RsaPrimesError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let bits = by_key_size(nlen, AUX_PRIME_BITS);
    let rounds = by_key_size(nlen, AUX_PRIME_ROUNDS);
    let mut seed = |given: &Option<BigUint>| match given {
        Some(x) => Ok(x.clone()),
        None => bnrand(bits, Top::One, Bottom::Odd, fill)
            .map_err(RsaPrimesError::Random),
    };
    let x1 = seed(&seeds.x1)?;
    let x2 = seed(&seeds.x2)?;
    let p1 = auxiliary_prime(x1, rounds, fill)?;
    let p2 = auxiliary_prime(x2, rounds, fill)?;
    if p1.bits() + p2.bits() > by_key_size(nlen, AUX_PRIME_MAX_SUM_BITS) {
        return Err(RsaPrimesError::SeedFailed);
    }
    let (p, x) = derive_prime(seeds.x.as_ref(), &p1, &p2, nlen, e, fill)?;
    Ok(Derived { p, x, p1, p2 })
}

/// The first probable prime among `x`, `x + 2`, ...:
/// `bn_rsa_fips186_4_find_aux_prob_prime`, with trial division.
fn auxiliary_prime<F, E>(
    mut x: BigUint,
    rounds: usize,
    fill: &mut F,
) -> Result<BigUint, RsaPrimesError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let two = BigUint::from_u64(2);
    loop {
        let verdict =
            is_prime_int(&x, rounds, TrialDivision::Performed, &mut *fill)
                .map_err(RsaPrimesError::Random)?;
        if verdict == Primality::ProbablyPrime {
            return Ok(x);
        }
        x = x.add_vartime(&two);
    }
}

/// `ossl_bn_rsa_fips186_4_derive_prime` (FIPS 186-5 appendix B.9): the
/// prime `Y` and the seed `X` it was found from.
#[allow(
    clippy::many_single_char_names,
    reason = "e, r, x and y are the names of FIPS 186-5 appendix B.9"
)]
fn derive_prime<F, E>(
    seed: Option<&BigUint>,
    r1: &BigUint,
    r2: &BigUint,
    nlen: usize,
    e: &BigUint,
    fill: &mut F,
) -> Result<(BigUint, BigUint), RsaPrimesError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let bits = nlen / 2;
    let one = BigUint::from_u64(1);
    // Steps 1 and 2: R = ((r2^-1 mod 2r1) r2) - ((2r1^-1 mod r2) 2r1), made
    // positive modulo 2 r1 r2. So R = 1 mod 2r1 and R = -1 mod r2.
    let r1x2 = r1.shl_vartime(1);
    let modulus = r1x2.mul_vartime(r2);
    let a = r2
        .inverse_mod_vartime_opt(&r1x2)
        .ok_or(RsaPrimesError::NoInverse)?
        .mul_vartime(r2);
    let b = r1x2
        .inverse_mod_vartime_opt(r2)
        .ok_or(RsaPrimesError::NoInverse)?
        .mul_vartime(&r1x2);
    // a and b are below the modulus, so a + modulus - b is positive.
    let r = a.sub_vartime_opt(&b).unwrap_or_else(|| {
        a.add_vartime(&modulus)
            .sub_vartime_opt(&b)
            .unwrap_or_default()
    });
    let base = BigUint::from_be_bytes(&INV_SQRT_2)
        .shl_vartime(bits.saturating_sub(INV_SQRT_2.len() * 8));
    let range = one
        .shl_vartime(bits)
        .sub_vartime_opt(&base)
        .unwrap_or_default();
    let rounds = by_key_size(nlen, PRIME_ROUNDS);
    let imax = CANDIDATES_PER_BIT * bits;
    loop {
        // Step 3: X in [base, 2^bits).
        let x = match seed {
            Some(x) => x.clone(),
            None => random_below(&range, fill)?.add_vartime(&base),
        };
        // Step 4: Y = X + ((R - X) mod 2 r1 r2).
        let x_mod = x.rem_vartime_opt(&modulus).unwrap_or_default();
        let mut y = r
            .add_vartime(&modulus)
            .sub_vartime_opt(&x_mod)
            .and_then(|d| d.rem_vartime_opt(&modulus))
            .unwrap_or_default()
            .add_vartime(&x);
        let mut tried = 0;
        loop {
            // Step 6: a candidate too large means another X.
            if y.bits() > bits {
                if seed.is_some() {
                    return Err(RsaPrimesError::SeedFailed);
                }
                break;
            }
            // Step 7: gcd(Y - 1, e) = 1 and Y probably prime.
            let coprime = y
                .sub_vartime_opt(&one)
                .is_some_and(|y1| y1.gcd_vartime(e) == one);
            if coprime {
                let verdict = is_prime_int(
                    &y,
                    rounds,
                    TrialDivision::Performed,
                    &mut *fill,
                )
                .map_err(RsaPrimesError::Random)?;
                if verdict == Primality::ProbablyPrime {
                    return Ok((y, x));
                }
            }
            // Steps 8 to 10.
            tried += 1;
            if tried >= imax {
                return Err(RsaPrimesError::NoPrimeCandidate);
            }
            y = y.add_vartime(&modulus);
        }
    }
}

/// A uniform value below a nonzero `range`, as `bnrand_range` draws it
/// (`crypto/bn/bn_rand.c`): when `range` is `100...` in binary, draws of one
/// bit more reduced by up to two subtractions of `range`; otherwise draws
/// of its size, kept when below it. At most [`RANGE_DRAWS`] draws.
fn random_below<F, E>(
    range: &BigUint,
    fill: &mut F,
) -> Result<BigUint, RsaPrimesError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let n = range.bits();
    if n <= 1 {
        return Ok(BigUint::zero());
    }
    // `BN_is_bit_set` of a negative index is clear, as for n = 2.
    let short = !range.bit_vartime(n - 2)
        && n.checked_sub(3).is_none_or(|i| !range.bit_vartime(i));
    for _ in 0..RANGE_DRAWS {
        let draw_bits = if short { n + 1 } else { n };
        let mut r = bnrand(draw_bits, Top::Any, Bottom::Any, fill)
            .map_err(RsaPrimesError::Random)?;
        if short {
            for _ in 0..2 {
                if let Some(d) = r.sub_vartime_opt(range) {
                    r = d;
                }
            }
        }
        if r < *range {
            return Ok(r);
        }
    }
    Err(RsaPrimesError::TooManyIterations)
}

#[cfg(test)]
mod tests;
