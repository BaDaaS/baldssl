//! Probable primes, as OpenSSL's `BN_check_prime` decides them
//! (`crypto/bn/bn_prime.c`): trial division by small primes, then the
//! Miller-Rabin test with random bases.
//!
//! Miller-Rabin (FIPS 186-4 appendix C.3.1; HAC [chapter 4][hac4],
//! Algorithm 4.24): write $n - 1 = 2^s d$ with $d$ odd; a base $a$ is a
//! witness that $n$ is composite unless $a^d = 1$ or $a^{2^r d} = -1$ for
//! some $r < s$. For an odd composite $n$, at most a quarter of the bases in
//! $[1, n - 1]$ are not witnesses (Rabin 1980, Monier 1980), so `t`
//! independent random bases miss a composite with probability at most
//! $4^{-t}$. OpenSSL uses 64 rounds up to 2048 bits and 128 above
//! (`bn_mr_min_checks`), a bound of $2^{-128}$ and $2^{-256}$.
//!
//! Before it, trial division by the first odd primes of OpenSSL's table (as
//! many as `calc_trial_divisions` gives for the size) rejects most
//! candidates cheaply, and decides the small ones.
//!
//! The test is **variable time**: it branches on the candidate's residues
//! and on the bases. The exponentiations themselves are constant time.
//!
//! [hac4]: https://cacr.uwaterloo.ca/hac/about/chap4.pdf

// Indices and counts here are bounded by the table and the candidate's
// size.
#![allow(
    clippy::arithmetic_side_effects,
    reason = "indices and counts are bounded by the table and the size"
)]
#![allow(
    clippy::indexing_slicing,
    reason = "every index is below the table's length"
)]

use super::{
    BigUint,
    modular::{Modulus, ResidueCt},
};
use crate::{
    algebra::natural::{NaturalVartime, SemiringVartime},
    ct::CtEq,
};

/// The length of OpenSSL's table of small primes (`NUMPRIMES`,
/// `crypto/bn/bn_prime.h`).
pub(crate) const NUMPRIMES: usize = 2048;

/// The first [`NUMPRIMES`] primes, 2 to 17863, by the sieve of
/// Eratosthenes at compile time: OpenSSL's `primes` table.
pub(crate) const SMALL_PRIMES: [u32; NUMPRIMES] = small_primes();

/// The sieve's bound: the [`NUMPRIMES`]th prime is 17863.
const SIEVE_LIMIT: usize = 17_864;

/// 64-bit words of the sieve's bitset.
const SIEVE_WORDS: usize = SIEVE_LIMIT.div_ceil(64);

const fn small_primes() -> [u32; NUMPRIMES] {
    // Bit i of the bitset: i is composite.
    let mut composite = [0u64; SIEVE_WORDS];
    let mut out = [0u32; NUMPRIMES];
    let mut count = 0;
    let mut i = 2;
    while i < SIEVE_LIMIT && count < NUMPRIMES {
        if composite[i / 64] >> (i % 64) & 1 == 0 {
            // Every value below the limit fits a u32.
            out[count] = baldssl_core::num::low_u32(i);
            count += 1;
            let mut j = i * i;
            while j < SIEVE_LIMIT {
                composite[j / 64] |= 1 << (j % 64);
                j += i;
            }
        }
        i += 1;
    }
    out
}

/// How many primes of the table OpenSSL divides by for a candidate of
/// `bits` bits (`calc_trial_divisions`, `crypto/bn/bn_prime.c`).
const fn trial_divisions(bits: usize) -> usize {
    if bits <= 512 {
        64
    } else if bits <= 1024 {
        128
    } else if bits <= 2048 {
        384
    } else if bits <= 4096 {
        1024
    } else {
        NUMPRIMES
    }
}

/// The size above which OpenSSL doubles the rounds.
const MORE_ROUNDS_ABOVE_BITS: usize = 2048;

/// The rounds of Miller-Rabin OpenSSL runs for a candidate of `bits` bits
/// (`bn_mr_min_checks`, `crypto/bn/bn_prime.c`): a false-positive rate of
/// at most `2^-128`, or `2^-256` above 2048 bits.
#[must_use]
pub const fn miller_rabin_rounds(bits: usize) -> usize {
    if bits > MORE_ROUNDS_ABOVE_BITS {
        128
    } else {
        64
    }
}

/// What the test concludes.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primality {
    /// Prime, with a probability of error of at most `4^-rounds`.
    ProbablyPrime,
    /// Composite, certainly: a factor or a witness was found.
    Composite,
}

/// Whether `n` is a probable prime, as `BN_check_prime` decides it: below
/// 2 and even numbers other than 2 are composite; 3 is prime; trial
/// division by the small primes; then [`miller_rabin_rounds`] rounds of
/// Miller-Rabin with bases drawn uniformly from $[2, n - 2]$ with `fill`.
/// Variable time.
///
/// # Errors
///
/// The error of `fill`.
pub fn check_prime_vartime<F, E>(n: &BigUint, fill: F) -> Result<Primality, E>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    is_prime_int(
        n,
        miller_rabin_rounds(n.bits()),
        TrialDivision::Performed,
        fill,
    )
}

/// Whether [`is_prime_int`] divides by the small primes first: OpenSSL's
/// `do_trial_division`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrialDivision {
    /// It does (`BN_check_prime`).
    Performed,
    /// It does not, as the candidate was sieved by them already (prime
    /// generation).
    Skipped,
}

/// OpenSSL's `bn_is_prime_int`: the small cases, trial division when
/// asked, then `rounds` rounds of Miller-Rabin.
fn is_prime_int<F, E>(
    n: &BigUint,
    rounds: usize,
    trial: TrialDivision,
    fill: F,
) -> Result<Primality, E>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let two = BigUint::from_u64(2);
    if *n < two {
        return Ok(Primality::Composite);
    }
    if !n.bit_vartime(0) {
        return Ok(if *n == two {
            Primality::ProbablyPrime
        } else {
            Primality::Composite
        });
    }
    if *n == BigUint::from_u64(3) {
        return Ok(Primality::ProbablyPrime);
    }
    match trial {
        TrialDivision::Performed => {
            // The table's first prime is 2, which the parity check covers.
            for &p in &SMALL_PRIMES[1..trial_divisions(n.bits())] {
                let p = BigUint::from_u64(u64::from(p));
                // The divisor is nonzero, so the division cannot fail.
                if n.div_rem_vartime(&p).is_ok_and(|(_, r)| r.is_zero()) {
                    return Ok(if *n == p {
                        Primality::ProbablyPrime
                    } else {
                        Primality::Composite
                    });
                }
            }
        }
        TrialDivision::Skipped => {}
    }
    miller_rabin_vartime(n, rounds, fill)
}

/// `rounds` rounds of Miller-Rabin on an odd `n > 3`, with uniformly random
/// bases in $[2, n - 2]$.
///
/// # Errors
///
/// The error of `fill`.
#[allow(
    clippy::many_single_char_names,
    reason = "n, s, d, a and x are the names of FIPS 186-4 C.3.1 and HAC 4.24"
)]
pub fn miller_rabin_vartime<F, E>(
    n: &BigUint,
    rounds: usize,
    mut fill: F,
) -> Result<Primality, E>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let one = BigUint::from_u64(1);
    let Some(n_minus_1) = n.sub_vartime_opt(&one) else {
        return Ok(Primality::Composite);
    };
    let Ok(modulus) = Modulus::new(n) else {
        return Ok(Primality::Composite);
    };
    // n - 1 = 2^s d with d odd.
    let s = (0..n_minus_1.bits())
        .find(|&i| n_minus_1.bit_vartime(i))
        .unwrap_or(0);
    let d = n_minus_1.shr_vartime(s);
    let minus_one = modulus.residue_vartime(&n_minus_1);
    let one_residue = minus_one.one();
    for _ in 0..rounds {
        let a = random_base(n, &mut fill)?;
        let mut x = modulus.residue_vartime(&a).pow_ct(&d, d.bits());
        // The test is variable time (see the module documentation).
        if (x.ct_eq(&one_residue) | x.ct_eq(&minus_one)).to_bool_vartime() {
            continue;
        }
        let mut witness = true;
        for _ in 1..s {
            x = x.square_ct();
            if x.ct_eq(&minus_one).to_bool_vartime() {
                witness = false;
                break;
            }
        }
        if witness {
            return Ok(Primality::Composite);
        }
    }
    Ok(Primality::ProbablyPrime)
}

/// A uniformly random base in $[2, n - 2]$, by rejection: draw `n.bits()`
/// bits until the value is in range. For `n > 4` the range holds more than
/// a quarter of the draws, so the expected number of draws is below 4.
fn random_base<F, E>(n: &BigUint, fill: &mut F) -> Result<BigUint, E>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let bits = n.bits();
    let bytes = bits.div_ceil(8);
    let spare = bytes * 8 - bits;
    let two = BigUint::from_u64(2);
    // n > 3 here, so n - 2 exists and the zero is never reached.
    let top = n.sub_vartime_opt(&two).unwrap_or_default();
    let mut buf = vec![0u8; bytes];
    loop {
        fill(&mut buf)?;
        if let Some(first) = buf.first_mut() {
            *first &= u8::MAX >> spare;
        }
        let a = BigUint::from_be_bytes(&buf);
        if a >= two && a <= top {
            buf.fill(0);
            return Ok(a);
        }
    }
}

/// Which primes [`generate_prime_vartime`] gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimeKind {
    /// Any prime of the size.
    Any,
    /// A safe prime: `p` with `(p - 1) / 2` prime as well (OpenSSL's
    /// `safe`).
    Safe,
}

/// Why [`generate_prime_vartime`] gave no prime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateError<E> {
    /// No prime of this kind and size can be generated: OpenSSL's
    /// `BN_R_BITS_TOO_SMALL` (`crypto/bn/bn_err.c`).
    BitsTooSmall,
    /// The randomness failed.
    Random(E),
}

impl<E> core::fmt::Display for GenerateError<E>
where
    E: core::fmt::Display,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            // OpenSSL's reason string for BN_R_BITS_TOO_SMALL.
            GenerateError::BitsTooSmall => f.write_str("bits too small"),
            GenerateError::Random(e) => e.fmt(f),
        }
    }
}

/// The smallest size of a prime: there is none of one bit.
const MIN_BITS: usize = 2;
/// The size of the smallest safe prime, 7.
const SAFE_THREE_BITS: usize = 3;
/// Below this size, no safe prime other than 7 is reachable: 11 and 23 lack
/// the top two bits `BN_RAND_TOP_TWO` sets (`BN_generate_prime_ex2`).
const SAFE_MIN_BITS: usize = 6;
/// Up to this size, the sieve stops at the square root of a one-word
/// candidate (`probable_prime`'s `bits <= 31`).
const SMALL_CANDIDATE_BITS: usize = 31;
/// The sieve's bound on the offset for that shortcut (`delta <=
/// 0x7fffffff`).
const SMALL_CANDIDATE_DELTA: u64 = 0x7fff_ffff;
/// The sieve's step: a candidate stays odd (any prime), or stays 3 mod 4
/// (safe primes, whose `(p - 1) / 2` must be odd).
const fn sieve_step(kind: PrimeKind) -> u64 {
    match kind {
        PrimeKind::Any => 2,
        PrimeKind::Safe => 4,
    }
}

/// A random prime of exactly `bits` bits, as OpenSSL's
/// `BN_generate_prime_ex2` without `add` (`crypto/bn/bn_prime.c`): a random
/// candidate with its top two bits and its bottom bit set (bit 1 too for a
/// safe prime), moved up to the first one no small prime divides (nor
/// divides `(p - 1) / 2`, for a safe prime), then Miller-Rabin with
/// [`miller_rabin_rounds`] rounds. A safe prime runs one round on `p` and
/// one on `(p - 1) / 2` that many times, as OpenSSL does. Variable time.
///
/// # Errors
///
/// [`GenerateError::BitsTooSmall`] below 2 bits, and for a safe prime of 2,
/// 4 or 5 bits, as OpenSSL; [`GenerateError::Random`] when `fill` fails.
pub fn generate_prime_vartime<F, E>(
    bits: usize,
    kind: PrimeKind,
    mut fill: F,
) -> Result<BigUint, GenerateError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let too_small = match kind {
        PrimeKind::Any => bits < MIN_BITS,
        PrimeKind::Safe => bits < SAFE_MIN_BITS && bits != SAFE_THREE_BITS,
    };
    if too_small {
        return Err(GenerateError::BitsTooSmall);
    }
    let rounds = miller_rabin_rounds(bits);
    loop {
        let p = probable_prime(bits, kind, &mut fill)
            .map_err(GenerateError::Random)?;
        let passed = match kind {
            PrimeKind::Any => {
                is_prime_int(&p, rounds, TrialDivision::Skipped, &mut fill)
                    .map_err(GenerateError::Random)?
                    == Primality::ProbablyPrime
            }
            PrimeKind::Safe => {
                // One round on p, then one on (p - 1) / 2, `rounds` times,
                // stopping at the first composite, as OpenSSL.
                let q = p.shr_vartime(1);
                let mut passed = true;
                'rounds: for _ in 0..rounds {
                    for n in [&p, &q] {
                        let verdict = is_prime_int(
                            n,
                            1,
                            TrialDivision::Skipped,
                            &mut fill,
                        )
                        .map_err(GenerateError::Random)?;
                        if verdict == Primality::Composite {
                            passed = false;
                            break 'rounds;
                        }
                    }
                }
                passed
            }
        };
        if passed {
            return Ok(p);
        }
    }
}

/// The top bits `bnrand` sets (`BN_RAND_TOP_*`, `crypto/bn/bn_rand.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Top {
    /// None (`BN_RAND_TOP_ANY`): a number below `2^bits`.
    Any,
    /// The top one (`BN_RAND_TOP_ONE`): exactly `bits` bits.
    One,
    /// The top two (`BN_RAND_TOP_TWO`): a product of two such numbers has
    /// exactly twice the bits.
    Two,
}

/// The bottom bit `bnrand` sets (`BN_RAND_BOTTOM_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bottom {
    /// None (`BN_RAND_BOTTOM_ANY`).
    Any,
    /// It (`BN_RAND_BOTTOM_ODD`): an odd number.
    Odd,
}

/// A random number of `bits` bits as `bnrand` makes it
/// (`crypto/bn/bn_rand.c`): `bits.div_ceil(8)` random bytes, big-endian, the
/// bits above `bits` cleared, then the `top` and `bottom` bits set. Zero
/// bits give zero; callers ask [`Top::Two`] only of at least 2 bits and
/// [`Top::One`] of at least 1, which `bnrand` requires.
pub(crate) fn bnrand<F, E>(
    bits: usize,
    top: Top,
    bottom: Bottom,
    fill: &mut F,
) -> Result<BigUint, E>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let Some(bit) = bits.checked_sub(1).map(|b| b % 8) else {
        return Ok(BigUint::zero());
    };
    let mut buf = vec![0u8; bits.div_ceil(8)];
    fill(&mut buf)?;
    match top {
        Top::Any => {}
        Top::One => {
            if let Some(first) = buf.first_mut() {
                *first |= 1 << bit;
            }
        }
        Top::Two if bit == 0 => {
            // The top two bits straddle the first two bytes.
            if let [first, second, ..] = buf.as_mut_slice() {
                *first = 1;
                *second |= 0x80;
            }
        }
        Top::Two => {
            if let Some(first) = buf.first_mut() {
                *first |= 3 << (bit - 1);
            }
        }
    }
    if let Some(first) = buf.first_mut() {
        *first &= u8::MAX >> (7 - bit);
    }
    match bottom {
        Bottom::Any => {}
        Bottom::Odd => {
            if let Some(last) = buf.last_mut() {
                *last |= 1;
            }
        }
    }
    let n = BigUint::from_be_bytes(&buf);
    buf.fill(0);
    Ok(n)
}

/// OpenSSL's `probable_prime`: a random candidate of `bits` bits, moved up
/// by the sieve's step until no small prime divides it (for a safe prime,
/// nor its `(p - 1) / 2`), redrawn when the move overflows the step's bound
/// or the size.
fn probable_prime<F, E>(
    bits: usize,
    kind: PrimeKind,
    fill: &mut F,
) -> Result<BigUint, E>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
{
    let primes = &SMALL_PRIMES[1..trial_divisions(bits)];
    // `BN_MASK2 - primes[trial_divisions - 1]`: every sum below fits a word.
    let max_delta = u64::MAX - primes.last().map_or(0, |&p| u64::from(p));
    let step = sieve_step(kind);
    'again: loop {
        let mut n = bnrand(bits, Top::Two, Bottom::Odd, fill)?;
        // `BN_set_bit(rnd, 1)` for a safe prime: setting a clear bit 1 adds
        // 2, without a carry.
        if kind == PrimeKind::Safe && !n.bit_vartime(1) {
            n = n.add_vartime(&BigUint::from_u64(2));
        }
        let small = (bits <= SMALL_CANDIDATE_BITS)
            .then(|| n.to_u128_opt())
            .flatten();
        let mut mods: Vec<u64> = primes
            .iter()
            .map(|&p| {
                let p = BigUint::from_u64(u64::from(p));
                // The divisor is nonzero, and the remainder below it.
                n.div_rem_vartime(&p)
                    .ok()
                    .and_then(|(_, r)| r.to_u128_opt())
                    .and_then(|r| u64::try_from(r).ok())
                    .unwrap_or(0)
            })
            .collect();
        let mut delta = 0u64;
        'sieve: loop {
            for (&p, &m) in primes.iter().zip(&mods) {
                let p = u64::from(p);
                if let Some(v) = small
                    && delta <= SMALL_CANDIDATE_DELTA
                    && u128::from(p * p) > v + u128::from(delta)
                {
                    break;
                }
                let r = (m + delta) % p;
                let divides = match kind {
                    PrimeKind::Any => r == 0,
                    PrimeKind::Safe => r <= 1,
                };
                if divides {
                    delta += step;
                    if delta > max_delta {
                        mods.fill(0);
                        continue 'again;
                    }
                    continue 'sieve;
                }
            }
            break;
        }
        mods.fill(0);
        let candidate = n.add_vartime(&BigUint::from_u64(delta));
        if candidate.bits() == bits {
            return Ok(candidate);
        }
    }
}

pub mod fips186;

#[cfg(test)]
mod tests;
