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
use crate::ct::CtEq;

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
    miller_rabin_vartime(n, miller_rabin_rounds(n.bits()), fill)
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

#[cfg(test)]
mod tests;
