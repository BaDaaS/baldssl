//! Probable primes, as OpenSSL's `BN_check_prime` decides them
//! ([`crypto/bn/bn_prime.c`][bn_prime]): trial division by small primes,
//! then the Miller-Rabin test with random bases.
//!
//! Miller-Rabin ([FIPS 186-4][fips186-4] appendix C.3.1; [HAC][hac4]
//! section 4.2.3, Algorithm 4.24): write $n - 1 = 2^s d$ with $d$ odd; a
//! base $a$ is a witness that $n$ is composite unless $a^d = 1$ or
//! $a^{2^r d} = -1$ for some $r < s$. For an odd composite $n$, at most a
//! quarter of the bases in $[1, n - 1]$ are not witnesses ([Rabin
//! 1980][rabin], [Monier 1980][monier]; HAC Fact 4.25), so `t` independent
//! uniformly random bases miss a composite with probability at most
//! $4^{-t}$. OpenSSL runs [`MIN_ROUNDS`] rounds up to
//! [`MORE_ROUNDS_ABOVE_BITS`] bits and [`MIN_ROUNDS_LARGE`] above
//! ([`bn_mr_min_checks`][bn_mr_min_checks]), a bound of $2^{-128}$ and
//! $2^{-256}$.
//!
//! Before it, trial division by the first odd primes of OpenSSL's table (as
//! many as [`calc_trial_divisions`][calc_trial_divisions] gives for the
//! size) rejects most candidates cheaply, and decides the small ones.
//!
//! # Laws
//!
//! - A prime is never [`Primality::Composite`], whatever the bases: a
//!   factor or a witness exists only for a composite.
//! - A composite is [`Primality::ProbablyPrime`] with probability at most
//!   $4^{-t}$ over uniformly random bases, for `t` rounds.
//!
//! The tests check the first on known primes for every draw of the bases,
//! and both against trial division below $2^{32}$.
//!
//! The test is **variable time**: it branches on the candidate's residues
//! and on the bases. The exponentiations themselves are constant time.
//!
//! [bn_prime]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.c
//! [bn_mr_min_checks]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.c#L87-L99
//! [calc_trial_divisions]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.c#L74-L85
//! [fips186-4]: https://csrc.nist.gov/pubs/fips/186-4/final
//! [hac4]: https://cacr.uwaterloo.ca/hac/about/chap4.pdf
//! [rabin]: https://doi.org/10.1016/0022-314X%2880%2990084-0
//! [monier]: https://doi.org/10.1016/0304-3975%2880%2990007-9

use baldssl_core::num::{BITS_PER_BYTE, low_u32, u32_to_usize};

use super::{
    BigUint, BigUintVartime,
    modular::{Modulus, ModulusVartime, ResidueCt},
};
use crate::{
    algebra::neutral::{One, Zero},
    ct::{ChoiceVartime, CtEq},
    numeral::BigEndianBytes,
    secret::SecretBytes,
};

/// The length of OpenSSL's table of small primes (`NUMPRIMES`,
/// [`crypto/bn/bn_prime.h`][bn_prime_h]).
///
/// [bn_prime_h]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.h#L14
pub(crate) const NUMPRIMES: usize = 2048;

/// The first [`NUMPRIMES`] primes, 2 to 17863, by the sieve of
/// Eratosthenes at compile time: OpenSSL's `primes` table
/// ([`crypto/bn/bn_prime.h`][bn_prime_h]).
///
/// [bn_prime_h]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.h
pub(crate) const SMALL_PRIMES: [u32; NUMPRIMES] = small_primes();

/// The sieve's bound, one above the [`NUMPRIMES`]th prime, 17863.
const SIEVE_LIMIT: usize = 17_864;

/// The bits of a word of the sieve's bitset, a `u64`.
const SIEVE_WORD_BITS: usize = u32_to_usize(u64::BITS);

/// The words of the sieve's bitset.
const SIEVE_WORDS: usize = SIEVE_LIMIT.div_ceil(SIEVE_WORD_BITS);

/// The table, by the sieve of Eratosthenes: bit `i` of the bitset says that
/// `i` is composite.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "const code: i and j stay below SIEVE_LIMIT, and count below \
              NUMPRIMES, so no sum or product overflows"
)]
#[allow(
    clippy::indexing_slicing,
    reason = "const code, where get is unavailable: every index is below \
              SIEVE_WORDS or NUMPRIMES by the loop conditions"
)]
const fn small_primes() -> [u32; NUMPRIMES] {
    let mut composite = [0u64; SIEVE_WORDS];
    let mut out = [0u32; NUMPRIMES];
    let mut count = 0;
    let mut i = 2;
    while i < SIEVE_LIMIT && count < NUMPRIMES {
        let word = i / SIEVE_WORD_BITS;
        let bit = i % SIEVE_WORD_BITS;
        if composite[word] >> bit & 1 == 0 {
            // Every value below the limit fits a u32.
            out[count] = low_u32(i);
            count += 1;
            let mut j = i * i;
            while j < SIEVE_LIMIT {
                composite[j / SIEVE_WORD_BITS] |= 1 << (j % SIEVE_WORD_BITS);
                j += i;
            }
        }
        i += 1;
    }
    out
}

/// One step of OpenSSL's [`calc_trial_divisions`][calc_trial_divisions]: a
/// candidate of at most `max_bits` bits is divided by the first `primes`
/// primes of the table.
///
/// [calc_trial_divisions]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.c#L74-L85
struct TrialDivisions {
    /// The largest size, in bits, of the step.
    max_bits: usize,
    /// How many primes of the table, from 2, the step divides by.
    primes: usize,
}

/// OpenSSL's steps of [`calc_trial_divisions`][calc_trial_divisions], by
/// increasing size; above the last, the whole table ([`NUMPRIMES`]).
///
/// [calc_trial_divisions]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.c#L74-L85
const TRIAL_DIVISIONS: [TrialDivisions; 4] = [
    TrialDivisions {
        max_bits: 512,
        primes: 64,
    },
    TrialDivisions {
        max_bits: 1024,
        primes: 128,
    },
    TrialDivisions {
        max_bits: 2048,
        primes: 384,
    },
    TrialDivisions {
        max_bits: 4096,
        primes: 1024,
    },
];

/// How many primes of the table OpenSSL divides by for a candidate of
/// `bits` bits (`calc_trial_divisions`).
fn trial_divisions(bits: usize) -> usize {
    // Above the last step, OpenSSL divides by the whole table.
    TRIAL_DIVISIONS
        .iter()
        .find(|step| bits <= step.max_bits)
        .map_or(NUMPRIMES, |step| step.primes)
}

/// The size above which OpenSSL runs [`MIN_ROUNDS_LARGE`] rounds
/// ([`bn_mr_min_checks`][bn_mr_min_checks]).
///
/// [bn_mr_min_checks]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.c#L87-L99
pub const MORE_ROUNDS_ABOVE_BITS: usize = 2048;

/// The rounds of Miller-Rabin OpenSSL runs up to
/// [`MORE_ROUNDS_ABOVE_BITS`] bits: a false-positive rate of at most
/// $2^{-128}$ ([`bn_mr_min_checks`][bn_mr_min_checks]).
///
/// [bn_mr_min_checks]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.c#L87-L99
pub const MIN_ROUNDS: usize = 64;

/// The rounds of Miller-Rabin OpenSSL runs above
/// [`MORE_ROUNDS_ABOVE_BITS`] bits: a false-positive rate of at most
/// $2^{-256}$ ([`bn_mr_min_checks`][bn_mr_min_checks]).
///
/// [bn_mr_min_checks]: https://github.com/openssl/openssl/blob/openssl-3.5.0/crypto/bn/bn_prime.c#L87-L99
pub const MIN_ROUNDS_LARGE: usize = 128;

/// The rounds of Miller-Rabin OpenSSL runs for a candidate of `bits` bits
/// (`bn_mr_min_checks`): [`MIN_ROUNDS`], or [`MIN_ROUNDS_LARGE`] above
/// [`MORE_ROUNDS_ABOVE_BITS`] bits.
#[must_use]
pub const fn miller_rabin_rounds(bits: usize) -> usize {
    if bits > MORE_ROUNDS_ABOVE_BITS {
        MIN_ROUNDS_LARGE
    } else {
        MIN_ROUNDS
    }
}

/// What the test concludes.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primality {
    /// Prime, with a probability of error of at most $4^{-t}$ for `t`
    /// rounds.
    ProbablyPrime,
    /// Composite, certainly: a factor or a witness was found.
    Composite,
}

/// The primality tests of a natural number, as OpenSSL runs them. Variable
/// time: they branch on the number's residues and on the bases. Their laws
/// are in the [module documentation](self).
pub trait PrimalityVartime: BigUintVartime + Sized {
    /// Whether this is a probable prime, as `BN_check_prime` decides it:
    /// below 2 and even numbers other than 2 are composite; 3 is prime;
    /// trial division by the small primes; then [`miller_rabin_rounds`]
    /// rounds of Miller-Rabin with bases drawn uniformly from $[2, n - 2]$
    /// with `fill`.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    fn check_prime_vartime<F, E>(&self, fill: F) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;

    /// `rounds` rounds of Miller-Rabin, with bases drawn uniformly from
    /// $[2, n - 2]$ with `fill`. Total: below 5 and on even numbers, where
    /// that range has no base for an odd candidate or the test does not
    /// apply, it decides as [`check_prime_vartime`] does, without drawing.
    /// (OpenSSL's `ossl_bn_miller_rabin_is_prime` fails on them instead;
    /// `BN_check_prime` never passes it one.)
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    ///
    /// [`check_prime_vartime`]: PrimalityVartime::check_prime_vartime
    fn miller_rabin_vartime<F, E>(
        &self,
        rounds: usize,
        fill: F,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;
}

impl PrimalityVartime for BigUint {
    fn check_prime_vartime<F, E>(&self, fill: F) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let n = self;
        if let Some(verdict) = n.small_verdict_vartime_opt() {
            return Ok(verdict);
        }
        let odd_primes = {
            // The table's first prime is 2, which the parity check covers.
            let first_odd = 1;
            let count = trial_divisions(n.bits());
            SMALL_PRIMES.iter().take(count).skip(first_odd)
        };
        for &p in odd_primes {
            let p = BigUint::from(p);
            // The divisor is nonzero, so the division cannot fail.
            let divides = n
                .div_rem_vartime(&p)
                .is_ok_and(|(_, r)| r.is_zero().to_bool_vartime());
            if divides {
                return Ok(if *n == p {
                    Primality::ProbablyPrime
                } else {
                    Primality::Composite
                });
            }
        }
        let rounds = miller_rabin_rounds(n.bits());
        n.miller_rabin_vartime(rounds, fill)
    }

    #[allow(
        clippy::many_single_char_names,
        reason = "n, s, d, a and x are the names of FIPS 186-4 C.3.1 and HAC 4.24"
    )]
    fn miller_rabin_vartime<F, E>(
        &self,
        rounds: usize,
        mut fill: F,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let n = self;
        if let Some(verdict) = n.small_verdict_vartime_opt() {
            return Ok(verdict);
        }
        // From here n is odd and at least 5, so n - 1 exists and
        // `Modulus::new` accepts n: neither fallback is taken.
        let Some(n_minus_1) = n.sub_vartime_opt(&BigUint::one()) else {
            return Ok(Primality::Composite);
        };
        let Ok(modulus) = Modulus::new(n) else {
            return Ok(Primality::Composite);
        };
        // n - 1 = 2^s d with d odd. n - 1 is nonzero, so a bit is set and
        // the fallback is never taken.
        let s = {
            let no_bit_set = 0;
            (0..n_minus_1.bits())
                .find(|&i| n_minus_1.bit_vartime(i))
                .unwrap_or(no_bit_set)
        };
        let d = n_minus_1.shr_vartime(s);
        let d_bits = d.bits();
        let minus_one = modulus.residue_vartime(&n_minus_1);
        let one_residue = minus_one.one();
        for _ in 0..rounds {
            // x = a^d mod n.
            let x = {
                let a = n.random_base_vartime(&mut fill)?;
                modulus.residue_vartime(&a).pow_ct(&d, d_bits)
            };
            // The test is variable time (see the module documentation).
            let trivial = x.ct_eq(&one_residue) | x.ct_eq(&minus_one);
            if trivial.to_bool_vartime() {
                continue;
            }
            // Whether x^(2^r) = -1 for some r in [1, s).
            let reaches_minus_one = {
                let mut x = x;
                let mut reached = false;
                for _ in 1..s {
                    x = x.square_ct();
                    if x.ct_eq(&minus_one).to_bool_vartime() {
                        reached = true;
                        break;
                    }
                }
                reached
            };
            if !reaches_minus_one {
                return Ok(Primality::Composite);
            }
        }
        Ok(Primality::ProbablyPrime)
    }
}

/// The steps of the tests that are not Miller-Rabin rounds. Private: they
/// hold only for the candidates the tests pass them.
trait Candidate: BigUintVartime {
    /// The verdict on a candidate below 5 or even, as `bn_is_prime_int`
    /// gives it before any division: below 2 and even numbers other than 2
    /// are composite, 2 and 3 prime; `None` on an odd number from 5, for
    /// which a test must run.
    fn small_verdict_vartime_opt(&self) -> Option<Primality>;

    /// A uniformly random base in $[2, n - 2]$, by rejection: draw
    /// `n.bits()` bits until the value is in range. On an odd `n` from 5,
    /// the range holds at least a quarter of the draws, so the expected
    /// number of draws is at most 4. The draws are made in a
    /// [`SecretBytes`], wiped on every return, including the error of
    /// `fill`.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    fn random_base_vartime<F, E>(&self, fill: &mut F) -> Result<BigUint, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;
}

impl Candidate for BigUint {
    fn small_verdict_vartime_opt(&self) -> Option<Primality> {
        let n = self;
        let two = BigUint::from(2u64);
        if *n < two {
            return Some(Primality::Composite);
        }
        let odd = {
            let parity_bit = 0;
            n.bit_vartime(parity_bit)
        };
        if !odd {
            return Some(if *n == two {
                Primality::ProbablyPrime
            } else {
                Primality::Composite
            });
        }
        if *n == BigUint::from(3u64) {
            return Some(Primality::ProbablyPrime);
        }
        None
    }

    fn random_base_vartime<F, E>(&self, fill: &mut F) -> Result<BigUint, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let n = self;
        let bits = n.bits();
        let bytes = bits.div_ceil(BITS_PER_BYTE);
        // Clears the bits of the first (big-endian) byte above `bits`, so
        // that a draw has at most `bits` bits. The spare bits are
        // 8 * bytes - bits, below 8, which is -bits modulo 8.
        let first_byte_mask = {
            let spare = bits.wrapping_neg() % BITS_PER_BYTE;
            u8::MAX >> spare
        };
        let two = BigUint::from(2u64);
        // n is at least 5 here, so n - 2 exists and the zero is never
        // reached.
        let top = n.sub_vartime_opt(&two).unwrap_or_default();
        let mut buf = SecretBytes::filled(0, bytes);
        loop {
            fill(buf.expose_mut())?;
            if let Some(first) = buf.expose_mut().first_mut() {
                *first &= first_byte_mask;
            }
            let a = BigUint::from_be_bytes(buf.expose());
            if a >= two && a <= top {
                return Ok(a);
            }
        }
    }
}

#[cfg(test)]
mod tests;
