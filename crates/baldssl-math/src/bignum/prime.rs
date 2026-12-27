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

use self::progress::{Progress, Step};
use super::{
    BigUint,
    modular::{Modulus, ModulusVartime, ResidueCt},
};
use crate::{
    algebra::{
        natural::{NaturalVartime, SemiringVartime},
        neutral::{One, Zero},
    },
    ct::{ChoiceVartime, CtEq},
    numeral::BigEndianBytes,
    secret::{SecretBytes, wipe},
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
pub trait PrimalityVartime: NaturalVartime + Sized {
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
        let rounds = miller_rabin_rounds(self.bits());
        self.is_prime_int_vartime(
            rounds,
            TrialDivision::Performed,
            fill,
            &mut (),
        )
    }

    fn miller_rabin_vartime<F, E>(
        &self,
        rounds: usize,
        fill: F,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        self.miller_rabin_steps_vartime(rounds, fill, &mut ())
    }
}

/// Whether [`Candidate::is_prime_int_vartime`] divides by the small primes
/// before Miller-Rabin: OpenSSL's `do_trial_division`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrialDivision {
    /// It does, as `BN_check_prime` asks.
    Performed,
    /// It does not: the candidate was sieved by them already, as in prime
    /// generation.
    Skipped,
}

/// The steps of the tests that are not Miller-Rabin rounds. Private: they
/// hold only for the candidates the tests pass them.
trait Candidate: NaturalVartime {
    /// The verdict on a candidate below 5 or even, as `bn_is_prime_int`
    /// gives it before any division: below 2 and even numbers other than 2
    /// are composite, 2 and 3 prime; `None` on an odd number from 5, for
    /// which a test must run.
    fn small_verdict_vartime_opt(&self) -> Option<Primality>;

    /// The verdict of trial division by the first odd primes of the table
    /// (as many as [`trial_divisions`] gives for the size) on an odd
    /// candidate from 5: composite if one divides it, prime if it is one;
    /// `None` if none divides it, for which Miller-Rabin must run.
    fn trial_division_verdict_vartime_opt(&self) -> Option<Primality>;

    /// OpenSSL's `bn_is_prime_int`: the small cases, trial division when
    /// `trial` says so, then `rounds` rounds of Miller-Rabin. A
    /// [`Step::Round`] reports trial division passed, as each round passed.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    fn is_prime_int_vartime<F, E, P>(
        &self,
        rounds: usize,
        trial: TrialDivision,
        fill: F,
        progress: &mut P,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress;

    /// [`PrimalityVartime::miller_rabin_vartime`], reporting a
    /// [`Step::Round`] for each round passed, as
    /// `ossl_bn_miller_rabin_is_prime` does.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    fn miller_rabin_steps_vartime<F, E, P>(
        &self,
        rounds: usize,
        fill: F,
        progress: &mut P,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress;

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

    fn trial_division_verdict_vartime_opt(&self) -> Option<Primality> {
        let n = self;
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
                return Some(if *n == p {
                    Primality::ProbablyPrime
                } else {
                    Primality::Composite
                });
            }
        }
        None
    }

    fn is_prime_int_vartime<F, E, P>(
        &self,
        rounds: usize,
        trial: TrialDivision,
        fill: F,
        progress: &mut P,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        let n = self;
        if let Some(verdict) = n.small_verdict_vartime_opt() {
            return Ok(verdict);
        }
        match trial {
            TrialDivision::Performed => {
                if let Some(verdict) = n.trial_division_verdict_vartime_opt() {
                    return Ok(verdict);
                }
                progress.step(Step::Round);
            }
            TrialDivision::Skipped => {}
        }
        n.miller_rabin_steps_vartime(rounds, fill, progress)
    }

    #[allow(
        clippy::many_single_char_names,
        reason = "n, s, d, a and x are the names of FIPS 186-4 C.3.1 and HAC 4.24"
    )]
    fn miller_rabin_steps_vartime<F, E, P>(
        &self,
        rounds: usize,
        mut fill: F,
        progress: &mut P,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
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
                progress.step(Step::Round);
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
            progress.step(Step::Round);
        }
        Ok(Primality::ProbablyPrime)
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

/// The smallest size of a prime, in bits: there is none of one bit
/// ([`BN_generate_prime_ex2`][generate]).
///
/// [generate]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L133-L136
const MIN_BITS: usize = 2;

/// The size of the smallest safe prime, 7, in bits.
const SAFE_SMALLEST_BITS: usize = 3;

/// The smallest size above [`SAFE_SMALLEST_BITS`] at which a safe prime is
/// reachable: 11 and 23 lack the top two bits `BN_RAND_TOP_TWO` sets
/// ([`BN_generate_prime_ex2`][generate]).
///
/// [generate]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L137-L145
const SAFE_MIN_BITS: usize = 6;

/// Up to this size, in bits, a candidate fits a word and the sieve stops at
/// its square root ([`probable_prime`][probable_prime]'s `bits <= 31`).
///
/// [probable_prime]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L518-L520
const SMALL_CANDIDATE_BITS: usize = 31;

/// The largest offset at which that shortcut holds
/// ([`probable_prime`][probable_prime]'s `delta <= 0x7fffffff`).
///
/// [probable_prime]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L518-L520
const SMALL_CANDIDATE_DELTA: u64 = 0x7fff_ffff;

/// The top bit of a byte.
const BYTE_TOP_BIT: u8 = 0x80;

/// Two adjacent bits, the low one at bit 0: the top two bits
/// `BN_RAND_TOP_TWO` sets, shifted into place ([`bnrand`][bnrand]).
///
/// [bnrand]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rand.c#L74-L86
const TWO_BITS: u8 = 0b11;

/// Which primes [`PrimeGenerationVartime::generate_prime_vartime`] gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimeKind {
    /// Any prime of the size.
    Any,
    /// A safe prime: `p` with `(p - 1) / 2` prime as well (OpenSSL's
    /// `safe`).
    Safe,
}

impl PrimeKind {
    /// Whether OpenSSL refuses to generate a prime of this kind of `bits`
    /// bits, with `BN_R_BITS_TOO_SMALL` ([`BN_generate_prime_ex2`][generate]):
    /// below [`MIN_BITS`], and for a safe prime below [`SAFE_MIN_BITS`]
    /// other than [`SAFE_SMALLEST_BITS`].
    ///
    /// [generate]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L133-L145
    const fn refuses(self, bits: usize) -> bool {
        match self {
            PrimeKind::Any => bits < MIN_BITS,
            PrimeKind::Safe => {
                bits < MIN_BITS
                    || (bits < SAFE_MIN_BITS && bits != SAFE_SMALLEST_BITS)
            }
        }
    }

    /// The sieve's step, which keeps the low bits: 2 keeps a candidate odd,
    /// 4 keeps it 3 mod 4 ([`probable_prime`][probable_prime]'s
    /// `safe ? 4 : 2`).
    ///
    /// [probable_prime]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L523
    const fn sieve_step(self) -> u64 {
        match self {
            PrimeKind::Any => 2,
            PrimeKind::Safe => 4,
        }
    }

    /// Whether the sieve rejects a candidate `p` whose residue modulo a
    /// small odd prime `q` is `residue` ([`probable_prime`][probable_prime]):
    /// `0` means `q` divides `p`; for a safe prime, `1` means `q` divides
    /// `p - 1`, hence `(p - 1) / 2`, as `q` is odd.
    ///
    /// [probable_prime]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L521-L522
    const fn sieve_rejects(self, residue: u64) -> bool {
        match self {
            PrimeKind::Any => residue == 0,
            PrimeKind::Safe => residue <= 1,
        }
    }
}

/// Why [`PrimeGenerationVartime::generate_prime_vartime`] gave no prime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateError<E> {
    /// No prime of this kind and size can be generated: OpenSSL's
    /// `BN_R_BITS_TOO_SMALL` ([`crypto/bn/bn_err.c`][bn_err]).
    ///
    /// [bn_err]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_err.c#L21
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

impl<E> core::error::Error for GenerateError<E> where
    E: core::fmt::Debug + core::fmt::Display
{
}

/// Random primes of a given size, as OpenSSL generates them. Variable time,
/// as OpenSSL's generation is: it branches on the candidate's residues.
pub trait PrimeGenerationVartime: PrimalityVartime {
    /// A random prime of exactly `bits` bits, as OpenSSL's
    /// [`BN_generate_prime_ex2`][generate] without `add`: a random candidate
    /// with its top two bits and its low bits set ([`PrimeKind`]), moved up
    /// to the first one no small odd prime divides (nor divides
    /// `(p - 1) / 2`, for a safe prime), then [`miller_rabin_rounds`] rounds
    /// of Miller-Rabin without trial division. For a safe prime, a single
    /// round on `p` then one on `(p - 1) / 2`, that many times, stopping at
    /// the first composite, as OpenSSL.
    ///
    /// # Errors
    ///
    /// [`GenerateError::BitsTooSmall`] below 2 bits, and for a safe prime of
    /// 2, 4 or 5 bits, as OpenSSL; [`GenerateError::Random`] when `fill`
    /// fails.
    ///
    /// The steps go to `progress`: a [`Step::Candidate`] for each
    /// candidate, a [`Step::Round`] for each round passed, and for a safe
    /// prime a [`Step::Found`] for each round passed on both numbers.
    ///
    /// [generate]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L123-L208
    fn generate_prime_vartime<F, E, P>(
        bits: usize,
        kind: PrimeKind,
        fill: F,
        progress: &mut P,
    ) -> Result<Self, GenerateError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress;
}

impl PrimeGenerationVartime for BigUint {
    fn generate_prime_vartime<F, E, P>(
        bits: usize,
        kind: PrimeKind,
        mut fill: F,
        progress: &mut P,
    ) -> Result<Self, GenerateError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        if kind.refuses(bits) {
            return Err(GenerateError::BitsTooSmall);
        }
        let rounds = miller_rabin_rounds(bits);
        loop {
            let p = BigUint::probable_prime_vartime(bits, kind, &mut fill)
                .map_err(GenerateError::Random)?;
            progress.step(Step::Candidate);
            let verdict = p
                .generation_test_vartime(kind, rounds, &mut fill, progress)
                .map_err(GenerateError::Random)?;
            match verdict {
                Primality::ProbablyPrime => return Ok(p),
                Primality::Composite => {}
            }
        }
    }
}

/// The top bits [`RandomBits::random_bits`] sets: `bnrand`'s `top`
/// (`BN_RAND_TOP_*`, [`crypto/bn/bn_rand.c`][bnrand]).
///
/// [bnrand]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rand.c#L74-L86
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Top {
    /// None (`BN_RAND_TOP_ANY`): a number below `2^bits`.
    Any,
    /// The top one (`BN_RAND_TOP_ONE`): exactly `bits` bits.
    One,
    /// The top two (`BN_RAND_TOP_TWO`): a product of two such numbers has
    /// exactly twice the bits.
    Two,
}

/// The bottom bit [`RandomBits::random_bits`] sets: `bnrand`'s `bottom`
/// (`BN_RAND_BOTTOM_*`, [`crypto/bn/bn_rand.c`][bnrand]).
///
/// [bnrand]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rand.c#L87-L88
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bottom {
    /// None (`BN_RAND_BOTTOM_ANY`).
    Any,
    /// Bit 0 (`BN_RAND_BOTTOM_ODD`): an odd number.
    Odd,
}

impl Bottom {
    /// The bits of the last (big-endian) byte this sets.
    const fn mask(self) -> u8 {
        match self {
            Bottom::Any => 0,
            Bottom::Odd => 1,
        }
    }
}

/// Random numbers of a given size, drawn as OpenSSL draws them. Private:
/// the sizes are those the generations pass.
trait RandomBits: Sized {
    /// A random number of `bits` bits as `bnrand` makes it
    /// ([`crypto/bn/bn_rand.c`][bnrand]): `bits.div_ceil(8)` random bytes,
    /// big-endian, the `top` bits set and the bits above `bits` cleared,
    /// then the `bottom` bit set. Zero bits give zero. [`Top::Two`] needs at
    /// least 2 bits and [`Top::One`] at least 1, as `bnrand` requires. The
    /// bytes are drawn in a [`SecretBytes`], wiped on every return.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    ///
    /// [bnrand]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rand.c#L25-L100
    fn random_bits<F, E>(
        bits: usize,
        top: Top,
        bottom: Bottom,
        fill: &mut F,
    ) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;
}

impl RandomBits for BigUint {
    fn random_bits<F, E>(
        bits: usize,
        top: Top,
        bottom: Bottom,
        fill: &mut F,
    ) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        // The position of the top bit in the first (big-endian) byte.
        let Some(top_bit) = bits.checked_sub(1).map(|b| b % BITS_PER_BYTE)
        else {
            return Ok(BigUint::zero());
        };
        let mut buf = {
            let bytes = bits.div_ceil(BITS_PER_BYTE);
            SecretBytes::filled(0, bytes)
        };
        fill(buf.expose_mut())?;
        if let Some((first, rest)) = buf.expose_mut().split_first_mut() {
            match top {
                Top::Any => {}
                Top::One => *first |= 1 << top_bit,
                Top::Two => {
                    if let Some(below_top) = top_bit.checked_sub(1) {
                        *first |= TWO_BITS << below_top;
                    } else {
                        // The top two bits straddle the first two bytes;
                        // there are at least 2 bits, so a second byte exists
                        // when the top bit is the first byte's lowest.
                        *first |= 1;
                        if let Some(second) = rest.first_mut() {
                            *second |= BYTE_TOP_BIT;
                        }
                    }
                }
            }
            // Clears the bits above `bits`.
            let highest_bit = BITS_PER_BYTE - 1;
            *first &= u8::MAX >> (highest_bit - top_bit);
        }
        if let Some(last) = buf.expose_mut().last_mut() {
            *last |= bottom.mask();
        }
        Ok(BigUint::from_be_bytes(buf.expose()))
    }
}

/// The steps of prime generation. Private: they hold only for the sizes
/// [`PrimeGenerationVartime::generate_prime_vartime`] accepts.
trait Sieve: Candidate + RandomBits {
    /// A random candidate of `bits` bits, from [`MIN_BITS`], as
    /// [`probable_prime`][probable_prime] draws it: [`RandomBits::random_bits`]
    /// with the top two bits and the bottom bit set
    /// (`BN_priv_rand_ex(rnd, bits, BN_RAND_TOP_TWO, BN_RAND_BOTTOM_ODD)`),
    /// then bit 1 set for a safe prime (`BN_set_bit(rnd, 1)`), so that
    /// `(p - 1) / 2` is odd.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    ///
    /// [probable_prime]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L496-L500
    fn random_candidate_vartime<F, E>(
        bits: usize,
        kind: PrimeKind,
        fill: &mut F,
    ) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;

    /// OpenSSL's [`probable_prime`][probable_prime]: a random candidate of
    /// `bits` bits moved up by the [sieve's offset](Sieve::sieve_offset_vartime_opt),
    /// redrawn when there is none or when the sum outgrows `bits` bits.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    ///
    /// [probable_prime]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L487-L535
    fn probable_prime_vartime<F, E>(
        bits: usize,
        kind: PrimeKind,
        fill: &mut F,
    ) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;

    /// The smallest multiple `delta` of the kind's
    /// [step](PrimeKind::sieve_step) for which the sieve rejects
    /// `self + delta` modulo none of the odd primes `primes`
    /// ([`probable_prime`][probable_prime]); `None` when it passes
    /// `max_delta`, and OpenSSL draws again. A candidate of at most
    /// [`SMALL_CANDIDATE_BITS`] bits is sieved only by the primes up to its
    /// square root while `delta` is at most [`SMALL_CANDIDATE_DELTA`]. The
    /// residues are wiped once used.
    ///
    /// [probable_prime]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L501-L528
    fn sieve_offset_vartime_opt(
        &self,
        primes: &[u64],
        kind: PrimeKind,
        max_delta: u64,
    ) -> Option<u64>;

    /// The test OpenSSL runs on a sieved candidate
    /// ([`BN_generate_prime_ex2`][generate]): `rounds` rounds of
    /// Miller-Rabin without trial division; for a safe prime, a single round
    /// on `p` then one on `(p - 1) / 2`, `rounds` times, stopping at the
    /// first composite.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    ///
    /// [generate]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_prime.c#L169-L200
    fn generation_test_vartime<F, E, P>(
        &self,
        kind: PrimeKind,
        rounds: usize,
        fill: &mut F,
        progress: &mut P,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress;
}

impl Sieve for BigUint {
    fn random_candidate_vartime<F, E>(
        bits: usize,
        kind: PrimeKind,
        fill: &mut F,
    ) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let n = BigUint::random_bits(bits, Top::Two, Bottom::Odd, fill)?;
        // `BN_set_bit(rnd, 1)` for a safe prime: setting a clear bit 1 of
        // an odd number adds 2, without a carry.
        let bit_one = 1;
        Ok(match kind {
            PrimeKind::Safe if !n.bit_vartime(bit_one) => {
                let two = BigUint::from(2u64);
                n.add_vartime(&two)
            }
            PrimeKind::Any | PrimeKind::Safe => n,
        })
    }

    fn probable_prime_vartime<F, E>(
        bits: usize,
        kind: PrimeKind,
        fill: &mut F,
    ) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let primes: Vec<u64> = {
            // The table's first prime is 2: every candidate is odd.
            let first_odd = 1;
            let count = trial_divisions(bits);
            SMALL_PRIMES
                .iter()
                .take(count)
                .skip(first_odd)
                .map(|&p| u64::from(p))
                .collect()
        };
        // OpenSSL's `BN_MASK2 - primes[trial_divisions - 1]`, so that a
        // residue plus the offset fits a word. The list holds at least 63
        // primes for every size, so the fallback is never taken.
        let max_delta = {
            let largest = primes.last().copied().unwrap_or_default();
            u64::MAX - largest
        };
        loop {
            let n = BigUint::random_candidate_vartime(bits, kind, fill)?;
            let Some(delta) =
                n.sieve_offset_vartime_opt(&primes, kind, max_delta)
            else {
                continue;
            };
            let candidate = n.add_vartime(&BigUint::from(delta));
            if candidate.bits() == bits {
                return Ok(candidate);
            }
        }
    }

    fn sieve_offset_vartime_opt(
        &self,
        primes: &[u64],
        kind: PrimeKind,
        max_delta: u64,
    ) -> Option<u64> {
        let n = self;
        // The candidate as a word, when the sieve may stop at its square
        // root.
        let word = if n.bits() <= SMALL_CANDIDATE_BITS {
            u64::try_from(n).ok()
        } else {
            None
        };
        let mut residues: Vec<u64> = primes
            .iter()
            .map(|&p| {
                // The divisor is nonzero and the remainder below it, below
                // 2^32: neither fallback is taken.
                n.rem_vartime(&BigUint::from(p))
                    .ok()
                    .and_then(|r| u64::try_from(&r).ok())
                    .unwrap_or_default()
            })
            .collect();
        let step = kind.sieve_step();
        let mut delta = 0u64;
        let offset = loop {
            // Above the square root of a one-word candidate, no prime
            // divides it that a smaller one does not.
            let below_root = |p: u64| match word {
                Some(v) if delta <= SMALL_CANDIDATE_DELTA => p * p <= v + delta,
                Some(_) | None => true,
            };
            // A residue is below its prime, at most the largest, and delta
            // at most the word's maximum less the largest prime, so the sum
            // does not overflow.
            let rejected = primes
                .iter()
                .zip(&residues)
                .take_while(|&(&p, _)| below_root(p))
                .any(|(&p, &r)| kind.sieve_rejects((r + delta) % p));
            if !rejected {
                break Some(delta);
            }
            delta += step;
            if delta > max_delta {
                break None;
            }
        };
        wipe(&mut residues);
        offset
    }

    fn generation_test_vartime<F, E, P>(
        &self,
        kind: PrimeKind,
        rounds: usize,
        fill: &mut F,
        progress: &mut P,
    ) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        match kind {
            PrimeKind::Any => self.is_prime_int_vartime(
                rounds,
                TrialDivision::Skipped,
                fill,
                progress,
            ),
            PrimeKind::Safe => {
                // (p - 1) / 2, as p is odd.
                let q = {
                    let halving = 1;
                    self.shr_vartime(halving)
                };
                let single_round = 1;
                for _ in 0..rounds {
                    for n in [self, &q] {
                        let verdict = n.is_prime_int_vartime(
                            single_round,
                            TrialDivision::Skipped,
                            &mut *fill,
                            progress,
                        )?;
                        match verdict {
                            Primality::ProbablyPrime => {}
                            Primality::Composite => {
                                return Ok(Primality::Composite);
                            }
                        }
                    }
                    progress.step(Step::Found);
                }
                Ok(Primality::ProbablyPrime)
            }
        }
    }
}

pub mod fips186;
pub mod progress;

#[cfg(test)]
pub(crate) mod tests;
