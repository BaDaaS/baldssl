//! The primes of an RSA key, as OpenSSL generates them for keys of at least
//! 2048 bits with a public exponent above `2^16`
//! ([`ossl_rsa_fips186_4_gen_prob_primes`][gen_prob_primes] and
//! [`crypto/bn/bn_rsa_fips186_4.c`][bn_rsa]): the probable primes with
//! conditions of [FIPS 186-5][fips186-5] (Federal Information Processing
//! Standard), appendix A.1.6, built on the construction of appendix B.9.
//!
//! Each prime `p` of `nlen / 2` bits comes with two auxiliary primes `p1`
//! and `p2` (at least 141 bits for a 2048-bit key) such that `p1` divides
//! `p - 1` and `p2` divides `p + 1`, which defeats Pollard's `p - 1` and
//! Williams' `p + 1` factoring methods. By the Chinese remainder theorem,
//! `R = 1 mod 2 p1` and `R = -1 mod p2` fixes `p` modulo `2 p1 p2`; the
//! search starts at a random `X` in `[sqrt(2) 2^(nlen/2 - 1), 2^(nlen/2))`,
//! so that `p q` has exactly `nlen` bits, and steps by `2 p1 p2` until
//! `gcd(p - 1, e) = 1` and `p` is a probable prime. Then `p` and `q`, and
//! their seeds `X`, are more than `2^(nlen/2 - 100)` apart.
//!
//! # Laws
//!
//! - `p` and `q` have `nlen / 2` bits and `p q` has `nlen` bits.
//! - `p1` divides `p - 1`, `p2` divides `p + 1`, and `gcd(p - 1, e) = 1`.
//! - `|p - q|` and `|Xp - Xq|` exceed `2^(nlen/2 - 100)`.
//!
//! The tests check them on NIST's vector and on a generated pair.
//!
//! Generation is **variable time**, as OpenSSL's: it branches on the
//! candidates, and its arithmetic is the schoolbook `_vartime` one. The
//! exponentiations of the primality test are constant time.
//!
//! [fips186-5]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf
//! [gen_prob_primes]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rsa/rsa_sp800_56b_gen.c#L55-L162
//! [bn_rsa]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c

use baldssl_core::num::BITS_PER_BYTE;

use super::{
    Bottom, Candidate, Primality, RandomBits, Top, TrialDivision,
    progress::{Progress, Step},
};
use crate::{
    algebra::{
        natural::{NaturalVartime, SemiringVartime},
        neutral::{One, Zero},
    },
    bignum::BigUint,
    numeral::BigEndianBytes,
};

/// The smallest key OpenSSL generates this way, in bits
/// ([`RSA_FIPS1864_MIN_KEYGEN_KEYSIZE`][min]).
///
/// [min]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rsa/rsa_sp800_56b_gen.c#L20
pub const MIN_KEY_BITS: usize = 2048;

/// The key size from which FIPS 186-5's tables take their 3072-bit row.
const KEY_BITS_3072: usize = 3072;

/// The key size from which they take their 4096-bit row.
const KEY_BITS_4096: usize = 4096;

/// A row of FIPS 186-5's tables A.1 and B.1, by key size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeySize {
    /// Below 3072 bits, from [`MIN_KEY_BITS`].
    Bits2048,
    /// From 3072 bits, below 4096.
    Bits3072,
    /// From 4096 bits.
    Bits4096,
}

impl KeySize {
    /// The row for a key of `nlen` bits.
    const fn of(nlen: usize) -> Self {
        if nlen >= KEY_BITS_4096 {
            KeySize::Bits4096
        } else if nlen >= KEY_BITS_3072 {
            KeySize::Bits3072
        } else {
            KeySize::Bits2048
        }
    }

    /// The row's value in a column given for 2048, 3072 and 4096 bits.
    const fn pick(self, column: [usize; 3]) -> usize {
        let [bits_2048, bits_3072, bits_4096] = column;
        match self {
            KeySize::Bits2048 => bits_2048,
            KeySize::Bits3072 => bits_3072,
            KeySize::Bits4096 => bits_4096,
        }
    }
}

/// Rounds of Miller-Rabin for an auxiliary prime (FIPS 186-5 table B.1;
/// [`bn_rsa_fips186_5_aux_prime_MR_rounds`][rounds]).
///
/// [rounds]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L55-L69
const AUX_PRIME_ROUNDS: [usize; 3] = [38, 41, 44];

/// Rounds for a prime `p` or `q` (table B.1;
/// [`bn_rsa_fips186_5_prime_MR_rounds`][rounds]).
///
/// [rounds]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L70-L87
const PRIME_ROUNDS: [usize; 3] = [5, 5, 4];

/// The size of an auxiliary prime's seed, in bits (table A.1;
/// [`bn_rsa_fips186_5_aux_prime_min_size`][size]).
///
/// [size]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L88-L97
const AUX_PRIME_BITS: [usize; 3] = [141, 171, 201];

/// The largest sum of the sizes of `p1` and `p2`, in bits, for probable
/// primes (table A.1;
/// [`bn_rsa_fips186_5_aux_prime_max_sum_size_for_prob_primes`][sum]).
///
/// [sum]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L108-L117
const AUX_PRIME_MAX_SUM_BITS: [usize; 3] = [1007, 1518, 2030];

/// `ceil(2^256 / sqrt(2))`, big-endian, 32 bytes: OpenSSL's
/// [`ossl_bn_inv_sqrt_2`][inv_sqrt_2], the first 256 bits of `1 / sqrt(2)`
/// rounded up, whose shift is the bottom of the range `X` is drawn from.
///
/// [inv_sqrt_2]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L38-L49
const INV_SQRT_2: [u8; 32] = [
    0xb5, 0x04, 0xf3, 0x33, 0xf9, 0xde, 0x64, 0x84, 0x59, 0x7d, 0x89, 0xb3,
    0x75, 0x4a, 0xbe, 0x9f, 0x1d, 0x6f, 0x60, 0xba, 0x89, 0x3b, 0xa8, 0x4c,
    0xed, 0x17, 0xac, 0x85, 0x83, 0x33, 0x99, 0x16,
];

/// The candidates tried for one `X`, per bit of the prime: FIPS 186-5
/// appendix B.9, step 9 ([`imax = 20 * bits`][imax]).
///
/// [imax]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L343-L351
const CANDIDATES_PER_BIT: usize = 20;

/// How much closer than `2^(nlen/2)` two primes, or their seeds, may not
/// be: FIPS 186-5 appendix A.1.6 step 6, `|p - q| > 2^(nlen/2 - 100)`
/// ([`ossl_rsa_check_pminusq_diff`][diff]).
///
/// [diff]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rsa/rsa_sp800_56b_check.c#L239-L258
const DISTANCE_SLACK_BITS: usize = 100;

/// The draws [`bnrand_range`][range] makes before giving up
/// (`count = 100`).
///
/// [range]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rand.c#L133-L201
const RANGE_DRAWS: usize = 100;

/// Why no primes were generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaPrimesError<E> {
    /// The key is below [`MIN_KEY_BITS`] (`RSA_R_KEY_SIZE_TOO_SMALL`).
    KeySizeTooSmall,
    /// The public exponent is even or below 3
    /// (`RSA_R_PUB_EXPONENT_OUT_OF_RANGE`), as the default provider's
    /// [`ossl_rsa_check_public_exponent`][check] refuses it.
    ///
    /// [check]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rsa/rsa_sp800_56b_check.c#L226-L237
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

impl<E> core::error::Error for RsaPrimesError<E> where
    E: core::fmt::Debug + core::fmt::Display
{
}

/// The primes `p` and `q` of an RSA key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimePair {
    /// `p`.
    pub p: BigUint,
    /// `q`.
    pub q: BigUint,
}

/// The generation of an RSA key's primes, as OpenSSL's. Variable time.
pub trait RsaPrimesVartime: Sized {
    /// The primes of an RSA key of `nbits` bits and public exponent `e`, as
    /// OpenSSL generates them for `genpkey -algorithm RSA` with at least
    /// 2048 bits and `e` above `2^16`: see the
    /// [module documentation](self).
    ///
    /// # Errors
    ///
    /// [`RsaPrimesError::KeySizeTooSmall`] below 2048 bits,
    /// [`RsaPrimesError::PubExponentOutOfRange`] for an even `e` or one
    /// below 3, [`RsaPrimesError::TooManyIterations`] and
    /// [`RsaPrimesError::NoPrimeCandidate`] as OpenSSL (with probability
    /// below `2^-100` for a working source), and [`RsaPrimesError::Random`].
    ///
    /// The steps go to `progress`, where OpenSSL calls its callback: for
    /// each auxiliary prime, a [`Step::Candidate`] for each candidate, a
    /// [`Step::Round`] for trial division and each round passed, then a
    /// [`Step::Found`]; for each prime, the same for each candidate, then a
    /// [`Step::Prime`].
    fn generate_vartime<F, E, P>(
        nbits: usize,
        e: &BigUint,
        fill: F,
        progress: &mut P,
    ) -> Result<Self, RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress;
}

impl RsaPrimesVartime for PrimePair {
    fn generate_vartime<F, E, P>(
        nbits: usize,
        e: &BigUint,
        mut fill: F,
        progress: &mut P,
    ) -> Result<Self, RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        let generation = Generation::new(nbits, e)?;
        let unseeded = Seeds::default();
        let (p, q) =
            generation.prime_pair(&unseeded, &unseeded, &mut fill, progress)?;
        Ok(PrimePair { p: p.p, q: q.p })
    }
}

/// The seeds of one prime, each drawn at random when absent: `Xp` and the
/// auxiliary seeds `Xp1` and `Xp2` of FIPS 186-5 appendix A.1.6, which
/// test vectors give.
#[derive(Debug, Clone, Default)]
struct Seeds {
    /// `Xp`, the start of the search for `p`.
    x: Option<BigUint>,
    /// `Xp1`, the start of the search for `p1`.
    x1: Option<BigUint>,
    /// `Xp2`, the start of the search for `p2`.
    x2: Option<BigUint>,
}

impl Seeds {
    /// Whether every seed is given, so that the prime is determined.
    fn is_complete(&self) -> bool {
        let Self { x, x1, x2 } = self;
        x.is_some() && x1.is_some() && x2.is_some()
    }
}

/// A prime, with what it was derived from.
#[derive(Debug, Clone)]
struct Derived {
    /// The prime.
    p: BigUint,
    /// The seed `X` its search started from.
    x: BigUint,
    /// The auxiliary prime dividing `p - 1`.
    #[allow(
        dead_code,
        reason = "an output of the ACVP test, as OpenSSL's p1 for its own"
    )]
    p1: BigUint,
    /// The auxiliary prime dividing `p + 1`.
    #[allow(
        dead_code,
        reason = "an output of the ACVP test, as OpenSSL's p2 for its own"
    )]
    p2: BigUint,
}

/// The parameters of one generation: the key's size and public exponent,
/// checked.
#[derive(Debug, Clone, Copy)]
struct Generation<'a> {
    /// The key's size, `nlen`, in bits.
    nlen: usize,
    /// The row of FIPS 186-5's tables for that size.
    row: KeySize,
    /// The public exponent.
    e: &'a BigUint,
}

impl<'a> Generation<'a> {
    /// The parameters, as [`ossl_rsa_fips186_4_gen_prob_primes`][gen] and
    /// the key generation before it check them.
    ///
    /// # Errors
    ///
    /// [`RsaPrimesError::KeySizeTooSmall`] and
    /// [`RsaPrimesError::PubExponentOutOfRange`].
    ///
    /// [gen]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rsa/rsa_sp800_56b_gen.c#L88-L91
    fn new<E>(nlen: usize, e: &'a BigUint) -> Result<Self, RsaPrimesError<E>> {
        if nlen < MIN_KEY_BITS {
            return Err(RsaPrimesError::KeySizeTooSmall);
        }
        let odd = {
            let parity_bit = 0;
            e.bit_vartime(parity_bit)
        };
        if !odd || *e <= BigUint::one() {
            return Err(RsaPrimesError::PubExponentOutOfRange);
        }
        let row = KeySize::of(nlen);
        Ok(Self { nlen, row, e })
    }

    /// The size of each prime, in bits: half the key's.
    fn prime_bits(&self) -> usize {
        self.nlen / 2
    }

    /// `p` and `q` with their seeds: [`ossl_rsa_fips186_4_gen_prob_primes`][gen]
    /// (FIPS 186-5 appendix A.1.6). `q` is drawn again until both it and its
    /// seed are [far](Generation::far_apart) from `p`'s.
    ///
    /// # Errors
    ///
    /// Those of [`Generation::probable_prime`], and
    /// [`RsaPrimesError::SeedFailed`] when complete seeds of `q` put it too
    /// close.
    ///
    /// [gen]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rsa/rsa_sp800_56b_gen.c#L55-L162
    fn prime_pair<F, E, P>(
        &self,
        seeds_p: &Seeds,
        seeds_q: &Seeds,
        fill: &mut F,
        progress: &mut P,
    ) -> Result<(Derived, Derived), RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        let p = self.probable_prime(seeds_p, fill, progress)?;
        loop {
            let q = self.probable_prime(seeds_q, fill, progress)?;
            if self.far_apart(&p.x, &q.x) && self.far_apart(&p.p, &q.p) {
                return Ok((p, q));
            }
            if seeds_q.is_complete() {
                return Err(RsaPrimesError::SeedFailed);
            }
        }
    }

    /// `|a - b| > 2^(nlen/2 - 100)`, as
    /// [`ossl_rsa_check_pminusq_diff`][diff] tests it: the difference minus
    /// one has more than `nlen/2 - 100` bits.
    ///
    /// [diff]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/rsa/rsa_sp800_56b_check.c#L239-L258
    fn far_apart(&self, a: &BigUint, b: &BigUint) -> bool {
        // One of the two subtractions succeeds, so the fallback is never
        // taken.
        let diff = a
            .sub_vartime_opt(b)
            .or_else(|| b.sub_vartime_opt(a))
            .unwrap_or_default();
        let bound = self.prime_bits().saturating_sub(DISTANCE_SLACK_BITS);
        // A zero difference has no predecessor, and is not far.
        diff.sub_vartime_opt(&BigUint::one())
            .is_some_and(|d| d.bits() > bound)
    }

    /// One prime with its auxiliary primes:
    /// [`ossl_bn_rsa_fips186_4_gen_prob_primes`][gen] (FIPS 186-5 appendix
    /// A.1.6, steps 4 and 5).
    ///
    /// # Errors
    ///
    /// Those of [`Generation::derive_prime`], the error of `fill`, and
    /// [`RsaPrimesError::SeedFailed`] when seeded auxiliary primes are too
    /// large together.
    ///
    /// [gen]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L184-L251
    fn probable_prime<F, E, P>(
        &self,
        seeds: &Seeds,
        fill: &mut F,
        progress: &mut P,
    ) -> Result<Derived, RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        let Seeds { x, x1, x2 } = seeds;
        let p1 = {
            let seed = self.auxiliary_seed(x1.as_ref(), fill)?;
            self.auxiliary_prime(seed, fill, progress)?
        };
        let p2 = {
            let seed = self.auxiliary_seed(x2.as_ref(), fill)?;
            self.auxiliary_prime(seed, fill, progress)?
        };
        let max_sum = self.row.pick(AUX_PRIME_MAX_SUM_BITS);
        if p1.bits().saturating_add(p2.bits()) > max_sum {
            return Err(RsaPrimesError::SeedFailed);
        }
        let (p, x) = self.derive_prime(x.as_ref(), &p1, &p2, fill, progress)?;
        Ok(Derived { p, x, p1, p2 })
    }

    /// The seed of an auxiliary prime: the one given, or one drawn with its
    /// top bit set and odd (`BN_RAND_TOP_ONE`, `BN_RAND_BOTTOM_ODD`), of the
    /// size of table A.1.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    fn auxiliary_seed<F, E>(
        &self,
        given: Option<&BigUint>,
        fill: &mut F,
    ) -> Result<BigUint, RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        if let Some(x) = given {
            return Ok(x.clone());
        }
        let bits = self.row.pick(AUX_PRIME_BITS);
        BigUint::random_bits(bits, Top::One, Bottom::Odd, fill)
            .map_err(RsaPrimesError::Random)
    }

    /// The first probable prime among `x`, `x + 2`, ...:
    /// [`bn_rsa_fips186_4_find_aux_prob_prime`][aux], with trial division
    /// and the rounds of table B.1.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    ///
    /// [aux]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L132-L163
    fn auxiliary_prime<F, E, P>(
        &self,
        mut x: BigUint,
        fill: &mut F,
        progress: &mut P,
    ) -> Result<BigUint, RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        let rounds = self.row.pick(AUX_PRIME_ROUNDS);
        let step = BigUint::from(2u64);
        loop {
            progress.step(Step::Candidate);
            let verdict = x
                .is_prime_int_vartime(
                    rounds,
                    TrialDivision::Performed,
                    &mut *fill,
                    progress,
                )
                .map_err(RsaPrimesError::Random)?;
            match verdict {
                Primality::ProbablyPrime => {
                    progress.step(Step::Found);
                    return Ok(x);
                }
                Primality::Composite => x = x.add_vartime(&step),
            }
        }
    }

    /// [`ossl_bn_rsa_fips186_4_derive_prime`][derive] (FIPS 186-5 appendix
    /// B.9): the prime `Y` congruent to 1 modulo `2 r1` and to -1 modulo
    /// `r2`, and the seed `X` it was found from.
    ///
    /// # Errors
    ///
    /// [`RsaPrimesError::NoInverse`] when `2 r1` and `r2` are not coprime,
    /// [`RsaPrimesError::NoPrimeCandidate`],
    /// [`RsaPrimesError::TooManyIterations`],
    /// [`RsaPrimesError::SeedFailed`] when a given `X` outgrows its size,
    /// and the error of `fill`.
    ///
    /// [derive]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rsa_fips186_4.c#L274-L405
    #[allow(
        clippy::many_single_char_names,
        reason = "r, x and y are the names of FIPS 186-5 appendix B.9"
    )]
    fn derive_prime<F, E, P>(
        &self,
        seed: Option<&BigUint>,
        r1: &BigUint,
        r2: &BigUint,
        fill: &mut F,
        progress: &mut P,
    ) -> Result<(BigUint, BigUint), RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        let bits = self.prime_bits();
        let one = BigUint::one();
        let r1x2 = {
            let doubling = 1;
            r1.shl_vartime(doubling)
        };
        let modulus = r1x2.mul_vartime(r2);
        // Steps 1 and 2: R = ((r2^-1 mod 2r1) r2) - ((2r1^-1 mod r2) 2r1),
        // made positive modulo 2 r1 r2. So R = 1 mod 2r1 and R = -1 mod r2.
        let r = {
            let a = r2
                .inverse_mod_vartime_opt(&r1x2)
                .ok_or(RsaPrimesError::NoInverse)?
                .mul_vartime(r2);
            let b = r1x2
                .inverse_mod_vartime_opt(r2)
                .ok_or(RsaPrimesError::NoInverse)?
                .mul_vartime(&r1x2);
            // a and b are below the modulus, so a + modulus - b exists and
            // the last fallback is never taken.
            a.sub_vartime_opt(&b).unwrap_or_else(|| {
                a.add_vartime(&modulus)
                    .sub_vartime_opt(&b)
                    .unwrap_or_default()
            })
        };
        // Step 3's range, [base, 2^bits): base = ceil(2^256 / sqrt(2))
        // shifted to `bits` bits. `bits` is at least 1024, so the shift is
        // positive and 2^bits is above base: no fallback is taken.
        let base = {
            let inv_sqrt_2 = BigUint::from_be_bytes(&INV_SQRT_2);
            let inv_sqrt_2_bits = INV_SQRT_2.len() * BITS_PER_BYTE;
            inv_sqrt_2.shl_vartime(bits.saturating_sub(inv_sqrt_2_bits))
        };
        let range = one
            .shl_vartime(bits)
            .sub_vartime_opt(&base)
            .unwrap_or_default();
        let rounds = self.row.pick(PRIME_ROUNDS);
        let imax = CANDIDATES_PER_BIT.saturating_mul(bits);
        loop {
            // Step 3: X in [base, 2^bits).
            let x = match seed {
                Some(x) => x.clone(),
                None => range.random_below(fill)?.add_vartime(&base),
            };
            // Step 4: Y = X + ((R - X) mod 2 r1 r2). The modulus is
            // nonzero, and R + modulus - (X mod modulus) positive: no
            // fallback is taken.
            let mut y = {
                let x_mod = x.rem_vartime(&modulus).unwrap_or_default();
                let offset = r
                    .add_vartime(&modulus)
                    .sub_vartime_opt(&x_mod)
                    .and_then(|d| d.rem_vartime(&modulus).ok())
                    .unwrap_or_default();
                offset.add_vartime(&x)
            };
            let mut tried = 0usize;
            loop {
                // Step 6: a candidate too large means another X.
                if y.bits() > bits {
                    if seed.is_some() {
                        return Err(RsaPrimesError::SeedFailed);
                    }
                    break;
                }
                progress.step(Step::Candidate);
                // Step 7: gcd(Y - 1, e) = 1 and Y probably prime.
                let coprime = y
                    .sub_vartime_opt(&one)
                    .is_some_and(|y1| y1.gcd_vartime(self.e) == one);
                if coprime {
                    let verdict = y
                        .is_prime_int_vartime(
                            rounds,
                            TrialDivision::Performed,
                            &mut *fill,
                            progress,
                        )
                        .map_err(RsaPrimesError::Random)?;
                    match verdict {
                        Primality::ProbablyPrime => {
                            progress.step(Step::Prime);
                            return Ok((y, x));
                        }
                        Primality::Composite => {}
                    }
                }
                // Steps 8 to 10.
                tried = tried.saturating_add(1);
                if tried >= imax {
                    return Err(RsaPrimesError::NoPrimeCandidate);
                }
                y = y.add_vartime(&modulus);
            }
        }
    }
}

/// Uniform draws below a bound, as OpenSSL makes them. Private: the bounds
/// are those of the generation.
trait RangeDraw: Sized {
    /// A uniform value below a nonzero `self`, as
    /// [`bnrand_range`][range] draws it: when `self` is `100...` in binary,
    /// draws of one bit more reduced by up to two subtractions of `self`;
    /// otherwise draws of its size, kept when below it. At most
    /// [`RANGE_DRAWS`] draws. Below 2, the value is 0.
    ///
    /// # Errors
    ///
    /// [`RsaPrimesError::TooManyIterations`] after [`RANGE_DRAWS`] draws,
    /// and the error of `fill`.
    ///
    /// [range]: https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/bn/bn_rand.c#L133-L201
    fn random_below<F, E>(
        &self,
        fill: &mut F,
    ) -> Result<Self, RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;
}

impl RangeDraw for BigUint {
    fn random_below<F, E>(
        &self,
        fill: &mut F,
    ) -> Result<Self, RsaPrimesError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let range = self;
        let n = range.bits();
        // The second and third bits from the top; `BN_is_bit_set` of a
        // negative index is clear, as for n = 2.
        let Some(second) = n.checked_sub(2) else {
            return Ok(BigUint::zero());
        };
        let short = !range.bit_vartime(second)
            && n.checked_sub(3)
                .is_none_or(|third| !range.bit_vartime(third));
        let draw_bits = if short { n.saturating_add(1) } else { n };
        // The subtractions of `range` a short draw takes, at most.
        let reductions = if short { 2 } else { 0 };
        for _ in 0..RANGE_DRAWS {
            let mut r =
                BigUint::random_bits(draw_bits, Top::Any, Bottom::Any, fill)
                    .map_err(RsaPrimesError::Random)?;
            for _ in 0..reductions {
                if let Some(d) = r.sub_vartime_opt(range) {
                    r = d;
                }
            }
            if r < *range {
                return Ok(r);
            }
        }
        Err(RsaPrimesError::TooManyIterations)
    }
}

#[cfg(test)]
mod tests;
