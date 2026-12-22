//! RSA keys as OpenSSL's `rsa_multiprime_keygen` generates them
//! (`crypto/rsa/rsa_gen.c`, the same algorithm in 3.5 and 4.x): keys of
//! more than two primes, and keys of two below 2048 bits or with `e` up to
//! `2^16`:
//!
//! 1. the size is split into `primes` pieces, `quo = bits / primes` bits
//!    each and one more for the first `bits % primes`;
//! 2. each prime comes from `BN_generate_prime_ex2` (safe 0, no `add`), as
//!    [`PrimeGenerationVartime::generate_prime_vartime`] gives it, redrawn
//!    while it equals a prime before it or `gcd(prime - 1, e) != 1`
//!    (`BN_mod_inverse(r1, prime - 1, e)` fails);
//! 3. from the second, the top 4 bits of the product so far must be `0x9`
//!    to `0xF`, read at the sum of the nominal sizes so far, or that prime
//!    is drawn again: above four primes one bit larger (top below `0x9`)
//!    or smaller (above `0xF`) each time; otherwise all of them are drawn
//!    again after 4 retries. OpenSSL's comment says this cannot fail with
//!    two primes, as each prime has its top two bits set, so `n >= (3/4)^2
//!    2^bits = 0x9 ...`; the check is kept as OpenSSL runs it;
//! 4. `p > q`, swapped if not; the others stay in their order;
//! 5. `d = e^-1 mod (r_1 - 1) ... (r_k - 1)`, Euler's `phi(n)` and not
//!    `lambda(n)` as on the FIPS 186-5 path, with no bound on `d` and no
//!    pairwise test (the default provider passes `pairwise_test = 0`), then
//!    the CRT parts and each other prime's exponent and coefficient.
//!
//! The steps go to a [`Progress`] where OpenSSL calls its callback: those
//! of each prime's generation, a [`Step::Found`] for a prime drawn again
//! for its `gcd` or for the size of the product, and a [`Step::Prime`] for
//! each prime kept.

use baldssl_math::{
    algebra::{
        natural::{NaturalVartime, SemiringVartime},
        neutral::One,
    },
    bignum::{
        BigUint,
        prime::{
            GenerateError, PrimeGenerationVartime, PrimeKind,
            fips186::RsaPrimesError,
            progress::{Progress, Step},
        },
    },
};

use super::{ExponentModulus, RsaKeyError, RsaKeyPair, TWO_PRIMES, max_primes};

/// The smallest key, `RSA_MIN_MODULUS_BITS` (`include/openssl/rsa.h`).
pub(crate) const MIN_BITS: usize = 512;
/// The bits of `n` its check reads, from the top.
const TOP_BITS: usize = 4;
/// The smallest top nibble of `n` accepted (`bitst < 0x9` is refused): a
/// modulus starting with `0x8` could tell a multi-prime key apart.
const TOP_MIN: u128 = 0x9;
/// The largest, `0xF`.
const TOP_MAX: u128 = 0xF;
/// The redraws of the last prime before all are drawn again (`retries ==
/// 4`), up to [`ADJUSTED_ABOVE`] primes.
const MAX_RETRIES: usize = 4;
/// The number of primes above which a prime that leaves the product too
/// short or too long is drawn one bit larger or smaller instead (`primes >
/// 4`).
const ADJUSTED_ABOVE: usize = 4;

/// The key, as `rsa_multiprime_keygen`: see the module documentation.
/// Variable time.
///
/// # Errors
///
/// [`RsaPrimesError::KeySizeTooSmall`] below 512 bits,
/// [`RsaPrimesError::PubExponentOutOfRange`] for an even `e` or `e = 1`,
/// [`RsaKeyError::KeyPrimeNumInvalid`] for fewer than two primes or more
/// than [`max_primes`] allows, in that order as OpenSSL checks them; and
/// the randomness's error.
pub(super) fn primes_vartime<F, E, P>(
    bits: usize,
    e: &BigUint,
    count: usize,
    fill: &mut F,
    progress: &mut P,
) -> Result<RsaKeyPair, RsaKeyError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
    P: Progress,
{
    if bits < MIN_BITS {
        return Err(RsaPrimesError::KeySizeTooSmall.into());
    }
    if !e.bit_vartime(0) || *e == BigUint::one() {
        return Err(RsaPrimesError::PubExponentOutOfRange.into());
    }
    if count < TWO_PRIMES || count > max_primes(bits) {
        return Err(RsaKeyError::KeyPrimeNumInvalid);
    }
    // `count` is at least 2, so neither division fails and neither
    // fallback is taken.
    let quo = bits.checked_div(count).unwrap_or(bits);
    let rmd = bits.checked_rem(count).unwrap_or(0);
    let sizes = (0..count).map(|i| quo.saturating_add(usize::from(i < rmd)));
    let mut primes = 'all: loop {
        let mut primes: Vec<BigUint> = Vec::with_capacity(count);
        // The product of the primes so far, and the sum of their nominal
        // sizes, where its top bits are read.
        let mut product = BigUint::one();
        let mut nominal = 0usize;
        for size in sizes.clone() {
            let mut adjustment = 0isize;
            let mut retries = 0;
            loop {
                let drawn = size.saturating_add_signed(adjustment);
                let prime = coprime_prime(drawn, e, &primes, fill, progress)?;
                let candidate = product.mul_vartime(&prime);
                let with = nominal.saturating_add(size);
                // The bits of the product above the nominal size less 4:
                // the primes' sizes differ from the nominal ones by a few
                // bits at most, so they fit a u128 and the fallback is
                // never taken.
                let top = u128::try_from(
                    &candidate.shr_vartime(with.saturating_sub(TOP_BITS)),
                )
                .unwrap_or(0);
                // The first prime is not checked.
                let fits =
                    primes.is_empty() || (TOP_MIN..=TOP_MAX).contains(&top);
                if fits {
                    progress.step(Step::Prime);
                    product = candidate;
                    nominal = with;
                    primes.push(prime);
                    break;
                }
                progress.step(Step::Found);
                if count > ADJUSTED_ABOVE {
                    adjustment = if top < TOP_MIN {
                        adjustment.saturating_add(1)
                    } else {
                        adjustment.saturating_sub(1)
                    };
                } else if retries == MAX_RETRIES {
                    continue 'all;
                }
                // Up to four primes it stops at MAX_RETRIES; above, it is
                // not read, and saturates.
                retries = retries.saturating_add(1);
            }
        }
        break primes;
    };
    // `count` primes were drawn, at least two, so both are there.
    let others = primes.split_off(TWO_PRIMES);
    let (Some(second), Some(first)) = (primes.pop(), primes.pop()) else {
        return Err(RsaKeyError::KeyPrimeNumInvalid);
    };
    let (p, q) = if first < second {
        (second, first)
    } else {
        (first, second)
    };
    RsaKeyPair::derive(p, q, others, e, ExponentModulus::Euler)
}

/// A prime of `bits` bits other than the primes `before` it, with
/// `gcd(prime - 1, e) = 1`: the inner loop of `rsa_multiprime_keygen`.
fn coprime_prime<F, E, P>(
    bits: usize,
    e: &BigUint,
    before: &[BigUint],
    fill: &mut F,
    progress: &mut P,
) -> Result<BigUint, RsaKeyError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
    P: Progress,
{
    let one = BigUint::one();
    loop {
        let prime = BigUint::generate_prime_vartime(
            bits,
            PrimeKind::Any,
            &mut *fill,
            progress,
        )
        .map_err(|e| match e {
            GenerateError::Random(e) => RsaPrimesError::Random(e),
            // The pieces of at least 512 bits have at least 100.
            GenerateError::BitsTooSmall => RsaPrimesError::KeySizeTooSmall,
        })?;
        if before.contains(&prime) {
            continue;
        }
        let coprime = prime
            .sub_vartime_opt(&one)
            .is_some_and(|p1| p1.gcd_vartime(e) == one);
        if coprime {
            return Ok(prime);
        }
        progress.step(Step::Found);
    }
}
