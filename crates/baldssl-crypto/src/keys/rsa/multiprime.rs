//! RSA keys of two primes as OpenSSL's `rsa_multiprime_keygen` generates
//! them (`crypto/rsa/rsa_gen.c`, the same algorithm in 3.5.9 and 4.1.0),
//! for the keys below 2048 bits or with `e` up to `2^16`:
//!
//! 1. the size is split into `ceil(bits / 2)` and `floor(bits / 2)` bits
//!    (`quo + 1` for the first `bits % primes` primes);
//! 2. each prime comes from `BN_generate_prime_ex2` (safe 0, no `add`), as
//!    [`PrimeGenerationVartime::generate_prime_vartime`] gives it, redrawn while it equals the
//!    other or `gcd(prime - 1, e) != 1` (`BN_mod_inverse(r1, prime - 1, e)`
//!    fails);
//! 3. once the second is drawn, the top 4 bits of `n` must be `0x9` to
//!    `0xF`, or the second is drawn again, and both after 4 retries.
//!    OpenSSL's comment says this cannot fail with two primes, as each
//!    prime has its top two bits set, so `n >= (3/4)^2 2^bits = 0x9 ...`;
//!    the check is kept as OpenSSL runs it;
//! 4. `p > q`, swapped if not;
//! 5. `d = e^-1 mod (p - 1)(q - 1)`, Euler's `phi(n)` and not
//!    `lambda(n)` as on the FIPS 186-5 path, with no bound on `d` and no
//!    pairwise test (the default provider passes `pairwise_test = 0`), then
//!    the CRT parts.
//!
//! The steps go to a [`Progress`] where OpenSSL calls its callback: those
//! of each prime's generation, a [`Step::Found`] for a prime drawn again
//! for its `gcd` or for the size of `n`, and a [`Step::Prime`] for each
//! prime kept.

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

use super::{ExponentModulus, RsaKeyError, RsaKeyPair};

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
/// 4`).
const MAX_RETRIES: usize = 4;

/// The key, as `rsa_multiprime_keygen` with two primes: see the module
/// documentation. Variable time.
///
/// # Errors
///
/// [`RsaPrimesError::KeySizeTooSmall`] below 512 bits,
/// [`RsaPrimesError::PubExponentOutOfRange`] for an even `e` or `e = 1`,
/// in that order as OpenSSL checks them; and the randomness's error.
pub(super) fn two_primes_vartime<F, E, P>(
    bits: usize,
    e: &BigUint,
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
    let sizes = [bits.div_ceil(2), bits / 2];
    let [first, second] = sizes;
    let (p, q) = 'all: loop {
        let p = coprime_prime(first, e, None, fill, progress)?;
        progress.step(Step::Prime);
        let mut retries = 0;
        loop {
            let q = coprime_prime(second, e, Some(&p), fill, progress)?;
            let top =
                p.mul_vartime(&q).shr_vartime(bits.saturating_sub(TOP_BITS));
            let top = u128::try_from(&top).ok();
            if top.is_some_and(|t| (TOP_MIN..=TOP_MAX).contains(&t)) {
                progress.step(Step::Prime);
                break 'all (p, q);
            }
            progress.step(Step::Found);
            if retries == MAX_RETRIES {
                continue 'all;
            }
            // At most MAX_RETRIES: no overflow.
            retries = retries.saturating_add(1);
        }
    };
    let (p, q) = if p < q { (q, p) } else { (p, q) };
    RsaKeyPair::derive(p, q, e, ExponentModulus::Euler)
}

/// A prime of `bits` bits other than `previous`, with `gcd(prime - 1, e) =
/// 1`: the inner loop of `rsa_multiprime_keygen`.
fn coprime_prime<F, E, P>(
    bits: usize,
    e: &BigUint,
    previous: Option<&BigUint>,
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
            // The halves of at least 512 bits have at least 256.
            GenerateError::BitsTooSmall => RsaPrimesError::KeySizeTooSmall,
        })?;
        if previous == Some(&prime) {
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
