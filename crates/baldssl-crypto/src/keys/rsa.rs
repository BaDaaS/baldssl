//! RSA key pairs, as OpenSSL generates them: of two primes for keys of at
//! least 2048 bits with a public exponent above `2^16`
//! (`ossl_rsa_sp800_56b_generate_key`, `crypto/rsa/rsa_sp800_56b_gen.c`;
//! [SP 800-56B Rev. 2][sp800-56b], section 6.3.1.1), and otherwise of two
//! to five primes by `rsa_multiprime_keygen` (see "More primes").
//!
//! # The structure
//!
//! By the Chinese remainder theorem, `Z/n = Z/p x Z/q` for `n = p q`, and
//! the unit group's exponent is Carmichael's
//! `lambda(n) = lcm(p - 1, q - 1)`, so `x^(e d) = x` for every `x` exactly
//! when `e d = 1 mod lambda(n)`. OpenSSL takes `d` as that inverse, the
//! smallest one, and not the inverse modulo `phi(n) = (p - 1)(q - 1)`,
//! which can be larger. The CRT parts (RFC 8017 [section 3.2][rfc8017-3.2])
//! are `dP = d mod (p - 1)`, `dQ = d mod (q - 1)` and `qInv = q^-1 mod p`,
//! with `p > q`, the order OpenSSL puts them in.
//!
//! An [`RsaKeyPair`] is built by its [`KeyPair::generate_vartime`], which
//! derives every part from `p`, `q` and `e`, so the parts agree by
//! construction, and passes the pairwise test of SP 800-56B section
//! 6.4.1.1, `(2^e)^d = 2 mod n`, as OpenSSL's does; or by
//! [`RsaKeyPair::from_parts`], for a key read from its encoding, which
//! checks the parts agree as OpenSSL's `RSA_check_key` does
//! (`crypto/rsa/rsa_chk.c`), except for primality: reading a key in
//! OpenSSL does not test its primes, and neither does this;
//! [`FactorPrimalityVartime`] does, on its own. A key read
//! keeps its parts as written: `d` modulo `phi(n)` or with `p < q`, as other
//! tools may write them, is accepted and written back unchanged.
//!
//! # More primes
//!
//! A key of `k` primes `r_1 = p`, `r_2 = q`, `r_3`, ..., `r_k` (RFC 8017
//! section 3.2, with `otherPrimeInfos`) has `n = r_1 ... r_k`, `e d = 1 mod
//! lambda(n)` where `lambda(n) = lcm(r_1 - 1, ..., r_k - 1)`, and for each
//! prime from the third an [`OtherPrime`]: its exponent `d_i = d mod (r_i -
//! 1)` and its coefficient `t_i = (r_1 ... r_(i-1))^-1 mod r_i`. OpenSSL
//! generates them by `rsa_multiprime_keygen`, with `d` modulo `phi(n) =
//! (r_1 - 1) ... (r_k - 1)`, and at most [`max_primes`] of them for the
//! size of `n` (`ossl_rsa_multip_cap`).
//!
//! # Secrets and time
//!
//! `Debug` shows only the sizes of `n` and `e`, the pair does not compare
//! (equality on its secret parts would not be constant time), and it is
//! wiped on drop. The search for the primes is variable time, as
//! OpenSSL's; the derivation of the other parts from them (the `gcd`, the
//! inverses and the reductions) and the pairwise test's exponentiation by
//! `d` are constant time. Reading a key checks its parts in variable time,
//! and so does the test of its primes.
//!
//! [sp800-56b]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Br2.pdf
//! [rfc8017-3.2]: https://www.rfc-editor.org/rfc/rfc8017#section-3.2

use baldssl_math::{
    algebra::{
        natural::{NaturalVartime, SemiringVartime},
        neutral::{One, Zero},
    },
    bignum::{
        BigUint, LIMB_BITS,
        fixed::Fixed,
        modular::{Modulus, ModulusVartime, ResidueCt, ResidueVartime},
        prime::{
            Primality, PrimalityVartime,
            fips186::{PrimePair, RsaPrimesError, RsaPrimesVartime},
            progress::Progress,
        },
    },
    ct::{ChoiceVartime, Vartime},
    secret::Wipe,
};

use crate::keys::KeyPair;

/// The base of the pairwise test, `k = 2`
/// (`ossl_rsa_sp800_56b_pairwise_test`).
const PAIRWISE_BASE: u64 = 2;

/// Why no key was generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaKeyError<E> {
    /// The primes could not be generated.
    Primes(RsaPrimesError<E>),
    /// `e` has no inverse modulo `lambda(n)` (`BN_R_NO_INVERSE`): it shares
    /// a factor with `p - 1` or `q - 1`, which the primes' generation
    /// excludes.
    NoInverse,
    /// `(2^e)^d != 2 mod n` (`RSA_R_PAIRWISE_TEST_FAILURE`).
    PairwiseTestFailure,
    /// A number of primes below two or above [`max_primes`] for the size
    /// (`RSA_R_KEY_PRIME_NUM_INVALID`).
    KeyPrimeNumInvalid,
}

impl<E> core::fmt::Display for RsaKeyError<E>
where
    E: core::fmt::Display,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // OpenSSL's reason strings (`crypto/bn/bn_err.c`,
        // `crypto/rsa/rsa_err.c`).
        match self {
            RsaKeyError::Primes(e) => e.fmt(f),
            RsaKeyError::NoInverse => f.write_str("no inverse"),
            RsaKeyError::PairwiseTestFailure => {
                f.write_str("pairwise test failure")
            }
            RsaKeyError::KeyPrimeNumInvalid => {
                f.write_str("key prime num invalid")
            }
        }
    }
}

impl<E> core::error::Error for RsaKeyError<E> where
    E: core::fmt::Debug + core::fmt::Display
{
}

impl<E> From<RsaPrimesError<E>> for RsaKeyError<E> {
    fn from(e: RsaPrimesError<E>) -> Self {
        RsaKeyError::Primes(e)
    }
}

/// An RSA key pair, of two primes or more; see the module documentation.
#[derive(Clone)]
pub struct RsaKeyPair {
    /// Its parts, which agree as [`RsaKeyPair::from_parts`] checks: `e d =
    /// 1 mod lambda(n)`, `d` the inverse modulo `lambda(n)` and `p > q` in
    /// a key generated here.
    parts: RsaParts,
}

impl core::fmt::Debug for RsaKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "RsaKeyPair(n: {} bits, e: {} bits)",
            self.parts.n.bits(),
            self.parts.e.bits()
        )
    }
}

/// What an RSA key's generation takes: its size, its public exponent and
/// its number of primes, OpenSSL's `rsa_keygen_bits`, `rsa_keygen_pubexp`
/// and `rsa_keygen_primes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaKeyParameters {
    /// The size of `n`, in bits.
    pub bits: usize,
    /// The public exponent `e`.
    pub e: BigUint,
    /// The number of primes, [`TWO_PRIMES`] by default.
    pub primes: usize,
}

/// The size of a key by default, in bits (`gctx->nbits = 2048` in
/// `providers/implementations/keymgmt/rsa_kmgmt.c`).
pub const DEFAULT_BITS: usize = 2048;

/// The public exponent by default, `RSA_F4` (`include/openssl/rsa.h`).
pub const F4: u64 = 65_537;

/// OpenSSL's defaults: a key of [`DEFAULT_BITS`], the public exponent
/// [`F4`], and [`TWO_PRIMES`], as `openssl genpkey -algorithm RSA`
/// generates one without options.
impl Default for RsaKeyParameters {
    fn default() -> Self {
        RsaKeyParameters {
            bits: DEFAULT_BITS,
            e: BigUint::from(F4),
            primes: TWO_PRIMES,
        }
    }
}

/// The primes of a key by default, and the only number of the FIPS 186-5
/// generation (`RSA_DEFAULT_PRIME_NUM`, `include/crypto/rsa.h`).
pub const TWO_PRIMES: usize = 2;

/// The most primes of any key (`RSA_MAX_PRIME_NUM`, `include/crypto/rsa.h`).
pub const MAX_PRIMES: usize = 5;

/// The sizes from which a key may have one more prime, in bits:
/// `ossl_rsa_multip_cap` (`crypto/rsa/rsa_mp.c`) allows three from 1024
/// bits, four from 4096 and five from 8192.
const MORE_PRIMES_FROM_BITS: [usize; 3] = [1024, 4096, 8192];

/// The most primes of a key whose modulus has `bits` bits, as
/// `ossl_rsa_multip_cap` allows: two below 1024 bits, then one more from
/// each of 1024, 4096 and 8192 bits, up to [`MAX_PRIMES`].
#[must_use]
pub fn max_primes(bits: usize) -> usize {
    let more = MORE_PRIMES_FROM_BITS
        .iter()
        .filter(|from| bits >= **from)
        .count();
    TWO_PRIMES.saturating_add(more).min(MAX_PRIMES)
}

impl crate::sealed::Sealed for RsaKeyPair {}

impl baldssl_math::sealed::Sealed for RsaKeyPair {}

/// The size from which OpenSSL generates a key of two primes by FIPS 186-5
/// (`rsa_keygen`, `crypto/rsa/rsa_gen.c`).
pub const FIPS_MIN_BITS: usize = 2048;
/// The bits of the largest public exponent OpenSSL generates by
/// `rsa_multiprime_keygen` at any size: `e` above `2^16` (`BN_num_bits(e) >
/// 16`) takes the FIPS 186-5 path.
pub const SMALL_E_BITS: usize = 16;

/// OpenSSL's two generations of a key of two primes, chosen by its size
/// and its public exponent as `rsa_keygen` chooses (`crypto/rsa/rsa_gen.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    /// `ossl_rsa_sp800_56b_generate_key`: FIPS 186-5 primes, `d` modulo
    /// `lambda(n)` above `2^(nbits/2)`, the pairwise test.
    Fips186,
    /// `rsa_multiprime_keygen`, for every other key: `d` modulo `phi(n)`.
    Multiprime,
}

impl Generation {
    /// The generation OpenSSL uses: [`Generation::Fips186`] for two primes
    /// from [`FIPS_MIN_BITS`] bits with `e` above `2^16`.
    #[must_use]
    pub fn of(parameters: &RsaKeyParameters) -> Self {
        if parameters.primes == TWO_PRIMES
            && parameters.bits >= FIPS_MIN_BITS
            && parameters.e.bits() > SMALL_E_BITS
        {
            Generation::Fips186
        } else {
            Generation::Multiprime
        }
    }
}

/// A key of `parameters.primes` primes, of `parameters.bits` bits and
/// public exponent `parameters.e`, as OpenSSL's `rsa_keygen` chooses (`crypto/rsa/rsa_gen.c`,
/// the same in 3.5 and 4.x): from [`FIPS_MIN_BITS`] bits with `e` above
/// `2^16`, as `ossl_rsa_sp800_56b_generate_key` generates it (the FIPS 186-5
/// primes ordered `p > q`, `d` modulo `lambda(n)`, new primes while `d` is
/// too small, the pairwise test); otherwise as `rsa_multiprime_keygen` does
/// with two primes (`d` modulo `phi(n)`): the [`Generation`] OpenSSL
/// chooses. Variable time.
/// Its errors are [`RsaKeyError::Primes`] with the primes' errors (the key size, the
/// exponent, the randomness), [`RsaKeyError::NoInverse`] and
/// [`RsaKeyError::PairwiseTestFailure`], as OpenSSL's.
impl KeyPair for RsaKeyPair {
    type Parameters = RsaKeyParameters;
    type Error<E> = RsaKeyError<E>;

    fn generate_vartime<F, E>(
        parameters: &RsaKeyParameters,
        fill: F,
    ) -> Result<Self, RsaKeyError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        RsaKeyPair::generate_with_progress_vartime(parameters, fill, &mut ())
    }
}

impl RsaKeyPair {
    /// [`KeyPair::generate_vartime`], reporting the steps of the search for
    /// the primes to `progress` where OpenSSL calls its callback (see
    /// [`PrimePair`]'s generation and the `multiprime` module).
    ///
    /// # Errors
    ///
    /// Those of [`KeyPair::generate_vartime`].
    pub fn generate_with_progress_vartime<F, E, P>(
        parameters: &RsaKeyParameters,
        mut fill: F,
        progress: &mut P,
    ) -> Result<Self, RsaKeyError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
        P: Progress,
    {
        let RsaKeyParameters { bits, e, primes } = parameters;
        match Generation::of(parameters) {
            Generation::Fips186 => fips_vartime(*bits, e, &mut fill, progress),
            Generation::Multiprime => multiprime::primes_vartime(
                *bits, e, *primes, &mut fill, progress,
            ),
        }
    }
}

/// `ossl_rsa_sp800_56b_generate_key`: see [`RsaKeyPair`]'s `KeyPair`.
fn fips_vartime<F, E, P>(
    bits: usize,
    e: &BigUint,
    fill: &mut F,
    progress: &mut P,
) -> Result<RsaKeyPair, RsaKeyError<E>>
where
    F: FnMut(&mut [u8]) -> Result<(), E>,
    P: Progress,
{
    let key = loop {
        let pair = PrimePair::generate_vartime(bits, e, &mut *fill, progress)?;
        let (p, q) = if pair.p < pair.q {
            (pair.q, pair.p)
        } else {
            (pair.p, pair.q)
        };
        match RsaKeyPair::from_primes(p, q, e, bits)? {
            Derivation::Key(key) => break *key,
            Derivation::SmallExponent => {}
        }
    };
    key.pairwise_test()?;
    Ok(key)
}

/// The parts of an RSA private key, RFC 8017's
/// `RSAPrivateKey` fields ([appendix A.1.2][rfc8017-a.1.2]) in their order:
/// what [`RsaKeyPair::from_parts`] checks and an [`RsaKeyPair`] holds, and
/// what a key's encoding writes. It is wiped when dropped (`Wipe`), so it
/// is read by reference, never taken apart.
///
/// [rfc8017-a.1.2]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.2
#[derive(Clone)]
pub struct RsaParts {
    /// `modulus`.
    pub n: BigUint,
    /// `publicExponent`.
    pub e: BigUint,
    /// `privateExponent`.
    pub d: BigUint,
    /// `prime1`.
    pub p: BigUint,
    /// `prime2`.
    pub q: BigUint,
    /// `exponent1`.
    pub dp: BigUint,
    /// `exponent2`.
    pub dq: BigUint,
    /// `coefficient`.
    pub qinv: BigUint,
    /// `otherPrimeInfos`: the primes from the third, in order; empty for a
    /// key of two primes (`version` 0).
    pub others: Vec<OtherPrime>,
}

/// A prime of a key from the third, RFC 8017's `OtherPrimeInfo`
/// ([appendix A.1.2][rfc8017-a.1.2]), in its order. It is wiped when
/// dropped.
///
/// [rfc8017-a.1.2]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.2
#[derive(Clone)]
pub struct OtherPrime {
    /// `prime`, `r_i`.
    pub r: BigUint,
    /// `exponent`, `d_i = d mod (r_i - 1)`.
    pub d: BigUint,
    /// `coefficient`, `t_i = (r_1 ... r_(i-1))^-1 mod r_i`.
    pub t: BigUint,
}

/// Which check of the parts failed ([`RsaKeyPair::from_parts`]): the
/// checks of OpenSSL's `rsa_validate_keypair_multiprime`
/// (`crypto/rsa/rsa_chk.c`) other than primality, by its reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaKeyCheck {
    /// `e` is 1 or even (`RSA_R_BAD_E_VALUE`).
    BadE,
    /// `p` is below 2, so not prime (`RSA_R_P_NOT_PRIME`).
    PNotPrime,
    /// `q` is below 2 (`RSA_R_Q_NOT_PRIME`).
    QNotPrime,
    /// `n != p q` (`RSA_R_N_DOES_NOT_EQUAL_P_Q`).
    NDoesNotEqualPq,
    /// `e d != 1 mod lambda(n)` (`RSA_R_D_E_NOT_CONGRUENT_TO_1`).
    DeNotCongruentTo1,
    /// `dP != d mod (p - 1)` (`RSA_R_DMP1_NOT_CONGRUENT_TO_D`).
    Dmp1NotCongruentToD,
    /// `dQ != d mod (q - 1)` (`RSA_R_DMQ1_NOT_CONGRUENT_TO_D`).
    Dmq1NotCongruentToD,
    /// `qInv != q^-1 mod p` (`RSA_R_IQMP_NOT_INVERSE_OF_Q`).
    IqmpNotInverseOfQ,
    /// More primes than [`max_primes`] allows for the size of `n`
    /// (`RSA_R_INVALID_MULTI_PRIME_KEY`).
    InvalidMultiPrimeKey,
    /// A prime from the third is below 2 (`RSA_R_MP_R_NOT_PRIME`).
    MpRNotPrime,
    /// `n` is not the product of the primes, for more than two
    /// (`RSA_R_N_DOES_NOT_EQUAL_PRODUCT_OF_PRIMES`).
    NDoesNotEqualProductOfPrimes,
    /// `d_i != d mod (r_i - 1)` (`RSA_R_MP_EXPONENT_NOT_CONGRUENT_TO_D`).
    MpExponentNotCongruentToD,
    /// `t_i != (r_1 ... r_(i-1))^-1 mod r_i`
    /// (`RSA_R_MP_COEFFICIENT_NOT_INVERSE_OF_R`).
    MpCoefficientNotInverseOfR,
}

impl core::fmt::Display for RsaKeyCheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // OpenSSL's reason strings (`crypto/rsa/rsa_err.c`).
        f.write_str(match self {
            RsaKeyCheck::BadE => "bad e value",
            RsaKeyCheck::PNotPrime => "p not prime",
            RsaKeyCheck::QNotPrime => "q not prime",
            RsaKeyCheck::NDoesNotEqualPq => "n does not equal p q",
            RsaKeyCheck::DeNotCongruentTo1 => "d e not congruent to 1",
            RsaKeyCheck::Dmp1NotCongruentToD => "dmp1 not congruent to d",
            RsaKeyCheck::Dmq1NotCongruentToD => "dmq1 not congruent to d",
            RsaKeyCheck::IqmpNotInverseOfQ => "iqmp not inverse of q",
            RsaKeyCheck::InvalidMultiPrimeKey => "invalid multi-prime key",
            RsaKeyCheck::MpRNotPrime => "mp r not prime",
            RsaKeyCheck::NDoesNotEqualProductOfPrimes => {
                "n does not equal product of primes"
            }
            RsaKeyCheck::MpExponentNotCongruentToD => {
                "mp exponent not congruent to d"
            }
            RsaKeyCheck::MpCoefficientNotInverseOfR => {
                "mp coefficient not inverse of r"
            }
        })
    }
}

/// `lcm(a, b) = a b / gcd(a, b)`; `None` when both are zero. With `a = p -
/// 1` and `b = q - 1`, Carmichael's `lambda(pq)`; folded over every `r_i -
/// 1`, `lambda` of a key of more primes.
fn carmichael_opt(p1: &BigUint, q1: &BigUint) -> Option<BigUint> {
    p1.mul_vartime(q1)
        .div_rem_vartime(&p1.gcd_vartime(q1))
        .ok()
        .map(|(l, _)| l)
}

/// The modulus `d` is the inverse of `e` modulo, which is where OpenSSL's
/// two key generations differ: both give `x^(e d) = x` for every `x`, as
/// `lambda(n)` divides `phi(n)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExponentModulus {
    /// Carmichael's `lambda(n) = lcm(p - 1, q - 1)`, the smallest: SP
    /// 800-56B's, on the FIPS 186-5 path.
    Carmichael,
    /// Euler's `phi(n) = (p - 1)(q - 1)`: `rsa_multiprime_keygen`'s.
    Euler,
}

/// What deriving a key from its primes gives: SP 800-56B section 6.3.1.1,
/// step 3, refuses a `d` of at most `nbits / 2` bits, after which OpenSSL
/// draws new primes.
#[must_use]
#[derive(Debug, Clone)]
pub(crate) enum Derivation {
    /// The key, boxed: it is far larger than the other variant.
    Key(Box<RsaKeyPair>),
    /// `d` is too small.
    SmallExponent,
}

impl RsaKeyPair {
    /// The key of primes `p` and `q` (in that order, `p > q` as OpenSSL puts
    /// them), the `others` after them, and `e`: `n` their product, `d = e^-1`
    /// modulo `modulus`, `dP = d mod (p - 1)`, `dQ = d mod (q - 1)`, `qInv =
    /// q^-1 mod p`, and each other prime's exponent and coefficient
    /// ([`OtherPrime`]), as `ossl_rsa_multiprime_derive` computes them.
    /// [`ExponentModulus::Carmichael`] is for two primes, OpenSSL's FIPS
    /// 186-5 path. The arithmetic on
    /// the secrets is constant time ([`Fixed`]): `lambda(n)` as `phi(n) /
    /// gcd(p - 1, q - 1)`, the inverses by the binary extended Euclidean
    /// algorithm in fixed steps, the reductions bit by bit; whether the
    /// inverses exist is decided at the end.
    ///
    /// # Errors
    ///
    /// [`RsaKeyError::NoInverse`] when `e` or `q` has no inverse, or a prime is
    /// below 2.
    #[allow(
        clippy::many_single_char_names,
        reason = "n, e, d, p, q and m are RFC 8017's names and the modulus"
    )]
    pub(crate) fn derive<E>(
        p: BigUint,
        q: BigUint,
        others: Vec<BigUint>,
        e: &BigUint,
        modulus: ExponentModulus,
    ) -> Result<RsaKeyPair, RsaKeyError<E>> {
        let one = BigUint::one();
        let minus_one = |x: &BigUint| {
            x.sub_vartime_opt(&one)
                .filter(|x1| !x1.is_zero().to_bool_vartime())
                .ok_or(RsaKeyError::NoInverse)
        };
        let p1 = minus_one(&p)?;
        let q1 = minus_one(&q)?;
        let others_minus_one = others
            .iter()
            .map(&minus_one)
            .collect::<Result<Vec<_>, _>>()?;
        let n = others
            .iter()
            .fold(p.mul_vartime(&q), |n, r| n.mul_vartime(r));
        // A width every value fits, with the spare limb the constant-time
        // operations need: the modulus's limbs and one.
        let width = n.bits().div_ceil(LIMB_BITS).saturating_add(1);
        let fixed = |x: &BigUint| {
            Fixed::from_biguint_opt(x, width).ok_or(RsaKeyError::NoInverse)
        };
        let (fp, fq, fp1, fq1) =
            (fixed(&p)?, fixed(&q)?, fixed(&p1)?, fixed(&q1)?);
        let phi = fixed(
            &others_minus_one
                .iter()
                .fold(p1.mul_vartime(&q1), |phi, r1| phi.mul_vartime(r1)),
        )?;
        let m = match modulus {
            ExponentModulus::Carmichael => {
                phi.div_exact_ct(&Fixed::gcd_ct(&fp1, &fq1))
            }
            ExponentModulus::Euler => phi,
        };
        let (d, d_exists) = Fixed::inverse_ct(&fixed(e)?.rem_ct(&m), &m);
        let (qinv, qinv_exists) = Fixed::inverse_ct(&fq.rem_ct(&fp), &fp);
        let mut exists = d_exists & qinv_exists;
        // Each other prime's exponent and coefficient, R the product of the
        // primes before it.
        let mut before = p.mul_vartime(&q);
        let mut derived = Vec::with_capacity(others.len());
        for (r, r1) in others.into_iter().zip(&others_minus_one) {
            let fr = fixed(&r)?;
            let (t, t_exists) =
                Fixed::inverse_ct(&fixed(&before)?.rem_ct(&fr), &fr);
            exists = exists & t_exists;
            let exponent = d.rem_ct(&fixed(r1)?).to_biguint();
            before = before.mul_vartime(&r);
            derived.push(OtherPrime {
                r,
                d: exponent,
                t: t.to_biguint(),
            });
        }
        // Whether the key exists is the one decision made in the open.
        if !exists.to_bool_vartime() {
            return Err(RsaKeyError::NoInverse);
        }
        let dp = d.rem_ct(&fp1).to_biguint();
        let dq = d.rem_ct(&fq1).to_biguint();
        Ok(RsaKeyPair {
            parts: RsaParts {
                n,
                e: e.clone(),
                d: d.to_biguint(),
                p,
                q,
                dp,
                dq,
                qinv: qinv.to_biguint(),
                others: derived,
            },
        })
    }

    /// `ossl_rsa_sp800_56b_derive_params_from_pq`: the key of primes
    /// `p > q` with `d` modulo `lambda(n)`, refused when `d` has at most
    /// `nbits / 2` bits (SP 800-56B section 6.3.1.1, step 3).
    ///
    /// # Errors
    ///
    /// [`RsaKeyError::NoInverse`] when `e` or `q` has no inverse.
    pub(crate) fn from_primes<E>(
        p: BigUint,
        q: BigUint,
        e: &BigUint,
        nbits: usize,
    ) -> Result<Derivation, RsaKeyError<E>> {
        let key =
            Self::derive(p, q, Vec::new(), e, ExponentModulus::Carmichael)?;
        if key.parts.d.bits() <= nbits / 2 {
            return Ok(Derivation::SmallExponent);
        }
        Ok(Derivation::Key(Box::new(key)))
    }

    /// The key with these parts, once they are checked to agree as
    /// OpenSSL's `RSA_check_key` checks them, its primes' primality aside:
    /// `e` odd and above 1, `p, q >= 2`, `n = p q`, `e d = 1 mod
    /// lambda(n)`, `dP = d mod (p - 1)`, `dQ = d mod (q - 1)` and
    /// `q qInv = 1 mod p` with `qInv < p`. The parts are kept as given.
    /// Variable time.
    ///
    /// # Errors
    ///
    /// The first [`RsaKeyCheck`] that fails, in that order.
    pub fn from_parts(parts: RsaParts) -> Result<Self, RsaKeyCheck> {
        let RsaParts {
            n,
            e,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
            others,
        } = &parts;
        if others.len().saturating_add(TWO_PRIMES) > max_primes(n.bits()) {
            return Err(RsaKeyCheck::InvalidMultiPrimeKey);
        }
        let one = BigUint::one();
        if !e.bit_vartime(0) || *e == one {
            return Err(RsaKeyCheck::BadE);
        }
        let positive = |x: &BigUint| !x.is_zero().to_bool_vartime();
        let minus_one = |x: &BigUint| x.sub_vartime_opt(&one).filter(positive);
        let p1 = minus_one(p).ok_or(RsaKeyCheck::PNotPrime)?;
        let q1 = minus_one(q).ok_or(RsaKeyCheck::QNotPrime)?;
        let others_minus_one = others
            .iter()
            .map(|other| minus_one(&other.r).ok_or(RsaKeyCheck::MpRNotPrime))
            .collect::<Result<Vec<_>, _>>()?;
        let product = others.iter().fold(p.mul_vartime(q), |product, other| {
            product.mul_vartime(&other.r)
        });
        if product != *n {
            return Err(if others.is_empty() {
                RsaKeyCheck::NDoesNotEqualPq
            } else {
                RsaKeyCheck::NDoesNotEqualProductOfPrimes
            });
        }
        // lambda(n), the lcm of every r_i - 1.
        let mut lambda =
            carmichael_opt(&p1, &q1).ok_or(RsaKeyCheck::DeNotCongruentTo1)?;
        for r1 in &others_minus_one {
            lambda = carmichael_opt(&lambda, r1)
                .ok_or(RsaKeyCheck::DeNotCongruentTo1)?;
        }
        let ed = e.mul_vartime(d).rem_vartime(&lambda);
        if ed != one.rem_vartime(&lambda) {
            return Err(RsaKeyCheck::DeNotCongruentTo1);
        }
        if d.rem_vartime(&p1).as_ref() != Ok(dp) {
            return Err(RsaKeyCheck::Dmp1NotCongruentToD);
        }
        if d.rem_vartime(&q1).as_ref() != Ok(dq) {
            return Err(RsaKeyCheck::Dmq1NotCongruentToD);
        }
        let inverse = q.mul_vartime(qinv).rem_vartime(p);
        if qinv >= p || inverse != Ok(one.clone()) {
            return Err(RsaKeyCheck::IqmpNotInverseOfQ);
        }
        // R_i, the product of the primes before r_i.
        let mut before = p.mul_vartime(q);
        for (other, r1) in others.iter().zip(&others_minus_one) {
            if d.rem_vartime(r1).as_ref() != Ok(&other.d) {
                return Err(RsaKeyCheck::MpExponentNotCongruentToD);
            }
            let inverse = before.mul_vartime(&other.t).rem_vartime(&other.r);
            if other.t >= other.r || inverse != Ok(one.clone()) {
                return Err(RsaKeyCheck::MpCoefficientNotInverseOfR);
            }
            before = before.mul_vartime(&other.r);
        }
        Ok(RsaKeyPair { parts })
    }

    /// The pairwise test of SP 800-56B section 6.4.1.1, as
    /// `ossl_rsa_sp800_56b_pairwise_test`: `(2^e)^d = 2 mod n`.
    fn pairwise_test<E>(&self) -> Result<(), RsaKeyError<E>> {
        let RsaParts { n, e, d, .. } = &self.parts;
        let modulus =
            Modulus::new(n).map_err(|_| RsaKeyError::PairwiseTestFailure)?;
        let k = BigUint::from(PAIRWISE_BASE);
        let c = modulus.residue_vartime(&k).pow_vartime(e);
        let m = c.pow_ct(d, n.bits());
        if m.to_biguint_vartime() == k {
            Ok(())
        } else {
            Err(RsaKeyError::PairwiseTestFailure)
        }
    }

    /// The key with `dP` replaced, its parts no longer agreeing: for the
    /// tests of a signer's fault check.
    #[cfg(test)]
    pub(crate) fn with_dp_for_tests(mut self, dp: BigUint) -> Self {
        self.parts.dp = dp;
        self
    }

    /// The modulus `n = p q`.
    #[must_use]
    pub fn n(&self) -> &BigUint {
        &self.parts.n
    }

    /// The public exponent `e`.
    #[must_use]
    pub fn e(&self) -> &BigUint {
        &self.parts.e
    }

    /// The private exponent `d`, with `e d = 1 mod lambda(n)`.
    #[must_use]
    pub fn d(&self) -> &BigUint {
        &self.parts.d
    }

    /// The first prime, RFC 8017's `prime1`.
    #[must_use]
    pub fn p(&self) -> &BigUint {
        &self.parts.p
    }

    /// The second prime, `prime2`.
    #[must_use]
    pub fn q(&self) -> &BigUint {
        &self.parts.q
    }

    /// `dP = d mod (p - 1)`, `exponent1`.
    #[must_use]
    pub fn dp(&self) -> &BigUint {
        &self.parts.dp
    }

    /// `dQ = d mod (q - 1)`, `exponent2`.
    #[must_use]
    pub fn dq(&self) -> &BigUint {
        &self.parts.dq
    }

    /// `qInv = q^-1 mod p`, `coefficient`.
    #[must_use]
    pub fn qinv(&self) -> &BigUint {
        &self.parts.qinv
    }

    /// The primes from the third, empty for a key of two.
    #[must_use]
    pub fn others(&self) -> &[OtherPrime] {
        &self.parts.others
    }

    /// The parts, in RFC 8017's order, as an encoding writes them.
    #[must_use]
    pub fn parts(&self) -> &RsaParts {
        &self.parts
    }
}

/// The primality of the factors of an RSA modulus, the one part of
/// OpenSSL's `RSA_check_key` (`rsa_validate_keypair_multiprime`,
/// `crypto/rsa/rsa_chk.c`) that [`RsaKeyPair::from_parts`] leaves out.
/// Variable time in the factors, as OpenSSL's.
pub trait FactorPrimalityVartime: crate::sealed::Sealed + Vartime {
    /// [`Primality::ProbablyPrime`] when every prime of the key is, by
    /// [`PrimalityVartime::check_prime_vartime`], in their order (`p`, `q`,
    /// then the others); none is tested after a composite.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    fn check_factors_vartime<F, E>(&self, fill: F) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;
}

impl Vartime for RsaKeyPair {}

impl FactorPrimalityVartime for RsaKeyPair {
    fn check_factors_vartime<F, E>(&self, mut fill: F) -> Result<Primality, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let RsaParts { p, q, others, .. } = &self.parts;
        let primes = [p, q].into_iter().chain(others.iter().map(|o| &o.r));
        for prime in primes {
            match prime.check_prime_vartime(&mut fill)? {
                Primality::Composite => return Ok(Primality::Composite),
                Primality::ProbablyPrime => {}
            }
        }
        Ok(Primality::ProbablyPrime)
    }
}

/// Overwrites the secret parts: `d`, the primes and the CRT parts.
impl Wipe for RsaParts {
    fn wipe(&mut self) {
        let RsaParts {
            n: _,
            e: _,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
            others,
        } = self;
        for part in [d, p, q, dp, dq, qinv] {
            part.wipe();
        }
        for other in others {
            other.wipe();
        }
    }
}

/// Overwrites the prime, its exponent and its coefficient.
impl Wipe for OtherPrime {
    fn wipe(&mut self) {
        let OtherPrime { r, d, t } = self;
        for part in [r, d, t] {
            part.wipe();
        }
    }
}

/// Wipes the value (`Wipe`).
impl Drop for OtherPrime {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Wipes the value (`Wipe`).
impl Drop for RsaParts {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Overwrites the secret parts ([`RsaParts`]'s `Wipe`).
impl Wipe for RsaKeyPair {
    fn wipe(&mut self) {
        self.parts.wipe();
    }
}

/// Wipes the value (`Wipe`).
impl Drop for RsaKeyPair {
    fn drop(&mut self) {
        self.wipe();
    }
}

mod multiprime;

#[cfg(test)]
pub(crate) mod tests;
