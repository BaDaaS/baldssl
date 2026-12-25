//! RSA key pairs of two primes, as OpenSSL generates them for keys of at
//! least 2048 bits with a public exponent above `2^16`
//! (`ossl_rsa_sp800_56b_generate_key`, `crypto/rsa/rsa_sp800_56b_gen.c`;
//! [SP 800-56B Rev. 2][sp800-56b], section 6.3.1.1).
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
        }
    }
}

impl<E> From<RsaPrimesError<E>> for RsaKeyError<E> {
    fn from(e: RsaPrimesError<E>) -> Self {
        RsaKeyError::Primes(e)
    }
}

/// An RSA key pair of two primes; see the module documentation.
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

/// What an RSA key's generation takes: its size and its public exponent,
/// OpenSSL's `rsa_keygen_bits` and `rsa_keygen_pubexp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaKeyParameters {
    /// The size of `n`, in bits.
    pub bits: usize,
    /// The public exponent `e`.
    pub e: BigUint,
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
    /// `rsa_multiprime_keygen` with two primes: `d` modulo `phi(n)`.
    Multiprime,
}

impl Generation {
    /// The generation OpenSSL uses: [`Generation::Fips186`] from
    /// [`FIPS_MIN_BITS`] bits with `e` above `2^16`.
    #[must_use]
    pub fn of(parameters: &RsaKeyParameters) -> Self {
        if parameters.bits >= FIPS_MIN_BITS
            && parameters.e.bits() > SMALL_E_BITS
        {
            Generation::Fips186
        } else {
            Generation::Multiprime
        }
    }
}

/// A key of two primes, of `parameters.bits` bits and public exponent
/// `parameters.e`, as OpenSSL's `rsa_keygen` chooses (`crypto/rsa/rsa_gen.c`,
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
        let RsaKeyParameters { bits, e } = parameters;
        match Generation::of(parameters) {
            Generation::Fips186 => fips_vartime(*bits, e, &mut fill, progress),
            Generation::Multiprime => {
                multiprime::two_primes_vartime(*bits, e, &mut fill, progress)
            }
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
            Derivation::Key(key) => break key,
            Derivation::SmallExponent => {}
        }
    };
    key.pairwise_test()?;
    Ok(key)
}

/// The parts of an RSA private key of two primes, RFC 8017's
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
        })
    }
}

/// `lcm(p - 1, q - 1) = (p - 1)(q - 1) / gcd(p - 1, q - 1)`, Carmichael's
/// `lambda(pq)`, from `p - 1` and `q - 1`; `None` when both are zero.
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
    /// The key.
    Key(RsaKeyPair),
    /// `d` is too small.
    SmallExponent,
}

impl RsaKeyPair {
    /// The key of primes `p` and `q` (in that order, `p > q` as OpenSSL puts
    /// them) and `e`: `n = p q`, `d = e^-1` modulo `modulus`, `dP = d mod (p -
    /// 1)`, `dQ = d mod (q - 1)` and `qInv = q^-1 mod p`. The arithmetic on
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
        e: &BigUint,
        modulus: ExponentModulus,
    ) -> Result<RsaKeyPair, RsaKeyError<E>> {
        let one = BigUint::one();
        let p1 = p.sub_vartime_opt(&one).ok_or(RsaKeyError::NoInverse)?;
        let q1 = q.sub_vartime_opt(&one).ok_or(RsaKeyError::NoInverse)?;
        let n = p.mul_vartime(&q);
        // A width every value fits, with the spare limb the constant-time
        // operations need: the modulus's limbs and one.
        let width = n.bits().div_ceil(LIMB_BITS).saturating_add(1);
        let fixed = |x: &BigUint| {
            Fixed::from_biguint_opt(x, width).ok_or(RsaKeyError::NoInverse)
        };
        let (fp, fq, fp1, fq1) =
            (fixed(&p)?, fixed(&q)?, fixed(&p1)?, fixed(&q1)?);
        if p1.is_zero().to_bool_vartime() || q1.is_zero().to_bool_vartime() {
            return Err(RsaKeyError::NoInverse);
        }
        let phi = fixed(&p1.mul_vartime(&q1))?;
        let m = match modulus {
            ExponentModulus::Carmichael => {
                phi.div_exact_ct(&Fixed::gcd_ct(&fp1, &fq1))
            }
            ExponentModulus::Euler => phi,
        };
        let (d, d_exists) = Fixed::inverse_ct(&fixed(e)?.rem_ct(&m), &m);
        let (qinv, qinv_exists) = Fixed::inverse_ct(&fq.rem_ct(&fp), &fp);
        // Whether the key exists is the one decision made in the open.
        if !(d_exists & qinv_exists).to_bool_vartime() {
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
        let key = Self::derive(p, q, e, ExponentModulus::Carmichael)?;
        if key.parts.d.bits() <= nbits / 2 {
            return Ok(Derivation::SmallExponent);
        }
        Ok(Derivation::Key(key))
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
        } = &parts;
        let one = BigUint::one();
        if !e.bit_vartime(0) || *e == one {
            return Err(RsaKeyCheck::BadE);
        }
        let positive = |x: &BigUint| !x.is_zero().to_bool_vartime();
        let p1 = p
            .sub_vartime_opt(&one)
            .filter(positive)
            .ok_or(RsaKeyCheck::PNotPrime)?;
        let q1 = q
            .sub_vartime_opt(&one)
            .filter(positive)
            .ok_or(RsaKeyCheck::QNotPrime)?;
        if p.mul_vartime(q) != *n {
            return Err(RsaKeyCheck::NDoesNotEqualPq);
        }
        let lambda =
            carmichael_opt(&p1, &q1).ok_or(RsaKeyCheck::DeNotCongruentTo1)?;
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
        if qinv >= p || inverse != Ok(one) {
            return Err(RsaKeyCheck::IqmpNotInverseOfQ);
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
    /// [`Primality::ProbablyPrime`] when `p` and `q` both are, by
    /// [`PrimalityVartime::check_prime_vartime`]; `q` is not tested when
    /// `p` is composite.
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
        match self.parts.p.check_prime_vartime(&mut fill)? {
            Primality::Composite => Ok(Primality::Composite),
            Primality::ProbablyPrime => self.parts.q.check_prime_vartime(fill),
        }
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
        } = self;
        for part in [d, p, q, dp, dq, qinv] {
            part.wipe();
        }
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
mod tests;
