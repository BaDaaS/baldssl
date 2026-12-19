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
//! An [`RsaKeyPair`] is built only by
//! [`RsaKeyGenerationVartime::generate_vartime`],
//! which derives every part from `p`, `q` and `e`, so the parts agree by
//! construction; and it passes the pairwise test of SP 800-56B section
//! 6.4.1.1, `(2^e)^d = 2 mod n`, as OpenSSL's does.
//!
//! # Secrets and time
//!
//! `Debug` shows only the sizes of `n` and `e`, the pair does not compare
//! (equality on its secret parts would not be constant time), and it is
//! wiped on drop. Generation is variable time, as OpenSSL's, and so are
//! the `gcd` and the inverses of the derivation; the pairwise test's
//! exponentiation by `d` is constant time.
//!
//! [sp800-56b]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Br2.pdf
//! [rfc8017-3.2]: https://www.rfc-editor.org/rfc/rfc8017#section-3.2

use crate::{
    algebra::{
        natural::{NaturalVartime, SemiringVartime},
        neutral::One,
    },
    bignum::{
        BigUint,
        modular::{Modulus, ModulusVartime, ResidueCt, ResidueVartime},
        prime::fips186::{PrimePair, RsaPrimesError, RsaPrimesVartime},
    },
    secret::Wipe,
};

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
    /// The modulus `p q`.
    n: BigUint,
    /// The public exponent.
    e: BigUint,
    /// The private exponent, `e^-1 mod lambda(n)`.
    d: BigUint,
    /// The larger prime.
    p: BigUint,
    /// The smaller prime.
    q: BigUint,
    /// `d mod (p - 1)`.
    dp: BigUint,
    /// `d mod (q - 1)`.
    dq: BigUint,
    /// `q^-1 mod p`.
    qinv: BigUint,
}

impl core::fmt::Debug for RsaKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "RsaKeyPair(n: {} bits, e: {} bits)",
            self.n.bits(),
            self.e.bits()
        )
    }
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

/// The generation of an RSA key pair, as OpenSSL's. Variable time.
pub trait RsaKeyGenerationVartime: Sized {
    /// A key of `nbits` bits with public exponent `e`, as
    /// `ossl_rsa_sp800_56b_generate_key` generates it: the FIPS 186-5
    /// primes ([`RsaPrimesVartime`]), ordered `p > q`, the parts derived
    /// from them (again with new primes while `d` is too small), and the
    /// pairwise test.
    ///
    /// # Errors
    ///
    /// [`RsaKeyError::Primes`] with the primes' errors (the key size, the
    /// exponent, the randomness), [`RsaKeyError::NoInverse`] and
    /// [`RsaKeyError::PairwiseTestFailure`] as OpenSSL.
    fn generate_vartime<F, E>(
        nbits: usize,
        e: &BigUint,
        fill: F,
    ) -> Result<Self, RsaKeyError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>;
}

impl RsaKeyGenerationVartime for RsaKeyPair {
    fn generate_vartime<F, E>(
        nbits: usize,
        e: &BigUint,
        mut fill: F,
    ) -> Result<Self, RsaKeyError<E>>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let key = loop {
            let pair = PrimePair::generate_vartime(nbits, e, &mut fill)?;
            let (p, q) = if pair.p < pair.q {
                (pair.q, pair.p)
            } else {
                (pair.p, pair.q)
            };
            match Self::from_primes(p, q, e, nbits)? {
                Derivation::Key(key) => break key,
                Derivation::SmallExponent => {}
            }
        };
        key.pairwise_test()?;
        Ok(key)
    }
}

impl RsaKeyPair {
    /// `ossl_rsa_sp800_56b_derive_params_from_pq`: `d`, `n` and the CRT
    /// parts from primes `p > q`.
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
        let one = BigUint::one();
        let p1 = p.sub_vartime_opt(&one).ok_or(RsaKeyError::NoInverse)?;
        let q1 = q.sub_vartime_opt(&one).ok_or(RsaKeyError::NoInverse)?;
        // lcm(p - 1, q - 1) = (p - 1)(q - 1) / gcd(p - 1, q - 1).
        let lambda = p1
            .mul_vartime(&q1)
            .div_rem_vartime(&p1.gcd_vartime(&q1))
            .map_err(|_| RsaKeyError::NoInverse)?
            .0;
        let d = e
            .inverse_mod_vartime_opt(&lambda)
            .ok_or(RsaKeyError::NoInverse)?;
        if d.bits() <= nbits / 2 {
            return Ok(Derivation::SmallExponent);
        }
        // Moduli that are zero (p or q of 1) have no remainder: no key.
        let dp = d.rem_vartime(&p1).map_err(|_| RsaKeyError::NoInverse)?;
        let dq = d.rem_vartime(&q1).map_err(|_| RsaKeyError::NoInverse)?;
        let qinv = q
            .inverse_mod_vartime_opt(&p)
            .ok_or(RsaKeyError::NoInverse)?;
        Ok(Derivation::Key(RsaKeyPair {
            n: p.mul_vartime(&q),
            e: e.clone(),
            d,
            p,
            q,
            dp,
            dq,
            qinv,
        }))
    }

    /// The pairwise test of SP 800-56B section 6.4.1.1, as
    /// `ossl_rsa_sp800_56b_pairwise_test`: `(2^e)^d = 2 mod n`.
    fn pairwise_test<E>(&self) -> Result<(), RsaKeyError<E>> {
        let modulus = Modulus::new(&self.n)
            .map_err(|_| RsaKeyError::PairwiseTestFailure)?;
        let k = BigUint::from(PAIRWISE_BASE);
        let c = modulus.residue_vartime(&k).pow_vartime(&self.e);
        let m = c.pow_ct(&self.d, self.n.bits());
        if m.to_biguint_vartime() == k {
            Ok(())
        } else {
            Err(RsaKeyError::PairwiseTestFailure)
        }
    }

    /// The modulus `n = p q`.
    #[must_use]
    pub fn n(&self) -> &BigUint {
        &self.n
    }

    /// The public exponent `e`.
    #[must_use]
    pub fn e(&self) -> &BigUint {
        &self.e
    }

    /// The private exponent `d = e^-1 mod lambda(n)`.
    #[must_use]
    pub fn d(&self) -> &BigUint {
        &self.d
    }

    /// The larger prime, RFC 8017's `prime1`.
    #[must_use]
    pub fn p(&self) -> &BigUint {
        &self.p
    }

    /// The smaller prime, `prime2`.
    #[must_use]
    pub fn q(&self) -> &BigUint {
        &self.q
    }

    /// `dP = d mod (p - 1)`, `exponent1`.
    #[must_use]
    pub fn dp(&self) -> &BigUint {
        &self.dp
    }

    /// `dQ = d mod (q - 1)`, `exponent2`.
    #[must_use]
    pub fn dq(&self) -> &BigUint {
        &self.dq
    }

    /// `qInv = q^-1 mod p`, `coefficient`.
    #[must_use]
    pub fn qinv(&self) -> &BigUint {
        &self.qinv
    }
}

/// Overwrites the secret parts: `d`, the primes and the CRT parts.
impl Wipe for RsaKeyPair {
    fn wipe(&mut self) {
        let RsaKeyPair {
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
impl Drop for RsaKeyPair {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests;
