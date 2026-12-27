//! ML-KEM, the Module-Lattice-Based Key-Encapsulation Mechanism of [FIPS
//! 203]: ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
//!
//! The scheme is K-PKE (Algorithms 13 to 15), a public-key encryption over
//! the module $R_q^k$ of [`crate::lattice::mlkem`]'s ring, made into a KEM by
//! the Fujisaki-Okamoto transform with implicit rejection (Algorithms 16 to
//! 18): decapsulation re-encrypts the message it recovers and, when the
//! result is not the ciphertext, returns $J(z \| c)$ instead of the key,
//! chosen without a branch.
//!
//! - A parameter set is a type, [`MlKem`] with $k$, $\eta_1$, $d_u$ and $d_v$
//!   as const parameters: [`MlKem512`], [`MlKem768`] and [`MlKem1024`]
//!   (Table 2). $\eta_2 = 2$ in all three.
//! - The seed $d \| z$ of a key pair is a [`Seed`]; the keys and the
//!   ciphertext are types, each decoded once with the input checks of
//!   section 7: an [`EncapsulationKey`] passes the modulus check, a
//!   [`DecapsulationKey`] the hash check, and every encoding has its length.
//! - The secrets (the seed, the shared secret, the decapsulation key) are
//!   wiped when dropped.
//!
//! The functions of section 4.1 are SHA-3 and SHAKE ([FIPS 202]): $H$ is
//! SHA3-256, $G$ SHA3-512 split into halves, $J$ the first 32 bytes of
//! SHAKE256, $\mathrm{PRF}_\eta$ the first $64 \eta$ bytes of SHAKE256, and
//! the XOF of `SampleNTT` SHAKE128. Every encoding is a byte string in the
//! standard's order; a polynomial packs its coefficients least significant
//! bit first.
//!
//! [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final

#![allow(
    clippy::indexing_slicing,
    reason = "every range is within an encoding whose length the decoder \
              checked, or within the parameter set's own fixed sizes"
)]
#![allow(
    clippy::arithmetic_side_effects,
    reason = "the operators on polynomials are those of a ring and cannot \
              overflow; the length arithmetic is on the parameter set's \
              small constants"
)]

use baldssl_core::{
    der::syntax::ObjectId,
    encoding::{Decodable, Encodable},
};
use baldssl_math::{
    algebra::neutral::Zero,
    ct::{self, Choice, ConstantTime, CtEq},
    lattice::{
        module::{Matrix, Vector},
        rounding::Compressed,
        sample::SampleUniformVartime,
    },
    secret::{SecretBytes, Wipe},
};

use crate::{
    hash::{Digest, Sha3_256, Sha3_512, Shake128, Shake256, Xof},
    lattice::{
        DEGREE,
        mlkem::{
            MlKemModulus, NttMlKem, PolyMlKem, SAMPLE_NTT_BITS,
            SAMPLE_NTT_STRIDE,
        },
    },
    randomness::Randomness,
};

#[cfg(test)]
mod tests;

/// The bytes of $d$, $z$, a message, $\rho$ and a shared secret: 32
/// ([FIPS 203] section 2.4.4 and Algorithm 19).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
pub const SEED_BYTES: usize = 32;

/// The bytes of a [`Seed`], $d \| z$: 64.
pub const KEY_SEED_BYTES: usize = 2 * SEED_BYTES;

/// The bytes of a polynomial encoded at 12 bits, $32 \cdot 12$
/// ($\mathrm{ByteEncode}_{12}$, [FIPS 203] Algorithm 5).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
const POLY_BYTES: usize = 384;

/// $\eta_2 = 2$, in every parameter set ([FIPS 203] Table 2).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
const ETA2: usize = 2;

/// The bytes of $\mathrm{PRF}_{\eta_2}$, $64 \eta_2$.
const ETA2_BYTES: usize = 64 * ETA2;

/// The first output length of the stream of `SampleNTT`: three blocks of
/// SHAKE128's 168-byte rate ([FIPS 202] section 6.2), which almost always
/// hold the 256 accepted candidates. The stream squeezes more when they
/// do not.
///
/// [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
const XOF_FIRST_BYTES: usize = 3 * 168;

/// ML-KEM with $k$ (`K`), $\eta_1$ (`ETA1`, with `ETA1_BYTES` $= 64
/// \eta_1$, checked at compile time), $d_u$ (`DU`) and $d_v$ (`DV`). Not
/// inhabited: a parameter set, whose functions make keys.
#[derive(Debug, Clone, Copy)]
pub enum MlKem<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> {}

/// ML-KEM-512 ([FIPS 203] Table 2): $k = 2$, $\eta_1 = 3$, $d_u = 10$,
/// $d_v = 4$.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
pub type MlKem512 = MlKem<2, 3, 192, 10, 4>;

/// ML-KEM-768 ([FIPS 203] Table 2): $k = 3$, $\eta_1 = 2$, $d_u = 10$,
/// $d_v = 4$.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
pub type MlKem768 = MlKem<3, 2, 128, 10, 4>;

/// ML-KEM-1024 ([FIPS 203] Table 2): $k = 4$, $\eta_1 = 2$, $d_u = 11$,
/// $d_v = 5$.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
pub type MlKem1024 = MlKem<4, 2, 128, 11, 5>;

/// Why bytes are not an ML-KEM seed, key or ciphertext, or why a key could
/// not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlKemError {
    /// The bytes do not have the parameter set's length.
    Length {
        /// The bytes expected.
        expected: usize,
        /// The bytes given.
        actual: usize,
    },
    /// A coefficient of the encapsulation key is $q$ or more: the modulus
    /// check of [FIPS 203] section 7.2 fails.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    Modulus,
    /// The hash a decapsulation key stores is not the hash of the
    /// encapsulation key it holds: the hash check of [FIPS 203] section 7.3
    /// fails.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    Hash,
    /// The source of randomness failed.
    Randomness(crate::randomness::RandomnessError),
}

impl core::fmt::Display for MlKemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MlKemError::Length { expected, actual } => {
                write!(f, "{actual} bytes where {expected} are expected")
            }
            MlKemError::Modulus => {
                f.write_str("an encapsulation key coefficient is not below q")
            }
            MlKemError::Hash => {
                f.write_str("the decapsulation key's hash does not match")
            }
            MlKemError::Randomness(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for MlKemError {}

impl From<crate::randomness::RandomnessError> for MlKemError {
    fn from(e: crate::randomness::RandomnessError) -> Self {
        MlKemError::Randomness(e)
    }
}

/// `id-alg-ml-kem-512`, 2.16.840.1.101.3.4.4.1, in NIST's [Computer
/// Security Objects Register][csor] (the KEMs arc, 2.16.840.1.101.3.4.4).
///
/// [csor]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
pub const ID_ALG_ML_KEM_512: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01,
]);

/// `id-alg-ml-kem-768`, 2.16.840.1.101.3.4.4.2, in NIST's [Computer
/// Security Objects Register][csor].
///
/// [csor]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
pub const ID_ALG_ML_KEM_768: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
]);

/// `id-alg-ml-kem-1024`, 2.16.840.1.101.3.4.4.3, in NIST's [Computer
/// Security Objects Register][csor].
///
/// [csor]: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
pub const ID_ALG_ML_KEM_1024: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
]);

/// One of ML-KEM's parameter sets, chosen at run time: the run-time
/// representation of the three types [`MlKem512`], [`MlKem768`] and
/// [`MlKem1024`], whose eliminator is [`ParameterSet::with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// ML-KEM-512.
    MlKem512,
    /// ML-KEM-768.
    MlKem768,
    /// ML-KEM-1024.
    MlKem1024,
}

/// A computation over an ML-KEM parameter set, which
/// [`ParameterSet::with`] runs on the set a run-time value names: the
/// polymorphic function of the eliminator, a trait so that it can quantify
/// over the set's const parameters.
pub trait WithMlKem {
    /// What the computation gives.
    type Output;

    /// Runs on the parameter set [`MlKem`]`<K, ETA1, ETA1_BYTES, DU, DV>`.
    fn run<
        const K: usize,
        const ETA1: usize,
        const ETA1_BYTES: usize,
        const DU: u32,
        const DV: u32,
    >(
        self,
    ) -> Self::Output;
}

impl ParameterSet {
    /// Every parameter set, in the order of [FIPS 203] Table 2.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    pub const ALL: [ParameterSet; 3] = [
        ParameterSet::MlKem512,
        ParameterSet::MlKem768,
        ParameterSet::MlKem1024,
    ];

    /// Every name OpenSSL's default provider gives this parameter set, in
    /// its order: `PROV_NAMES_ML_KEM_*` in
    /// `providers/implementations/include/prov/names.h`, the same in 3.5.0
    /// and on master, the object identifier last.
    #[must_use]
    pub fn names(self) -> &'static [&'static str] {
        match self {
            ParameterSet::MlKem512 => &[
                "ML-KEM-512",
                "MLKEM512",
                "id-alg-ml-kem-512",
                "2.16.840.1.101.3.4.4.1",
            ],
            ParameterSet::MlKem768 => &[
                "ML-KEM-768",
                "MLKEM768",
                "id-alg-ml-kem-768",
                "2.16.840.1.101.3.4.4.2",
            ],
            ParameterSet::MlKem1024 => &[
                "ML-KEM-1024",
                "MLKEM1024",
                "id-alg-ml-kem-1024",
                "2.16.840.1.101.3.4.4.3",
            ],
        }
    }

    /// The name OpenSSL prints for the parameter set: the first of
    /// [`ParameterSet::names`].
    #[must_use]
    pub fn name(self) -> &'static str {
        // Every list above has a first name.
        self.names().first().copied().unwrap_or_default()
    }

    /// Looks a parameter set up by any of its OpenSSL names
    /// ([`ParameterSet::names`]), ignoring ASCII case.
    #[must_use]
    pub fn from_name_opt(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
    }

    /// The parameter set's object identifier.
    #[must_use]
    pub fn oid(self) -> ObjectId {
        match self {
            ParameterSet::MlKem512 => ID_ALG_ML_KEM_512,
            ParameterSet::MlKem768 => ID_ALG_ML_KEM_768,
            ParameterSet::MlKem1024 => ID_ALG_ML_KEM_1024,
        }
    }

    /// The parameter set an object identifier names: the inverse of
    /// [`ParameterSet::oid`].
    #[must_use]
    pub fn from_oid_opt(oid: &ObjectId) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.oid() == *oid)
    }

    /// Runs `computation` on the parameter set this value names: the only
    /// place a run-time ML-KEM name becomes a type, as
    /// [`crate::hash::Algorithm::with`] is for digests.
    pub fn with<W>(self, computation: W) -> W::Output
    where
        W: WithMlKem,
    {
        match self {
            ParameterSet::MlKem512 => computation.run::<2, 3, 192, 10, 4>(),
            ParameterSet::MlKem768 => computation.run::<3, 2, 128, 10, 4>(),
            ParameterSet::MlKem1024 => computation.run::<4, 2, 128, 11, 5>(),
        }
    }
}

/// The length check every decoder starts with.
fn check_length(bytes: &[u8], expected: usize) -> Result<(), MlKemError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(MlKemError::Length {
            expected,
            actual: bytes.len(),
        })
    }
}

/// $H$, SHA3-256 of the concatenated parts.
fn h(parts: &[&[u8]]) -> Vec<u8> {
    Sha3_256::digest_parts(parts)
}

/// $G$, SHA3-512 of the concatenated parts: 64 bytes, whose two halves the
/// callers take apart. Secret: it holds $\sigma$, or $K$ and $r$.
fn g(parts: &[&[u8]]) -> SecretBytes {
    SecretBytes::new(Sha3_512::digest_parts(parts))
}

/// $J$, the first 32 bytes of SHAKE256 of the concatenated parts.
fn j(parts: &[&[u8]]) -> SecretBytes {
    let mut x = Shake256::new();
    for part in parts {
        x.update(part);
    }
    SecretBytes::new(x.finalize_xof(SEED_BYTES))
}

/// $\mathrm{PRF}_\eta(s, b)$, the first $64 \eta$ (`BYTES`) bytes of
/// SHAKE256 of $s \| b$ ([FIPS 203] section 4.1).
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
fn prf<const BYTES: usize>(s: &[u8], b: u8) -> [u8; BYTES] {
    let mut x = Shake256::new();
    x.update(s);
    x.update(&[b]);
    let mut out = [0u8; BYTES];
    out.copy_from_slice(&x.finalize_xof(BYTES));
    out
}

/// The centred binomial polynomials of $\mathrm{PRF}$ on a seed, with the
/// counter $N$ of [FIPS 203] Algorithms 13 and 14, which counts every call.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
struct Noise<'a> {
    /// $\sigma$ or $r$.
    seed: &'a [u8],
    /// $N$, the next counter byte.
    counter: u8,
}

impl Noise<'_> {
    /// $\mathrm{SamplePolyCBD}_\eta(\mathrm{PRF}_\eta(s, N))$, then $N + 1$.
    fn poly<const ETA: usize, const BYTES: usize>(&mut self) -> PolyMlKem {
        let p = PolyMlKem::sample_cbd::<ETA, BYTES>(&prf::<BYTES>(
            self.seed,
            self.counter,
        ));
        // At most 2k + 1 = 9 calls: the counter never wraps.
        self.counter = self.counter.wrapping_add(1);
        p
    }
}

/// The stream of SHAKE128 on an input, read a byte at a time. An output of
/// SHAKE128 is a prefix of every longer output on the same input ([FIPS
/// 202] section 6.2), so when the bytes squeezed run out the stream squeezes
/// twice as many from the start and reads on.
///
/// [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
struct XofStream {
    /// The input.
    input: Vec<u8>,
    /// The bytes squeezed.
    squeezed: Vec<u8>,
    /// The next byte to read.
    at: usize,
}

impl XofStream {
    /// The next byte of the stream.
    fn next_byte(&mut self) -> u8 {
        if self.at == self.squeezed.len() {
            let len = (2 * self.squeezed.len()).max(XOF_FIRST_BYTES);
            self.squeezed = Shake128::digest_xof(&self.input, len);
        }
        let b = self.squeezed[self.at];
        self.at += 1;
        b
    }
}

/// An index below $k \le 4$, as the byte the standard appends to $\rho$ or
/// to $d$.
fn index_byte(i: usize) -> u8 {
    // i <= K <= 4: the conversion never fails, so the 0 is never taken.
    u8::try_from(i).unwrap_or(0)
}

/// $\hat{A}$, the $k \times k$ matrix sampled from $\rho$: entry $(i, j)$ is
/// $\mathrm{SampleNTT}(\rho \| j \| i)$ ([FIPS 203] Algorithm 13, lines 3 to
/// 7). Variable time, in public data only.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
fn matrix<const K: usize>(rho: &[u8]) -> Matrix<NttMlKem, K, K> {
    Matrix::from(core::array::from_fn(|i| {
        core::array::from_fn(|jj| {
            let mut input = rho.to_vec();
            input.push(index_byte(jj));
            input.push(index_byte(i));
            let mut stream = XofStream {
                input,
                squeezed: Vec::new(),
                at: 0,
            };
            NttMlKem::sample_uniform_vartime::<
                SAMPLE_NTT_BITS,
                SAMPLE_NTT_STRIDE,
                _,
            >(|| stream.next_byte())
        })
    }))
}

/// The concatenated 12-bit encodings of a vector's entries.
fn encode_vector<const K: usize>(v: &Vector<NttMlKem, K>) -> Vec<u8> {
    v.entries().iter().flat_map(Encodable::encode).collect()
}

/// The 64 bytes $d \| z$ a key pair is made from ([FIPS 203] Algorithm 16):
/// $d$ seeds K-PKE's keys, $z$ the key implicit rejection derives. Secret:
/// shown as `Seed(..)`, compared in constant time, wiped when dropped.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
pub struct Seed(SecretBytes);

impl Seed {
    /// The seed $d \| z$.
    #[must_use]
    pub fn new(d: &[u8; SEED_BYTES], z: &[u8; SEED_BYTES]) -> Self {
        let mut bytes = SecretBytes::new(vec![0; KEY_SEED_BYTES]);
        bytes.expose_mut()[..SEED_BYTES].copy_from_slice(d);
        bytes.expose_mut()[SEED_BYTES..].copy_from_slice(z);
        Seed(bytes)
    }

    /// 64 bytes drawn from `randomness`, as $\mathrm{ML\text{-}KEM.KeyGen}$
    /// draws $d$ and $z$ ([FIPS 203] Algorithm 19).
    ///
    /// # Errors
    ///
    /// [`MlKemError::Randomness`] when `randomness` fails.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    pub fn generate<R>(randomness: &mut R) -> Result<Self, MlKemError>
    where
        R: Randomness,
    {
        let mut bytes = SecretBytes::new(vec![0; KEY_SEED_BYTES]);
        randomness.fill(bytes.expose_mut())?;
        Ok(Seed(bytes))
    }

    /// The 64 bytes $d \| z$, secret.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }

    /// $d$.
    fn d(&self) -> &[u8] {
        &self.0.expose()[..SEED_BYTES]
    }

    /// $z$.
    fn z(&self) -> &[u8] {
        &self.0.expose()[SEED_BYTES..]
    }
}

/// 64 bytes, $d \| z$.
impl TryFrom<&[u8]> for Seed {
    type Error = MlKemError;

    fn try_from(bytes: &[u8]) -> Result<Self, MlKemError> {
        check_length(bytes, KEY_SEED_BYTES)?;
        Ok(Seed(SecretBytes::new(bytes.to_vec())))
    }
}

impl baldssl_math::sealed::Sealed for Seed {}

impl ConstantTime for Seed {}

impl CtEq for Seed {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl core::fmt::Debug for Seed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Seed(..)")
    }
}

/// Overwrites the 64 bytes.
impl Wipe for Seed {
    fn wipe(&mut self) {
        self.0.wipe();
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// $\hat{\mathbf{s}}$, K-PKE's secret vector in the transform's image: the
/// decapsulation key's secret, decoded once. Wiped when dropped.
struct SecretVector<const K: usize>(Vector<NttMlKem, K>);

/// Overwrites every entry with zero.
impl<const K: usize> Wipe for SecretVector<K> {
    fn wipe(&mut self) {
        self.0 = Vector::from([NttMlKem::zero(); K]);
        core::hint::black_box(&self.0);
    }
}

impl<const K: usize> Drop for SecretVector<K> {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// An ML-KEM encapsulation key, public: $\hat{\mathbf{t}}$, decoded once
/// with the modulus check, and the encoding $\mathrm{ByteEncode}_{12}
/// (\hat{\mathbf{t}}) \| \rho$, $384 k + 32$ bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulationKey<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> {
    /// $\hat{\mathbf{t}}$.
    t_hat: Vector<NttMlKem, K>,
    /// The encoding; $\rho$ is its last 32 bytes.
    bytes: Vec<u8>,
}

/// An ML-KEM decapsulation key, secret: the encoding $\mathrm{dk_{PKE}} \|
/// \mathrm{ek} \| H(\mathrm{ek}) \| z$, $768 k + 96$ bytes, decoded once
/// with the hash check. Shown as `DecapsulationKey(..)`, wiped when
/// dropped.
pub struct DecapsulationKey<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> {
    /// The encoding, kept as given.
    bytes: SecretBytes,
    /// $\hat{\mathbf{s}}$, decoded from the first $384 k$ bytes.
    s_hat: SecretVector<K>,
    /// The encapsulation key it holds.
    ek: EncapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>,
}

/// An ML-KEM ciphertext $c_1 \| c_2$, $32 (d_u k + d_v)$ bytes, and its
/// compressed polynomials $\mathbf{u}$ and $v$, decoded once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> {
    /// $\mathrm{Compress}_{d_u}(\mathbf{u})$, $k$ entries.
    u: Vec<Compressed<DU, DEGREE>>,
    /// $\mathrm{Compress}_{d_v}(v)$.
    v: Compressed<DV, DEGREE>,
    /// $c_1 \| c_2$.
    bytes: Vec<u8>,
}

impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> MlKem<K, ETA1, ETA1_BYTES, DU, DV>
{
    /// The bytes of an encapsulation key, $384 k + 32$.
    pub const EK_BYTES: usize = POLY_BYTES * K + SEED_BYTES;

    /// The bytes of a decapsulation key, $768 k + 96$.
    pub const DK_BYTES: usize = 2 * POLY_BYTES * K + 3 * SEED_BYTES;

    /// The bytes of a ciphertext, $32 (d_u k + d_v)$.
    pub const CT_BYTES: usize =
        Compressed::<DU, DEGREE>::BYTES * K + Compressed::<DV, DEGREE>::BYTES;

    /// $\mathrm{ML\text{-}KEM.KeyGen\_internal}(d, z)$ ([FIPS 203]
    /// Algorithm 16, with K-PKE.KeyGen, Algorithm 13): the key pair of a
    /// seed, deterministically.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    #[must_use]
    pub fn key_pair(
        seed: &Seed,
    ) -> (
        EncapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>,
        DecapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>,
    ) {
        // Algorithm 13, line 1: G(d || k), the domain separation by k that
        // the final standard added to the draft's G(d).
        let rho_sigma = g(&[seed.d(), &[index_byte(K)]]);
        Self::key_pair_from(&rho_sigma, seed.z())
    }

    /// K-PKE.KeyGen from line 2 of [FIPS 203] Algorithm 13 on, given
    /// $(\rho, \sigma)$, 64 bytes, and the rest of Algorithm 16 with $z$.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    fn key_pair_from(
        rho_sigma: &SecretBytes,
        z: &[u8],
    ) -> (
        EncapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>,
        DecapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>,
    ) {
        let () = const {
            assert!(ETA1_BYTES == 64 * ETA1, "ETA1_BYTES = 64 eta1");
        };
        let (rho, sigma) = rho_sigma.expose().split_at(SEED_BYTES);
        let a_hat = matrix::<K>(rho);
        let mut noise = Noise {
            seed: sigma,
            counter: 0,
        };
        let s: Vector<PolyMlKem, K> =
            Vector::from(core::array::from_fn(|_| {
                noise.poly::<ETA1, ETA1_BYTES>()
            }));
        let e: Vector<PolyMlKem, K> =
            Vector::from(core::array::from_fn(|_| {
                noise.poly::<ETA1, ETA1_BYTES>()
            }));
        let s_hat = SecretVector(Vector::<NttMlKem, K>::from(s));
        let t_hat = a_hat * s_hat.0 + Vector::<NttMlKem, K>::from(e);
        let mut ek_bytes = encode_vector(&t_hat);
        ek_bytes.extend_from_slice(rho);
        let ek_hash = h(&[&ek_bytes]);
        let dk_pke = SecretBytes::new(encode_vector(&s_hat.0));
        // The exact capacity, so that no growth leaves a copy behind.
        let mut all = Vec::with_capacity(Self::DK_BYTES);
        all.extend_from_slice(dk_pke.expose());
        all.extend_from_slice(&ek_bytes);
        all.extend_from_slice(&ek_hash);
        all.extend_from_slice(z);
        let dk_bytes = SecretBytes::new(all);
        let ek = EncapsulationKey {
            t_hat,
            bytes: ek_bytes,
        };
        let dk = DecapsulationKey {
            bytes: dk_bytes,
            s_hat,
            ek: ek.clone(),
        };
        (ek, dk)
    }

    /// $\mathrm{ML\text{-}KEM.KeyGen}$ ([FIPS 203] Algorithm 19): a seed
    /// drawn from `randomness` and its key pair. The seed is the form
    /// OpenSSL stores a private key in.
    ///
    /// # Errors
    ///
    /// [`MlKemError::Randomness`] when `randomness` fails.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    pub fn generate<R>(
        randomness: &mut R,
    ) -> Result<
        (
            Seed,
            EncapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>,
            DecapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>,
        ),
        MlKemError,
    >
    where
        R: Randomness,
    {
        let seed = Seed::generate(randomness)?;
        let (ek, dk) = Self::key_pair(&seed);
        Ok((seed, ek, dk))
    }
}

impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> EncapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>
{
    /// $\rho$, the seed of $\hat{A}$: the last 32 bytes of the encoding.
    fn rho(&self) -> &[u8] {
        &self.bytes[POLY_BYTES * K..]
    }

    /// K-PKE.Encrypt ([FIPS 203] Algorithm 14) of the message `m`, 32
    /// bytes, under the randomness `r`, 32 bytes.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    #[allow(
        clippy::many_single_char_names,
        reason = "m, r, y, u and v are the names of FIPS 203 Algorithm 14, \
                  which the function follows line by line"
    )]
    fn encrypt(
        &self,
        m: &[u8],
        r: &[u8],
    ) -> Ciphertext<K, ETA1, ETA1_BYTES, DU, DV> {
        let a_hat = matrix::<K>(self.rho());
        let mut noise = Noise {
            seed: r,
            counter: 0,
        };
        let y: Vector<PolyMlKem, K> =
            Vector::from(core::array::from_fn(|_| {
                noise.poly::<ETA1, ETA1_BYTES>()
            }));
        let e1: Vector<PolyMlKem, K> =
            Vector::from(core::array::from_fn(|_| {
                noise.poly::<ETA2, ETA2_BYTES>()
            }));
        let e2 = noise.poly::<ETA2, ETA2_BYTES>();
        let y_hat = Vector::<NttMlKem, K>::from(y);
        let u = Vector::<PolyMlKem, K>::from(a_hat.transpose() * y_hat) + e1;
        // Every 32 bytes are the encoding of a polynomial compressed to one
        // bit, and m is 32 bytes (its callers' types): decoding cannot fail,
        // and the zero polynomial is never taken.
        let mu = Compressed::<1, DEGREE>::decode(m).map_or_else(
            |_| PolyMlKem::zero(),
            |c| c.decompress::<MlKemModulus>(),
        );
        let v = PolyMlKem::from(self.t_hat.dot(&y_hat)) + e2 + mu;
        let u: Vec<Compressed<DU, DEGREE>> =
            u.entries().iter().map(PolyMlKem::compress::<DU>).collect();
        let v = v.compress::<DV>();
        let mut bytes =
            Vec::with_capacity(MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::CT_BYTES);
        for u_i in &u {
            bytes.extend_from_slice(&u_i.encode());
        }
        bytes.extend_from_slice(&v.encode());
        Ciphertext { u, v, bytes }
    }

    /// $\mathrm{ML\text{-}KEM.Encaps\_internal}$ ([FIPS 203] Algorithm 17):
    /// with $(K, r) = G(m \| H(\mathrm{ek}))$, the shared secret $K$ and the
    /// encryption of `m` under $r$. Deterministic in `m`;
    /// [`EncapsulationKey::encapsulate`] draws `m`.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    #[must_use]
    pub fn encapsulate_with(
        &self,
        m: &[u8; SEED_BYTES],
    ) -> (SecretBytes, Ciphertext<K, ETA1, ETA1_BYTES, DU, DV>) {
        self.encapsulate_message(m)
    }

    /// [`EncapsulationKey::encapsulate_with`] on a message of 32 bytes.
    fn encapsulate_message(
        &self,
        m: &[u8],
    ) -> (SecretBytes, Ciphertext<K, ETA1, ETA1_BYTES, DU, DV>) {
        let key_r = g(&[m, &h(&[&self.bytes])]);
        let (key, r) = key_r.expose().split_at(SEED_BYTES);
        let c = self.encrypt(m, r);
        (SecretBytes::new(key.to_vec()), c)
    }

    /// $\mathrm{ML\text{-}KEM.Encaps}$ ([FIPS 203] Algorithm 20): a shared
    /// secret and its ciphertext, from 32 bytes drawn from `randomness`.
    ///
    /// # Errors
    ///
    /// [`MlKemError::Randomness`] when `randomness` fails.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    pub fn encapsulate<R>(
        &self,
        randomness: &mut R,
    ) -> Result<
        (SecretBytes, Ciphertext<K, ETA1, ETA1_BYTES, DU, DV>),
        MlKemError,
    >
    where
        R: Randomness,
    {
        let mut m = SecretBytes::new(vec![0; SEED_BYTES]);
        randomness.fill(m.expose_mut())?;
        Ok(self.encapsulate_message(m.expose()))
    }
}

/// The encoding, $384 k + 32$ bytes.
impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> Encodable for EncapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// The input checks of $\mathrm{ML\text{-}KEM.Encaps}$ ([FIPS 203] section
/// 7.2): the length, and the modulus check, every coefficient of
/// $\hat{\mathbf{t}}$ below $q$, which the canonical 12-bit decoder makes.
/// The inverse of the encoder on its image.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> Decodable for EncapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>
{
    type Error = MlKemError;

    fn decode(bytes: &[u8]) -> Result<Self, MlKemError> {
        check_length(bytes, MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::EK_BYTES)?;
        let mut entries = [NttMlKem::zero(); K];
        for (entry, chunk) in
            entries.iter_mut().zip(bytes.as_chunks::<POLY_BYTES>().0)
        {
            *entry =
                NttMlKem::decode(chunk).map_err(|_| MlKemError::Modulus)?;
        }
        Ok(EncapsulationKey {
            t_hat: Vector::from(entries),
            bytes: bytes.to_vec(),
        })
    }
}

impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> DecapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>
{
    /// The encapsulation key it holds.
    #[must_use]
    pub fn encapsulation_key(
        &self,
    ) -> &EncapsulationKey<K, ETA1, ETA1_BYTES, DU, DV> {
        &self.ek
    }

    /// The encoding, $768 k + 96$ bytes, secret, exactly as decoded or made.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.bytes.expose()
    }

    /// $H(\mathrm{ek})$, as stored.
    fn ek_hash(&self) -> &[u8] {
        let at = 2 * POLY_BYTES * K + SEED_BYTES;
        &self.bytes.expose()[at..at + SEED_BYTES]
    }

    /// $z$, the last 32 bytes.
    fn z(&self) -> &[u8] {
        &self.bytes.expose()[2 * POLY_BYTES * K + 2 * SEED_BYTES..]
    }

    /// K-PKE.Decrypt ([FIPS 203] Algorithm 15): the message of `c`,
    /// compressed to one bit per coefficient.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    fn decrypt(
        &self,
        c: &Ciphertext<K, ETA1, ETA1_BYTES, DU, DV>,
    ) -> Compressed<1, DEGREE> {
        let u: Vector<PolyMlKem, K> = Vector::from(core::array::from_fn(|i| {
            c.u[i].decompress::<MlKemModulus>()
        }));
        let v = c.v.decompress::<MlKemModulus>();
        let w = v - PolyMlKem::from(
            self.s_hat.0.dot(&Vector::<NttMlKem, K>::from(u)),
        );
        w.compress::<1>()
    }

    /// $\mathrm{ML\text{-}KEM.Decaps}$ ([FIPS 203] Algorithms 18 and 21): the
    /// shared secret of `c`. Implicit rejection: when `c` is not the
    /// re-encryption of the message it decrypts to, the result is $J(z \|
    /// c)$, never an error; a mask chooses between the two, without a
    /// branch.
    ///
    /// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
    #[must_use]
    pub fn decapsulate(
        &self,
        c: &Ciphertext<K, ETA1, ETA1_BYTES, DU, DV>,
    ) -> SecretBytes {
        let m = SecretBytes::new(self.decrypt(c).encode());
        let key_r = g(&[m.expose(), self.ek_hash()]);
        let (key, r) = key_r.expose().split_at(SEED_BYTES);
        let rejected = j(&[self.z(), &c.bytes]);
        let reencrypted = self.ek.encrypt(m.expose(), r);
        let same = reencrypted.bytes.as_slice().ct_eq(c.bytes.as_slice());
        SecretBytes::new(
            key.iter()
                .zip(rejected.expose())
                .map(|(&k, &bar)| {
                    let chosen = ct::select(u64::from(bar), u64::from(k), same);
                    // The low byte of a value below 256, without a branch.
                    chosen.to_le_bytes()[0]
                })
                .collect(),
        )
    }
}

/// The input checks of $\mathrm{ML\text{-}KEM.Decaps}$ ([FIPS 203] section
/// 7.3): the length, and the hash check, $H(\mathrm{ek})$ as stored; the
/// encapsulation key it holds is decoded as [`EncapsulationKey`]'s decoder
/// does. The inverse of the encoder on every input it accepts, as it keeps
/// the bytes; but a lenient reader of $\hat{\mathbf{s}}$, since section 7.3
/// does not check its coefficients: a value of $q$ or more is taken modulo
/// $q$, as $\mathrm{ByteDecode}_{12}$ (Algorithm 6) takes it.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> Decodable for DecapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>
{
    type Error = MlKemError;

    fn decode(bytes: &[u8]) -> Result<Self, MlKemError> {
        check_length(bytes, MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::DK_BYTES)?;
        let (s_bytes, rest) = bytes.split_at(POLY_BYTES * K);
        let (ek_bytes, rest) =
            rest.split_at(MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::EK_BYTES);
        if h(&[ek_bytes]) != rest[..SEED_BYTES] {
            return Err(MlKemError::Hash);
        }
        let ek = EncapsulationKey::decode(ek_bytes)?;
        let mut s_hat = SecretVector(Vector::from([NttMlKem::zero(); K]));
        let mut entries = [NttMlKem::zero(); K];
        for (entry, chunk) in
            entries.iter_mut().zip(s_bytes.as_chunks::<POLY_BYTES>().0)
        {
            // Only a length other than POLY_BYTES is refused, and every
            // chunk has it: the zero is never kept.
            *entry = NttMlKem::decode_reduced(chunk)
                .unwrap_or_else(|_| NttMlKem::zero());
        }
        s_hat.0 = Vector::from(entries);
        entries = [NttMlKem::zero(); K];
        core::hint::black_box(&entries);
        Ok(DecapsulationKey {
            bytes: SecretBytes::new(bytes.to_vec()),
            s_hat,
            ek,
        })
    }
}

impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> core::fmt::Debug for DecapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DecapsulationKey(..)")
    }
}

/// Overwrites the encoding and $\hat{\mathbf{s}}$.
impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> Wipe for DecapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>
{
    fn wipe(&mut self) {
        self.bytes.wipe();
        self.s_hat.wipe();
    }
}

impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> Drop for DecapsulationKey<K, ETA1, ETA1_BYTES, DU, DV>
{
    fn drop(&mut self) {
        self.wipe();
    }
}

/// $c_1 \| c_2$.
impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> Encodable for Ciphertext<K, ETA1, ETA1_BYTES, DU, DV>
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// The input check on a ciphertext ([FIPS 203] section 7.3): its length.
/// Every string of that length is a ciphertext, so the decoder and the
/// encoder are inverse bijections.
///
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
impl<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
> Decodable for Ciphertext<K, ETA1, ETA1_BYTES, DU, DV>
{
    type Error = MlKemError;

    fn decode(bytes: &[u8]) -> Result<Self, MlKemError> {
        let expected = MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::CT_BYTES;
        check_length(bytes, expected)?;
        let du_bytes = Compressed::<DU, DEGREE>::BYTES;
        let (c1, c2) = bytes.split_at(du_bytes * K);
        let length = |_| MlKemError::Length {
            expected,
            actual: bytes.len(),
        };
        let u = c1
            .chunks_exact(du_bytes)
            .map(Compressed::<DU, DEGREE>::decode)
            .collect::<Result<Vec<_>, _>>()
            .map_err(length)?;
        let v = Compressed::<DV, DEGREE>::decode(c2).map_err(length)?;
        Ok(Ciphertext {
            u,
            v,
            bytes: bytes.to_vec(),
        })
    }
}
