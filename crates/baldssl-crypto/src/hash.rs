//! Hash functions: MD4 ([RFC 1320]), MD5 ([RFC 1321]), SHA-1 and SHA-2
//! ([FIPS 180-4][fips180]),
//! SHA-512/224 and SHA-512/256 among them (section 6.7), Whirlpool
//! (Barreto and Rijmen, the version of ISO/IEC 10118-3), and MDC-2 (ISO/IEC
//! 10118-2, on DES).
//!
//! The state of a hash that has absorbed a key (HMAC's inner and outer
//! hashes) is as secret as the key, so each engine overwrites its chaining
//! value and its buffer when dropped, and each compression its message
//! schedule, best effort as for [`baldssl_math::secret::SecretBytes`].
//!
//! Every hash here is a Merkle-Damgard iteration: a compression function
//! `f : State x Block -> State` folded over the padded message. Updating is
//! therefore a right action of the free monoid of byte strings on the
//! buffered state, `(s . a) . b = s . (a ++ b)`, which is the law the
//! streaming property tests check.
//!
//! [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
//! [RFC 1320]: https://www.rfc-editor.org/rfc/rfc1320
//! [RFC 1321]: https://www.rfc-editor.org/rfc/rfc1321

/// The byte that starts the padding: the bit `1` appended to the message,
/// followed by zeros ([FIPS 180-4][fips180], sections 5.1.1 and 5.1.2).
///
/// [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
const PADDING_START: u8 = 0x80;

mod blake2;
#[cfg(test)]
mod cavp;
pub(crate) mod keccak;
mod legacy;
mod md4;
mod md5;
mod mdc2;
mod ripemd160;
mod sha1;
mod sha256;
mod sha3;
mod sha512;
mod sm3;
mod whirlpool;

pub use blake2::{Blake2b512, Blake2s256};
pub use legacy::{LegacyAlgorithm, WithDigest};
pub use md4::Md4;
pub use md5::Md5;
pub use mdc2::Mdc2;
pub use ripemd160::Ripemd160;
pub use sha1::Sha1;
pub use sha3::{
    Bits224, Bits256, Bits384, Bits512, Capacity256, Capacity512, FixedLength,
    Sha3, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha3Params, Shake, Shake128,
    Shake256, ShakeParams, Xof,
};
pub use sha256::{Sha224, Sha256};
pub use sha512::{Sha384, Sha512, Sha512_224, Sha512_256};
pub use sm3::Sm3;
pub use whirlpool::Whirlpool;

use baldssl_core::der::syntax::ObjectId;

use crate::drbg::DrbgHash;

/// A hash function with incremental input. A state is a value: a clone
/// continues from the same prefix, independently of the original.
pub trait Digest: crate::sealed::Sealed + Sized + Clone {
    /// Digest length in bytes.
    const OUTPUT_LEN: usize;
    /// Block length in bytes: what the compression function absorbs at a
    /// time, the `B` of HMAC ([RFC 2104 section 2][rfc2104]).
    ///
    /// [rfc2104]: https://www.rfc-editor.org/rfc/rfc2104#section-2
    const BLOCK_LEN: usize;
    /// A fresh state.
    #[must_use]
    fn new() -> Self;
    /// Absorbs more input.
    fn update(&mut self, data: &[u8]);
    /// Pads and returns the digest.
    #[must_use]
    fn finalize(self) -> Vec<u8>;

    /// One-shot hash.
    #[must_use]
    fn digest(data: &[u8]) -> Vec<u8> {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    /// The hash of the concatenation of `parts`, without building it: the
    /// fold of [`Digest::update`] over them, which the action law makes the
    /// same as [`Digest::digest`] of their concatenation.
    #[must_use]
    fn digest_parts(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = Self::new();
        for part in parts {
            h.update(part);
        }
        h.finalize()
    }
}

/// The digests the CLI can select by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// MD5 (collision-broken; for fingerprints and legacy only).
    Md5,
    /// SHA-1 (collision-broken; for fingerprints and legacy only).
    Sha1,
    /// SHA-224
    Sha224,
    /// SHA-256
    Sha256,
    /// SHA-384
    Sha384,
    /// SHA-512
    Sha512,
    /// SHA-512/224
    Sha512_224,
    /// SHA-512/256
    Sha512_256,
    /// SHA3-224
    Sha3_224,
    /// SHA3-256
    Sha3_256,
    /// SHA3-384
    Sha3_384,
    /// SHA3-512
    Sha3_512,
    /// RIPEMD-160
    Ripemd160,
    /// SM3
    Sm3,
    /// BLAKE2b-512
    Blake2b512,
    /// BLAKE2s-256
    Blake2s256,
}

impl Algorithm {
    /// Every supported algorithm.
    pub const ALL: [Algorithm; 16] = [
        Algorithm::Md5,
        Algorithm::Sha1,
        Algorithm::Sha224,
        Algorithm::Sha256,
        Algorithm::Sha384,
        Algorithm::Sha512,
        Algorithm::Sha512_224,
        Algorithm::Sha512_256,
        Algorithm::Sha3_224,
        Algorithm::Sha3_256,
        Algorithm::Sha3_384,
        Algorithm::Sha3_512,
        Algorithm::Ripemd160,
        Algorithm::Sm3,
        Algorithm::Blake2b512,
        Algorithm::Blake2s256,
    ];

    /// The lower-case name OpenSSL accepts as `-<name>`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Md5 => "md5",
            Algorithm::Sha1 => "sha1",
            Algorithm::Sha224 => "sha224",
            Algorithm::Sha256 => "sha256",
            Algorithm::Sha384 => "sha384",
            Algorithm::Sha512 => "sha512",
            Algorithm::Sha512_224 => "sha512-224",
            Algorithm::Sha512_256 => "sha512-256",
            Algorithm::Sha3_224 => "sha3-224",
            Algorithm::Sha3_256 => "sha3-256",
            Algorithm::Sha3_384 => "sha3-384",
            Algorithm::Sha3_512 => "sha3-512",
            Algorithm::Ripemd160 => "rmd160",
            Algorithm::Sm3 => "sm3",
            Algorithm::Blake2b512 => "blake2b512",
            Algorithm::Blake2s256 => "blake2s256",
        }
    }

    /// Every name OpenSSL's default provider gives this digest, in its
    /// order: `PROV_NAMES_*` in
    /// `providers/implementations/include/prov/names.h`, the same in 3.5
    /// and 4.1 (`openssl list -digest-algorithms`), the object identifier
    /// last. Any of them, in any case, names it as `-<digest>`.
    #[must_use]
    pub fn names(self) -> &'static [&'static str] {
        match self {
            Algorithm::Md5 => &["MD5", "SSL3-MD5", "1.2.840.113549.2.5"],
            Algorithm::Sha1 => &["SHA1", "SHA-1", "SSL3-SHA1", "1.3.14.3.2.26"],
            Algorithm::Sha224 => {
                &["SHA2-224", "SHA-224", "SHA224", "2.16.840.1.101.3.4.2.4"]
            }
            Algorithm::Sha256 => {
                &["SHA2-256", "SHA-256", "SHA256", "2.16.840.1.101.3.4.2.1"]
            }
            Algorithm::Sha384 => {
                &["SHA2-384", "SHA-384", "SHA384", "2.16.840.1.101.3.4.2.2"]
            }
            Algorithm::Sha512 => {
                &["SHA2-512", "SHA-512", "SHA512", "2.16.840.1.101.3.4.2.3"]
            }
            Algorithm::Sha512_224 => &[
                "SHA2-512/224",
                "SHA-512/224",
                "SHA512-224",
                "2.16.840.1.101.3.4.2.5",
            ],
            Algorithm::Sha512_256 => &[
                "SHA2-512/256",
                "SHA-512/256",
                "SHA512-256",
                "2.16.840.1.101.3.4.2.6",
            ],
            Algorithm::Sha3_224 => &["SHA3-224", "2.16.840.1.101.3.4.2.7"],
            Algorithm::Sha3_256 => &["SHA3-256", "2.16.840.1.101.3.4.2.8"],
            Algorithm::Sha3_384 => &["SHA3-384", "2.16.840.1.101.3.4.2.9"],
            Algorithm::Sha3_512 => &["SHA3-512", "2.16.840.1.101.3.4.2.10"],
            Algorithm::Ripemd160 => &[
                "RIPEMD-160",
                "RIPEMD160",
                "RIPEMD",
                "RMD160",
                "1.3.36.3.2.1",
            ],
            Algorithm::Sm3 => &["SM3", "1.2.156.10197.1.401"],
            Algorithm::Blake2b512 => {
                &["BLAKE2B-512", "BLAKE2b512", "1.3.6.1.4.1.1722.12.2.1.16"]
            }
            Algorithm::Blake2s256 => {
                &["BLAKE2S-256", "BLAKE2s256", "1.3.6.1.4.1.1722.12.2.2.8"]
            }
        }
    }

    /// The name OpenSSL 3 prints for this digest when it fetched it by
    /// name (`EVP_MD_get0_name`): the first of [`Algorithm::names`].
    /// `-sha256` prints as `SHA2-256`.
    #[must_use]
    pub fn fetched_name(self) -> &'static str {
        // Every list above has a first name.
        self.names().first().copied().unwrap_or_default()
    }

    /// Looks an algorithm up by any of its OpenSSL names
    /// ([`Algorithm::names`]), ignoring ASCII case.
    #[must_use]
    pub fn from_name_opt(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|a| a.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
    }

    /// Runs `computation` on the hash this name names: the only place a
    /// run-time hash name becomes a type. [`Algorithm`] is the run-time
    /// representation of the finite set of hash types; `with` is its
    /// eliminator, the Church encoding of the existential
    /// `exists H: DrbgHash` as `forall R. (forall H: DrbgHash. R) -> R`
    /// ([TAPL] section 24.3), with the inner polymorphic function made a
    /// trait so Rust can quantify over `H`.
    ///
    /// [TAPL]: https://www.cis.upenn.edu/~bcpierce/tapl/
    pub fn with<W>(self, computation: W) -> W::Output
    where
        W: WithHash,
    {
        match self {
            Algorithm::Md5 => computation.run::<Md5>(),
            Algorithm::Sha1 => computation.run::<Sha1>(),
            Algorithm::Sha224 => computation.run::<Sha224>(),
            Algorithm::Sha256 => computation.run::<Sha256>(),
            Algorithm::Sha384 => computation.run::<Sha384>(),
            Algorithm::Sha512 => computation.run::<Sha512>(),
            Algorithm::Sha512_224 => computation.run::<Sha512_224>(),
            Algorithm::Sha512_256 => computation.run::<Sha512_256>(),
            Algorithm::Sha3_224 => computation.run::<Sha3_224>(),
            Algorithm::Sha3_256 => computation.run::<Sha3_256>(),
            Algorithm::Sha3_384 => computation.run::<Sha3_384>(),
            Algorithm::Sha3_512 => computation.run::<Sha3_512>(),
            Algorithm::Ripemd160 => computation.run::<Ripemd160>(),
            Algorithm::Sm3 => computation.run::<Sm3>(),
            Algorithm::Blake2b512 => computation.run::<Blake2b512>(),
            Algorithm::Blake2s256 => computation.run::<Blake2s256>(),
        }
    }

    /// Hashes `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        self.with(Hashing(data))
    }

    /// The length of its output in bytes, `H::OUTPUT_LEN` of the hash it
    /// names (OpenSSL's `EVP_MD_get_size`).
    #[must_use]
    pub fn output_len(self) -> usize {
        self.with(OutputLen)
    }

    /// Runs `computation` on the hash this name names, when it has an
    /// object identifier ([`HashOid`]); `None` for the BLAKE2 digests. The
    /// restriction of [`Algorithm::with`] to the hashes that implement
    /// [`HashOid`], which a bound on its computations cannot express.
    pub fn with_oid_opt<W>(self, computation: W) -> Option<W::Output>
    where
        W: WithHashOid,
    {
        match self {
            Algorithm::Md5 => Some(computation.run::<Md5>()),
            Algorithm::Sha1 => Some(computation.run::<Sha1>()),
            Algorithm::Sha224 => Some(computation.run::<Sha224>()),
            Algorithm::Sha256 => Some(computation.run::<Sha256>()),
            Algorithm::Sha384 => Some(computation.run::<Sha384>()),
            Algorithm::Sha512 => Some(computation.run::<Sha512>()),
            Algorithm::Sha512_224 => Some(computation.run::<Sha512_224>()),
            Algorithm::Sha512_256 => Some(computation.run::<Sha512_256>()),
            Algorithm::Sha3_224 => Some(computation.run::<Sha3_224>()),
            Algorithm::Sha3_256 => Some(computation.run::<Sha3_256>()),
            Algorithm::Sha3_384 => Some(computation.run::<Sha3_384>()),
            Algorithm::Sha3_512 => Some(computation.run::<Sha3_512>()),
            Algorithm::Ripemd160 => Some(computation.run::<Ripemd160>()),
            Algorithm::Sm3 => Some(computation.run::<Sm3>()),
            Algorithm::Blake2b512 | Algorithm::Blake2s256 => None,
        }
    }

    /// The hash's object identifier ([`HashOid::OID`]), when it has one.
    #[must_use]
    pub fn oid_opt(self) -> Option<ObjectId> {
        self.with_oid_opt(OidOf)
    }

    /// The hash an object identifier names, if baldssl has it: the inverse
    /// of [`Algorithm::oid_opt`] on the hashes that have one.
    #[must_use]
    pub fn from_oid_opt(oid: &ObjectId) -> Option<Self> {
        Algorithm::ALL
            .into_iter()
            .find(|a| a.oid_opt().as_ref() == Some(oid))
    }
}

/// [`HashOid::OID`] of any hash.
struct OidOf;

impl WithHashOid for OidOf {
    type Output = ObjectId;

    fn run<H>(self) -> ObjectId
    where
        H: HashOid,
    {
        H::OID
    }
}

/// The extendable-output functions the CLI can select by name: they take
/// an output length, so they are not an [`Algorithm`] (FIPS 202 section
/// 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XofAlgorithm {
    /// SHAKE128
    Shake128,
    /// SHAKE256
    Shake256,
}

impl XofAlgorithm {
    /// Every supported function.
    pub const ALL: [XofAlgorithm; 2] =
        [XofAlgorithm::Shake128, XofAlgorithm::Shake256];

    /// The lower-case name OpenSSL accepts as `-<name>`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            XofAlgorithm::Shake128 => "shake128",
            XofAlgorithm::Shake256 => "shake256",
        }
    }

    /// Every name OpenSSL's default provider gives it (`PROV_NAMES_SHAKE_*`
    /// in `providers/implementations/include/prov/names.h`, the same in 3.5
    /// and 4.1), the object identifier last.
    #[must_use]
    pub fn names(self) -> &'static [&'static str] {
        match self {
            XofAlgorithm::Shake128 => {
                &["SHAKE-128", "SHAKE128", "2.16.840.1.101.3.4.2.11"]
            }
            XofAlgorithm::Shake256 => {
                &["SHAKE-256", "SHAKE256", "2.16.840.1.101.3.4.2.12"]
            }
        }
    }

    /// The name OpenSSL 3 prints for it when it fetched it by name
    /// (`EVP_MD_get0_name`), the first of [`XofAlgorithm::names`]:
    /// `-shake128` prints as `SHAKE-128`.
    #[must_use]
    pub fn fetched_name(self) -> &'static str {
        // Every list above has a first name.
        self.names().first().copied().unwrap_or_default()
    }

    /// Looks a function up by any of its OpenSSL names
    /// ([`XofAlgorithm::names`]), ignoring ASCII case.
    #[must_use]
    pub fn from_name_opt(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|a| a.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
    }

    /// Runs `computation` on the function this name names: the only place
    /// a run-time XOF name becomes a type, as [`Algorithm::with`] is for
    /// the hashes.
    pub fn with<W>(self, computation: W) -> W::Output
    where
        W: WithXof,
    {
        match self {
            XofAlgorithm::Shake128 => computation.run::<Shake128>(),
            XofAlgorithm::Shake256 => computation.run::<Shake256>(),
        }
    }

    /// `len` bytes of output on `data`.
    #[must_use]
    pub fn digest(self, data: &[u8], len: usize) -> Vec<u8> {
        self.with(Squeezing { data, len })
    }
}

/// `len` bytes of output on `data`, with any extendable-output function.
struct Squeezing<'a> {
    /// The input.
    data: &'a [u8],
    /// The output length in bytes.
    len: usize,
}

impl WithXof for Squeezing<'_> {
    type Output = Vec<u8>;

    fn run<X>(self) -> Vec<u8>
    where
        X: Xof,
    {
        X::digest_xof(self.data, self.len)
    }
}

/// A computation generic over the extendable-output function, which
/// [`XofAlgorithm::with`] runs on the function a run-time name names.
pub trait WithXof {
    /// What the computation gives.
    type Output;

    /// The computation with the function `X`.
    fn run<X>(self) -> Self::Output
    where
        X: Xof;
}

/// Hashing bytes, with any hash.
struct Hashing<'a>(&'a [u8]);

impl WithHash for Hashing<'_> {
    type Output = Vec<u8>;

    fn run<H>(self) -> Vec<u8>
    where
        H: DrbgHash,
    {
        H::digest(self.0)
    }
}

/// The output length, of any hash.
struct OutputLen;

impl WithHash for OutputLen {
    type Output = usize;

    fn run<H>(self) -> usize
    where
        H: DrbgHash,
    {
        H::OUTPUT_LEN
    }
}

/// A computation generic over the hash, which [`Algorithm::with`] runs on
/// the hash a run-time name names.
pub trait WithHash {
    /// What the computation gives.
    type Output;

    /// The computation with the hash `H`.
    fn run<H>(self) -> Self::Output
    where
        H: DrbgHash;
}

/// A computation generic over the hash, for those that have an object
/// identifier, which [`Algorithm::with_oid_opt`] runs.
pub trait WithHashOid {
    /// What the computation gives.
    type Output;

    /// The computation with the hash `H`.
    fn run<H>(self) -> Self::Output
    where
        H: HashOid;
}

/// A hash's object identifier, which an `AlgorithmIdentifier` names it by:
/// in a PKCS#1 v1.5 `DigestInfo` ([RFC 8017] appendix B.1), and in CMS and
/// time-stamp structures. Sealed through [`Digest`].
///
/// The hashes that have one are those OpenSSL writes a `DigestInfo` for
/// (`crypto/rsa/rsa_sign.c`): RFC 8017's, SHA-3, RIPEMD-160 and SM3. The
/// BLAKE2 digests have none there, so OpenSSL refuses them in a PKCS#1
/// v1.5 signature, and they do not implement this trait.
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
pub trait HashOid: Digest {
    /// The object identifier.
    const OID: ObjectId;

    /// The identifier OpenSSL writes in a PKCS#1 v1.5 `DigestInfo`
    /// (`crypto/rsa/rsa_sign.c`), which baldssl writes too: [`Self::OID`],
    /// except for SM3, where OpenSSL writes another (see [`Sm3`]'s impl).
    const DIGEST_INFO_OID: ObjectId = Self::OID;
}

/// `id-md5`, 1.2.840.113549.2.5 ([RFC 8017] appendix B.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
impl HashOid for Md5 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
    ]);
}

/// `id-sha1`, 1.3.14.3.2.26 ([RFC 8017] appendix B.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
impl HashOid for Sha1 {
    const OID: ObjectId =
        ObjectId::from_static(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
}

/// `id-sha224`, 2.16.840.1.101.3.4.2.4 ([RFC 8017]
/// appendix B.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
impl HashOid for Sha224 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04,
    ]);
}

/// `id-sha256`, 2.16.840.1.101.3.4.2.1 ([RFC 8017]
/// appendix B.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
impl HashOid for Sha256 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ]);
}

/// `id-sha384`, 2.16.840.1.101.3.4.2.2 ([RFC 8017]
/// appendix B.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
impl HashOid for Sha384 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    ]);
}

/// `id-sha512`, 2.16.840.1.101.3.4.2.3 ([RFC 8017]
/// appendix B.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
impl HashOid for Sha512 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    ]);
}

/// `id-sha512-224`, 2.16.840.1.101.3.4.2.5 ([RFC 8017]
/// appendix B.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
impl HashOid for Sha512_224 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05,
    ]);
}

/// `id-sha512-256`, 2.16.840.1.101.3.4.2.6 ([RFC 8017]
/// appendix B.1).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.1
impl HashOid for Sha512_256 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06,
    ]);
}

/// `id-sha3-224`, 2.16.840.1.101.3.4.2.7: NIST's hash algorithm arc, as
/// OpenSSL names it (`OBJ_sha3_224`, include/openssl/obj_mac.h).
impl HashOid for Sha3_224 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07,
    ]);
}

/// `id-sha3-256`, 2.16.840.1.101.3.4.2.8: NIST's hash algorithm arc, as
/// OpenSSL names it (`OBJ_sha3_256`, include/openssl/obj_mac.h).
impl HashOid for Sha3_256 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
    ]);
}

/// `id-sha3-384`, 2.16.840.1.101.3.4.2.9: NIST's hash algorithm arc, as
/// OpenSSL names it (`OBJ_sha3_384`, include/openssl/obj_mac.h).
impl HashOid for Sha3_384 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09,
    ]);
}

/// `id-sha3-512`, 2.16.840.1.101.3.4.2.10: NIST's hash algorithm arc, as
/// OpenSSL names it (`OBJ_sha3_512`, include/openssl/obj_mac.h).
impl HashOid for Sha3_512 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a,
    ]);
}

/// `ripemd160`, 1.3.36.3.2.1, as OpenSSL's `DigestInfo` names it
/// (`digestinfo_ripemd160_der`, `crypto/rsa/rsa_sign.c`).
impl HashOid for Ripemd160 {
    const OID: ObjectId =
        ObjectId::from_static(&[0x2b, 0x24, 0x03, 0x02, 0x01]);
}

/// `sm3`, 1.2.156.10197.1.401 (`OBJ_sm3`, include/openssl/obj_mac.h).
///
/// In a `DigestInfo` OpenSSL writes 1.2.156.10197.1.504 instead,
/// `sm3WithRSAEncryption`, the signature algorithm's identifier: its
/// `digestinfo_sm3_der` (`crypto/rsa/rsa_sign.c`, 3.5.9 and 4.1.0) says
/// "SM3 (1 2 156 10197 1 401)" in its comment, but its bytes `0x83 0x78`
/// encode the arc 504. That is a bug in OpenSSL, which baldssl reproduces
/// so that its PKCS#1 v1.5 signatures with SM3 are OpenSSL's, byte for
/// byte, and verify against OpenSSL's.
impl HashOid for Sm3 {
    const OID: ObjectId = ObjectId::from_static(&[
        0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x11,
    ]);
    const DIGEST_INFO_OID: ObjectId = ObjectId::from_static(&[
        0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x78,
    ]);
}

#[cfg(test)]
mod tests {
    use baldssl_test_utils::hex;
    use proptest::prelude::*;

    use super::*;

    /// The run-time length is the typed one: it is the length of a digest
    /// made through the same name, for every algorithm.
    #[test]
    fn output_len_is_the_digests_length() {
        for algorithm in Algorithm::ALL {
            assert_eq!(
                algorithm.output_len(),
                algorithm.digest(b"").len(),
                "{}",
                algorithm.name()
            );
        }
    }

    /// The identifiers RFC 8017 does not list, as OpenSSL gives them: the
    /// SHA-3 digests' (obj_mac.h, `OBJ_nist_hashalgs` 7 to 10, beside
    /// SHA-256's 1), and RIPEMD-160's and SM3's (`crypto/rsa/rsa_sign.c`).
    #[test]
    fn oids_beyond_rfc_8017() {
        for (oid, dotted) in [
            (Sha3_224::OID, "2.16.840.1.101.3.4.2.7"),
            (Sha3_256::OID, "2.16.840.1.101.3.4.2.8"),
            (Sha3_384::OID, "2.16.840.1.101.3.4.2.9"),
            (Sha3_512::OID, "2.16.840.1.101.3.4.2.10"),
            (Sha256::OID, "2.16.840.1.101.3.4.2.1"),
            (Ripemd160::OID, "1.3.36.3.2.1"),
            (Sm3::OID, "1.2.156.10197.1.401"),
            (Sm3::DIGEST_INFO_OID, "1.2.156.10197.1.504"),
            (Sha256::DIGEST_INFO_OID, "2.16.840.1.101.3.4.2.1"),
        ] {
            assert_eq!(oid.to_dotted().unwrap(), dotted);
        }
    }

    /// The identifier of a run-time name is the last of the names OpenSSL's
    /// provider gives the digest, names it back, and is absent exactly for
    /// the BLAKE2 digests.
    #[test]
    fn run_time_oids() {
        for a in Algorithm::ALL {
            let oid = a.oid_opt();
            match a {
                Algorithm::Blake2b512 | Algorithm::Blake2s256 => {
                    assert_eq!(oid, None, "{a:?}");
                }
                Algorithm::Md5
                | Algorithm::Sha1
                | Algorithm::Sha224
                | Algorithm::Sha256
                | Algorithm::Sha384
                | Algorithm::Sha512
                | Algorithm::Sha512_224
                | Algorithm::Sha512_256
                | Algorithm::Sha3_224
                | Algorithm::Sha3_256
                | Algorithm::Sha3_384
                | Algorithm::Sha3_512
                | Algorithm::Ripemd160
                | Algorithm::Sm3 => {
                    let exp_dotted = a.names().last().copied().unwrap();
                    let oid = oid.unwrap();
                    assert_eq!(oid.to_dotted().unwrap(), exp_dotted);
                    assert_eq!(Algorithm::from_oid_opt(&oid), Some(a));
                }
            }
        }
        // 1.2.3.4 names no hash.
        let unknown = ObjectId::from_static(&[0x2a, 0x03, 0x04]);
        assert_eq!(Algorithm::from_oid_opt(&unknown), None);
    }

    /// The restricted eliminator runs on the same type as the total one.
    #[test]
    fn with_oid_is_with() {
        struct Name;
        impl WithHash for Name {
            type Output = &'static str;
            fn run<H>(self) -> &'static str
            where
                H: DrbgHash,
            {
                core::any::type_name::<H>()
            }
        }
        impl WithHashOid for Name {
            type Output = &'static str;
            fn run<H>(self) -> &'static str
            where
                H: HashOid,
            {
                core::any::type_name::<H>()
            }
        }
        for a in Algorithm::ALL {
            let exp_type = a.oid_opt().map(|_| a.with(Name));
            let restricted = a.with_oid_opt(Name);
            assert_eq!(restricted, exp_type, "{a:?}");
        }
    }

    /// The names OpenSSL 3 prints for fetched digests.
    #[test]
    fn fetched_names() {
        let names: Vec<_> = Algorithm::ALL
            .into_iter()
            .map(Algorithm::fetched_name)
            .collect();
        assert_eq!(
            names,
            [
                "MD5",
                "SHA1",
                "SHA2-224",
                "SHA2-256",
                "SHA2-384",
                "SHA2-512",
                "SHA2-512/224",
                "SHA2-512/256",
                "SHA3-224",
                "SHA3-256",
                "SHA3-384",
                "SHA3-512",
                "RIPEMD-160",
                "SM3",
                "BLAKE2B-512",
                "BLAKE2S-256"
            ]
        );
    }

    /// Known answers from the [FIPS 180-4 example documents][examples] (NIST CSRC,
    /// "Examples with Intermediate Values"): "abc", the empty string, the
    /// two-block message, and one million 'a'. Those of SHA-512/224 and
    /// SHA-512/256 are OpenSSL 3.5.9's and 4.1.0's (`openssl dgst
    /// -sha512-224`, `-sha512-256`).
    ///
    /// [examples]: https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
    #[test]
    fn known_answers() {
        let abc = b"abc";
        let two_block_256 =
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let cases: &[(Algorithm, &[u8], &str)] = &[
            (
                Algorithm::Sha1,
                abc,
                "a9993e364706816aba3e25717850c26c9cd0d89d",
            ),
            (
                Algorithm::Sha1,
                b"",
                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            ),
            (
                Algorithm::Sha1,
                two_block_256,
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
            (
                Algorithm::Sha224,
                abc,
                "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            ),
            (
                Algorithm::Sha256,
                abc,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                Algorithm::Sha256,
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                Algorithm::Sha256,
                two_block_256,
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                Algorithm::Sha384,
                abc,
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                 8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                Algorithm::Sha512,
                abc,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
            (
                Algorithm::Sha512,
                b"",
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            ),
            (
                Algorithm::Sha512_224,
                abc,
                "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
            ),
            (
                Algorithm::Sha512_256,
                abc,
                "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
            ),
            (
                Algorithm::Sha512_256,
                b"",
                "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
            ),
        ];
        for (alg, msg, want) in cases {
            assert_eq!(alg.digest(msg), hex(want), "{alg:?} {msg:?}");
        }
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            Sha1::digest(&million),
            hex("34aa973cd4c4daa4f61eeb2bdbad27316534016f")
        );
        assert_eq!(
            Sha256::digest(&million),
            hex(
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
            )
        );
    }

    /// MD5's known answers: the test suite of [RFC 1321 appendix
    /// A.5][rfc1321].
    ///
    /// [rfc1321]: https://www.rfc-editor.org/rfc/rfc1321#appendix-A.5
    #[test]
    fn md5_known_answers() {
        let cases: &[(Algorithm, &[u8], &str)] = &[
            (Algorithm::Md5, b"", "d41d8cd98f00b204e9800998ecf8427e"),
            (Algorithm::Md5, b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (Algorithm::Md5, b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (
                Algorithm::Md5,
                b"message digest",
                "f96b697d7cb7938d525a2f31aaf161d0",
            ),
            (
                Algorithm::Md5,
                b"abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                Algorithm::Md5,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                Algorithm::Md5,
                b"1234567890123456789012345678901234567890\
                  1234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (alg, msg, want) in cases {
            assert_eq!(alg.digest(msg), hex(want), "{msg:?}");
        }
    }

    /// The padding boundaries: lengths around one block, where the length
    /// field does or does not fit after the `0x80` byte. Checked against
    /// streaming one byte at a time, which shares no buffering decisions with
    /// the one-shot path.
    #[test]
    fn padding_boundaries() {
        for len in [55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129] {
            let msg = vec![0x5au8; len];
            for alg in Algorithm::ALL {
                let bytewise = stream_alg(alg, &msg, 1);
                assert_eq!(alg.digest(&msg), bytewise, "{alg:?} {len}");
            }
        }
    }

    #[test]
    fn names() {
        for alg in Algorithm::ALL {
            assert_eq!(Algorithm::from_name_opt(alg.name()), Some(alg));
            assert_eq!(
                Algorithm::from_name_opt(&alg.name().to_uppercase()),
                Some(alg)
            );
        }
        assert_eq!(Algorithm::from_name_opt("md4"), None);
        assert_eq!(Md5::OUTPUT_LEN, 16);
        assert_eq!(Sha1::OUTPUT_LEN, 20);
        assert_eq!(Sha224::OUTPUT_LEN, 28);
        assert_eq!(Sha256::OUTPUT_LEN, 32);
        assert_eq!(Sha384::OUTPUT_LEN, 48);
        assert_eq!(Sha512::OUTPUT_LEN, 64);
        assert_eq!(Sha512_224::OUTPUT_LEN, 28);
        assert_eq!(Sha512_256::OUTPUT_LEN, 32);
        assert_eq!(Sha3_224::OUTPUT_LEN, 28);
        assert_eq!(Sha3_256::OUTPUT_LEN, 32);
        assert_eq!(Sha3_384::OUTPUT_LEN, 48);
        assert_eq!(Sha3_512::OUTPUT_LEN, 64);
        for alg in Algorithm::ALL {
            let len = match alg {
                Algorithm::Md5 => 16,
                Algorithm::Sha1 | Algorithm::Ripemd160 => 20,
                Algorithm::Sha224
                | Algorithm::Sha512_224
                | Algorithm::Sha3_224 => 28,
                Algorithm::Sha256
                | Algorithm::Sm3
                | Algorithm::Sha512_256
                | Algorithm::Sha3_256
                | Algorithm::Blake2s256 => 32,
                Algorithm::Sha384 | Algorithm::Sha3_384 => 48,
                Algorithm::Sha512
                | Algorithm::Sha3_512
                | Algorithm::Blake2b512 => 64,
            };
            assert_eq!(alg.digest(b"x").len(), len);
        }
    }

    fn stream<D>(data: &[u8], chunk: usize) -> Vec<u8>
    where
        D: Digest,
    {
        let mut h = D::new();
        for c in data.chunks(chunk.max(1)) {
            h.update(c);
        }
        h.finalize()
    }

    fn stream_alg(alg: Algorithm, data: &[u8], chunk: usize) -> Vec<u8> {
        match alg {
            Algorithm::Md5 => stream::<Md5>(data, chunk),
            Algorithm::Sha1 => stream::<Sha1>(data, chunk),
            Algorithm::Sha224 => stream::<Sha224>(data, chunk),
            Algorithm::Sha256 => stream::<Sha256>(data, chunk),
            Algorithm::Sha384 => stream::<Sha384>(data, chunk),
            Algorithm::Sha512 => stream::<Sha512>(data, chunk),
            Algorithm::Sha512_224 => stream::<Sha512_224>(data, chunk),
            Algorithm::Sha512_256 => stream::<Sha512_256>(data, chunk),
            Algorithm::Sha3_224 => stream::<Sha3_224>(data, chunk),
            Algorithm::Sha3_256 => stream::<Sha3_256>(data, chunk),
            Algorithm::Sha3_384 => stream::<Sha3_384>(data, chunk),
            Algorithm::Sha3_512 => stream::<Sha3_512>(data, chunk),
            Algorithm::Ripemd160 => stream::<Ripemd160>(data, chunk),
            Algorithm::Sm3 => stream::<Sm3>(data, chunk),
            Algorithm::Blake2b512 => stream::<Blake2b512>(data, chunk),
            Algorithm::Blake2s256 => stream::<Blake2s256>(data, chunk),
        }
    }

    /// The laws every digest obeys, on one draw: a digest is a right action
    /// of the free monoid of byte strings on its state, followed by a
    /// finalisation, so how the input is cut into updates cannot matter.
    struct Laws<'a> {
        /// The message.
        data: &'a [u8],
        /// Where to cut it in two.
        cut: usize,
        /// The sizes of successive updates, cycled, zero included.
        chunks: &'a [usize],
        /// Two continuations of the state after `data[..cut]`.
        suffixes: (&'a [u8], &'a [u8]),
    }

    impl WithHash for Laws<'_> {
        type Output = Result<(), String>;

        fn run<H>(self) -> Result<(), String>
        where
            H: DrbgHash,
        {
            let check = |holds: bool, law: &str| {
                if holds { Ok(()) } else { Err(law.to_owned()) }
            };
            let data = self.data;
            let cut = self.cut.min(data.len());
            let whole = H::digest(data);
            check(
                whole.len() == H::OUTPUT_LEN,
                "the output has OUTPUT_LEN bytes",
            )?;
            check(H::digest(data) == whole, "the digest is a function")?;
            // The action law: (s . a) . b = s . (a ++ b).
            let mut two = H::new();
            two.update(&data[..cut]);
            two.update(&data[cut..]);
            check(
                two.finalize() == whole,
                "update(a); update(b) = update(a ++ b)",
            )?;
            // The identity: the empty string acts as nothing.
            let mut empty = H::new();
            empty.update(&[]);
            empty.update(data);
            empty.update(&[]);
            check(empty.finalize() == whole, "update(empty) is the identity")?;
            // Any cutting into updates, of sizes that vary and may be zero.
            let mut streamed = H::new();
            let mut at = 0;
            let mut sizes = self.chunks.iter().cycle();
            while at < data.len() {
                let size = sizes.next().copied().unwrap_or(1);
                let end = at.saturating_add(size).min(data.len());
                streamed.update(&data[at..end]);
                // An empty list of sizes would never advance.
                at = if self.chunks.iter().all(|&c| c == 0) {
                    streamed.update(&data[at..]);
                    data.len()
                } else {
                    end
                };
            }
            check(
                streamed.finalize() == whole,
                "any chunking gives the digest",
            )?;
            check(
                H::digest_parts(&[&data[..cut], &[], &data[cut..]]) == whole,
                "digest_parts is the digest of the concatenation",
            )?;
            // A state cloned mid-stream continues on its own: the copy and
            // the original each end as the digest of their own message.
            let mut original = H::new();
            original.update(&data[..cut]);
            let mut copy = original.clone();
            original.update(self.suffixes.0);
            copy.update(self.suffixes.1);
            let concat = |suffix: &[u8]| [&data[..cut], suffix].concat();
            check(
                original.finalize() == H::digest(&concat(self.suffixes.0)),
                "the original ignores its clone's updates",
            )?;
            check(
                copy.finalize() == H::digest(&concat(self.suffixes.1)),
                "a clone continues from the state it copied",
            )?;
            Ok(())
        }
    }

    proptest! {
        /// Every law, for every digest. The lengths reach past four
        /// 128-byte blocks, so every padding case of every block size is
        /// drawn.
        #[test]
        fn every_digest_obeys_the_laws(
            data in prop::collection::vec(any::<u8>(), 0..600),
            cut in 0usize..600,
            chunks in prop::collection::vec(0usize..200, 1..8),
            a in prop::collection::vec(any::<u8>(), 0..200),
            b in prop::collection::vec(any::<u8>(), 0..200),
        ) {
            for alg in Algorithm::ALL {
                let laws = Laws { data: &data, cut, chunks: &chunks, suffixes: (&a, &b) };
                if let Err(law) = alg.with(laws) {
                    prop_assert!(false, "{:?}: {}", alg, law);
                }
            }
        }

        /// The run-time dispatch is the typed hash: `Algorithm::digest` of
        /// each name is the digest of its type, by an exhaustive match, so a
        /// new digest is a compile error here.
        #[test]
        fn named_digest_is_typed_digest(
            data in prop::collection::vec(any::<u8>(), 0..400),
            chunk in 1usize..150,
        ) {
            for alg in Algorithm::ALL {
                prop_assert_eq!(alg.digest(&data), stream_alg(alg, &data, chunk), "{:?}", alg);
            }
        }
    }

    /// SHAKE's output for `data` cut into `chunk`-byte updates.
    fn stream_xof<X>(data: &[u8], chunk: usize, len: usize) -> Vec<u8>
    where
        X: Xof,
    {
        let mut x = X::new();
        for c in data.chunks(chunk.max(1)) {
            x.update(c);
        }
        x.finalize_xof(len)
    }

    /// Lengths up to three blocks of SHAKE128, so that outputs cross
    /// several permutations.
    const XOF_MAX_LEN: usize = 3 * 168 + 2;

    proptest! {
        /// The laws of an extendable-output function (FIPS 202 section
        /// 6.2), for both: a shorter output is a prefix of a longer one;
        /// how the input is cut into updates cannot matter (the action of
        /// the free monoid of byte strings); the output has the length
        /// asked; a cloned state continues on its own; the run-time name
        /// is the typed function; and SHAKE256 is separated from SHA3-256.
        #[test]
        fn every_xof_obeys_the_laws(
            data in prop::collection::vec(any::<u8>(), 0..400),
            chunk in 0usize..200,
            a in 0usize..XOF_MAX_LEN,
            b in 0usize..XOF_MAX_LEN,
        ) {
            let (short, long) = (a.min(b), a.max(b));
            for xof in XofAlgorithm::ALL {
                let full = xof.digest(&data, long);
                prop_assert_eq!(full.len(), long);
                prop_assert_eq!(&xof.digest(&data, short)[..], &full[..short]);
                let typed = match xof {
                    XofAlgorithm::Shake128 => {
                        stream_xof::<Shake128>(&data, chunk, long)
                    }
                    XofAlgorithm::Shake256 => {
                        stream_xof::<Shake256>(&data, chunk, long)
                    }
                };
                prop_assert_eq!(&typed, &full);
            }
            // Domain separation (FIPS 202 sections 6.1 and 6.2): SHA3-256
            // and SHAKE256 are the same sponge, Keccak[512], with the same
            // rate, told apart only by the bits after the message (`01`
            // and `1111`), so their outputs differ. A wrong domain byte
            // makes them equal.
            prop_assert_ne!(
                XofAlgorithm::Shake256.digest(&data, Sha3_256::OUTPUT_LEN),
                Algorithm::Sha3_256.digest(&data)
            );
            let mut x = Shake256::new();
            x.update(&data);
            let fork = x.clone();
            x.update(b"more");
            prop_assert_eq!(
                fork.finalize_xof(long),
                XofAlgorithm::Shake256.digest(&data, long)
            );
        }
    }

    /// Every algorithm's names: the `-<name>` it is written as, and the
    /// fetched name it prints, are among them; every name looks it up, in
    /// any case.
    #[test]
    fn names_name_their_algorithm() {
        for a in Algorithm::ALL {
            assert!(a.names().iter().any(|n| n.eq_ignore_ascii_case(a.name())));
            assert_eq!(a.names().first(), Some(&a.fetched_name()));
            for n in a.names() {
                assert_eq!(Algorithm::from_name_opt(n), Some(a), "{n}");
                assert_eq!(
                    Algorithm::from_name_opt(&n.to_ascii_lowercase()),
                    Some(a)
                );
            }
        }
        for x in XofAlgorithm::ALL {
            assert!(x.names().iter().any(|n| n.eq_ignore_ascii_case(x.name())));
            assert_eq!(x.names().first(), Some(&x.fetched_name()));
            for n in x.names() {
                assert_eq!(XofAlgorithm::from_name_opt(n), Some(x), "{n}");
            }
        }
    }

    /// The names: `-shake128` and `-shake256`, printed `SHAKE-128` and
    /// `SHAKE-256` as OpenSSL 3.5 and 4.1 print them; and the empty input
    /// against FIPS 202's examples as NIST's vectors give them
    /// (`SHAKE128ShortMsg.rsp`, `Len = 0`).
    #[test]
    fn xof_names() {
        assert_eq!(
            XofAlgorithm::from_name_opt("SHAKE128"),
            Some(XofAlgorithm::Shake128)
        );
        assert_eq!(XofAlgorithm::from_name_opt("sha256"), None);
        assert_eq!(XofAlgorithm::Shake256.fetched_name(), "SHAKE-256");
        assert_eq!(
            XofAlgorithm::Shake128.digest(b"", 16),
            hex("7f9c2ba4e88f827d616045507605853e")
        );
    }
}
