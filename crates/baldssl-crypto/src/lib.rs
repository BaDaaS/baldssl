//! Cryptographic primitives for baldssl, implemented from their
//! specifications with no third-party code.
//!
//! # Layers
//!
//! The schemes are built on `baldssl-math`, which holds the structures they
//! need and nothing else: fields, groups and elliptic curves as traits with
//! their laws, the curve models and instances, natural numbers of any size,
//! and the constant-time and wiping vocabulary. This crate holds what is
//! built on them: [`signature`] (EdDSA, ECDSA and RSA),
//! [`agreement`] (X25519 and X448, [RFC 7748][rfc7748]),
//! [`keys`] (key pairs whose public part is derived from the secret),
//! [`cipher`] (block ciphers: DES, [FIPS 46-3][fips46-3]),
//! [`hash`] (SHA-1 and SHA-2, [FIPS 180-4][fips180]; SHA-3 and SHAKE,
//! [FIPS 202][fips202]), [`kem`] (ML-KEM, [FIPS 203][fips203]),
//! [`mac`] (HMAC, [RFC 2104][rfc2104]) and
//! [`drbg`] (HMAC_DRBG, [NIST SP 800-90A][sp800-90a]), [`lattice`] (the
//! rings of ML-KEM and ML-DSA, as instances of the generic lattice code of
//! `baldssl-math`), with [`randomness`]
//! (the source of randomness a caller gives). The crate performs no IO and
//! uses no `unsafe`: the operating system's generator is in `baldssl-os`.
//!
//! The sponge construction (FIPS 202 section 4), a mode of operation generic
//! over its permutation, of which SHA-3 and SHAKE are instances on
//! Keccak-f\[1600\], is crate-private.
//!
//! # Terms
//!
//! - **SHA**, Secure Hash Algorithm; **FIPS**, Federal Information
//!   Processing Standard; **NIST**, the US National Institute of Standards
//!   and Technology, which publishes both.
//! - **XOF**, extendable-output function, a hash whose output has any
//!   length ([FIPS 202][fips202] section 6.2); **SHAKE**, the Secure Hash
//!   Algorithm KECCAK XOFs, SHAKE128 and SHAKE256.
//! - **MAC**, message authentication code; **HMAC**, the keyed-hash MAC of
//!   [RFC 2104][rfc2104].
//! - **DRBG**, deterministic random bit generator; **HMAC_DRBG**, the one
//!   built on HMAC in [NIST SP 800-90A][sp800-90a] (SP, Special
//!   Publication); **CAVP**, NIST's Cryptographic Algorithm Validation
//!   Program, whose test vectors the tests use.
//! - **EdDSA**, the Edwards-curve Digital Signature Algorithm ([RFC
//!   8032][rfc8032]); **ECDSA**, the Elliptic Curve Digital Signature
//!   Algorithm ([FIPS 186-5][fips186]), with the deterministic nonces of
//!   [RFC 6979][rfc6979].
//! - **EC**, elliptic curve; **RFC**, Request for Comments, the IETF's
//!   (Internet Engineering Task Force) standards series, published by the
//!   [RFC Editor][rfc-editor].
//! - **SEC 1** and **SEC 2**, Standards for Efficient Cryptography: [SEC
//!   1][sec1] (Elliptic Curve Cryptography: the point encodings) and [SEC
//!   2][sec2] (Recommended Elliptic Curve Domain Parameters: the curves),
//!   with [NIST SP 800-186][sp800-186], which gives the same curves.
//! - **DER**, Distinguished Encoding Rules, the canonical encoding of ASN.1
//!   (Abstract Syntax Notation One) values ([ITU-T X.690][x690]), in which
//!   ECDSA signatures are encoded.
//! - **KEM**, key-encapsulation mechanism; **ML-KEM**, the
//!   Module-Lattice-Based KEM of [FIPS 203][fips203]; **ML-DSA**, the
//!   Module-Lattice-Based Digital Signature Algorithm of [FIPS
//!   204][fips204]; **ACVP**, NIST's Automated Cryptographic Validation
//!   Protocol, whose test vectors the ML-KEM tests use.
//! - **PKCS#8**, Public-Key Cryptography Standards #8, the format of
//!   private keys ([RFC 5958][rfc5958]), which stores both the secret and
//!   the public key of a pair.
//!
//! [fips180]: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
//! [fips46-3]: https://csrc.nist.gov/pubs/fips/46-3/final
//! [rfc2104]: https://www.rfc-editor.org/rfc/rfc2104
//! [sp800-90a]: https://csrc.nist.gov/pubs/sp/800/90/a/r1/final
//! [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032
//! [rfc7748]: https://www.rfc-editor.org/rfc/rfc7748
//! [fips186]: https://csrc.nist.gov/pubs/fips/186-5/final
//! [fips202]: https://csrc.nist.gov/pubs/fips/202/final
//! [fips203]: https://csrc.nist.gov/pubs/fips/203/final
//! [fips204]: https://csrc.nist.gov/pubs/fips/204/final
//! [rfc6979]: https://www.rfc-editor.org/rfc/rfc6979
//! [rfc-editor]: https://www.rfc-editor.org/
//! [sec1]: https://www.secg.org/sec1-v2.pdf
//! [sec2]: https://www.secg.org/sec2-v2.pdf
//! [sp800-186]: https://csrc.nist.gov/pubs/sp/800/186/final
//! [x690]: https://www.itu.int/rec/T-REC-X.690
//! [rfc5958]: https://www.rfc-editor.org/rfc/rfc5958

#![deny(clippy::arithmetic_side_effects)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod agreement;
pub mod cipher;
pub mod drbg;
pub mod hash;
pub mod kem;
pub mod keys;
pub mod lattice;
pub mod mac;
pub mod randomness;
pub mod signature;
mod sponge;
#[cfg(test)]
mod test_bases;

pub use hash::{
    Algorithm, Digest, Sha1, Sha224, Sha256, Sha384, Sha512, WithHash,
};

/// The seal of the traits whose laws baldssl relies on to sign, verify and
/// encode: hashes, MACs, DRBGs, the EdDSA parameter sets, the signature
/// schemes, key pairs and key agreement. Each of them has
/// [`sealed::Sealed`] as a supertrait, which no crate outside this one can
/// name, so no implementation outside this crate can break the laws the
/// tests check here. The structures of the mathematics (fields, groups,
/// curves, constant-time equality and selection) are sealed in
/// `baldssl-math`, whose seal this crate's types implement where they
/// implement those traits (a MAC tag compares in constant time).
mod sealed {
    /// Implemented by every type of this crate that implements a sealed
    /// trait.
    #[allow(
        unreachable_pub,
        reason = "public so that public traits can have it as a supertrait, \
                  in a private module so that no other crate can name it"
    )]
    pub trait Sealed {}
}
