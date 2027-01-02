//! The mathematics of baldssl, implemented from its specifications with no
//! third-party code: the structures the cryptographic schemes are built on,
//! their laws, and their instances. It holds no scheme, no hash and no
//! source of randomness; those are in `baldssl-crypto`, on top of it.
//!
//! # Layers
//!
//! Each layer depends only on the ones before it:
//!
//! 1. [`algebra`], the formal definitions: fields, curves, models, the group
//!    law and encodings as traits, and $\mathbb{Z}/p\mathbb{Z}$ in Montgomery
//!    form, the one construction every prime field shares.
//! 2. [`models`], the forms of a curve, each generic over the curve: affine,
//!    projective and Jacobian for short Weierstrass curves; affine and
//!    extended for twisted Edwards curves.
//! 3. [`instances`], the curves as data: P-256, P-384, P-521, secp256k1,
//!    edwards25519 and edwards448 (with Curve448's field).
//! 4. [`bignum`], natural numbers of any size and their residues, for RSA
//!    and Diffie-Hellman, with the primality tests of [`bignum::prime`].
//! 5. [`lattice`], the polynomial rings $\mathbb{Z}_q\[X\]/(X^N + 1)$ and
//!    the modules over them, with their number-theoretic transforms,
//!    generic in the degree, the modulus and every other parameter.
//!
//! [`numeral`] (the representations of numbers as digits: hexadecimal,
//! decimal, big-endian bytes), [`ct`] (constant-time building blocks) and
//! [`secret`] (values overwritten when dropped) support all of them. The
//! crate performs no IO and uses no `unsafe`.
//!
//! # Terms
//!
//! - **SEC 1** and **SEC 2**, Standards for Efficient Cryptography: [SEC
//!   1][sec1] (Elliptic Curve Cryptography: the point encodings) and [SEC
//!   2][sec2] (Recommended Elliptic Curve Domain Parameters: the curves),
//!   with [NIST SP 800-186][sp800-186] (NIST, the US National Institute of
//!   Standards and Technology; SP, Special Publication), which gives the
//!   same curves.
//! - **RFC**, Request for Comments, the IETF's (Internet Engineering Task
//!   Force) standards series, published by the [RFC Editor][rfc-editor]:
//!   edwards25519 and edwards448 are those of [RFC 8032][rfc8032], and
//!   Curve448's field that of [RFC 7748][rfc7748].
//! - **FIPS**, Federal Information Processing Standard: [FIPS
//!   186-5][fips186] appendix B gives the primality tests and the
//!   generation of RSA primes.
//! - **NTT**, number-theoretic transform: the discrete Fourier transform
//!   over $\mathbb{Z}_q$, the isomorphism of [`lattice::ntt`]; **ML-KEM**
//!   and **ML-DSA**, the Module-Lattice-Based Key-Encapsulation Mechanism
//!   ([FIPS 203][fips203]) and Digital Signature Algorithm ([FIPS
//!   204][fips204]), whose instances of the lattice code are in
//!   `baldssl-crypto`.
//! - **HAC**, the [Handbook of Applied Cryptography][hac] (Menezes, van
//!   Oorschot and Vanstone), whose chapter 4 gives the primality tests of
//!   [`bignum::prime`].
//!
//! [sec1]: https://www.secg.org/sec1-v2.pdf
//! [sec2]: https://www.secg.org/sec2-v2.pdf
//! [sp800-186]: https://csrc.nist.gov/pubs/sp/800/186/final
//! [rfc-editor]: https://www.rfc-editor.org/
//! [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032
//! [rfc7748]: https://www.rfc-editor.org/rfc/rfc7748
//! [fips186]: https://csrc.nist.gov/pubs/fips/186-5/final
//! [hac]: https://cacr.uwaterloo.ca/hac/
//! [fips203]: https://csrc.nist.gov/pubs/fips/203/final
//! [fips204]: https://csrc.nist.gov/pubs/fips/204/final

#![deny(clippy::arithmetic_side_effects)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod algebra;
pub mod bignum;
pub mod ct;
pub mod instances;
pub mod lattice;
pub mod models;
pub mod numeral;
pub mod secret;

/// The seal of the traits whose laws baldssl relies on to sign, verify and
/// encode: fields and moduli, curves, models and groups, the numerals, and
/// constant-time equality and selection. Each of them has
/// [`sealed::Sealed`] as a supertrait.
///
/// The seal is shared by baldssl's library crates: `baldssl-crypto` builds
/// its schemes on these traits and implements some of them for its own
/// types (a MAC tag compares in constant time). A seal private to this
/// crate could not allow that, so it is public, hidden from the
/// documentation, and implemented only by baldssl's library crates, which
/// `make check-seal` checks. A crate outside baldssl that implements it
/// breaks that contract and gets none of the laws the tests check here.
#[doc(hidden)]
pub mod sealed {
    /// Implemented by every type of baldssl's library crates that
    /// implements a trait of this crate's seal.
    pub trait Sealed {}
}
