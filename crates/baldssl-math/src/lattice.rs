//! Polynomial rings and the modules over them, for lattice-based schemes:
//! $R_q = \mathbb{Z}_q\[X\]/(X^N + 1)$ for a prime $q$ of one limb and a
//! degree $N$ that is a power of two, and the free modules $R_q^K$ with
//! their matrices. Everything is generic: the degree, the modulus, the
//! root of unity and the depth of the transform, the module ranks, the
//! rounding widths and the samplers' parameters are parameters of the types.
//! The schemes' instances (ML-KEM's $q = 3329$, ML-DSA's $q = 8380417$, both
//! with $N = 256$) are in `baldssl-crypto`, with their standards' known
//! answers.
//!
//! - [`poly`]: $R_q$, the negacyclic ring, as coefficients.
//! - [`ntt`]: the number-theoretic transform, the ring isomorphism of the
//!   Chinese remainder theorem from $R_q$ onto a product of smaller rings,
//!   in which multiplication costs $O(N)$ instead of $O(N^2)$.
//! - [`module`]: vectors and matrices over a ring, of ranks fixed by their
//!   types: $R_q^K$ and $R_q^{K \times L}$.
//! - [`rounding`]: compression of $\mathbb{Z}_q$ to $d$ bits and back, by
//!   multiplication and shift, never by division.
//! - [`encoding`]: the canonical bit-packed encodings of polynomials.
//! - [`sample`]: the centred binomial sampler and the uniform rejection
//!   sampler, from bytes the caller gives.
//!
//! Every operation on coefficients is constant time, apart from the
//! uniform sampler, whose running time depends on its bytes and is behind
//! the variable-time marker.
//!
//! # Terms
//!
//! - **ML-KEM** and **ML-DSA**, the Module-Lattice-Based Key-Encapsulation
//!   Mechanism ([FIPS 203]) and Digital Signature Algorithm ([FIPS 204]);
//!   **FN-DSA**, the FFT-over-NTRU-Lattice-Based Digital Signature
//!   Algorithm (Falcon), whose ring is $\mathbb{Z}_{12289}\[X\]/(X^N + 1)$
//!   for $N = 512$ and $1024$.
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final

pub mod bounded;
pub mod decompose;
pub mod encoding;
pub mod hint;
pub mod module;
pub mod ntt;
pub mod poly;
pub mod rounding;
pub mod sample;

#[cfg(test)]
mod test_params;
