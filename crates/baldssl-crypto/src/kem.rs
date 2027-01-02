//! Key-encapsulation mechanisms (KEMs): a sender who holds a public
//! encapsulation key derives a shared secret and a ciphertext, and the
//! holder of the matching decapsulation key recovers the secret from the
//! ciphertext ([FIPS 203] section 3.1).
//!
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final

pub mod mlkem;
