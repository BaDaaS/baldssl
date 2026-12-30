//! Block ciphers: for each key, a permutation of the blocks of a fixed
//! length, and its inverse. [`BlockCipher`] is one block at a time; modes of
//! operation, which encrypt messages of other lengths, are built on it.
//!
//! The ciphers here: DES, the Data Encryption Standard ([FIPS 46-3]).
//!
//! [FIPS 46-3]: https://csrc.nist.gov/pubs/fips/46-3/final

mod des;

pub use des::Des;

/// A block cipher with its key fixed: an encryption permutation of the
/// blocks, and decryption, its inverse.
///
/// # Laws
///
/// Decryption undoes encryption, and encryption undoes decryption:
/// `decrypt(encrypt(b)) == b` and `encrypt(decrypt(b)) == b` for every
/// block `b`.
pub trait BlockCipher: crate::sealed::Sealed {
    /// A block: its length in bytes is the cipher's block length.
    type Block;

    /// Encrypts `block` in place.
    fn encrypt_block(&self, block: &mut Self::Block);

    /// Decrypts `block` in place.
    fn decrypt_block(&self, block: &mut Self::Block);
}
