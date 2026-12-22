//! Base64 as OpenSSL's applications write it by default: in lines of
//! [`LINE_CHARS`] characters, each followed by a newline (`EVP_EncodeUpdate`
//! and `EVP_EncodeFinal`, `crypto/evp/encode.c`), as `enc -base64` and
//! `rand -base64` write it.

use baldssl_core::base64;

/// The characters of an encoded line (`EVP_ENCODE_B64_LENGTH`,
/// `crypto/evp/encode.c`), which `EVP_DecodeUpdate` also keeps before it
/// decodes them.
pub const LINE_CHARS: usize = 64;

/// The base64 of `data` in lines of [`LINE_CHARS`] characters, each followed
/// by a newline, the last one shorter; nothing for nothing.
#[must_use]
pub fn encode(data: &[u8]) -> Vec<u8> {
    base64::encode(data)
        .into_bytes()
        .chunks(LINE_CHARS)
        .flat_map(|line| line.iter().chain(b"\n").copied())
        .collect()
}
