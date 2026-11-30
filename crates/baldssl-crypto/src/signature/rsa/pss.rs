//! RSASSA-PSS, the probabilistic RSA signature scheme of [RFC 8017,
//! section 8.1][rfc8017-8.1], with the message hash and the mask
//! generation function's hash as types and the salt length as a value:
//! verification.
//!
//! The encoding EMSA-PSS ([section 9.1][rfc8017-9.1]) of `emBits = modBits -
//! 1` bits, in `emLen = ceil(emBits / 8)` bytes, big-endian, is
//!
//! `EM = maskedDB || H || 0xBC`, with `H = Hash(0x00^8 || mHash || salt)`
//! and `maskedDB = (PS || 0x01 || salt) XOR MGF1(H)`,
//!
//! the bits of `EM` above `emBits` zero. Verification
//! ([section 9.1.2][rfc8017-9.1.2]) unmasks `DB`, finds the salt after
//! the `0x01`, and recomputes `H`. It is OpenSSL's
//! `ossl_rsa_verify_PKCS1_PSS_mgf1` (`crypto/rsa/rsa_pss.c`), checks in
//! its order, with its salt lengths ([`SaltLength`]), after the key and
//! signature checks of [`super::PublicKey`].
//!
//! [rfc8017-8.1]: https://www.rfc-editor.org/rfc/rfc8017#section-8.1
//! [rfc8017-9.1]: https://www.rfc-editor.org/rfc/rfc8017#section-9.1
//! [rfc8017-9.1.2]: https://www.rfc-editor.org/rfc/rfc8017#section-9.1.2

use core::marker::PhantomData;

use baldssl_core::num::low_i32;

use super::{PublicKey, Signature};
use crate::{
    algebra::natural::NaturalVartime,
    hash::{Algorithm, Digest},
    keys::rsa::RsaKeyPair,
    signature::{SignatureScheme, Verifier},
};

/// The trailer field's byte, `0xBC` (RFC 8017 section 9.1.1, step 12).
const TRAILER: u8 = 0xBC;
/// The eight zero bytes `M'` starts with (section 9.1.1, step 5).
const ZEROS: [u8; 8] = [0; 8];
/// The byte that ends `PS` in `DB` (section 9.1.1, step 8).
const SEPARATOR: u8 = 0x01;
/// The bytes of MGF1's counter, big-endian (RFC 8017 appendix B.2.1, step
/// 3.A: `I2OSP(counter, 4)`).
const COUNTER_LEN: usize = 4;

/// MGF1 with the hash `M` ([RFC 8017 appendix B.2.1][rfc8017-b.2.1]).
///
/// [rfc8017-b.2.1]: https://www.rfc-editor.org/rfc/rfc8017#appendix-B.2.1
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mgf1<M>(PhantomData<M>);

impl<M> Mgf1<M>
where
    M: Digest,
{
    /// The mask of `len` bytes for `seed`: `Hash(seed || C)` for the
    /// counters `C = 0, 1, ...` as 4 big-endian bytes, concatenated and
    /// truncated. `None` beyond `2^32` blocks, which RFC 8017 refuses
    /// ("mask too long").
    #[must_use]
    pub fn mask_opt(seed: &[u8], len: usize) -> Option<Vec<u8>> {
        let blocks = len.div_ceil(M::OUTPUT_LEN);
        let mut mask = Vec::with_capacity(blocks.saturating_mul(M::OUTPUT_LEN));
        for counter in 0..blocks {
            let c = u32::try_from(counter).ok()?;
            let bytes: [u8; COUNTER_LEN] = c.to_be_bytes();
            mask.extend(M::digest_parts(&[seed, &bytes]));
        }
        mask.truncate(len);
        Some(mask)
    }
}

/// The salt length, as OpenSSL takes it (`rsa_pss_saltlen`, and the
/// `RSA_PSS_SALTLEN_*` of `include/openssl/rsa.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltLength {
    /// The hash's length (`RSA_PSS_SALTLEN_DIGEST`, -1, `digest`).
    Digest,
    /// Whatever the signature holds (`RSA_PSS_SALTLEN_AUTO`, -2, `auto`).
    Auto,
    /// The largest that fits, `emLen - hLen - 2` (`RSA_PSS_SALTLEN_MAX`,
    /// -3, `max`).
    Max,
    /// Whatever the signature holds, on verification
    /// (`RSA_PSS_SALTLEN_AUTO_DIGEST_MAX`, -4, `auto-digestmax`).
    AutoDigestMax,
    /// Exactly this many bytes.
    Exact(usize),
}

/// `RSA_PSS_SALTLEN_DIGEST` (`include/openssl/rsa.h`).
const SALTLEN_DIGEST: i32 = -1;
/// `RSA_PSS_SALTLEN_AUTO`.
const SALTLEN_AUTO: i32 = -2;
/// `RSA_PSS_SALTLEN_MAX`.
const SALTLEN_MAX: i32 = -3;
/// `RSA_PSS_SALTLEN_AUTO_DIGEST_MAX`.
const SALTLEN_AUTO_DIGEST_MAX: i32 = -4;
/// The names `rsa_pss_saltlen` takes (`OSSL_PKEY_RSA_PSS_SALT_LEN_*`,
/// `include/openssl/core_names.h`), compared exactly.
const SALTLEN_NAMES: [(&[u8], SaltLength); 4] = [
    (b"digest", SaltLength::Digest),
    (b"max", SaltLength::Max),
    (b"auto", SaltLength::Auto),
    (b"auto-digestmax", SaltLength::AutoDigestMax),
];

/// How OpenSSL's RSA signature provider reads a salt length that is not
/// one of the names (`rsa_set_ctx_params`,
/// `providers/implementations/signature/rsa_sig.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltLengthSyntax {
    /// As [`SaltLengthSyntax::Atoi`], but without `auto-digestmax` (OpenSSL
    /// 3.0): its names are `digest`, `max` and `auto`, so `auto-digestmax`
    /// is read by `atoi` as 0, and -4 is refused with the others below -3.
    AtoiWithoutDigestMax,
    /// `atoi` (OpenSSL 3.1 to 4.0): leading white space, a sign and the
    /// digits that follow, whatever comes after; nothing is 0, and the
    /// value is C's `long` (saturated at its 64-bit bounds, as `strtol`
    /// does) cut to its low 32 bits.
    Atoi,
    /// `ossl_strtoint` (OpenSSL 4.1): the same, but the whole text, at
    /// least one digit, and a value of an `int`, or no salt length.
    Strict,
}

impl SaltLengthSyntax {
    /// Whether `auto-digestmax` and -4 are a salt length.
    const fn has_digest_max(self) -> bool {
        match self {
            SaltLengthSyntax::AtoiWithoutDigestMax => false,
            SaltLengthSyntax::Atoi | SaltLengthSyntax::Strict => true,
        }
    }
}

/// Whether `b` is white space for C's `isspace` in the "C" locale.
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

impl SaltLength {
    /// The salt length OpenSSL reads from `text`, the value of
    /// `rsa_pss_saltlen`: a name, or a number read with `syntax`, where
    /// -1 to -4 are the names' and the others below are refused (and -4
    /// too where `syntax` has no `auto-digestmax`). `None` where OpenSSL
    /// refuses it.
    #[must_use]
    pub fn from_text_opt(
        text: &[u8],
        syntax: SaltLengthSyntax,
    ) -> Option<Self> {
        if let Some((_, named)) = SALTLEN_NAMES.iter().find(|(n, named)| {
            *n == text
                && (syntax.has_digest_max()
                    || *named != SaltLength::AutoDigestMax)
        }) {
            return Some(*named);
        }
        let start = text.iter().take_while(|&&b| is_c_space(b)).count();
        let rest = text.get(start..).unwrap_or_default();
        let (negative, digits) = match rest.split_first() {
            Some((b'-', d)) => (true, d),
            Some((b'+', d)) => (false, d),
            Some(_) | None => (false, rest),
        };
        let count = digits.iter().take_while(|b| b.is_ascii_digit()).count();
        // strtol's value: saturated at the bounds of a 64-bit `long`, as
        // it does on overflow (with ERANGE, which the strict syntax
        // refuses).
        let mut value: i64 = 0;
        let mut overflow = false;
        for &d in digits.iter().take(count) {
            let digit = i64::from(d.saturating_sub(b'0'));
            let next = value.checked_mul(10).and_then(|v| {
                if negative {
                    v.checked_sub(digit)
                } else {
                    v.checked_add(digit)
                }
            });
            if let Some(v) = next {
                value = v;
            } else {
                overflow = true;
                value = if negative { i64::MIN } else { i64::MAX };
                break;
            }
        }
        let n = match syntax {
            SaltLengthSyntax::AtoiWithoutDigestMax | SaltLengthSyntax::Atoi => {
                low_i32(value.cast_unsigned())
            }
            SaltLengthSyntax::Strict => {
                if count == 0 || overflow || count != digits.len() {
                    return None;
                }
                i32::try_from(value).ok()?
            }
        };
        match n {
            SALTLEN_DIGEST => Some(SaltLength::Digest),
            SALTLEN_AUTO => Some(SaltLength::Auto),
            SALTLEN_MAX => Some(SaltLength::Max),
            SALTLEN_AUTO_DIGEST_MAX if syntax.has_digest_max() => {
                Some(SaltLength::AutoDigestMax)
            }
            n => usize::try_from(n).ok().map(SaltLength::Exact),
        }
    }
}

/// The parameters of RSASSA-PSS that a run-time name carries: the message
/// hash, MGF1's hash, and the salt length (RFC 4055's `RSASSA-PSS-params`,
/// whose trailer field is always 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PssParameters {
    /// The message hash.
    pub hash: Algorithm,
    /// MGF1's hash.
    pub mgf1: Algorithm,
    /// The salt length.
    pub salt_length: SaltLength,
}

/// What verifying a PSS signature needs: the public key, and the salt
/// length the signature must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PssKey {
    /// The RSA public key.
    pub public: PublicKey,
    /// The salt length.
    pub salt_length: SaltLength,
}

/// RSASSA-PSS with the message hash `H` and MGF1 on `M` (OpenSSL's
/// `rsa_mgf1_md`, which is `H` unless set); see the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPss<H, M = H>(PhantomData<(H, M)>);

impl<H, M> crate::sealed::Sealed for RsaPss<H, M> {}

impl<H, M> SignatureScheme for RsaPss<H, M>
where
    H: Digest,
    M: Digest,
{
    type SigningKey = RsaKeyPair;
    type VerifyingKey = PssKey;
    type Signature = Signature;
}

impl<H, M> RsaPss<H, M>
where
    H: Digest,
    M: Digest,
{
    /// EMSA-PSS-VERIFY of the message hash `m_hash` against `em`, the `k`
    /// bytes of `s^e mod n` for a modulus of `mod_bits` bits, as
    /// `ossl_rsa_verify_PKCS1_PSS_mgf1` decides it: the bits above
    /// `modBits - 1` zero (and the first byte, dropped, when they are a
    /// whole byte), room for the hash, the salt length that fits, the
    /// trailer, `DB` unmasked to zeros then `0x01`, the salt length the
    /// caller asks, and `H` recomputed.
    #[must_use]
    pub fn verify_message_hash(
        m_hash: &[u8],
        em: &[u8],
        mod_bits: usize,
        salt_length: SaltLength,
    ) -> bool {
        let h_len = H::OUTPUT_LEN;
        // MSBits: the bits of emBits = modBits - 1 in EM's first byte; the
        // bits above them must be zero (`EM[0] & (0xFF << MSBits)`), all
        // of it when MSBits is 0, and then that byte is dropped.
        let ms_bits =
            u32::try_from(mod_bits.saturating_sub(1) % 8).unwrap_or(0);
        let above = u8::MAX.wrapping_shl(ms_bits);
        let Some((&first, rest)) = em.split_first() else {
            return false;
        };
        if first & above != 0 {
            return false;
        }
        let em = if ms_bits == 0 { rest } else { em };
        let Some(room) =
            em.len().checked_sub(h_len).and_then(|r| r.checked_sub(2))
        else {
            return false;
        };
        let expected = match salt_length {
            SaltLength::Digest => Some(h_len),
            SaltLength::Max => Some(room),
            SaltLength::Exact(s) => Some(s),
            SaltLength::Auto | SaltLength::AutoDigestMax => None,
        };
        if expected.is_some_and(|s| s > room) {
            return false;
        }
        let Some((&trailer, rest)) = em.split_last() else {
            return false;
        };
        if trailer != TRAILER {
            return false;
        }
        let masked_len = rest.len().saturating_sub(h_len);
        let (masked, h) = rest.split_at(masked_len);
        let Some(mask) = Mgf1::<M>::mask_opt(h, masked_len) else {
            return false;
        };
        let mut db: Vec<u8> =
            masked.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
        if ms_bits != 0
            && let Some(top) = db.first_mut()
        {
            *top &= !above;
        }
        // The zeros of PS, then 0x01: OpenSSL scans to the first nonzero
        // byte before the last.
        let zeros = db
            .iter()
            .take(masked_len.saturating_sub(1))
            .take_while(|&&b| b == 0)
            .count();
        if db.get(zeros) != Some(&SEPARATOR) {
            return false;
        }
        let salt = db.get(zeros.saturating_add(1)..).unwrap_or_default();
        if expected.is_some_and(|s| s != salt.len()) {
            return false;
        }
        let recomputed = H::digest_parts(&[&ZEROS, m_hash, salt]);
        db.fill(0);
        recomputed == h
    }
}

/// RSASSA-PSS-VERIFY ([RFC 8017 section 8.1.2][rfc8017-8.1.2]): `s^e mod n`
/// after the key and signature checks, then EMSA-PSS-VERIFY of the
/// message's hash with the key's salt length.
///
/// [rfc8017-8.1.2]: https://www.rfc-editor.org/rfc/rfc8017#section-8.1.2
impl<H, M> Verifier for RsaPss<H, M>
where
    H: Digest,
    M: Digest,
{
    fn verify(key: &PssKey, message: &[u8], signature: &Signature) -> bool {
        let Some(em) = key.public.encryption_opt(signature.as_bytes()) else {
            return false;
        };
        Self::verify_message_hash(
            &H::digest(message),
            &em,
            key.public.n().bits(),
            key.salt_length,
        )
    }
}

#[cfg(test)]
mod tests;
