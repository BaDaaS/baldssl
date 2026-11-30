//! Key agreement on Montgomery curves: X25519 and X448 ([RFC 7748]).
//!
//! The function `X(k, u)` of [RFC 7748 section 5][s5] multiplies the point
//! whose u-coordinate is `u` by the clamped scalar `k`, with the Montgomery
//! ladder on the u-coordinate alone. The same ladder serves every
//! Montgomery curve of the RFC; [`Montgomery`] carries what differs: the
//! field, the scalar's length and clamping, the constant `a24 = (A - 2) /
//! 4`, and the base point's u. [`X25519`] and [`X448`] are its instances.
//!
//! Encodings are little-endian, `BYTES` bytes (32 for X25519, 56 for
//! X448), as the RFC defines them. On input, X25519's most significant bit
//! is masked (X448 has none to mask), and values from `p` to `2^BITS - 1`
//! are reduced, as section 5 requires.
//!
//! The ladder does the same operations for every scalar: the conditional
//! swap is a constant-time selection, and the inversion at the end is
//! Fermat's, which maps 0 to 0, as the RFC's `z_2^(p - 2)` does.
//!
//! **ECDH** is elliptic-curve Diffie-Hellman ([RFC 7748 section 6][s6]): the
//! shared secret is `X(a, X(b, 9))`, and an all-zero secret, which a peer
//! key of small order gives, is refused ([`MontgomeryKeyPair::agree_opt`]),
//! as section 6.1 allows.
//!
//! [RFC 7748]: https://www.rfc-editor.org/rfc/rfc7748
//! [s5]: https://www.rfc-editor.org/rfc/rfc7748#section-5
//! [s6]: https://www.rfc-editor.org/rfc/rfc7748#section-6

// Arithmetic here is on field elements, whose operators are modular, and
// on lengths and bit positions bounded by the field's size.
#![allow(
    clippy::arithmetic_side_effects,
    reason = "field operators are modular; lengths are bounded by the field"
)]

use crate::{
    algebra::field::{Field, PrimeField},
    ct::{Choice, CtSelect, is_zero},
    instances::{curve448::Field448, edwards25519::Field25519},
    secret::SecretBytes,
};

/// A Montgomery curve of RFC 7748, as its `X` function needs it. Sealed:
/// the RFC's curves are the only instances.
pub trait Montgomery: crate::sealed::Sealed + 'static {
    /// The field of the u-coordinates.
    type Field: PrimeField;
    /// The name OpenSSL uses.
    const NAME: &'static str;
    /// The length of a scalar and of a u-coordinate, in bytes.
    const BYTES: usize;
    /// The bits of a u-coordinate and of a clamped scalar: 255 for
    /// X25519; the ladder runs from bit `BITS - 1` down.
    const BITS: usize;
    /// `a24 = (A - 2) / 4`, for the curve `v^2 = u^3 + A u^2 + u`.
    const A24: u64;
    /// The base point's u-coordinate.
    const BASE_U: u64;

    /// Clamps a scalar in place, as `decodeScalar` does (section 5).
    fn clamp(k: &mut [u8]);
}

/// Curve25519's `X` function: `p = 2^255 - 19`, `A = 486662`.
pub enum X25519 {}
impl crate::sealed::Sealed for X25519 {}

/// The bits of the first byte of an X25519 scalar that clamping keeps:
/// the three least significant are cleared, so that the scalar is a
/// multiple of the cofactor 8 (section 5).
const CLAMP_FIRST: u8 = 0xf8;
/// The bits of the last byte it keeps: the most significant is cleared.
const CLAMP_LAST: u8 = 0x7f;
/// The bit of the last byte it sets, so that the scalar is `2^254` plus a
/// multiple of 8.
const SET_LAST: u8 = 0x40;

impl Montgomery for X25519 {
    type Field = Field25519;
    const NAME: &'static str = "X25519";
    const BYTES: usize = 32;
    const BITS: usize = 255;
    const A24: u64 = 121_665;
    const BASE_U: u64 = 9;

    fn clamp(k: &mut [u8]) {
        if let Some(first) = k.first_mut() {
            *first &= CLAMP_FIRST;
        }
        if let Some(last) = k.last_mut() {
            *last &= CLAMP_LAST;
            *last |= SET_LAST;
        }
    }
}

/// Curve448's `X` function: `p = 2^448 - 2^224 - 1`, `A = 156326`.
pub enum X448 {}
impl crate::sealed::Sealed for X448 {}

/// The bits of the first byte of an X448 scalar that clamping keeps: the
/// two least significant are cleared, so that the scalar is a multiple of
/// the cofactor 4 (section 5).
const CLAMP_FIRST_448: u8 = 0xfc;
/// The bit of the last byte it sets, so that the scalar is `2^447` plus a
/// multiple of 4.
const SET_LAST_448: u8 = 0x80;

impl Montgomery for X448 {
    type Field = Field448;
    const NAME: &'static str = "X448";
    const BYTES: usize = 56;
    const BITS: usize = 448;
    const A24: u64 = 39_081;
    const BASE_U: u64 = 5;

    fn clamp(k: &mut [u8]) {
        if let Some(first) = k.first_mut() {
            *first &= CLAMP_FIRST_448;
        }
        if let Some(last) = k.last_mut() {
            *last |= SET_LAST_448;
        }
    }
}

/// Bits in a byte.
const BYTE_BITS: usize = 8;

/// A u-coordinate from its `M::BYTES` little-endian bytes, masked to
/// `M::BITS` bits and reduced modulo `p` (section 5), without branching
/// on its value: its two halves are each below `p`, so each decodes
/// canonically, and the value is `lo + 2^(8 half) hi` in the field.
fn decode_u<M>(u: &[u8]) -> M::Field
where
    M: Montgomery,
{
    let mut bytes = u.to_vec();
    let unused = M::BYTES * BYTE_BITS - M::BITS;
    if let Some(last) = bytes.last_mut() {
        *last &= u8::MAX >> unused;
    }
    let half = M::BYTES / 2;
    let (lo, hi) = bytes.split_at(half);
    let shift = {
        // 2^(8 half), a power of two below p.
        let mut be = vec![0u8; M::Field::BYTES];
        if let Some(byte) = be.iter_mut().rev().nth(half) {
            *byte = 1;
        }
        field_be::<M>(&be)
    };
    let value = field_le::<M>(lo) + shift * field_le::<M>(hi);
    bytes.fill(0);
    value
}

/// The element whose big-endian bytes, on the field's length, are `be`.
/// Every caller gives a value below `p` (a half of a u-coordinate, or a
/// power of two below it), so the zero of a non-canonical input is never
/// reached.
fn field_be<M>(be: &[u8]) -> M::Field
where
    M: Montgomery,
{
    M::Field::from_bytes_be(be).unwrap_or_ct(&M::Field::ZERO)
}

/// The element of fewer little-endian bytes than the field's, which is
/// below `p`.
fn field_le<M>(le: &[u8]) -> M::Field
where
    M: Montgomery,
{
    let mut be = vec![0u8; M::Field::BYTES];
    for (dst, src) in be.iter_mut().rev().zip(le) {
        *dst = *src;
    }
    let x = field_be::<M>(&be);
    be.fill(0);
    x
}

/// The encoding of a u-coordinate: `M::BYTES` little-endian bytes of its
/// canonical value.
fn encode_u<M>(x: &M::Field) -> Vec<u8>
where
    M: Montgomery,
{
    let mut out = x.to_bytes_be();
    out.reverse();
    out.resize(M::BYTES, 0);
    out
}

/// The function `X(k, u)` of section 5: `k` clamped, `u` decoded, the
/// ladder, and the result encoded. Constant time in `k`. `None` when either
/// input is not `M::BYTES` long.
#[must_use]
#[allow(
    clippy::many_single_char_names,
    reason = "the RFC's names, kept so that the ladder reads against section 5"
)]
pub fn x_opt<M>(k: &[u8], u: &[u8]) -> Option<SecretBytes>
where
    M: Montgomery,
{
    if k.len() != M::BYTES || u.len() != M::BYTES {
        return None;
    }
    let mut k = SecretBytes::new(k.to_vec());
    M::clamp(k.expose_mut());
    let x1 = decode_u::<M>(u);
    let a24 = M::Field::from_u64(M::A24);
    let (mut x2, mut z2) = (M::Field::ONE, M::Field::ZERO);
    let (mut x3, mut z3) = (x1, M::Field::ONE);
    let mut swap = Choice::FALSE;
    for t in (0..M::BITS).rev() {
        // `t / 8` is below `M::BYTES`, so the zero is never reached; the
        // position is public, the bit is not.
        let byte = k.expose().get(t / BYTE_BITS).copied().unwrap_or(0);
        let k_t = Choice::from_bit(u64::from((byte >> (t % BYTE_BITS)) & 1));
        swap = swap ^ k_t;
        (x2, x3) = cswap(swap, &x2, &x3);
        (z2, z3) = cswap(swap, &z2, &z3);
        swap = k_t;
        let a = x2 + z2;
        let aa = a.square();
        let b = x2 - z2;
        let bb = b.square();
        let e = aa - bb;
        let c = x3 + z3;
        let d = x3 - z3;
        let da = d * a;
        let cb = c * b;
        x3 = (da + cb).square();
        z3 = x1 * (da - cb).square();
        x2 = aa * bb;
        z2 = e * (aa + a24 * e);
    }
    (x2, _) = cswap(swap, &x2, &x3);
    (z2, _) = cswap(swap, &z2, &z3);
    Some(SecretBytes::new(encode_u::<M>(&(x2 * z2.invert()))))
}

/// `(b, a)` if `swap`, `(a, b)` otherwise, in constant time.
fn cswap<F>(swap: Choice, a: &F, b: &F) -> (F, F)
where
    F: CtSelect,
{
    (F::select(a, b, swap), F::select(b, a, swap))
}

/// A key pair: the secret scalar, as given (unclamped), and its public
/// key `X(k, BASE_U)`.
pub struct MontgomeryKeyPair<M>
where
    M: Montgomery,
{
    secret: SecretBytes,
    public: Vec<u8>,
    curve: core::marker::PhantomData<M>,
}

impl<M> MontgomeryKeyPair<M>
where
    M: Montgomery,
{
    /// The pair of a secret of `M::BYTES` bytes, every one of which is a
    /// secret key (clamping makes it a scalar); `None` for another length.
    #[must_use]
    pub fn from_secret_opt(secret: &[u8]) -> Option<Self> {
        (secret.len() == M::BYTES)
            .then(|| Self::of_secret(SecretBytes::new(secret.to_vec())))
    }

    /// A pair with a uniformly random secret, drawn from `fill`.
    ///
    /// # Errors
    ///
    /// The error of `fill`.
    pub fn generate<F, E>(mut fill: F) -> Result<Self, E>
    where
        F: FnMut(&mut [u8]) -> Result<(), E>,
    {
        let mut secret = SecretBytes::filled(0, M::BYTES);
        fill(secret.expose_mut())?;
        Ok(Self::of_secret(secret))
    }

    /// The pair of a secret of `M::BYTES` bytes, which both callers check.
    fn of_secret(secret: SecretBytes) -> Self {
        let mut base = vec![0u8; M::BYTES];
        for (dst, src) in base.iter_mut().zip(M::BASE_U.to_le_bytes()) {
            *dst = src;
        }
        // `x_opt` fails only on a length, and both inputs have `M::BYTES`
        // bytes, so the empty key is never reached.
        let public = x_opt::<M>(secret.expose(), &base)
            .map_or_else(Vec::new, |p| p.expose().to_vec());
        MontgomeryKeyPair {
            secret,
            public,
            curve: core::marker::PhantomData,
        }
    }

    /// The secret, as given.
    #[must_use]
    pub fn secret(&self) -> &SecretBytes {
        &self.secret
    }

    /// The public key, `M::BYTES` little-endian bytes.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// The shared secret with the peer's public key `peer`: `X(k, peer)`.
    /// `None` when `peer` is not `M::BYTES` long, or when the secret is all
    /// zeros (a peer key of small order; section 6.1). The bytes are
    /// combined without branching; only whether they are all zero is
    /// revealed, which the refusal reveals anyway.
    #[must_use]
    pub fn agree_opt(&self, peer: &[u8]) -> Option<SecretBytes> {
        let shared = x_opt::<M>(self.secret.expose(), peer)?;
        let any = shared.expose().iter().fold(0u8, |acc, b| acc | b);
        let zero = is_zero(u64::from(any));
        (!zero.to_bool_vartime()).then_some(shared)
    }
}

/// Shows the curve and the public key, never the secret.
impl<M> core::fmt::Debug for MontgomeryKeyPair<M>
where
    M: Montgomery,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MontgomeryKeyPair")
            .field("curve", &M::NAME)
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
