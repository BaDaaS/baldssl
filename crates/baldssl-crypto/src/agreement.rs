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
//! X448), as the RFC defines them. A u-coordinate is a `UCoordinate`, whose
//! `Encodable` and `Decodable` implementations are that encoding: on input,
//! X25519's most significant bit is masked (X448 has none to mask), and
//! values from `p` to `2^BITS - 1` are reduced, as section 5 requires, so
//! decoding is a lenient reader and encoding a section of it
//! (`decode(encode(u)) = u`).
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

use crate::ct::ChoiceVartime;
use core::marker::PhantomData;

use baldssl_core::num::BITS_PER_BYTE;

use crate::{
    algebra::{
        encoding::{Decodable, Encodable, InvalidEncoding},
        field::{Field, PrimeField},
    },
    ct::{Choice, ConstantTime, CtSelect, CtSwap, is_zero},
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
    /// The length of a scalar and of a u-coordinate, in bytes: the
    /// field's, so that a coordinate's canonical encoding has it.
    const BYTES: usize = <Self::Field as PrimeField>::BYTES;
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

/// A u-coordinate of the curve `M`, an element of its field, with the
/// encoding of section 5: `M::BYTES` little-endian bytes.
pub(crate) struct UCoordinate<M>
where
    M: Montgomery,
{
    /// The coordinate, reduced modulo `p`.
    u: M::Field,
    /// The curve `M`; holds no data.
    curve: PhantomData<M>,
}

impl<M> UCoordinate<M>
where
    M: Montgomery,
{
    /// The coordinate `u`.
    fn new(u: M::Field) -> Self {
        UCoordinate {
            u,
            curve: PhantomData,
        }
    }
}

/// The canonical encoding (section 5): `M::BYTES` little-endian bytes of
/// the value below `p`.
impl<M> Encodable for UCoordinate<M>
where
    M: Montgomery,
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.u.to_bytes_le()
    }
}

/// Decoded as section 5 requires, which makes this a lenient reader rather
/// than the inverse of [`Encodable::encode`]: the bits above `M::BITS` are
/// masked, and values from `p` to `2^BITS - 1` are reduced modulo `p`, so
/// several byte strings decode to one coordinate. Encoding is a section of
/// it, `decode(encode(u)) = u`; canonicity fails exactly on the masked and
/// the reduced spellings, which encode back differently. Constant time:
/// [`PrimeField::from_le_bytes_mod_order`] does the same operations for
/// every value of a given length. [`InvalidEncoding`] when `bytes` is not
/// `M::BYTES` long.
impl<M> Decodable for UCoordinate<M>
where
    M: Montgomery,
{
    type Error = InvalidEncoding;

    fn decode(bytes: &[u8]) -> Result<Self, InvalidEncoding> {
        if bytes.len() != M::BYTES {
            return Err(InvalidEncoding);
        }
        let mut masked = bytes.to_vec();
        let unused = M::BYTES * BITS_PER_BYTE - M::BITS;
        if let Some(last) = masked.last_mut() {
            *last &= u8::MAX >> unused;
        }
        Ok(Self::new(M::Field::from_le_bytes_mod_order(&masked)))
    }
}

/// The function `X(k, u)` of section 5: `k` clamped, `u` decoded, the
/// ladder, and the result encoded. Constant time in `k`. `None` when either
/// input is not `M::BYTES` long.
#[must_use]
pub fn x_opt<M>(k: &[u8], u: &[u8]) -> Option<SecretBytes>
where
    M: Montgomery,
{
    if k.len() != M::BYTES {
        return None;
    }
    let u = UCoordinate::<M>::decode_opt(u)?;
    let mut k = SecretBytes::new(k.to_vec());
    M::clamp(k.expose_mut());
    let product = Ladder::<M>::new(u.u).run(k.expose());
    Some(SecretBytes::new(UCoordinate::<M>::new(product).encode()))
}

/// Bit `t` of the little-endian scalar `k`. The position is public, the
/// bit is not.
fn bit(k: &[u8], t: usize) -> Choice {
    // The ladder asks for bits below `M::BITS`, so `t / 8` is below
    // `M::BYTES` and the zero is never reached.
    let byte = k.get(t / BITS_PER_BYTE).copied().unwrap_or(0);
    Choice::from_bit(u64::from((byte >> (t % BITS_PER_BYTE)) & 1))
}

/// A u-coordinate in projective form, `(X : Z)` with `u = X / Z`: the
/// ladder's pairs `(x_2, z_2)` and `(x_3, z_3)` of section 5.
#[derive(Clone, Copy)]
struct ProjectiveU<F>
where
    F: Field,
{
    /// The numerator `X`.
    x: F,
    /// The denominator `Z`; zero for the point at infinity.
    z: F,
}

impl<F> crate::sealed::Sealed for ProjectiveU<F> where F: Field {}

impl<F> ConstantTime for ProjectiveU<F> where F: Field {}

/// Both coordinates selected, which gives the ladder its swap ([`CtSwap`]).
impl<F> CtSelect for ProjectiveU<F>
where
    F: Field,
{
    fn select(a: &Self, b: &Self, choice: Choice) -> Self {
        ProjectiveU {
            x: F::select(&a.x, &b.x, choice),
            z: F::select(&a.z, &b.z, choice),
        }
    }
}

impl<F> ProjectiveU<F>
where
    F: Field,
{
    /// `X / Z`, with Fermat's inversion, which maps 0 to 0 as the RFC's
    /// `z_2^(p - 2)` does: the point at infinity gives 0.
    fn to_affine(self) -> F {
        self.x * self.z.invert()
    }
}

/// The Montgomery ladder of section 5 from the point whose u-coordinate
/// is `x_1`: the same operations for every scalar.
struct Ladder<M>
where
    M: Montgomery,
{
    /// The u-coordinate `x_1` of the point multiplied, which is also the
    /// difference of the two points the ladder keeps.
    x1: M::Field,
    /// The curve's `a24 = (A - 2) / 4`.
    a24: M::Field,
}

impl<M> Ladder<M>
where
    M: Montgomery,
{
    /// The ladder from `x1`.
    fn new(x1: M::Field) -> Self {
        Ladder {
            x1,
            a24: M::Field::from_u64(M::A24),
        }
    }

    /// The u-coordinate of `k x_1`, for the clamped scalar `k`, read from
    /// bit `M::BITS - 1` down; the swaps are deferred, as in the RFC, so
    /// that each bit costs one swap.
    fn run(&self, k: &[u8]) -> M::Field {
        let mut p2 = ProjectiveU {
            x: M::Field::ONE,
            z: M::Field::ZERO,
        };
        let mut p3 = ProjectiveU {
            x: self.x1,
            z: M::Field::ONE,
        };
        let mut swap = Choice::FALSE;
        for t in (0..M::BITS).rev() {
            let k_t = bit(k, t);
            p2.swap_ct(&mut p3, swap ^ k_t);
            swap = k_t;
            (p2, p3) = self.step(&p2, &p3);
        }
        p2.swap_ct(&mut p3, swap);
        p2.to_affine()
    }

    /// One rung: `(2 P_2, P_2 + P_3)`, given that `P_3 - P_2` has
    /// u-coordinate `x_1`; the formulas and names of section 5.
    #[allow(
        clippy::many_single_char_names,
        reason = "the RFC's names, kept so that the step reads against section 5"
    )]
    fn step(
        &self,
        p2: &ProjectiveU<M::Field>,
        p3: &ProjectiveU<M::Field>,
    ) -> (ProjectiveU<M::Field>, ProjectiveU<M::Field>) {
        let a = p2.x + p2.z;
        let aa = a.square();
        let b = p2.x - p2.z;
        let bb = b.square();
        let e = aa - bb;
        let c = p3.x + p3.z;
        let d = p3.x - p3.z;
        let da = d * a;
        let cb = c * b;
        let double = ProjectiveU {
            x: aa * bb,
            z: e * (aa + self.a24 * e),
        };
        let sum = ProjectiveU {
            x: (da + cb).square(),
            z: self.x1 * (da - cb).square(),
        };
        (double, sum)
    }
}

/// A public key of the function `M`: a u-coordinate, `M::BYTES`
/// little-endian bytes as given (RFC 7748 section 5). Every string of that
/// length is one: `decodeUCoordinate` reduces a non-canonical value and,
/// for X25519, ignores the top bit, so the bytes are kept as they are and
/// re-encode to themselves.
pub struct MontgomeryPublicKey<M>
where
    M: Montgomery,
{
    /// The `M::BYTES` bytes.
    bytes: Vec<u8>,
    /// The curve `M`; holds no data.
    curve: PhantomData<M>,
}

impl<M> MontgomeryPublicKey<M>
where
    M: Montgomery,
{
    /// The `M::BYTES` bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl<M> Clone for MontgomeryPublicKey<M>
where
    M: Montgomery,
{
    fn clone(&self) -> Self {
        MontgomeryPublicKey {
            bytes: self.bytes.clone(),
            curve: PhantomData,
        }
    }
}

impl<M> PartialEq for MontgomeryPublicKey<M>
where
    M: Montgomery,
{
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<M> Eq for MontgomeryPublicKey<M> where M: Montgomery {}

/// Shows the curve and the bytes, which are public.
impl<M> core::fmt::Debug for MontgomeryPublicKey<M>
where
    M: Montgomery,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MontgomeryPublicKey")
            .field("curve", &M::NAME)
            .field("bytes", &self.bytes)
            .finish()
    }
}

/// The bytes, as given.
impl<M> Encodable for MontgomeryPublicKey<M>
where
    M: Montgomery,
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// Any `M::BYTES` bytes: the inverse of [`Encodable::encode`].
impl<M> Decodable for MontgomeryPublicKey<M>
where
    M: Montgomery,
{
    type Error = InvalidEncoding;

    fn decode(bytes: &[u8]) -> Result<Self, InvalidEncoding> {
        if bytes.len() == M::BYTES {
            Ok(MontgomeryPublicKey {
                bytes: bytes.to_vec(),
                curve: PhantomData,
            })
        } else {
            Err(InvalidEncoding)
        }
    }
}

/// A key pair: the secret scalar, as given (unclamped), and its public
/// key `X(k, BASE_U)`.
pub struct MontgomeryKeyPair<M>
where
    M: Montgomery,
{
    /// The secret key `k`, `M::BYTES` bytes as given, unclamped
    /// (RFC 7748 section 5 clamps it when it is used).
    secret: SecretBytes,
    /// The public key `X(k, BASE_U)`.
    public: MontgomeryPublicKey<M>,
    /// The curve `M`; holds no data.
    curve: PhantomData<M>,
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
        let base = UCoordinate::<M>::new(M::Field::from_u64(M::BASE_U));
        // `x_opt` fails only on a length, and both inputs have `M::BYTES`
        // bytes, so the empty key is never reached.
        let bytes = x_opt::<M>(secret.expose(), &base.encode())
            .map_or_else(Vec::new, |p| p.expose().to_vec());
        MontgomeryKeyPair {
            secret,
            public: MontgomeryPublicKey {
                bytes,
                curve: PhantomData,
            },
            curve: PhantomData,
        }
    }

    /// The secret, as given.
    #[must_use]
    pub fn secret(&self) -> &SecretBytes {
        &self.secret
    }

    /// The public key.
    #[must_use]
    pub fn public(&self) -> &MontgomeryPublicKey<M> {
        &self.public
    }

    /// The shared secret with the peer's public key `peer`: `X(k, peer)`.
    /// `None` when the secret is all zeros (a peer key of small order;
    /// section 6.1). The bytes are
    /// combined without branching; only whether they are all zero is
    /// revealed, which the refusal reveals anyway.
    #[must_use]
    pub fn agree_opt(
        &self,
        peer: &MontgomeryPublicKey<M>,
    ) -> Option<SecretBytes> {
        let shared = x_opt::<M>(self.secret.expose(), peer.as_bytes())?;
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
            .field("public", &self.public.bytes)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
