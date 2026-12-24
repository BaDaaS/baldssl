//! How an EC public point is written, as a type: the form of a key is a
//! type parameter, so each form has its own encoding and its own decoder,
//! and a key changes form by a conversion between the two types.
//!
//! SEC 1 writes a point of a curve over a prime field in two forms ([SEC 1,
//! section 2.3.3][sec1]): uncompressed, `04 || x || y`, and compressed, `02
//! || x` or `03 || x` by the parity of $y$; $x$ and $y$ big-endian, each at
//! the length of the field. OpenSSL keeps the form a key was read in (the
//! key's point conversion form, `EC_KEY_get_conv_form`) and writes every
//! encoding of the key in it: its SubjectPublicKeyInfo, the public key its
//! `ECPrivateKey` embeds, and the `pub:` of `-text`. A key it generates is
//! uncompressed.
//!
//! [`Uncompressed`] and [`Compressed`] are the forms, as types
//! ([`PointForm`]). An [`EcPublicKey<C, F>`] is a point written in the form
//! `F`: its [`Encodable`] writes that form only, and its [`Decodable`] reads
//! that form only, so each decoder is the inverse of its encoder. `From`
//! converts a key of one form into the other: the same point, written the
//! other way. [`Form`] is the form as a run-time value, which only the
//! first byte of an encoding gives; it becomes a type in one place, its
//! eliminator.
//!
//! The hybrid form (`06` or `07`, SEC 1's third form), which OpenSSL also
//! reads, is refused as not a point.
//!
//! [sec1]: https://www.secg.org/sec1-v2.pdf#page=16

use core::marker::PhantomData;

use baldssl_core::{
    Error,
    encoding::{Decodable, Encodable},
};
use baldssl_crypto::signature::ecdsa::PublicKey as EcdsaPublicKey;
use baldssl_math::{
    algebra::curve::ShortWeierstrass,
    models::weierstrass::{
        COMPRESSED_EVEN, COMPRESSED_ODD, UNCOMPRESSED, affine::Affine,
        compressed::Compressed as CompressedPoint,
    },
};

use crate::{
    AnyPrivateKey, KeyAlgorithm, NamedCurve, PrivateKey, PublicKey,
    PublicKeyField, sealed,
};

/// The uncompressed form, `04 || x || y`: what a generated key writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uncompressed {}

/// The compressed form, `02 || x` or `03 || x` by the parity of $y$.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compressed {}

impl sealed::Sealed for Uncompressed {}
impl sealed::Sealed for Compressed {}

/// A SEC 1 form of a public point, as a type: [`Uncompressed`] or
/// [`Compressed`]. Sealed, as the key traits are. Each form's encoding is
/// [`EcPublicKey<C, F>`]'s; what a form adds is its run-time name and the
/// injections of its keys into the run-time keys.
pub trait PointForm: sealed::Sealed + Sized + 'static {
    /// The form's run-time name.
    const FORM: Form;

    /// The run-time key of a typed key in this form.
    fn private_into_any<C>(key: PrivateKey<Ec<C, Self>>) -> AnyPrivateKey
    where
        C: NamedCurve,
        Ec<C, Self>: KeyAlgorithm;

    /// The run-time public key of a typed public key in this form.
    fn public_into_any<C>(key: EcPublicKey<C, Self>) -> PublicKey
    where
        C: NamedCurve;

    /// The run-time public key an encoding in this form holds.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for bytes that are not a point in this form.
    fn read_public_any<C>(key: &[u8]) -> baldssl_core::Result<PublicKey>
    where
        C: NamedCurve;

    /// The run-time key of a secret, its point in this form, its encodings
    /// carrying it as `public` says.
    ///
    /// # Errors
    ///
    /// As [`KeyAlgorithm::from_secret`].
    fn from_secret_in<C>(
        secret: &[u8],
        public: PublicKeyField,
    ) -> baldssl_core::Result<AnyPrivateKey>
    where
        C: NamedCurve;
}

impl PointForm for Uncompressed {
    const FORM: Form = Form::Uncompressed;

    fn private_into_any<C>(key: PrivateKey<Ec<C, Self>>) -> AnyPrivateKey
    where
        C: NamedCurve,
        Ec<C, Self>: KeyAlgorithm,
    {
        C::private_into_any(key)
    }

    fn public_into_any<C>(key: EcPublicKey<C, Self>) -> PublicKey
    where
        C: NamedCurve,
    {
        C::public_into_any(key)
    }

    fn read_public_any<C>(key: &[u8]) -> baldssl_core::Result<PublicKey>
    where
        C: NamedCurve,
    {
        Ok(C::public_into_any(EcPublicKey::decode(key)?))
    }

    fn from_secret_in<C>(
        secret: &[u8],
        public: PublicKeyField,
    ) -> baldssl_core::Result<AnyPrivateKey>
    where
        C: NamedCurve,
    {
        let key = PrivateKey::<Ec<C, Self>>::from_secret_with(secret, public)?;
        Ok(C::private_into_any(key))
    }
}

impl PointForm for Compressed {
    const FORM: Form = Form::Compressed;

    fn private_into_any<C>(key: PrivateKey<Ec<C, Self>>) -> AnyPrivateKey
    where
        C: NamedCurve,
        Ec<C, Self>: KeyAlgorithm,
    {
        C::compressed_private_into_any(key)
    }

    fn public_into_any<C>(key: EcPublicKey<C, Self>) -> PublicKey
    where
        C: NamedCurve,
    {
        C::compressed_public_into_any(key)
    }

    fn read_public_any<C>(key: &[u8]) -> baldssl_core::Result<PublicKey>
    where
        C: NamedCurve,
    {
        Ok(C::compressed_public_into_any(EcPublicKey::decode(key)?))
    }

    fn from_secret_in<C>(
        secret: &[u8],
        public: PublicKeyField,
    ) -> baldssl_core::Result<AnyPrivateKey>
    where
        C: NamedCurve,
    {
        let key = PrivateKey::<Ec<C, Self>>::from_secret_with(secret, public)?;
        Ok(C::compressed_private_into_any(key))
    }
}

/// The key algorithm of EC keys on the curve `C`, their public point
/// written in the form `F`: what an EC [`PrivateKey`] carries in its type.
/// Never constructed.
pub struct Ec<C, F>(PhantomData<fn() -> (C, F)>);

impl<C, F> sealed::Sealed for Ec<C, F>
where
    C: NamedCurve,
    F: PointForm,
{
}

/// A form as a run-time value: what the first byte of an encoding names,
/// before it becomes a type, in the one place that turns it into one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// [`Uncompressed`].
    Uncompressed,
    /// [`Compressed`].
    Compressed,
}

/// A computation generic over the form, which [`Form::with`] runs in the
/// form a run-time value names.
pub(crate) trait WithForm {
    /// What the computation gives.
    type Output;

    /// The computation in the form `F`.
    fn run<F>(self) -> Self::Output
    where
        F: PointForm;
}

impl Form {
    /// The form an encoding's first byte announces; `None` for any other
    /// byte (the identity's `00`, the hybrid `06` and `07`).
    #[must_use]
    pub fn of_prefix_opt(prefix: u8) -> Option<Self> {
        match prefix {
            UNCOMPRESSED => Some(Form::Uncompressed),
            COMPRESSED_EVEN | COMPRESSED_ODD => Some(Form::Compressed),
            _ => None,
        }
    }

    /// Runs `computation` in the form this value names: the only place a
    /// run-time form becomes a type.
    pub(crate) fn with<W>(self, computation: W) -> W::Output
    where
        W: WithForm,
    {
        match self {
            Form::Uncompressed => computation.run::<Uncompressed>(),
            Form::Compressed => computation.run::<Compressed>(),
        }
    }
}

/// An EC public key of the curve `C`, written in the form `F`: the key a
/// SubjectPublicKeyInfo holds. Two keys are equal when their points are;
/// their form is their type.
pub struct EcPublicKey<C, F>
where
    C: ShortWeierstrass,
{
    /// The point, never the identity.
    key: EcdsaPublicKey<C>,
    /// The form, a type only.
    form: PhantomData<fn() -> F>,
}

impl<C, F> EcPublicKey<C, F>
where
    C: ShortWeierstrass,
{
    /// The key `key`, written in the form `F`.
    #[must_use]
    pub fn new(key: EcdsaPublicKey<C>) -> Self {
        EcPublicKey {
            key,
            form: PhantomData,
        }
    }

    /// The point, as ECDSA takes it.
    #[must_use]
    pub fn key(&self) -> &EcdsaPublicKey<C> {
        &self.key
    }
}

/// The same point, written compressed.
impl<C> From<EcPublicKey<C, Uncompressed>> for EcPublicKey<C, Compressed>
where
    C: ShortWeierstrass,
{
    fn from(key: EcPublicKey<C, Uncompressed>) -> Self {
        EcPublicKey::new(key.key)
    }
}

/// The same point, written uncompressed.
impl<C> From<EcPublicKey<C, Compressed>> for EcPublicKey<C, Uncompressed>
where
    C: ShortWeierstrass,
{
    fn from(key: EcPublicKey<C, Compressed>) -> Self {
        EcPublicKey::new(key.key)
    }
}

impl<C, F> Clone for EcPublicKey<C, F>
where
    C: ShortWeierstrass,
{
    fn clone(&self) -> Self {
        *self
    }
}

impl<C, F> Copy for EcPublicKey<C, F> where C: ShortWeierstrass {}

impl<C, F> PartialEq for EcPublicKey<C, F>
where
    C: ShortWeierstrass,
{
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl<C, F> Eq for EcPublicKey<C, F> where C: ShortWeierstrass {}

impl<C, F> core::fmt::Debug for EcPublicKey<C, F>
where
    C: ShortWeierstrass,
    F: PointForm,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EcPublicKey({:?}, {:?})", self.key, F::FORM)
    }
}

/// The refusal of bytes that are not a point in the form read.
fn not_a_point() -> Error {
    Error::invalid("public key: not a point of the curve")
}

/// The point uncompressed, `04 || x || y`, big-endian: 65, 97 or 133 bytes
/// for P-256, P-384, P-521.
impl<C> Encodable for EcPublicKey<C, Uncompressed>
where
    C: ShortWeierstrass,
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.key.encode()
    }
}

/// The point compressed, `02 || x` or `03 || x`, big-endian: 33, 49 or 67
/// bytes for P-256, P-384, P-521.
impl<C> Encodable for EcPublicKey<C, Compressed>
where
    C: ShortWeierstrass,
{
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        CompressedPoint(*self.key.point()).encode()
    }
}

/// An uncompressed point only, and not the identity: the inverse of the
/// encoding on its image (a coordinate not below $p$, or off the curve, is
/// refused).
impl<C> Decodable for EcPublicKey<C, Uncompressed>
where
    C: ShortWeierstrass,
{
    type Error = Error;

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let point = Affine::<C>::decode_opt(bytes).ok_or_else(not_a_point)?;
        let key = EcdsaPublicKey::new_opt(point).ok_or_else(not_a_point)?;
        Ok(EcPublicKey::new(key))
    }
}

/// A compressed point only, and not the identity: the inverse of the
/// encoding on its image, since the compressed decoder refuses `03` when
/// $y = 0$ and an $x$ with no point.
impl<C> Decodable for EcPublicKey<C, Compressed>
where
    C: ShortWeierstrass,
{
    type Error = Error;

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let CompressedPoint(point) =
            CompressedPoint::<C>::decode_opt(bytes).ok_or_else(not_a_point)?;
        let key = EcdsaPublicKey::new_opt(point).ok_or_else(not_a_point)?;
        Ok(EcPublicKey::new(key))
    }
}

#[cfg(test)]
mod tests;
