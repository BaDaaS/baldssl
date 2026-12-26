//! The domain parameters of an EC curve baldssl implements, as a named
//! curve: SEC 1's `ECParameters` ([RFC 5480, section 2.1.1]) holding the
//! curve's object identifier, what `openssl ecparam` writes under `EC
//! PARAMETERS` and what an EC key's AlgorithmIdentifier holds.
//!
//! The DER is the `OBJECT IDENTIFIER` alone (tag `0x06`, its length, then
//! the arcs in base 128, big-endian). The reader is the inverse of the
//! writer on what the writer writes: one TLV, no trailing bytes, and a
//! curve baldssl implements; explicit parameters (a `SEQUENCE`) are
//! unsupported, and `implicitCA` (`NULL`) is refused, as RFC 5480 forbids it.
//!
//! [RFC 5480, section 2.1.1]: https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1

use baldssl_core::{
    Error, Result,
    der::syntax::{ObjectId, ObjectIdentifier, RawTlv},
    encoding::{Decodable, Encodable},
    pem::Pem,
};

use crate::Algorithm;

/// The named-curve parameters of an EC curve; see the module documentation.
/// A value holds an EC curve: [`EcParameters::algorithm`] is one of
/// [`Algorithm::P256`], [`Algorithm::P384`], [`Algorithm::P521`] and
/// [`Algorithm::Secp256k1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcParameters {
    /// The curve, as a key algorithm.
    algorithm: Algorithm,
    /// Its object identifier (`namedCurve`).
    curve: ObjectId,
}

impl EcParameters {
    /// The curve, as a key algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The curve's object identifier.
    #[must_use]
    pub fn curve(&self) -> &ObjectId {
        &self.curve
    }
}

/// The parameters of an EC curve.
///
/// # Errors
///
/// [`Error::Invalid`] for an algorithm that is not an EC curve (Ed25519,
/// Ed448, X25519, X448).
impl TryFrom<Algorithm> for EcParameters {
    type Error = Error;

    fn try_from(algorithm: Algorithm) -> Result<Self> {
        let curve = algorithm
            .curve_oid_opt()
            .ok_or_else(|| Error::invalid("not an EC curve"))?;
        Ok(EcParameters { algorithm, curve })
    }
}

/// The parameters of the curve a name gives, as OpenSSL's group names
/// spell it ([`Algorithm`]'s `FromStr`: `P-256` exactly, `prime256v1` in
/// any case).
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is not one of a curve baldssl
/// implements, and [`Error::Invalid`] for an algorithm that is not a curve.
impl core::str::FromStr for EcParameters {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        EcParameters::try_from(name.parse::<Algorithm>()?)
    }
}

/// The `ECParameters`: the curve's `OBJECT IDENTIFIER`.
impl Encodable for EcParameters {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        RawTlv::encode(&ObjectIdentifier, &self.curve)
            .as_bytes()
            .to_vec()
    }
}

/// An `ECParameters` naming a curve baldssl implements, canonical: see the
/// module documentation.
///
/// # Errors
///
/// [`Error::Der`] for what is not one TLV, [`Error::Unsupported`] for
/// explicit parameters or another curve, [`Error::Invalid`] for
/// `implicitCA`.
impl Decodable for EcParameters {
    type Error = Error;

    fn decode(der: &[u8]) -> Result<Self> {
        let tlv = RawTlv::parse(der)?;
        EcParameters::try_from(Algorithm::try_from(&tlv)?)
    }
}

/// `EC PARAMETERS` (`PEM_STRING_ECPARAMETERS`, `include/openssl/pem.h`).
impl Pem for EcParameters {
    const LABEL: &'static str = "EC PARAMETERS";
}

#[cfg(test)]
mod tests;
