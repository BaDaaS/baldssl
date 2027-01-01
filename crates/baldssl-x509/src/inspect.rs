//! What a program reads of a certificate beyond its names, serial and
//! validity: its extensions, typed, and its fingerprint. Each reader decodes
//! the extension it is about when it is called, from the certificate's DER
//! (the certificate holds them as read, see [`Certificate::from_der`]).
//!
//! A certificate with two extensions of one kind ([RFC 5280 section 4.2]
//! forbids it, and [`Certificate::has_duplicate_extensions`] tells) is read
//! at the first of them, as verification reads it.
//!
//! [RFC 5280 section 4.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2

use baldssl_core::der::{Reader, syntax::ObjectId};
use baldssl_crypto::hash::Algorithm as Hash;

use crate::{
    Certificate,
    cert::Extension as ExtensionView,
    error::{Error, Result},
    extension::{Extension, ExtensionValue, GeneralName, KeyUsage},
    oid::{
        ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
        ID_CE_SUBJECT_ALT_NAME,
    },
};

/// An extension, typed for the kinds [`ExtensionValue`] reads and opaque
/// for the others: the reading of [`Certificate::extensions`], where
/// `Extension::try_from` keeps every value opaque, as copying needs.
///
/// # Errors
///
/// A value of one of the kinds read that is not its DER.
pub(crate) fn typed_extension(view: &ExtensionView<'_>) -> Result<Extension> {
    Ok(Extension {
        critical: view.critical,
        value: ExtensionValue::try_from(view)?,
    })
}

/// The names of a `subjectAltName` extension's value, a DER `GeneralNames`,
/// in order: the one reading of it, for certificates and requests alike.
///
/// # Errors
///
/// A value that is not a DER `GeneralNames`, and, unsupported, a name of a
/// kind [`GeneralName`] does not hold.
pub(crate) fn general_names(
    view: &ExtensionView<'_>,
) -> Result<Vec<GeneralName>> {
    let mut outer = Reader::new(view.value);
    let mut names = outer.sequence()?;
    outer.finish()?;
    let mut out = Vec::new();
    while !names.is_empty() {
        out.push(GeneralName::try_from(&names.read()?)?);
    }
    Ok(out)
}

/// `basicConstraints` ([RFC 5280 section 4.2.1.9]).
///
/// [RFC 5280 section 4.2.1.9]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    /// `cA`: whether the subject is a CA.
    pub ca: bool,
    /// `pathLenConstraint`: how many CA certificates may follow this one in
    /// a chain, when given.
    pub path_length: Option<u64>,
}

impl Certificate<'_> {
    /// The first extension with this identifier.
    pub(crate) fn extension_opt(
        &self,
        id: &ObjectId,
    ) -> Option<&ExtensionView<'_>> {
        self.extensions.iter().find(|e| e.oid == *id)
    }

    /// Every extension, in the certificate's order, typed for the kinds
    /// baldssl reads (subject key identifier, basic constraints, key usage,
    /// extended key usage) and opaque for the others.
    ///
    /// # Errors
    ///
    /// A value of one of the kinds read that is not its DER.
    pub fn extensions(&self) -> Result<Vec<Extension>> {
        self.extensions.iter().map(typed_extension).collect()
    }

    /// The basic constraints, when the certificate has them.
    ///
    /// # Errors
    ///
    /// A value that is not the DER of basic constraints.
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>> {
        let Some(view) = self.extension_opt(&ID_CE_BASIC_CONSTRAINTS) else {
            return Ok(None);
        };
        match ExtensionValue::try_from(view)? {
            ExtensionValue::BasicConstraints { ca, path_length } => {
                Ok(Some(BasicConstraints { ca, path_length }))
            }
            // The decoding of a basicConstraints value gives no other kind.
            ExtensionValue::SubjectKeyIdentifier(_)
            | ExtensionValue::AuthorityKeyIdentifier(_)
            | ExtensionValue::KeyUsage(_)
            | ExtensionValue::SubjectAltName(_)
            | ExtensionValue::ExtendedKeyUsage(_)
            | ExtensionValue::NameConstraints(_)
            | ExtensionValue::Other { .. } => {
                Err(Error::invalid("basicConstraints"))
            }
        }
    }

    /// Whether the basic constraints say the subject is a CA (`cA` true).
    /// A certificate without them is not one, as [RFC 5280 section 4.2.1.9]
    /// reads it; OpenSSL's verification also accepts a version 1
    /// self-signed root and a key usage allowing certificate signing.
    ///
    /// # Errors
    ///
    /// As [`Certificate::basic_constraints`].
    ///
    /// [RFC 5280 section 4.2.1.9]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
    pub fn is_ca(&self) -> Result<bool> {
        Ok(self.basic_constraints()?.is_some_and(|c| c.ca))
    }

    /// The key usage, when the certificate has one.
    ///
    /// # Errors
    ///
    /// A value that is not the DER of a key usage.
    pub fn key_usage(&self) -> Result<Option<KeyUsage>> {
        let Some(view) = self.extension_opt(&ID_CE_KEY_USAGE) else {
            return Ok(None);
        };
        match ExtensionValue::try_from(view)? {
            ExtensionValue::KeyUsage(usage) => Ok(Some(usage)),
            // The decoding of a keyUsage value gives no other kind.
            ExtensionValue::SubjectKeyIdentifier(_)
            | ExtensionValue::AuthorityKeyIdentifier(_)
            | ExtensionValue::SubjectAltName(_)
            | ExtensionValue::BasicConstraints { .. }
            | ExtensionValue::ExtendedKeyUsage(_)
            | ExtensionValue::NameConstraints(_)
            | ExtensionValue::Other { .. } => Err(Error::invalid("keyUsage")),
        }
    }

    /// The key purposes of the extended key usage, in order, when the
    /// certificate has one ([RFC 5280 section 4.2.1.12]):
    /// [`LeafPurpose::object_id`](crate::LeafPurpose::object_id) names the
    /// TLS ones.
    ///
    /// # Errors
    ///
    /// A value that is not the DER of an extended key usage.
    ///
    /// [RFC 5280 section 4.2.1.12]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
    pub fn extended_key_usage(&self) -> Result<Option<Vec<ObjectId>>> {
        let Some(view) = self.extension_opt(&ID_CE_EXT_KEY_USAGE) else {
            return Ok(None);
        };
        match ExtensionValue::try_from(view)? {
            ExtensionValue::ExtendedKeyUsage(purposes) => Ok(Some(purposes)),
            // The decoding of an extKeyUsage value gives no other kind.
            ExtensionValue::SubjectKeyIdentifier(_)
            | ExtensionValue::AuthorityKeyIdentifier(_)
            | ExtensionValue::KeyUsage(_)
            | ExtensionValue::SubjectAltName(_)
            | ExtensionValue::BasicConstraints { .. }
            | ExtensionValue::NameConstraints(_)
            | ExtensionValue::Other { .. } => {
                Err(Error::invalid("extKeyUsage"))
            }
        }
    }

    /// The subject alternative names, in order: none when the certificate
    /// has no such extension ([RFC 5280 section 4.2.1.6]).
    ///
    /// # Errors
    ///
    /// A value that is not a DER `GeneralNames`, and, unsupported, a name
    /// of a kind [`GeneralName`] does not hold: an error rather than a list
    /// without it, which would read as a certificate without that name.
    ///
    /// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
    pub fn subject_alt_names(&self) -> Result<Vec<GeneralName>> {
        self.extension_opt(&ID_CE_SUBJECT_ALT_NAME)
            .map_or_else(|| Ok(Vec::new()), general_names)
    }

    /// The fingerprint: the digest of the certificate's DER, as `openssl
    /// x509 -fingerprint` prints it in hexadecimal.
    #[must_use]
    pub fn fingerprint(&self, digest: Hash) -> Vec<u8> {
        digest.digest(self.der)
    }
}

#[cfg(test)]
mod tests;
