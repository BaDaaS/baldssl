//! An owned certificate: [`CertificateBuf`] holds the DER of a certificate
//! that decodes, where [`Certificate`] is a view that borrows it. It is what
//! a program keeps (a chain read from a file, the anchors of a trust store)
//! and what reads and writes PEM.
//!
//! A view is made from the DER each time it is asked for
//! ([`CertificateBuf::view`]): the owned value cannot hold a view of itself,
//! and decoding a certificate reads it once, without copying.

use baldssl_core::{
    encoding::{Decodable, Encodable},
    pem::{self, Pem, PemError},
};

use crate::{
    Certificate, Error, PEM_LABELS, TRUSTED_LABEL, certificates_der,
    error::Result,
};

/// The DER of a certificate that decodes ([`Certificate::from_der`]).
///
/// ```
/// use baldssl_x509::{CertificateBuf, Error};
///
/// /// The serial numbers of the certificates of a PEM file, read as
/// /// `openssl verify -CAfile` reads it.
/// fn serials(file: &[u8]) -> Result<Vec<String>, Error> {
///     let mut out = Vec::new();
///     for certificate in CertificateBuf::read_all(file)? {
///         out.push(format!("{:?}", certificate.view()?.serial));
///     }
///     Ok(out)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CertificateBuf(Vec<u8>);

impl CertificateBuf {
    /// The certificate as a view of its DER.
    ///
    /// # Errors
    ///
    /// None in practice: the DER decoded when the value was made, and
    /// decoding is a function of the bytes alone. The error is the
    /// decoder's, as a view is decoded again rather than kept.
    pub fn view(&self) -> Result<Certificate<'_>> {
        Certificate::from_der(&self.0)
    }

    /// The DER.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// Every certificate of a file, in order, as `openssl verify -CAfile`
    /// and `-untrusted` load a file of trust anchors or intermediates:
    /// the `CERTIFICATE` and `X509 CERTIFICATE` blocks of PEM, other blocks
    /// passed over, or the one certificate of a DER file. Every certificate
    /// must decode.
    ///
    /// # Errors
    ///
    /// A PEM file with no certificate, a malformed block, and a certificate
    /// that does not decode.
    pub fn read_all(input: &[u8]) -> Result<Vec<Self>> {
        certificates_der(input)?
            .iter()
            .map(|der| CertificateBuf::try_from(der.as_bytes()))
            .collect()
    }

    /// The certificates of a PEM file up to the first that does not read,
    /// as `openssl verify -CApath` loads a file of its directory
    /// (`X509_load_cert_file_ex` in `crypto/x509/by_file.c`): a lenient
    /// reader, where [`CertificateBuf::read_all`] refuses the whole file.
    /// OpenSSL adds each certificate to the store as it reads it, and the
    /// directory lookup ignores the failure that ends the file, so what was
    /// read before it stays.
    ///
    /// Blocks are read in order. One that does not decode, or whose body is
    /// empty, ends the file whatever its label, since OpenSSL decodes a
    /// block before it looks at the label (`PEM_read_bio_ex`,
    /// `crypto/pem/pem_lib.c`); so does a certificate block that does not
    /// decode as a certificate. Other labels are passed over. A file with
    /// no PEM block, a DER file among them, gives nothing.
    ///
    /// # Errors
    ///
    /// What OpenSSL reads and baldssl does not, rather than a different
    /// set of certificates: a `TRUSTED CERTIFICATE` (one with trust
    /// settings) and a block with headers, both reached before the file
    /// ends.
    pub fn read_leading(input: &[u8]) -> Result<Vec<Self>> {
        let mut out = Vec::new();
        for block in pem::decode_each(input) {
            let block = match block {
                Ok(block) if !block.contents.is_empty() => block,
                Err(PemError::HeadersUnsupported) => {
                    return Err(Error::unsupported(
                        "PEM headers in a file of a certificate directory",
                    ));
                }
                Ok(_)
                | Err(
                    PemError::NoBlock
                    | PemError::Unterminated
                    | PemError::Base64(_),
                ) => break,
            };
            if block.label == TRUSTED_LABEL {
                return Err(Error::unsupported(
                    "TRUSTED CERTIFICATE (certificates with trust settings)",
                ));
            }
            if !PEM_LABELS.contains(&block.label.as_str()) {
                continue;
            }
            match CertificateBuf::try_from(block.contents) {
                Ok(certificate) => out.push(certificate),
                Err(_) => break,
            }
        }
        Ok(out)
    }
}

/// The DER of a certificate, when it decodes as one.
///
/// # Errors
///
/// As [`Certificate::from_der`].
impl TryFrom<Vec<u8>> for CertificateBuf {
    type Error = crate::Error;

    fn try_from(der: Vec<u8>) -> Result<Self> {
        Certificate::from_der(&der)?;
        Ok(CertificateBuf(der))
    }
}

/// A copy of the DER of a certificate, when it decodes as one.
///
/// # Errors
///
/// As [`Certificate::from_der`].
impl TryFrom<&[u8]> for CertificateBuf {
    type Error = crate::Error;

    fn try_from(der: &[u8]) -> Result<Self> {
        CertificateBuf::try_from(der.to_vec())
    }
}

/// The owned copy of a view: total, as a view decoded.
impl From<&Certificate<'_>> for CertificateBuf {
    fn from(view: &Certificate<'_>) -> Self {
        CertificateBuf(view.der.to_vec())
    }
}

/// The DER, as read.
impl Encodable for CertificateBuf {
    type Bytes = Vec<u8>;

    fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// [`CertificateBuf::try_from`]: the inverse of [`Encodable::encode`] on its
/// image, so `decode(encode(c)) == c`, and as lenient as
/// [`Certificate::from_der`] beyond it.
impl Decodable for CertificateBuf {
    type Error = crate::Error;

    fn decode(bytes: &[u8]) -> Result<Self> {
        CertificateBuf::try_from(bytes)
    }
}

/// `CERTIFICATE`, [`Certificate::LABEL`].
impl Pem for CertificateBuf {
    const LABEL: &'static str = Certificate::LABEL;
}

#[cfg(test)]
mod tests;
