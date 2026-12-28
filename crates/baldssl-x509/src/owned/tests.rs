//! The owned certificate: its encoding laws, its square with the view, and
//! reading the certificates of a file.

use baldssl_core::{
    encoding::{Decodable, Encodable},
    pem::{self, Pem},
};
use baldssl_test_utils::hex;

use super::CertificateBuf;
use crate::{
    Certificate,
    test_vectors::{CA, CLIENT, SERVER, SERVER_REQUEST},
};

/// The certificates of the test vectors, DER.
fn certificates() -> [Vec<u8>; 3] {
    [hex(CA), hex(SERVER), hex(CLIENT)]
}

/// Decoding is the inverse of encoding on both sides: `decode(encode(c)) ==
/// c`, and the bytes that decode are the bytes encoded.
#[test]
fn canonical() {
    for der in certificates() {
        let owned = CertificateBuf::decode(&der).unwrap();
        assert_eq!(owned.encode(), der);
        assert_eq!(CertificateBuf::decode(&owned.encode()).unwrap(), owned);
    }
}

/// The view and the owned value commute: owning a view then viewing it
/// gives the view back, and both hold the same bytes.
#[test]
fn square_with_the_view() {
    for der in certificates() {
        let view = Certificate::from_der(&der).unwrap();
        let owned = CertificateBuf::from(&view);
        assert_eq!(owned.as_der(), view.der);
        assert_eq!(owned.view().unwrap(), view);
        assert_eq!(CertificateBuf::try_from(der.clone()).unwrap(), owned);
    }
}

/// What does not decode as a certificate is refused: a request, a
/// certificate with a byte after it, one cut short, and nothing.
#[test]
fn refusals() {
    let mut trailing = hex(CA);
    trailing.push(0);
    let short = hex(CA).get(..20).unwrap().to_vec();
    for bytes in [hex(SERVER_REQUEST), trailing, short, Vec::new()] {
        assert!(CertificateBuf::try_from(bytes).is_err());
    }
}

/// A PEM bundle reads to its certificates in order, other blocks passed
/// over and the old label read too; a DER file to its one certificate; and
/// PEM written by `to_pem` reads back.
#[test]
fn read_all() {
    let [ca, server, client] = certificates();
    let bundle = [
        pem::encode(Certificate::LABEL, &ca),
        pem::encode("PRIVATE KEY", b"not read"),
        pem::encode("X509 CERTIFICATE", &server),
        CertificateBuf::try_from(client.clone()).unwrap().to_pem(),
    ]
    .concat();
    let read = CertificateBuf::read_all(bundle.as_bytes()).unwrap();
    let ders: Vec<&[u8]> = read.iter().map(CertificateBuf::as_der).collect();
    assert_eq!(ders, [&ca[..], &server[..], &client[..]]);
    let one = CertificateBuf::read_all(&ca).unwrap();
    assert_eq!(one, [CertificateBuf::try_from(ca).unwrap()]);
}

/// A file with no certificate, and a certificate block that does not
/// decode as one, do not load.
#[test]
fn read_all_refusals() {
    let key_only = pem::encode("PRIVATE KEY", b"not read");
    assert!(CertificateBuf::read_all(key_only.as_bytes()).is_err());
    let request = pem::encode(Certificate::LABEL, &hex(SERVER_REQUEST));
    let bundle = [pem::encode(Certificate::LABEL, &hex(CA)), request].concat();
    assert!(CertificateBuf::read_all(bundle.as_bytes()).is_err());
}
