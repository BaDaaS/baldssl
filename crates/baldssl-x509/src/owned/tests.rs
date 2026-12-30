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

/// The DER of each of `read`.
fn ders(read: &[CertificateBuf]) -> Vec<&[u8]> {
    read.iter().map(CertificateBuf::as_der).collect()
}

/// A block that does not decode, of any label, and so ends a file.
const BROKEN: &str =
    "-----BEGIN PRIVATE KEY-----\nZm9\n-----END PRIVATE KEY-----\n";

/// The certificates before the first block that fails are read, and
/// none after it: a block whose base64 does not decode (whatever its
/// label), a block with an empty body, and a certificate block that is not
/// a certificate each end the file. Other labels are passed over, and the
/// old label is read.
#[test]
fn read_leading_stops_at_the_first_failure() {
    let [ca, server, client] = certificates();
    let ca_pem = pem::encode(Certificate::LABEL, &ca);
    let after = pem::encode(Certificate::LABEL, &client);
    let enders = [
        BROKEN.to_owned(),
        pem::encode("X", b""),
        pem::encode(Certificate::LABEL, &hex(SERVER_REQUEST)),
    ];
    for ender in enders {
        let file = [
            ca_pem.clone(),
            pem::encode("PRIVATE KEY", b"passed over"),
            pem::encode("X509 CERTIFICATE", &server),
            ender,
            after.clone(),
        ]
        .concat();
        let read = CertificateBuf::read_leading(file.as_bytes()).unwrap();
        assert_eq!(ders(&read), [&ca[..], &server[..]]);
    }
}

/// A file with no PEM block gives nothing: DER is not read, as OpenSSL
/// reads the files of a directory as PEM only.
#[test]
fn read_leading_reads_pem_only() {
    for file in [hex(CA), b"no block".to_vec(), Vec::new()] {
        assert_eq!(CertificateBuf::read_leading(&file).unwrap(), []);
    }
}

/// What baldssl cannot read is refused when it is reached, rather than
/// passed over; after the end of the file it is not reached.
#[test]
fn read_leading_refuses_what_it_cannot_read() {
    let ca = pem::encode(Certificate::LABEL, &hex(CA));
    let trusted = pem::encode("TRUSTED CERTIFICATE", &hex(CA));
    let headers = "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\
                   -----END CERTIFICATE-----\n";
    for unread in [trusted.as_str(), headers] {
        let file = [ca.as_str(), unread].concat();
        assert!(CertificateBuf::read_leading(file.as_bytes()).is_err());
        let ended = [ca.as_str(), BROKEN, unread].concat();
        let read = CertificateBuf::read_leading(ended.as_bytes()).unwrap();
        assert_eq!(ders(&read), [&hex(CA)[..]]);
    }
}

/// On a PEM file `read_all` reads, `read_leading` reads the same: the
/// lenient reader extends the strict one.
#[test]
fn read_leading_extends_read_all() {
    let [ca, server, client] = certificates();
    let blocks = [
        pem::encode(Certificate::LABEL, &ca),
        pem::encode("PRIVATE KEY", b"passed over"),
        pem::encode("X509 CERTIFICATE", &server),
        pem::encode(Certificate::LABEL, &client),
    ];
    for mask in 1_u8..16 {
        let file: String = blocks
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, b)| b.as_str())
            .collect();
        let Ok(all) = CertificateBuf::read_all(file.as_bytes()) else {
            continue;
        };
        let leading = CertificateBuf::read_leading(file.as_bytes()).unwrap();
        assert_eq!(leading, all);
    }
}
