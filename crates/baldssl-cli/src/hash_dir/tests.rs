//! Reading the directories of `-CApath`: the list, the numbering of a
//! directory's files, and what each file gives.

use std::ffi::{OsStr, OsString};

use baldssl_x509::{AnchorLookup as _, Certificate, CertificateBuf, NameHash};

use super::HashDirectories;
use crate::world::Fixture;

/// The CA of `baldssl-x509`'s test vectors, as `openssl x509 -outform PEM`
/// writes it: `openssl req -x509 -new -key ca -subj "/O=Example/CN=Example
/// CA" -set_serial 1 -not_before 20270101000000Z -not_after
/// 20370101000000Z`, with the Ed25519 key whose secret is 32 bytes `01`.
const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBUDCCAQKgAwIBAgIBATAFBgMrZXAwJzEQMA4GA1UECgwHRXhhbXBsZTETMBEG
A1UEAwwKRXhhbXBsZSBDQTAeFw0yNzAxMDEwMDAwMDBaFw0zNzAxMDEwMDAwMDBa
MCcxEDAOBgNVBAoMB0V4YW1wbGUxEzARBgNVBAMMCkV4YW1wbGUgQ0EwKjAFBgMr
ZXADIQCKiOPddAnxlf1S2y08ul1yymcJvx2UEhvzdIgBtA9vXKNTMFEwHQYDVR0O
BBYEFJrRng8W7vcUy5DG8ZXbzmbpRYD5MB8GA1UdIwQYMBaAFJrRng8W7vcUy5DG
8ZXbzmbpRYD5MA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAOF4IRtMhn74h2NGZ
6hAK9fMBe3BF36LaFmwJ0OQFLVHNumc4DVfsyjQ1UNGgxXi8MbD3CfhACaQ/+pwD
Irm7Cw==
-----END CERTIFICATE-----
";

/// The hash of the CA's subject, as `openssl x509 -hash` prints it (3.0.22
/// and 4.1.1 agree).
const CA_HASH: &str = "a578968e";

/// The separator of a list of paths.
#[cfg(windows)]
const SEPARATOR: &str = ";";
/// The separator of a list of paths.
#[cfg(not(windows))]
const SEPARATOR: &str = ":";

/// The CA's subject hash, computed.
fn ca_hash() -> NameHash {
    let ca = CertificateBuf::read_leading(CA.as_bytes()).unwrap();
    let view: Certificate<'_> = ca.first().unwrap().view().unwrap();
    view.subject.hash().unwrap()
}

/// The list naming `parts`, joined by the separator.
fn list(parts: &[&str]) -> OsString {
    OsString::from(parts.join(SEPARATOR))
}

/// The computed hash is OpenSSL's, and names the files as OpenSSL does.
#[test]
fn file_names_are_openssl_s() {
    assert_eq!(ca_hash().to_string(), CA_HASH);
    assert_eq!(
        super::numbered(OsStr::new("dir"), ca_hash(), 3),
        OsString::from(format!("dir/{CA_HASH}.3"))
    );
}

/// Empty parts are skipped and a directory named twice is read once, in
/// the order given; a list of separators names none; an empty list is
/// refused.
#[test]
fn the_list() {
    let world = Fixture::default();
    let lookup =
        HashDirectories::new(&world, &list(&["a", "", "b", "a"])).unwrap();
    assert_eq!(lookup.directories(), [OsString::from("a"), "b".into()]);
    let none = HashDirectories::new(&world, &list(&["", ""])).unwrap();
    assert_eq!(none.directories(), Vec::<OsString>::new());
    assert!(HashDirectories::new(&world, OsStr::new("")).is_err());
}

/// Each directory's files are read by number until one is absent: what
/// does not read is passed over, a file gives its certificates (several
/// in one file, none in a file that is not PEM), and a file after the
/// first absent number is not reached. The next directory is then read.
#[test]
fn numbering() {
    let two = [CA, CA].concat();
    let world = Fixture::default()
        .with_file(format!("a/{CA_HASH}.0"), CA)
        .with_unreadable(format!("a/{CA_HASH}.1"))
        .with_file(format!("a/{CA_HASH}.2"), two)
        .with_file(format!("a/{CA_HASH}.3"), b"not PEM".to_vec())
        .with_file(format!("a/{CA_HASH}.5"), CA)
        .with_file(format!("b/{CA_HASH}.0"), CA)
        .with_file(format!("c/{CA_HASH}.1"), CA);
    let lookup = HashDirectories::new(&world, &list(&["a", "b", "c"])).unwrap();
    let found = lookup.by_hash(ca_hash()).unwrap();
    assert_eq!(found.len(), 4);
    let ca = CertificateBuf::read_leading(CA.as_bytes()).unwrap();
    assert!(found.iter().all(|c| ca.contains(c)));
}

/// What baldssl cannot read, in a file reached, fails the lookup rather
/// than be passed over.
#[test]
fn what_baldssl_cannot_read() {
    let trusted = CA.replace("CERTIFICATE", "TRUSTED CERTIFICATE");
    let world = Fixture::default().with_file(format!("a/{CA_HASH}.0"), trusted);
    let lookup = HashDirectories::new(&world, OsStr::new("a")).unwrap();
    assert!(lookup.by_hash(ca_hash()).is_err());
}
