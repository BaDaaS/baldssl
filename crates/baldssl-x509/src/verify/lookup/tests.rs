//! The directory lookup against an in-memory directory that records what
//! it is asked: what is loaded, when the directory is consulted, and the
//! verification with what was loaded.

use std::cell::RefCell;

use baldssl_test_utils::hex;

use super::AnchorLookup;
use crate::{
    Certificate, CertificateBuf, NameHash, OpenSsl35, StopAtFirst, TrustStore,
    Verification, VerifyError,
    error::Result,
    test_vectors::{CA, SERVER},
};

/// 2027-06-01T00:00:00Z: within the test vectors' validity.
const AT: i64 = 1_811_808_000;

/// A directory: certificates filed under hashes, and the hashes asked.
struct Directory {
    /// What is filed, in order.
    files: Vec<(NameHash, CertificateBuf)>,
    /// The hashes asked, in order.
    asked: RefCell<Vec<NameHash>>,
}

impl Directory {
    /// The directory of `files`.
    fn new(files: Vec<(NameHash, CertificateBuf)>) -> Self {
        Directory {
            files,
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl AnchorLookup for Directory {
    fn by_hash(&self, hash: NameHash) -> Result<Vec<CertificateBuf>> {
        self.asked.borrow_mut().push(hash);
        Ok(self
            .files
            .iter()
            .filter(|(h, _)| *h == hash)
            .map(|(_, c)| c.clone())
            .collect())
    }
}

/// The CA and the server certificate it issued, owned.
fn certificates() -> (CertificateBuf, CertificateBuf) {
    let ca = CertificateBuf::try_from(hex(CA)).unwrap();
    let server = CertificateBuf::try_from(hex(SERVER)).unwrap();
    (ca, server)
}

/// The hash the CA's subject is filed under.
fn ca_hash(ca: &CertificateBuf) -> NameHash {
    ca.view().unwrap().subject.hash().unwrap()
}

/// What verifying `target` against `trusted` and what `directory` loads
/// gives: the chain's length, or the first error. Also the certificates
/// loaded.
fn verify(
    directory: &Directory,
    target: &CertificateBuf,
    trusted: &[CertificateBuf],
) -> (Result<usize, VerifyError>, Vec<CertificateBuf>) {
    let target = target.view().unwrap();
    let trusted: Vec<Certificate<'_>> =
        trusted.iter().map(|c| c.view().unwrap()).collect();
    let loaded = directory
        .load_for::<OpenSsl35>(&target, &trusted, &[], AT)
        .unwrap();
    let mut anchors = trusted.clone();
    anchors.extend(loaded.iter().map(|c| c.view().unwrap()));
    let store = TrustStore::new(&anchors, &[]).unwrap();
    let outcome = match store
        .verify::<OpenSsl35, _>(&target, AT, &StopAtFirst)
        .unwrap()
    {
        Verification::Verified(chain) => Ok(chain.len()),
        Verification::Failed(failure) => Err(failure.errors[0].error),
    };
    (outcome, loaded)
}

/// The CA, only in the directory, is loaded when the server certificate
/// asks for its issuer, and the chain verifies.
#[test]
fn anchor_from_the_directory() {
    let (ca, server) = certificates();
    let directory = Directory::new(vec![(ca_hash(&ca), ca.clone())]);
    let (outcome, loaded) = verify(&directory, &server, &[]);
    assert_eq!(outcome, Ok(2));
    assert_eq!(*directory.asked.borrow(), [ca_hash(&ca)]);
    assert_eq!(loaded, [ca]);
}

/// A trusted certificate with the issuer's name keeps the directory out:
/// it is never consulted.
#[test]
fn shadowed_by_a_trusted_certificate() {
    let (ca, server) = certificates();
    let directory = Directory::new(vec![(ca_hash(&ca), ca.clone())]);
    let (outcome, loaded) = verify(&directory, &server, &[ca]);
    assert_eq!(outcome, Ok(2));
    assert_eq!(loaded, []);
    assert!(directory.asked.borrow().is_empty());
}

/// A self-signed target asks for its own name, so it is found in the
/// directory and is trusted.
#[test]
fn self_signed_target_in_the_directory() {
    let (ca, _) = certificates();
    let directory = Directory::new(vec![(ca_hash(&ca), ca.clone())]);
    let (outcome, loaded) = verify(&directory, &ca, &[]);
    assert_eq!(outcome, Ok(1));
    assert_eq!(loaded, [ca]);
}

/// A name with nothing filed under its hash is consulted once, and the
/// chain ends untrusted.
#[test]
fn nothing_filed() {
    let (ca, server) = certificates();
    let directory = Directory::new(Vec::new());
    let (outcome, loaded) = verify(&directory, &server, &[]);
    assert_eq!(outcome, Err(VerifyError::UnableToGetIssuerCertLocally));
    assert_eq!(loaded, []);
    assert_eq!(*directory.asked.borrow(), [ca_hash(&ca)]);
}

/// Every certificate filed under the hash is loaded, of any subject, in
/// order and once each; one of another subject alone does not answer the
/// question, which is not asked again.
#[test]
fn other_subjects_under_the_hash() {
    let (ca, server) = certificates();
    let hash = ca_hash(&ca);
    let files = vec![
        (hash, server.clone()),
        (hash, ca.clone()),
        (hash, ca.clone()),
    ];
    let directory = Directory::new(files);
    let (outcome, loaded) = verify(&directory, &server, &[]);
    assert_eq!(outcome, Ok(2));
    assert_eq!(loaded, [server.clone(), ca]);
    let others = Directory::new(vec![(hash, server.clone())]);
    let (outcome, loaded) = verify(&others, &server, &[]);
    assert_eq!(outcome, Err(VerifyError::UnableToGetIssuerCertLocally));
    assert_eq!(loaded, [server]);
    assert_eq!(*others.asked.borrow(), [hash]);
}
