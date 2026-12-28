//! The directory lookup against an in-memory directory that records what
//! it is asked: what is loaded, when the directory is consulted, and the
//! verification with what was loaded.

use std::cell::RefCell;

use baldssl_test_utils::hex;

use super::AnchorLookup;
use crate::{
    Certificate, CertificateBuf, Compat, NameHash, Profile, StopAtFirst,
    TrustStore, Verification, VerifyError, WithProfile,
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

/// What verifying a target against trusted certificates and what a
/// directory loads gives, for the profile it is applied to: the chain's
/// length or the first error, and the certificates loaded.
struct WithDirectory<'x> {
    /// Where anchors are looked up.
    directory: &'x Directory,
    /// The certificate verified.
    target: &'x CertificateBuf,
    /// The anchors given.
    trusted: &'x [CertificateBuf],
}

impl WithProfile for WithDirectory<'_> {
    type Output = (Result<usize, VerifyError>, Vec<CertificateBuf>);

    fn call<P>(self) -> Self::Output
    where
        P: Profile,
    {
        let target = self.target.view().unwrap();
        let trusted: Vec<Certificate<'_>> =
            self.trusted.iter().map(|c| c.view().unwrap()).collect();
        let loaded = self
            .directory
            .load_for::<P>(&target, &trusted, &[], AT)
            .unwrap();
        let mut anchors = trusted.clone();
        anchors.extend(loaded.iter().map(|c| c.view().unwrap()));
        let store = TrustStore::new(&anchors, &[]).unwrap();
        let outcome =
            match store.verify::<P, _>(&target, AT, &StopAtFirst).unwrap() {
                Verification::Verified(chain) => Ok(chain.len()),
                Verification::Failed(failure) => Err(failure.errors[0].error),
            };
        (outcome, loaded)
    }
}

/// [`WithDirectory`] on every release line compiled in, which agree (the
/// directory rule is the same from OpenSSL 3.0 to 4.1), with the hashes
/// the directory was asked on each left in `directory.asked`.
fn verify(
    directory: &Directory,
    target: &CertificateBuf,
    trusted: &[CertificateBuf],
) -> (Result<usize, VerifyError>, Vec<CertificateBuf>) {
    let mut answers = Vec::new();
    for compat in Compat::ALL {
        directory.asked.borrow_mut().clear();
        let run = WithDirectory {
            directory,
            target,
            trusted,
        };
        if let Ok(answer) = compat.run(run) {
            answers.push((answer, directory.asked.borrow().clone()));
        }
    }
    let (first, rest) = answers.split_first().unwrap();
    assert!(rest.iter().all(|a| a == first), "the lines differ");
    // A line not compiled in cleared the record without asking anything.
    directory.asked.replace(first.1.clone());
    first.0.clone()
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
