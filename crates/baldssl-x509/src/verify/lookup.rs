//! Trust anchors looked up by name, as OpenSSL's directory lookup
//! (`X509_LOOKUP_hash_dir`, `crypto/x509/by_dir.c`) feeds a store: asked
//! for the issuer named N, the store consults the directory only when it
//! holds no certificate whose subject is N (`ossl_x509_store_ctx_get_by_subject`,
//! `crypto/x509/x509_lu.c`), and then adds every certificate filed under
//! the hash of N, where they stay for every later question. The rule is
//! the same from OpenSSL 3.0 to 4.1.
//!
//! [`TrustStore`] borrows its certificates, and a verification borrows
//! them in turn, so nothing can be added to a store while it builds a
//! chain. [`AnchorLookup::load_for`] therefore computes first what
//! OpenSSL would load: it builds the chain, finds the first name asked of
//! the trusted store that no anchor has and that was not consulted, loads
//! what is filed under its hash, and builds again, until no such name is
//! left. One name is consulted per round because OpenSSL loads at the
//! question, and everything asked after it depends on what was loaded.
//! Loading only adds certificates, so the rounds reach the least set of
//! loaded certificates closed under the questions asked (a least fixed
//! point, reached by iteration from nothing); the caller then verifies
//! with the anchors and that set.

use crate::{
    Certificate, CertificateBuf, NameHash, Profile, error::Result,
    name::CanonicalName,
};

use super::{Halt, Node, Report, StopAtFirst, TrustStore, VerificationTime};

/// Where trust anchors are looked up by the hash of a subject name
/// ([`Name::hash`](crate::Name::hash)): a directory of files named by that
/// hash, as `openssl verify -CApath` reads one.
pub trait AnchorLookup {
    /// Every certificate filed under `hash`, in order: those of the files
    /// `<hash>.0`, `<hash>.1`, and so on. Certificates of any subject may be
    /// among them (two names can share a hash); the store keeps them all.
    ///
    /// # Errors
    ///
    /// What makes the lookup fail as a whole; a file that does not load is
    /// passed over, as OpenSSL passes over it.
    fn by_hash(&self, hash: NameHash) -> Result<Vec<CertificateBuf>>;

    /// The certificates verifying `target` loads from here, as OpenSSL
    /// loads them into a store holding `trusted`, with the intermediates
    /// `untrusted`, verifying at `now` (seconds after the Unix epoch) as the
    /// release line `P` does: what [`TrustStore::new`] then takes with
    /// `trusted`. None is a copy of a certificate already there.
    ///
    /// # Errors
    ///
    /// The lookup's, and what [`TrustStore::verify`] refuses.
    fn load_for<P>(
        &self,
        target: &Certificate<'_>,
        trusted: &[Certificate<'_>],
        untrusted: &[Certificate<'_>],
        now: i64,
    ) -> Result<Vec<CertificateBuf>>
    where
        P: Profile,
    {
        let mut loaded: Vec<CertificateBuf> = Vec::new();
        let mut consulted: Vec<CanonicalName> = Vec::new();
        loop {
            let Some(name) = next_question::<P>(
                target, trusted, untrusted, &loaded, &consulted, now,
            )?
            else {
                return Ok(loaded);
            };
            for found in self.by_hash(name.hash())? {
                let known = trusted.iter().any(|t| t.der == found.as_der())
                    || loaded.contains(&found);
                if !known {
                    loaded.push(found);
                }
            }
            consulted.push(name);
        }
    }
}

/// The first name the chain of `target` asks of a store holding `trusted`
/// and `loaded` that no certificate there has as its subject and that was
/// not `consulted`: the next question OpenSSL takes to the directory.
fn next_question<P>(
    target: &Certificate<'_>,
    trusted: &[Certificate<'_>],
    untrusted: &[Certificate<'_>],
    loaded: &[CertificateBuf],
    consulted: &[CanonicalName],
    now: i64,
) -> Result<Option<CanonicalName>>
where
    P: Profile,
{
    let mut anchors: Vec<Certificate<'_>> = trusted.to_vec();
    for owned in loaded {
        anchors.push(owned.view()?);
    }
    let store = TrustStore::new(&anchors, untrusted)?;
    let asked = store.asked::<P>(target, now)?;
    let subjects: Vec<&CanonicalName> =
        store.trusted.iter().map(|n| &n.subject).collect();
    Ok(asked
        .into_iter()
        .find(|name| !subjects.contains(&name) && !consulted.contains(name)))
}

impl<'c, 'a> TrustStore<'c, 'a> {
    /// The names building the chain of `target` asks of the trusted store,
    /// in order ([`TrustStore::build`]).
    ///
    /// # Errors
    ///
    /// What baldssl cannot check in building the chain.
    fn asked<P>(
        &self,
        target: &'c Certificate<'a>,
        now: i64,
    ) -> Result<Vec<CanonicalName>>
    where
        P: Profile,
    {
        let at = VerificationTime {
            seconds: now,
            times: P::CERTIFICATE_TIMES,
        };
        let target = Node::new(target)?;
        let mut report = Report {
            errors: Vec::new(),
            callback: &StopAtFirst,
        };
        let mut chain = vec![&target];
        let mut asked = Vec::new();
        match self.build::<P, StopAtFirst>(
            &mut chain,
            at,
            &mut report,
            &mut asked,
        ) {
            // The end of the chain, an error or not, comes after every
            // question.
            Ok(()) | Err(Halt::Stop) => Ok(asked),
            Err(Halt::Error(error)) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests;
