//! What prime generation reports as it goes, as OpenSSL reports it to a
//! `BN_GENCB` callback: the steps of the search, by the first argument of
//! [`BN_GENCB_call`][gencb], which `openssl genpkey` prints as `.`, `+`,
//! `*` and a newline ([`progress_cb`][progress_cb]).
//!
//! A generation reports a word over [`Step`]: how many of each comes
//! depends on the randomness, where each comes is OpenSSL's, at the call
//! sites each step names.
//!
//! [gencb]: https://github.com/openssl/openssl/blob/openssl-3.5.10/crypto/bn/bn_prime.c#L101-L121
//! [progress_cb]: https://github.com/openssl/openssl/blob/openssl-3.5.10/apps/lib/s_cb.c#L1667-L1677

/// A step of a generation, with the code OpenSSL passes for it to
/// `BN_GENCB_call` as its discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Step {
    /// A candidate to test (`BN_generate_prime_ex2`, and both searches of
    /// `crypto/bn/bn_rsa_fips186_4.c`).
    Candidate = 0,
    /// A candidate passed trial division, or a round of Miller-Rabin
    /// (`bn_is_prime_int` and `ossl_bn_miller_rabin_is_prime`).
    Round = 1,
    /// An auxiliary prime found (`bn_rsa_fips186_4_find_aux_prob_prime`), a
    /// safe prime's round passed (`BN_generate_prime_ex2`), or a prime of a
    /// key drawn again (`rsa_multiprime_keygen`, `crypto/rsa/rsa_gen.c`).
    Found = 2,
    /// A prime of a key done (`ossl_bn_rsa_fips186_4_derive_prime` and
    /// `rsa_multiprime_keygen`).
    Prime = 3,
}

/// What receives the steps of a generation, in their order.
pub trait Progress {
    /// The next step.
    fn step(&mut self, step: Step);
}

/// Nothing: the steps are not reported.
impl Progress for () {
    fn step(&mut self, _: Step) {}
}

/// Every step, in order.
impl Progress for Vec<Step> {
    fn step(&mut self, step: Step) {
        self.push(step);
    }
}

/// The rounds passed by each candidate of a search, `(Candidate Round*)+`;
/// `None` for any other word. For the tests of generation, in this crate and
/// in others (the `testing` feature).
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn candidates_opt(word: &[Step]) -> Option<Vec<usize>> {
    let mut rounds: Vec<usize> = Vec::new();
    for step in word {
        match step {
            Step::Candidate => rounds.push(0),
            Step::Round => {
                let last = rounds.last_mut()?;
                *last = last.checked_add(1)?;
            }
            Step::Found | Step::Prime => return None,
        }
    }
    (!rounds.is_empty()).then_some(rounds)
}
