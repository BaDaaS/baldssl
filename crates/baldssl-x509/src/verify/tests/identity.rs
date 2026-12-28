//! Verification with a peer identity, against what `openssl verify
//! -attime 1811808000 -CAfile ca -verify_hostname/-verify_email/-verify_ip
//! ...` reports for the same certificates with 3.0.22, 3.5.10, 3.6.5 and
//! 4.1.1 (`openssl verify` stops at a mismatch, as [`OpensslVerify`]
//! does). OpenSSL 4.0 is held to 3.5's answers where only the subject rule
//! matters, as its `check_id` and `do_x509_check` read (`x509_vfy.c` and
//! `v3_utl.c` of 4.0.4), and to its own where the flags matter.

use std::net::{IpAddr, Ipv4Addr};

use baldssl_test_utils::hex;

use super::{OpensslVerify, lines, outcome};
use crate::{
    Certificate, CheckFlag, CheckFlags, Compat, PeerIdentity, Profile,
    Reported, TrustStore, VerifyError, WithProfile,
    test_vectors::{CA, CLIENT_WITHOUT_NAMES, SERVER},
};

/// 2027-05-31T00:00:00Z: within the certificates' validity.
const AT: i64 = 1_811_808_000;

/// The certificate of the identity corpus with no alternative name, subject
/// `/CN=*.cn.example/emailAddress=user@example.com`, which [`CA`] issued.
fn subject_only() -> Vec<u8> {
    let text = include_str!("../../identity/known_answers.txt");
    hex(text
        .lines()
        .find_map(|l| l.strip_prefix("cert cn "))
        .unwrap())
}

/// The outcome of verifying `target` with `peer`, for the profile it is
/// applied to.
struct WithPeer<'x> {
    /// The certificate verified, DER.
    target: &'x [u8],
    /// Whom it must be for.
    peer: &'x PeerIdentity,
}

impl WithProfile for WithPeer<'_> {
    type Output = Result<usize, Vec<Reported>>;

    fn call<P>(self) -> Self::Output
    where
        P: Profile,
    {
        let ca_der = hex(CA);
        let trusted = [Certificate::from_der(&ca_der).unwrap()];
        let target = Certificate::from_der(self.target).unwrap();
        let store = TrustStore::new(&trusted, &[]).unwrap();
        outcome(
            store
                .verify_with::<P, _>(&target, AT, self.peer, &OpensslVerify)
                .unwrap(),
        )
    }
}

/// The verification of `target` with `peer` on the line `compat`.
fn verify(
    compat: Compat,
    target: &[u8],
    peer: &PeerIdentity,
) -> Result<usize, Vec<Reported>> {
    compat.run(WithPeer { target, peer }).unwrap()
}

/// A mismatch at the target.
fn mismatch(error: VerifyError) -> Result<usize, Vec<Reported>> {
    Err(vec![Reported { error, depth: 0 }])
}

/// The server certificate: host names, email, IP address, each matching
/// and not, and two hosts of which one matches; the same on every line.
#[test]
fn server() {
    let server = hex(SERVER);
    let hosts = |names: &[&str]| PeerIdentity {
        hosts: names.iter().map(|n| n.as_bytes().to_vec()).collect(),
        ..PeerIdentity::default()
    };
    let ip = |a: IpAddr| PeerIdentity {
        ip: Some(a),
        ..PeerIdentity::default()
    };
    let v4 = |d: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, d));
    let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
    for compat in lines() {
        let check = |peer: &PeerIdentity| verify(compat, &server, peer);
        assert_eq!(check(&PeerIdentity::default()), Ok(2));
        assert_eq!(check(&hosts(&["www.example.com"])), Ok(2));
        assert_eq!(
            check(&hosts(&["other.example"])),
            mismatch(VerifyError::HostnameMismatch)
        );
        assert_eq!(check(&hosts(&["other.example", "www.example.com"])), Ok(2));
        let email = PeerIdentity {
            email: Some(b"user@example.com".to_vec()),
            ..PeerIdentity::default()
        };
        assert_eq!(check(&email), mismatch(VerifyError::EmailMismatch));
        assert_eq!(check(&ip(v4(1))), Ok(2));
        assert_eq!(check(&ip(v4(9))), mismatch(VerifyError::IpAddressMismatch));
        assert_eq!(
            check(&ip(mapped)),
            mismatch(VerifyError::IpAddressMismatch)
        );
        let both = PeerIdentity {
            hosts: vec![b"other.example".to_vec()],
            ip: Some(v4(9)),
            ..PeerIdentity::default()
        };
        assert_eq!(check(&both), mismatch(VerifyError::HostnameMismatch));
    }
}

/// A certificate without alternative names is for its common name up to
/// OpenSSL 4.0, and not in 4.1, which consults the subject only when asked.
#[test]
fn common_name_by_line() {
    let client = hex(CLIENT_WITHOUT_NAMES);
    let peer = PeerIdentity {
        hosts: vec![b"client".to_vec()],
        ..PeerIdentity::default()
    };
    let asked = PeerIdentity {
        flags: CheckFlags::NONE.with(CheckFlag::AlwaysCheckSubject),
        ..peer.clone()
    };
    for compat in lines() {
        let expected = match compat {
            Compat::V30 | Compat::V3 | Compat::V36 | Compat::V4 => Ok(2),
            Compat::V41 => mismatch(VerifyError::HostnameMismatch),
        };
        assert_eq!(verify(compat, &client, &peer), expected, "{compat:?}");
        assert_eq!(verify(compat, &client, &asked), Ok(2), "{compat:?}");
    }
}

/// The email check takes the caller's flags from OpenSSL 4.0 only: with
/// `NeverCheckSubject`, the subject's email attribute matches up to 3.6,
/// where the flags are the host check's alone, and not in 4.0; without
/// flags it matches up to 4.0 (`openssl verify -verify_email` gives OK up to
/// 3.6.5 and error 63 with 4.1.1).
#[test]
fn email_flags_by_line() {
    let cert = subject_only();
    let plain = PeerIdentity {
        email: Some(b"user@example.com".to_vec()),
        ..PeerIdentity::default()
    };
    let never = PeerIdentity {
        flags: CheckFlags::NONE.with(CheckFlag::NeverCheckSubject),
        ..plain.clone()
    };
    for compat in lines() {
        let (plain_expected, never_expected) = match compat {
            Compat::V30 | Compat::V3 | Compat::V36 => (Ok(2), Ok(2)),
            Compat::V4 => (Ok(2), mismatch(VerifyError::EmailMismatch)),
            Compat::V41 => (
                mismatch(VerifyError::EmailMismatch),
                mismatch(VerifyError::EmailMismatch),
            ),
        };
        assert_eq!(verify(compat, &cert, &plain), plain_expected, "{compat:?}");
        assert_eq!(verify(compat, &cert, &never), never_expected, "{compat:?}");
    }
}
