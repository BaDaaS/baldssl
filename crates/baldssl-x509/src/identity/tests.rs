//! The checks against OpenSSL's answers (`known_answers.txt`): every query
//! of the corpus, with each flag, on every release line compiled in.
//!
//! The certificates are written by OpenSSL 3.5.10's `openssl x509 -new
//! -force_pubkey leaf.pub -CA ca -CAkey ca -extfile ...`, with these
//! sections (and `nul` by `2.5.29.17 = DER:...`, a raw extension):
//!
//! - `dns`, subject `/CN=cn.example.com`: `subjectAltName = DNS:example.com,
//!   DNS:*.example.org, DNS:f*.example.net, DNS:xn--bcher-kva.example,
//!   DNS:*.xn--bcher-kva.example, DNS:*.a.example.info`;
//! - `ip`, `/CN=192.0.2.9`: `IP:192.0.2.1, IP:2001:db8::1,
//!   IP:::ffff:192.0.2.2`;
//! - `cn`, `/CN=*.cn.example/emailAddress=user@example.com`: no alternative
//!   name;
//! - `email`, `/CN=mail/emailAddress=other@example.com`:
//!   `email:User@Example.COM, DNS:example.com`;
//! - `nul`, `/CN=bad`: the DNS names `bad\0.example.com` and
//!   `good.example.com`.
//!
//! The answers were asked of libcrypto 3.0.22, 3.5.10, 3.6.5 and 4.1.1.
//! OpenSSL 4.0 is held to the 3.5 answers: its `do_x509_check` reads the
//! names as 3.5's does, and differs only for an `SmtpUTF8Mailbox` name,
//! which no certificate here has (`crypto/x509/v3_utl.c` of 4.0.4).

use std::{collections::BTreeMap, net::IpAddr};

use baldssl_test_utils::hex;

use super::{CheckFlag, CheckFlags, NameCheck};
use crate::{Certificate, Compat, Profile, WithProfile, error::Error};

/// The known answers.
const KNOWN_ANSWERS: &str = include_str!("known_answers.txt");

/// The flags in OpenSSL's values, all of them.
const ALL_FLAGS: [CheckFlag; 6] = [
    CheckFlag::AlwaysCheckSubject,
    CheckFlag::NoWildcards,
    CheckFlag::NoPartialWildcards,
    CheckFlag::MultiLabelWildcards,
    CheckFlag::SingleLabelSubdomains,
    CheckFlag::NeverCheckSubject,
];

/// The set of OpenSSL's `flags` value.
fn flags(value: u8) -> CheckFlags {
    ALL_FLAGS
        .into_iter()
        .filter(|f| value & f.bit() != 0)
        .fold(CheckFlags::NONE, CheckFlags::with)
}

/// The column of the known answers that holds a release line's answer.
fn column(compat: Compat) -> usize {
    match compat {
        Compat::V30 => 0,
        Compat::V3 | Compat::V4 => 1,
        Compat::V36 => 2,
        Compat::V41 => 3,
    }
}

/// An answer as the known answers write it: `0`, or `1:` and the name.
fn written(check: &NameCheck) -> String {
    match check {
        NameCheck::Match(name) => {
            format!("1:{}", String::from_utf8_lossy(name))
        }
        NameCheck::NoMatch => "0".to_owned(),
    }
}

/// One query, asked of the profile it is applied to.
struct Ask<'x> {
    /// The certificate.
    cert: &'x Certificate<'x>,
    /// `host`, `email` or `ip`.
    kind: &'x str,
    /// The identity.
    query: &'x str,
    /// The flags.
    flags: CheckFlags,
}

impl WithProfile for Ask<'_> {
    type Output = String;

    fn call<P>(self) -> String
    where
        P: Profile,
    {
        let found = match self.kind {
            "host" => {
                self.cert.check_host::<P>(self.query.as_bytes(), self.flags)
            }
            "email" => self
                .cert
                .check_email::<P>(self.query.as_bytes(), self.flags),
            _ => {
                let ip: IpAddr = self.query.parse().unwrap();
                self.cert.check_ip(ip, self.flags)
            }
        };
        // OpenSSL gives the name that matched for a host only: the known
        // answers write `1:-` for an email or IP match.
        match (self.kind, found.unwrap()) {
            ("host", found) => written(&found),
            (_, NameCheck::Match(_)) => "1:-".to_owned(),
            (_, NameCheck::NoMatch) => "0".to_owned(),
        }
    }
}

/// Every query of the known answers, on every release line compiled in.
#[test]
fn matches_openssl() {
    let mut ders: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    let mut rows = Vec::new();
    for line in KNOWN_ANSWERS.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        match fields.as_slice() {
            ["cert", name, der] => {
                ders.insert(name, hex(der));
            }
            _ => rows.push(fields),
        }
    }
    let certs: BTreeMap<&str, Certificate<'_>> = ders
        .iter()
        .map(|(name, der)| (*name, Certificate::from_der(der).unwrap()))
        .collect();
    let lines: Vec<Compat> = Compat::ALL
        .into_iter()
        .filter(|c| {
            c.run(Ask {
                cert: &certs["cn"],
                kind: "ip",
                query: "192.0.2.1",
                flags: CheckFlags::NONE,
            })
            .is_ok()
        })
        .collect();
    let mut count = 0;
    for row in &rows {
        let [kind, cert, query, value, answers @ ..] = row.as_slice() else {
            panic!("{row:?}");
        };
        let set = flags(value.parse().unwrap());
        for &compat in &lines {
            let ask = Ask {
                cert: &certs[cert],
                kind,
                query,
                flags: set,
            };
            let got = compat.run(ask).unwrap();
            assert_eq!(
                got,
                answers[column(compat)],
                "{kind} {cert} {query} flags {value} {compat:?}"
            );
            count += 1;
        }
    }
    assert!(count >= rows.len());
}

/// A host name or an email address with a NUL byte is refused, as OpenSSL
/// refuses it (-2), but a terminating NUL is tolerated.
#[test]
fn nul_in_the_identity() {
    let der = hex(KNOWN_ANSWERS
        .lines()
        .find_map(|l| l.strip_prefix("cert dns "))
        .unwrap());
    let cert = Certificate::from_der(&der).unwrap();
    let refused = Err(Error::invalid(super::NUL_IN_IDENTITY));
    assert_eq!(
        cert.check_host::<crate::profile::AnyProfile>(
            b"example\0.com",
            CheckFlags::NONE
        ),
        refused
    );
    assert_eq!(
        cert.check_email::<crate::profile::AnyProfile>(
            b"a\0@example.com",
            CheckFlags::NONE
        ),
        refused
    );
    assert_eq!(
        cert.check_host::<crate::profile::AnyProfile>(
            b"example.com\0",
            CheckFlags::NONE
        ),
        Ok(NameCheck::Match(b"example.com".to_vec()))
    );
}

/// The flag set: a flag is in the set it is added to, and only those.
#[test]
fn flag_set() {
    for (i, &a) in ALL_FLAGS.iter().enumerate() {
        let set = CheckFlags::NONE.with(a);
        for (j, &b) in ALL_FLAGS.iter().enumerate() {
            assert_eq!(set.contains(b), i == j);
        }
    }
    assert_eq!(
        flags(0x3f),
        ALL_FLAGS
            .into_iter()
            .fold(CheckFlags::NONE, CheckFlags::with)
    );
}
