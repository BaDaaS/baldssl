//! The validation of host names and email addresses against OpenSSL 4.1.1:
//! `openssl x509 -checkhost X` and `-checkemail X` print "Invalid host
//! name" and "Invalid email address" exactly when `X509_VERIFY_PARAM`
//! refuses the value.

use std::net::{IpAddr, Ipv4Addr};

use super::EmailForm;
use crate::{
    Compat, Ipv4Text, ParamValidation, Profile, WithProfile,
    verify::PeerIdentity,
};

/// A label of `n` letters `a`.
fn label(n: usize) -> String {
    "a".repeat(n)
}

/// Host names: whether OpenSSL 4.1.1 accepts each.
#[test]
fn host_names() {
    let long_label = format!("{}.com", label(63));
    let too_long_label = format!("{}.com", label(64));
    let rows: [(&str, bool); 16] = [
        ("example.com", true),
        ("a", false),
        ("ab", true),
        (".example.com", true),
        ("*.example.com", false),
        ("ex_ample.com", true),
        ("-example.com", false),
        ("example-.com", false),
        ("example.com.", false),
        ("example..com", false),
        ("ex-ample.com", true),
        (&long_label, true),
        (&too_long_label, false),
        ("xn--bcher-kva.example", true),
        ("caf\u{e9}.example", false),
        ("192.0.2.1", true),
    ];
    for (name, accepted) in rows {
        assert_eq!(
            PeerIdentity::valid_host_opt(name.as_bytes()).is_some(),
            accepted,
            "{name:?}"
        );
    }
    assert_eq!(
        PeerIdentity::valid_host_opt(b"example.com\0"),
        Some(&b"example.com"[..])
    );
    assert_eq!(PeerIdentity::valid_host_opt(b"exam\0ple.com"), None);
}

/// Email addresses: the form OpenSSL 4.1.1 keeps each as, or none.
#[test]
fn email_addresses() {
    let local = format!("{}@example.com", label(64));
    let too_long_local = format!("{}b@example.com", label(64));
    let rows: [(&str, Option<EmailForm>); 14] = [
        ("user@example.com", Some(EmailForm::Rfc822)),
        ("user@a", None),
        ("user@ab", Some(EmailForm::Rfc822)),
        ("user", None),
        ("@example.com", Some(EmailForm::Rfc822)),
        ("a@b@example.com", Some(EmailForm::Rfc822)),
        ("us er@example.com", Some(EmailForm::Rfc822)),
        ("caf\u{e9}@example.com", Some(EmailForm::SmtpUtf8)),
        ("user@caf\u{e9}.example", None),
        ("caf\u{e9}@caf\u{e9}.example", Some(EmailForm::SmtpUtf8)),
        ("user@ex_ample.com", Some(EmailForm::Rfc822)),
        (&local, Some(EmailForm::Rfc822)),
        (&too_long_local, None),
        ("user@.example.com", Some(EmailForm::Rfc822)),
    ];
    for (email, form) in rows {
        assert_eq!(
            PeerIdentity::email_form_opt(email.as_bytes()),
            form,
            "{email:?}"
        );
    }
}

/// What the setters keep, for the profile they are applied to: the hosts,
/// the email, and whether the IP address was set, after each case.
struct Setters;

impl WithProfile for Setters {
    type Output = (ParamValidation, Ipv4Text, Vec<bool>);

    fn call<P>(self) -> Self::Output
    where
        P: Profile,
    {
        let mut peer = PeerIdentity::default();
        let kept = vec![
            peer.set_host::<P>(b"a").is_ok(),
            peer.set_host::<P>(b"").is_ok() && peer.hosts.is_empty(),
            peer.set_host::<P>(b"x").is_ok()
                | peer.set_host::<P>(b"example.com").is_ok()
                && peer.hosts == [b"example.com".to_vec()],
            peer.set_email::<P>(b"").is_ok(),
            peer.set_email::<P>(b"user@example.com").is_ok()
                && peer.email.as_deref() == Some(&b"user@example.com"[..]),
            peer.set_email::<P>("caf\u{e9}@example.com".as_bytes())
                .is_ok(),
            peer.set_ip_text::<P>(b"192.000.2.1").is_ok(),
            peer.set_ip_text::<P>(b"192.0.2.1").is_ok()
                && peer.set_ip_text::<P>(b"not-an-ip").is_err()
                && peer.ip == Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        ];
        (P::PARAM_VALIDATION, P::IPV4_TEXT, kept)
    }
}

/// The setters, on every line compiled in: OpenSSL 3 keeps any host and
/// email, the empty email included, OpenSSL 4 only those that validate,
/// an `SmtpUTF8Mailbox` address among them; an IPv4 address with leading zeros reads only in 3.0; an empty host clears
/// the hosts, a later value replaces an earlier one, and a refused IP
/// address leaves the one before it.
#[test]
fn setters_by_line() {
    for compat in Compat::ALL {
        let Ok((validation, ipv4, kept)) = compat.run(Setters) else {
            continue;
        };
        let names = validation == ParamValidation::NulOnly;
        let scanf = ipv4 == Ipv4Text::Scanf;
        assert_eq!(
            kept,
            [names, true, true, names, true, true, scanf, true],
            "{compat:?}"
        );
    }
}
