//! The validation of host names and email addresses against OpenSSL 4.1.1:
//! `openssl x509 -checkhost X` and `-checkemail X` print "Invalid host
//! name" and "Invalid email address" exactly when `X509_VERIFY_PARAM`
//! refuses the value.

use super::EmailForm;
use crate::verify::PeerIdentity;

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
