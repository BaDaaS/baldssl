//! The command line's error: exit codes, and the conversion from a
//! library's error, which keeps the message.

use baldssl_core::der::DerError;

use super::Error;

#[test]
fn exit_codes() {
    assert_eq!(Error::NotFound { path: "x".into() }.exit_code(), 2);
    assert_eq!(Error::invalid("x").exit_code(), 1);
    assert_eq!(Error::unsupported("x").exit_code(), 1);
    assert_eq!(Error::from(DerError::UnexpectedEnd).exit_code(), 1);
    assert_eq!(Error::Usage("x".into()).exit_code(), 1);
    let reported = Error::Reported {
        code: 3,
        output: Vec::new(),
    };
    assert_eq!(reported.exit_code(), 3);
}

/// Converting a library's error keeps its message, for every variant; a
/// missing file exits with 2 and the others with 1.
#[test]
fn from_library_keeps_message_and_code() {
    for e in [
        baldssl_core::Error::NotFound { path: "p".into() },
        baldssl_core::Error::Io {
            context: "c".into(),
            message: "m".into(),
        },
        baldssl_core::Error::Der(DerError::UnexpectedEnd),
        baldssl_core::Error::invalid("i"),
        baldssl_core::Error::unsupported("u"),
    ] {
        let converted = Error::from(e.clone());
        assert_eq!(converted.to_string(), e.to_string(), "{e:?}");
        let code = match e {
            baldssl_core::Error::NotFound { .. } => 2,
            baldssl_core::Error::Io { .. }
            | baldssl_core::Error::Base64(_)
            | baldssl_core::Error::Pem(_)
            | baldssl_core::Error::Der(_)
            | baldssl_core::Error::Invalid(_)
            | baldssl_core::Error::Unsupported(_) => 1,
        };
        assert_eq!(converted.exit_code(), code, "{e:?}");
    }
}

/// `baldssl-x509`'s typed errors become usage errors with the library's
/// description; what the other libraries refuse keeps its own variant.
#[test]
fn from_x509() {
    let config =
        baldssl_x509::Error::from(baldssl_x509::ConfigError::MissingEquals {
            line: 3,
        });
    assert_eq!(
        Error::from(config),
        Error::Usage("configuration line 3: missing equal sign".into())
    );
    let unsupported = baldssl_x509::Error::unsupported("x");
    assert_eq!(Error::from(unsupported), Error::unsupported("x"));
}
