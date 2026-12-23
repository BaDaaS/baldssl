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

/// Converting a library's error keeps its message, for every variant, and
/// exits with 1.
#[test]
fn from_library_keeps_message_and_code() {
    for e in [
        baldssl_core::Error::Randomness {
            context: "c".into(),
            message: "m".into(),
        },
        baldssl_core::Error::Der(DerError::UnexpectedEnd),
        baldssl_core::Error::invalid("i"),
        baldssl_core::Error::unsupported("u"),
    ] {
        let converted = Error::from(e.clone());
        assert_eq!(converted.to_string(), e.to_string(), "{e:?}");
        assert_eq!(converted.exit_code(), 1, "{e:?}");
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

/// The operating system's errors keep their variant, so that a missing
/// file still exits with 2.
#[test]
fn from_os() {
    let missing = baldssl_os::error::Error::NotFound { path: "p".into() };
    assert_eq!(Error::from(missing), Error::NotFound { path: "p".into() });
    let io = baldssl_os::error::Error::Io {
        context: "c".into(),
        message: "m".into(),
    };
    assert_eq!(
        Error::from(io),
        Error::Io {
            context: "c".into(),
            message: "m".into()
        }
    );
    let library =
        baldssl_os::error::Error::Library(baldssl_core::Error::invalid("i"));
    assert_eq!(Error::from(library), Error::invalid("i"));
}

/// The conversions into the command line's error agree: a library's error
/// carried through `baldssl-x509`'s or `baldssl-os`'s error converts as it
/// does directly, for every variant.
#[test]
fn conversions_commute() {
    for e in [
        baldssl_core::Error::Randomness {
            context: "c".into(),
            message: "m".into(),
        },
        baldssl_core::Error::Der(DerError::UnexpectedEnd),
        baldssl_core::Error::invalid("i"),
        baldssl_core::Error::unsupported("u"),
    ] {
        let direct = Error::from(e.clone());
        let via_x509 = Error::from(baldssl_x509::Error::from(e.clone()));
        let via_os = Error::from(baldssl_os::error::Error::from(e.clone()));
        assert_eq!(via_x509, direct, "{e:?}");
        assert_eq!(via_os, direct, "{e:?}");
    }
}
