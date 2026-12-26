//! Names from `-subj`, against what OpenSSL makes of the same arguments.
//!
//! Known answers: `req/subj-names.txt` of the fixtures
//! (`scripts/gen/subj_names.py`): for a corpus of `-subj` arguments, with
//! and without `-utf8`, the subject Name OpenSSL wrote, or that it failed,
//! and how many attributes it skipped with a warning. OpenSSL 3.5 and 4.1
//! give the same answers.

use baldssl_core::encoding::Encodable;
use baldssl_test_utils::{fixture, hex};
use baldssl_x509::{ObjectNames, StringTypes, UTF8_ONLY, ValueError};

use super::{
    InputEncoding, ParsedSubject, RdnMode, RdnPosition, SubjError, SubjWarning,
    parse,
};
use crate::{line::Line, outputs::Outputs};

/// Every line of the fixture: same name, same failure, same warnings.
#[test]
fn matches_openssl() {
    let text = fixture("req/subj-names.txt");
    let mut seen = 0;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(' ').collect();
        let encoding = if f[0] == "1" {
            InputEncoding::Utf8
        } else {
            InputEncoding::Latin1
        };
        let arg = hex(f[1]);
        let shown = String::from_utf8_lossy(&arg).into_owned();
        let result = parse(
            &arg,
            encoding,
            RdnMode::MultiValued,
            UTF8_ONLY,
            ObjectNames::of::<Line>(),
        );
        match (f[2], result) {
            ("ok", Ok(ParsedSubject { name, warnings })) => {
                assert_eq!(name.encode(), hex(f[3]), "{shown} ({encoding:?})");
                assert_eq!(
                    warnings.len().to_string(),
                    f[4],
                    "{shown}: warnings"
                );
            }
            // The fixture records that OpenSSL refused the subject, not
            // its message, so the error is not compared.
            ("error", Err(_)) => {}
            (expected, got) => {
                panic!(
                    "{shown} ({encoding:?}): OpenSSL {expected}, baldssl {got:?}"
                )
            }
        }
        seen += 1;
    }
    assert_eq!(seen, 80);
}

/// The errors, each for its own reason, with OpenSSL's messages.
#[test]
fn errors() {
    let latin1 = |s: &[u8]| {
        parse(
            s,
            InputEncoding::Latin1,
            RdnMode::MultiValued,
            UTF8_ONLY,
            ObjectNames::of::<Line>(),
        )
        .err()
    };
    assert!(matches!(latin1(b"CN=x"), Some(SubjError::NotAName(_))));
    assert_eq!(latin1(b"/CN"), Some(SubjError::MissingEquals("CN".into())));
    assert_eq!(latin1(b"/CN=a\\"), Some(SubjError::TrailingEscape));
    for (arg, error, message) in [
        (
            &b"/C=BEL"[..],
            ValueError::TooLong { max: 2 },
            "string too long (maxsize=2) for C",
        ),
        (
            b"/C=B",
            ValueError::TooShort { min: 2 },
            "string too short (minsize=2) for C",
        ),
        (
            b"/C=B@",
            ValueError::IllegalCharacters,
            "illegal characters in C",
        ),
    ] {
        let got = latin1(arg).unwrap();
        assert_eq!(
            got,
            SubjError::Value {
                name: "C".into(),
                error
            }
        );
        assert_eq!(got.to_string(), message);
    }
    // OpenSSL: req: Error adding subject name attribute "/ISO=x".
    assert_eq!(
        latin1(b"/ISO=x"),
        Some(SubjError::NotEncodable {
            name: "ISO".into(),
            value: "x".into()
        })
    );
    assert_eq!(
        parse(
            b"/CN=\xff",
            InputEncoding::Utf8,
            RdnMode::MultiValued,
            UTF8_ONLY,
            ObjectNames::of::<Line>(),
        )
        .err(),
        Some(SubjError::InvalidUtf8)
    );
}

/// Without multi-valued RDNs, `+` is part of the value.
#[test]
fn plus_without_multi() {
    let name = parse(
        b"/CN=a+b",
        InputEncoding::Latin1,
        RdnMode::SingleValued,
        UTF8_ONLY,
        ObjectNames::of::<Line>(),
    )
    .unwrap()
    .name;
    assert_eq!(name.0.len(), 1);
    assert_eq!(name.0[0].0[0].contents, b"a+b");
}

/// The global mask reaches the library: with every directory type
/// allowed, Latin-1 is a T61String.
#[test]
fn mask_reaches_the_library() {
    let name = parse(
        b"/O=caf\xe9",
        InputEncoding::Latin1,
        RdnMode::MultiValued,
        StringTypes::DIRECTORY,
        ObjectNames::of::<Line>(),
    )
    .unwrap()
    .name;
    assert_eq!(name.0[0].0[0].contents, b"caf\xe9");
}

/// An unknown attribute after a `+` is reported as a further member, so
/// that OpenSSL's hint about escaping `+` follows it; an empty value is
/// skipped with its own warning.
#[test]
fn warnings() {
    let parsed = parse(
        b"/XX=a/CN=b+YY=c/O=",
        InputEncoding::Latin1,
        RdnMode::MultiValued,
        UTF8_ONLY,
        ObjectNames::of::<Line>(),
    )
    .unwrap();
    assert_eq!(
        parsed.warnings,
        [
            SubjWarning::UnknownAttribute {
                name: "XX".into(),
                position: RdnPosition::First,
            },
            SubjWarning::UnknownAttribute {
                name: "YY".into(),
                position: RdnPosition::Further,
            },
            SubjWarning::EmptyValue { name: "O".into() },
        ]
    );
    let mut out = Outputs::default();
    for warning in &parsed.warnings {
        warning.record("req", &mut out);
    }
    assert_eq!(
        String::from_utf8(out.stderr_bytes()).unwrap(),
        "req warning: Skipping unknown subject name attribute \"XX\"\n\
         req warning: Skipping unknown subject name attribute \"YY\"\n\
         req hint: a '+' in a value string needs be escaped using '\\' else \
         a new member of a multi-valued RDN is expected\n\
         req warning: No value provided for subject name attribute \"O\", \
         skipped\n"
    );
}
