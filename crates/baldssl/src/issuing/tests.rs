//! Serials, times and serial files.

use std::ffi::OsStr;

use baldssl_core::{Error, der::TimeKind};
use baldssl_crypto::Algorithm as Digest;
use baldssl_fs::Access;

use super::{
    DAYS_TOO_SMALL, END_BEFORE_START, Lifetime, MissingSerialFile,
    SerialSource, ValidityTime, default_serial_file, set_serial,
    signing_digest_opt, validity_time,
};
use baldssl_x509::Compat;

use crate::{
    args::IntKind,
    line::{Apps as _, Line, NumberReading},
    outputs::{Effect, Outputs},
};

/// `-days` by release line, as OpenSSL 3.5.9 and 4.1.0 read it: `atoi` to
/// 4.0, the checked value from 4.1; `x509 -days` takes 0 and -1 to 4.0,
/// only a positive number from 4.1; -2 and below are refused.
#[test]
fn days() {
    let days = |v: &str, kind| {
        let mut lifetime = Lifetime::default();
        lifetime
            .set_days("x509", OsStr::new(v), kind)
            .map(|()| lifetime.days)
    };
    let (hex, octal) = match Line::DAYS_VALUE {
        NumberReading::Atoi => (0, 10),
        NumberReading::Checked => (16, 8),
    };
    assert_eq!(days("0x10", IntKind::Positive), Ok(hex));
    assert_eq!(days("010", IntKind::Positive), Ok(octal));
    assert_eq!(days("365", IntKind::Positive), Ok(365));
    assert_eq!(days("-1", IntKind::Any), Ok(-1));
    assert_eq!(days("0", IntKind::Any), Ok(0));
    assert!(days("0", IntKind::Positive).is_err());
    assert_eq!(
        days("-2", IntKind::Any),
        Err(Error::Usage(DAYS_TOO_SMALL.into()))
    );
    assert_eq!(
        days("-0x2", IntKind::Any),
        match Line::DAYS_VALUE {
            NumberReading::Atoi => Ok(0),
            NumberReading::Checked => Err(Error::Usage(DAYS_TOO_SMALL.into())),
        }
    );
    // A validity of -1 day ends before it starts, which is refused; 0 days
    // ends when it starts.
    let validity = |days: &str| {
        let mut lifetime = Lifetime::default();
        lifetime
            .set_days("x509", OsStr::new(days), IntKind::Any)
            .unwrap();
        let mut out = Outputs::default();
        (lifetime.validity(&mut out), out.stderr_bytes())
    };
    let (backwards, said) = validity("-1");
    match crate::line::compat() {
        // OpenSSL 3.0 writes it.
        Compat::V30 => {
            let backwards = backwards.unwrap();
            assert!(
                backwards.not_after.to_unix_seconds()
                    < backwards.not_before.to_unix_seconds()
            );
            assert_eq!(said, b"");
        }
        Compat::V3 | Compat::V36 | Compat::V4 | Compat::V41 => {
            assert!(matches!(backwards, Err(Error::Reported { code: 1, .. })));
            assert_eq!(said, format!("{END_BEFORE_START}\n").as_bytes());
        }
    }
    let (valid, said) = validity("0");
    let valid = valid.unwrap();
    assert_eq!(valid.not_before, valid.not_after);
    assert_eq!(said, b"");
}

/// `-set_serial` as OpenSSL reads it: any INTEGER `s2i_ASN1_INTEGER`
/// reads, the hint alone for anything else, and a second one refused with
/// OpenSSL's line, unprefixed.
#[test]
fn serials() {
    let s = |v: &str| {
        set_serial("req", OsStr::new(v), None, &mut Outputs::default())
    };
    assert_eq!(s("0x0102").unwrap().as_integer().magnitude(), [1, 2]);
    assert_eq!(s("0").unwrap().as_integer().magnitude(), [0u8; 0]);
    assert!(s("-1").unwrap().as_integer().is_negative());
    assert_eq!(
        s("12a").err(),
        Some(Error::Usage("Use -help for summary.".into()))
    );
    let first = s("1").unwrap();
    let mut out = Outputs::default();
    let twice = set_serial("x509", OsStr::new("2"), Some(&first), &mut out);
    assert!(matches!(twice, Err(Error::Reported { code: 1, .. })));
    assert_eq!(
        out.stderr_bytes(),
        b"Serial number supplied twice\nx509: Use -help for summary.\n"
    );
}

#[test]
fn times() {
    let t = |v: &str| validity_time("not_before", OsStr::new(v));
    let Ok(ValidityTime::At(utc)) = t("261122000000Z") else {
        panic!("a UTCTime")
    };
    assert_eq!((utc.kind(), utc.year()), (TimeKind::Utc, 2026));
    // A GeneralizedTime before 2050 is written as a UTCTime.
    assert!(
        matches!(t("20261122000000Z"), Ok(ValidityTime::At(t)) if t.kind() == TimeKind::Utc)
    );
    let Ok(ValidityTime::At(late)) = t("20500101000000Z") else {
        panic!("a GeneralizedTime")
    };
    assert_eq!((late.kind(), late.year()), (TimeKind::Generalized, 2050));
    assert_eq!(t("today").unwrap(), ValidityTime::Today);
    for bad in ["2026", "20261122000000.5Z", "261332000000Z", "x", "Today"] {
        assert!(matches!(t(bad), Err(Error::Usage(_))), "{bad}");
    }
}

#[test]
fn default_files() {
    assert_eq!(
        default_serial_file(OsStr::new("ca.crt")),
        OsStr::new("ca.srl")
    );
    assert_eq!(
        default_serial_file(OsStr::new("dir/ca")),
        OsStr::new("dir/ca.srl")
    );
}

/// SHA-1 is the one digest baldssl does not sign with.
#[test]
fn signing_digests() {
    for d in [
        Digest::Sha224,
        Digest::Sha256,
        Digest::Sha384,
        Digest::Sha512,
    ] {
        assert_eq!(signing_digest_opt(d), Some(d));
    }
    for d in [
        Digest::Md5,
        Digest::Sha1,
        Digest::Sha512_224,
        Digest::Sha512_256,
    ] {
        assert_eq!(signing_digest_opt(d), None, "{d:?}");
    }
}

/// The file is read and incremented, and its new contents are an effect
/// for `main` to write, as OpenSSL's `x509` saves it; a missing file is
/// an error unless it is to be created.
#[test]
fn serial_files() {
    let dir = std::env::temp_dir()
        .join(format!("baldssl-srl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ca.srl");
    std::fs::write(&path, "0A\n").unwrap();
    let mut out = Outputs::default();
    let used = SerialSource::File {
        path: path.clone(),
        missing: MissingSerialFile::Refused,
    }
    .next(&mut out)
    .unwrap();
    assert_eq!(used.as_integer().magnitude(), [0x0b]);
    assert_eq!(
        out.effects(),
        [Effect::File {
            path: path.clone(),
            access: Access::Default,
            bytes: b"0B\n".to_vec(),
        }]
    );
    std::fs::remove_file(&path).unwrap();
    let mut out = Outputs::default();
    let missing = SerialSource::File {
        path: path.clone(),
        missing: MissingSerialFile::Refused,
    };
    // `perror(serialfile)`, unprefixed, as `load_serial` reports it.
    assert!(matches!(
        missing.next(&mut out),
        Err(Error::Reported { code: 1, .. })
    ));
    assert_eq!(
        out.stderr_bytes(),
        format!("{}: No such file or directory\n", path.display()).into_bytes()
    );
    let mut out = Outputs::default();
    let created = SerialSource::File {
        path: path.clone(),
        missing: MissingSerialFile::Created,
    }
    .next(&mut out)
    .unwrap();
    // 159 random bits: at most 20 bytes, the top bit clear, and one byte
    // shorter whenever the top 7 bits are all zero.
    let bytes = created.as_integer().magnitude();
    assert!((1..=20).contains(&bytes.len()));
    assert!(bytes.len() < 20 || bytes.first().is_some_and(|b| *b < 0x80));
    assert_eq!(
        out.effects(),
        [Effect::File {
            path: path.clone(),
            access: Access::Default,
            bytes: created.to_serial_file().into_bytes(),
        }]
    );
    std::fs::remove_dir(&dir).unwrap();
}
