//! Serials, times and serial files.

use std::{ffi::OsStr, path::PathBuf};

use crate::{error::Error, world::Fixture};
use baldssl_core::der::{Integer, TimeKind};
use baldssl_crypto::Algorithm as Digest;
use baldssl_os::Access;

use super::{
    DAYS_TOO_SMALL, END_BEFORE_START, Lifetime, MissingSerialFile,
    SerialSource, ValidityTime, default_serial_file, following_serial_file_opt,
    serial_file, set_serial, signature_algorithm, signing_digest_opt,
    validity_time,
};
use baldssl_crypto::{
    hash::Algorithm as Hash, keys::rsa::RsaKeyParameters,
    randomness::SeededRandomness, signature::SignatureAlgorithm,
};
use baldssl_pkey::{Algorithm, KeySpec, Pkey, PkeyGenerationVartime as _};
use baldssl_x509::{Compat, SerialNumber};

use crate::{
    args::IntKind,
    line::{Apps as _, Line, NumberReading, TimeFieldReport},
    outputs::{Effect, Outputs},
};

/// `-days` by release line, as OpenSSL 3.5.9 and 4.1.0 read it: `atoi` to
/// 4.0, the checked value from 4.1; `x509 -days` takes 0 and -1 to 4.0,
/// only a positive number from 4.1; -2 and below are refused.
/// The time the validity tests are dated at: 2026-01-01T00:00:00Z.
const NOW: u64 = 1_767_225_600;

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
    // ends when it starts, at the time it is given.
    let validity = |days: &str| {
        let mut lifetime = Lifetime::default();
        lifetime
            .set_days("x509", OsStr::new(days), IntKind::Any)
            .unwrap();
        let mut out = Outputs::default();
        (lifetime.validity(NOW, &mut out), out.stderr_bytes())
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
    assert_eq!(
        valid.not_before.to_unix_seconds(),
        i64::try_from(NOW).unwrap()
    );
    assert_eq!(said, b"");
}

/// `-days` that takes the end past 9999 fails, as `X509_time_adj_ex` does
/// in OpenSSL, which says so from 3.4 (`set_cert_times`); the last second
/// of 9999 is still written.
#[test]
fn days_past_9999() {
    let validity = |days: &str| {
        let mut lifetime = Lifetime::default();
        lifetime
            .set_days("req", OsStr::new(days), IntKind::Positive)
            .unwrap();
        let mut out = Outputs::default();
        (lifetime.validity(NOW, &mut out), out.stderr_bytes())
    };
    let (past, said) = validity("2914000");
    assert!(matches!(past, Err(Error::Reported { code: 1, .. })));
    let exp_said: &[u8] = match Line::TIME_FIELD_ERROR {
        TimeFieldReport::Printed => {
            b"Error setting notAfter certificate field\n"
        }
        TimeFieldReport::Silent => b"",
    };
    assert_eq!(said, exp_said);
    // 2900000 days from NOW end in 9957, before the end of 9999.
    let (within, said) = validity("2900000");
    assert!(within.is_ok());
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
    assert!(matches!(twice, Err(Error::Reported { .. })));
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
/// an error unless it is to be created, and then the serial is drawn from
/// the world's source: the same in the same seeded world.
#[test]
fn serial_files() {
    let path = PathBuf::from("ca.srl");
    let file = |missing| SerialSource::File {
        path: path.clone(),
        missing,
    };
    let mut world = Fixture::default().with_file(&path, b"0A\n".to_vec());
    let mut out = Outputs::default();
    let used = file(MissingSerialFile::Refused)
        .next(&mut world, &mut out)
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
    // `perror(serialfile)`, unprefixed, as `load_serial` reports it.
    let mut out = Outputs::default();
    assert!(matches!(
        file(MissingSerialFile::Refused)
            .next(&mut Fixture::default(), &mut out),
        Err(Error::Reported { code: 1, .. })
    ));
    assert_eq!(
        out.stderr_bytes(),
        format!("{}: No such file or directory\n", path.display()).into_bytes()
    );
    // A file with no number: `load_serial`'s line, unprefixed.
    let mut world = Fixture::default().with_file(&path, b"zz\n".to_vec());
    let mut out = Outputs::default();
    assert!(matches!(
        file(MissingSerialFile::Refused).next(&mut world, &mut out),
        Err(Error::Reported { code: 1, .. })
    ));
    assert_eq!(
        out.stderr_bytes(),
        format!("Unable to load number from {}\n", path.display()).into_bytes()
    );
    let mut out = Outputs::default();
    let created = file(MissingSerialFile::Created)
        .next(&mut Fixture::default(), &mut out)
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
            bytes: serial_file(&created).into_bytes(),
        }]
    );
    let again = file(MissingSerialFile::Created)
        .next(&mut Fixture::default(), &mut Outputs::default())
        .unwrap();
    assert_eq!(again, created);
}

/// A serial file's number is read, incremented, and written back as
/// `save_serial` writes it: `0A` gives `0B`, `ff` gives `0100`; a file
/// without a hexadecimal number is OpenSSL's usage error.
#[test]
fn serial_file_format() {
    for (held, written) in
        [("0A\n", "0B\n"), ("ff", "0100\n"), ("0A\n0B\n", "0B\n")]
    {
        let next = following_serial_file_opt(held.as_bytes()).unwrap();
        assert_eq!(serial_file(&next), written);
    }
    // Zero, negative and long serials, as `i2a_ASN1_INTEGER` writes them,
    // with `save_serial`'s newline.
    let serial = |negative, m: &[u8]| {
        SerialNumber::from(Integer::from_sign_magnitude(negative, m))
    };
    assert_eq!(serial_file(&serial(false, &[])), "00\n");
    assert_eq!(serial_file(&serial(true, &[5])), "-05\n");
    assert_eq!(
        serial_file(&serial(false, &[1; 21])),
        format!("{}\n", "01".repeat(21))
    );
    assert_eq!(
        serial_file(&serial(false, &[1; 36])),
        format!("{}\\\n01\n", "01".repeat(35))
    );
    for bad in ["", "\n", "xyz", " 1f \n"] {
        assert_eq!(following_serial_file_opt(bad.as_bytes()), None, "{bad:?}");
    }
}

/// A digest option sets the hash of ECDSA and of RSASSA-PKCS1-v1_5, and
/// not EdDSA's, which fixes its own; without one, the key's default.
#[test]
fn signature_algorithms() {
    let rsa = Pkey::generate_vartime(
        // The smallest key OpenSSL generates, which keeps the test fast.
        &KeySpec::Rsa(RsaKeyParameters {
            bits: 512,
            ..RsaKeyParameters::default()
        }),
        &mut SeededRandomness::numbered(1),
        &mut (),
    )
    .unwrap();
    let ec = Pkey::from_secret(Algorithm::P256, &[1; 32]).unwrap();
    let ed = Pkey::from_secret(Algorithm::Ed25519, &[1; 32]).unwrap();
    for (key, default, with_sha384) in [
        (
            &rsa,
            SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256),
            SignatureAlgorithm::RsaPkcs1v15(Hash::Sha384),
        ),
        (
            &ec,
            SignatureAlgorithm::Ecdsa(Hash::Sha256),
            SignatureAlgorithm::Ecdsa(Hash::Sha384),
        ),
        (
            &ed,
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Ed25519,
        ),
    ] {
        assert_eq!(signature_algorithm(key, None).unwrap(), default);
        assert_eq!(
            signature_algorithm(key, Some(Digest::Sha384)).unwrap(),
            with_sha384
        );
    }
}
