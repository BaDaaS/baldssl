//! Curve names and `-newkey` values.

use std::ffi::OsStr;

use baldssl_crypto::keys::rsa::RsaKeyParameters;
use baldssl_math::bignum::BigUint;
use baldssl_pkey::{Algorithm, KeySpec};

use super::{
    KeyParameters, KeygenError, ProgressCharacters, Report, RsaOptions,
    bn_text_opt,
};
use crate::{error::Error, line::Verbosity, outputs::Outputs, world::Fixture};
use baldssl_math::bignum::prime::progress::{Progress as _, Step};

/// `-newkey` names the algorithm, case-insensitively, and an EC key takes
/// its curve from `-pkeyopt` or from a parameters file.
#[test]
fn newkey_values() {
    let newkey = |v: &str, opts: &[&str]| {
        let mut p = KeyParameters::default();
        p.set_newkey(OsStr::new(v))?;
        for o in opts {
            p.pkeyopt("req", OsStr::new(o)).map_err(|e| {
                e.report_key_parameter(OsStr::new(o), &mut Outputs::default())
            })?;
        }
        p.algorithm(&mut Fixture::default())
    };
    assert_eq!(newkey("ed25519", &[]).unwrap(), Algorithm::Ed25519);
    assert_eq!(newkey("ED25519", &[]).unwrap(), Algorithm::Ed25519);
    assert_eq!(
        newkey(
            "ec",
            &["ec_paramgen_curve:P-384", "ec_param_enc:named_curve"]
        )
        .unwrap(),
        Algorithm::P384
    );
    assert_eq!(
        newkey("ec", &["group:prime256v1"]).unwrap(),
        Algorithm::P256
    );
    assert!(matches!(newkey("ec", &[]), Err(Error::Usage(_))));
    // Ed25519 is an algorithm, not a curve EC parameters name.
    assert!(matches!(
        newkey("ec", &["ec_paramgen_curve:ed25519"]),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
    assert!(matches!(
        newkey("ec", &["ec_paramgen_curve:secp256r1"]),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
    assert!(matches!(
        newkey("rsa:2048", &[]),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
    assert!(matches!(
        newkey("ed25519:f", &[]),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
    assert!(matches!(
        newkey("ec", &["rsa_keygen_bits:2048"]),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
}

/// `-newkey ec:<file>` reads the curve from `openssl ecparam`'s output,
/// through the world.
#[test]
fn parameters_file() {
    // `openssl ecparam -name secp384r1`: the OID 1.3.132.0.34.
    let mut world = Fixture::default().with_file(
        "p.pem",
        b"-----BEGIN EC PARAMETERS-----\nBgUrgQQAIg==\n\
          -----END EC PARAMETERS-----\n"
            .to_vec(),
    );
    let mut p = KeyParameters::default();
    p.set_newkey(OsStr::new("ec:p.pem")).unwrap();
    assert_eq!(p.algorithm(&mut world).unwrap(), Algorithm::P384);
    assert!(matches!(
        p.algorithm(&mut Fixture::default()),
        Err(Error::NotFound { .. })
    ));
}

/// `BN_asc2bn` as `params_from_text` applies it, as OpenSSL 3.5.9 and
/// 4.1.0 read `rsa_keygen_bits` and `rsa_keygen_pubexp`: the leading
/// digits, hexadecimal after `0x`, nothing without a digit or negative.
#[test]
fn bn_text() {
    let n = |v: u64| Some(BigUint::from(v));
    for (text, value) in [
        ("2048", n(2048)),
        ("2048abc", n(2048)),
        ("0x800", n(2048)),
        ("0X10001", n(65_537)),
        ("00065537", n(65_537)),
        ("-0", n(0)),
        ("abc", None),
        ("", None),
        (" 2048", None),
        ("+2048", None),
        ("0x", None),
        ("-5", None),
    ] {
        assert_eq!(bn_text_opt(text), value, "{text:?}");
    }
}

fn rsa(options: &[&str]) -> Result<KeySpec, KeygenError> {
    let mut p = KeyParameters::default();
    p.set_algorithm(OsStr::new("RSA")).unwrap();
    for o in options {
        p.pkeyopt("genpkey", OsStr::new(o))?;
    }
    p.key_spec(&mut Fixture::default())
}

fn bits_of(spec: Result<KeySpec, KeygenError>) -> usize {
    match spec {
        Ok(KeySpec::Rsa(p)) => p.bits,
        other => panic!("{other:?}"),
    }
}

/// The size is checked as given and used truncated to 32 bits, as OpenSSL
/// does (an OpenSSL bug, reproduced): `2^32 + 2048` is a 2048-bit key,
/// `2^33 + 4096` a 4096-bit one, `2^32` none; odd sizes are kept (the
/// primes have half of it).
#[test]
fn rsa_sizes() {
    assert_eq!(bits_of(rsa(&[])), 2048);
    assert_eq!(bits_of(rsa(&["rsa_keygen_bits:3073"])), 3073);
    assert_eq!(bits_of(rsa(&["rsa_keygen_bits:4294969344"])), 2048);
    assert_eq!(bits_of(rsa(&["rsa_keygen_bits:8589938688"])), 4096);
    assert!(matches!(
        rsa(&["rsa_keygen_bits:4294967296"]),
        Err(KeygenError::Reported(Report::GeneratingRsa))
    ));
    // The largest size OpenSSL 3.5.9 and 4.1.0 start generating, and the
    // smallest whose range a BIGNUM cannot hold ("bignum too long").
    assert!(rsa(&["rsa_keygen_bits:1073741567"]).is_ok());
    assert!(matches!(
        rsa(&["rsa_keygen_bits:1073741568"]),
        Err(KeygenError::Reported(Report::GeneratingRsa))
    ));
    // The other generation's boundary, from its first prime (e = 3): OpenSSL
    // 3.5.9 and 4.1.0 take 1073741696 bits and refuse 1073741697.
    let e3 = "rsa_keygen_pubexp:3";
    assert!(rsa(&[e3, "rsa_keygen_bits:1073741696"]).is_ok());
    assert!(matches!(
        rsa(&[e3, "rsa_keygen_bits:1073741697"]),
        Err(KeygenError::Reported(Report::GeneratingRsa))
    ));
    assert_eq!(bits_of(rsa(&["rsa_keygen_bits:1024"])), 1024);
    assert_eq!(bits_of(rsa(&[e3])), 2048);
    // Up to the most primes the size allows (`ossl_rsa_multip_cap`).
    assert!(matches!(
        rsa(&["rsa_keygen_primes:3"]),
        Ok(KeySpec::Rsa(RsaKeyParameters { primes: 3, .. }))
    ));
    for refused in [
        &["rsa_keygen_primes:4"][..],
        &["rsa_keygen_bits:1023", "rsa_keygen_primes:3"],
    ] {
        assert!(
            matches!(
                rsa(refused),
                Err(KeygenError::Reported(Report::GeneratingRsa))
            ),
            "{refused:?}"
        );
    }
    assert_eq!(RsaOptions::default().primes, 2);
}

/// `req` cannot use an RSA key: it signs with its key.
#[test]
fn rsa_in_req() {
    let mut p = KeyParameters::default();
    p.set_newkey(OsStr::new("rsa")).unwrap();
    assert!(matches!(
        p.algorithm(&mut Fixture::default()),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
}

/// One character per step, as `progress_cb` writes them, and none when
/// quiet.
#[test]
fn progress_characters() {
    let steps = [Step::Candidate, Step::Round, Step::Found, Step::Prime];
    for (verbosity, expected) in
        [(Verbosity::Verbose, &b".+*\n"[..]), (Verbosity::Quiet, b"")]
    {
        let mut progress = ProgressCharacters::new(verbosity);
        for step in steps {
            progress.step(step);
        }
        assert_eq!(progress.written(), expected);
    }
}

/// `-newkey` as `set_keygen_ctx` reads it: a size alone is an RSA key's,
/// a type and a size after a colon set the size, and a type and anything
/// else name a parameters file; the type is kept as spelled.
#[test]
fn newkey_sizes() {
    let read = |value: &str| {
        let mut parameters = KeyParameters::default();
        parameters.set_newkey(OsStr::new(value)).unwrap();
        parameters
    };
    let alone = read("1024");
    assert_eq!(alone.newkey_name_opt(), Some("RSA"));
    assert_eq!(alone.newkey_size(), 1024);
    assert_eq!(
        bits_of(Ok(alone.key_spec(&mut Fixture::default()).unwrap())),
        1024
    );
    let sized = read("rsa:3072x");
    assert_eq!(sized.newkey_name_opt(), Some("rsa"));
    assert_eq!(sized.newkey_size(), 3072);
    let default = read("rsa");
    assert_eq!(default.newkey_size(), 2048);
    assert_eq!(
        bits_of(Ok(default.key_spec(&mut Fixture::default()).unwrap())),
        2048
    );
    let file = read("ec:p384.pem");
    assert_eq!(file.newkey_name_opt(), Some("ec"));
    assert_eq!(file.newkey_size(), 2048);
}
