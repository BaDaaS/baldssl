//! The options of `verify`, and the files it cannot load.

use std::ffi::OsString;

use baldssl_cli::error::{Error, Result};
use baldssl_x509::Compat;

use super::{
    ERROR_LOADING_FILE, LOAD_FAILED, TARGET_DESC, UNTRUSTED_DESC,
    VERIFY_FAILED, run, target_report,
};
use baldssl_cli::{
    line::{Apps as _, CertificateLoadSummary, Line, compat},
    load::{Credential, LoadFailure, load_line},
    outputs::Outputs,
    world::Fixture,
};

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

#[test]
fn help_and_refusals() {
    let mut out = Outputs::default();
    run(&os(&["-help"]), &mut Fixture::default(), &mut out).unwrap();
    assert!(
        String::from_utf8(out.stdout_bytes())
            .unwrap()
            .contains(" -CAfile")
    );
    for option in ["-CApath", "-CAstore"] {
        assert_eq!(
            run(
                &os(&[option, "x"]),
                &mut Fixture::default(),
                &mut Outputs::default()
            )
            .err(),
            Some(Error::Library(baldssl_core::Error::unsupported(format!(
                "verify {option}"
            )))),
            "{option}"
        );
    }
    assert_eq!(
        run(
            &os(&["-purpose", "sslserver"]),
            &mut Fixture::default(),
            &mut Outputs::default()
        )
        .err(),
        Some(Error::Usage(String::from(
            "Unknown option: -purpose\nverify: Use -help for summary."
        )))
    );
}

/// What `verify` gives for `args` in `world`, and what it wrote to
/// standard error.
fn run_in(world: &mut Fixture, args: &[&str]) -> (Result<()>, String) {
    let mut out = Outputs::default();
    let result = run(&os(args), world, &mut out);
    (result, String::from_utf8(out.stderr_bytes()).unwrap())
}

fn exit_code_opt(result: &Result<()>) -> Option<u8> {
    match result {
        Err(Error::Reported { code, .. }) => Some(*code),
        Ok(()) | Err(_) => None,
    }
}

/// A certificate to verify that does not load is reported with the
/// loader's lines, and the next one is still tried: here a missing file,
/// then one with no certificate, which both end in exit code 2.
#[test]
fn targets_that_do_not_load() {
    let mut world =
        Fixture::default().with_file("garbage.txt", b"not a certificate\n");
    let (result, stderr) = run_in(&mut world, &["missing.pem", "garbage.txt"]);
    assert_eq!(exit_code_opt(&result), Some(VERIFY_FAILED));
    let expected = [
        target_report("missing.pem", LoadFailure::Missing),
        target_report("garbage.txt", LoadFailure::Undecoded),
    ]
    .concat();
    assert_eq!(stderr, expected);
}

/// `-untrusted` loads when it is read, before `-CAfile`, and ends the
/// command with exit code 1; `-CAfile` reports `setup_verify`'s line.
#[test]
fn intermediates_and_anchors_that_do_not_load() {
    let world = || Fixture::default().with_file("empty.pem", b"".to_vec());
    let (result, stderr) = run_in(
        &mut world(),
        &[
            "-CAfile",
            "missing.pem",
            "-untrusted",
            "empty.pem",
            "leaf.pem",
        ],
    );
    assert_eq!(exit_code_opt(&result), Some(LOAD_FAILED));
    let line = load_line(
        Credential::Certificates,
        UNTRUSTED_DESC,
        "empty.pem",
        LoadFailure::Undecoded,
    );
    assert_eq!(stderr, format!("{line}\n"));

    let (result, stderr) =
        run_in(&mut world(), &["-CAfile", "missing.pem", "leaf.pem"]);
    assert_eq!(exit_code_opt(&result), Some(LOAD_FAILED));
    assert_eq!(stderr, format!("{ERROR_LOADING_FILE} missing.pem\n"));
}

/// What baldssl does not read stays its own error rather than a file that
/// does not load: a certificate with trust settings.
#[test]
fn unsupported_targets_stay_errors() {
    let mut world = Fixture::default().with_file(
        "trusted.pem",
        b"-----BEGIN TRUSTED CERTIFICATE-----\nAA==\n\
          -----END TRUSTED CERTIFICATE-----\n"
            .to_vec(),
    );
    let (result, stderr) = run_in(&mut world, &["trusted.pem"]);
    assert_eq!(
        result.err(),
        Some(Error::Library(baldssl_core::Error::unsupported(
            "TRUSTED CERTIFICATE (certificates with trust settings)"
        )))
    );
    assert_eq!(stderr, "");
}

/// 3.0's `load_cert` follows the loader's line with "Unable to load"; the
/// other lines do not.
#[test]
fn target_reports_by_release_line() {
    let line = load_line(
        Credential::Certificate,
        TARGET_DESC,
        "f",
        LoadFailure::Undecoded,
    );
    let expected = match Line::CERTIFICATE_LOAD_SUMMARY {
        CertificateLoadSummary::Printed => {
            format!("{line}\nUnable to load certificate file\n")
        }
        CertificateLoadSummary::Omitted => format!("{line}\n"),
    };
    assert_eq!(target_report("f", LoadFailure::Undecoded), expected);
    if compat() == Compat::V30 {
        assert_eq!(line, "Could not read certificate file from f");
    }
}

/// A self-signed P-256 CA certificate of baldssl's test fixtures
/// (`certs/p256-full.crt`), valid from 2026-11-21T12:29:26Z to
/// 2036-11-18T12:29:26Z.
const SELF_SIGNED: &str = "-----BEGIN CERTIFICATE-----
MIICZTCCAgqgAwIBAgIUWsvR+Dxjl+bz4NmN7iPBxUpKQWUwCgYIKoZIzj0EAwIw
NTELMAkGA1UEBhMCQkUxDzANBgNVBAoMBkJhRGFhUzEVMBMGA1UEAwwMZnVsbC5l
eGFtcGxlMB4XDTI2MTEyMTEyMjkyNloXDTM2MTExODEyMjkyNlowNTELMAkGA1UE
BhMCQkUxDzANBgNVBAoMBkJhRGFhUzEVMBMGA1UEAwwMZnVsbC5leGFtcGxlMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEjrtDaDoBYMOScr7NjBocgsClFst9o9fQ
C/DVyfflWsuW7bVccneYFtedjGPvhzPC0Ecvj17k0LbBK26A7M3GRKOB9zCB9DBh
BgNVHREEWjBYgglhLmV4YW1wbGWCCWIuZXhhbXBsZYcECgAAAYcQIAENuAAAAAAA
AAAAAAAAAYENeEBleGFtcGxlLmNvbYYUaHR0cHM6Ly9leGFtcGxlLmNvbS+IAyoD
BDAPBgNVHQ8BAf8EBQMDB/+AMEsGA1UdJQREMEIGCCsGAQUFBwMBBggrBgEFBQcD
AgYIKwYBBQUHAwMGCCsGAQUFBwMEBggrBgEFBQcDCAYIKwYBBQUHAwkGBCoDBAUw
EgYDVR0TAQH/BAgwBgEB/wIBAjAdBgNVHQ4EFgQU1PxlosQDYy23wcSYYmsoOaAT
lUIwCgYIKoZIzj0EAwIDSQAwRgIhAOYsJfpN6fKEPCGo9ljXmEsu3O6jcX7PYdl9
1Km4buCPAiEA0RajfI9dMDc8rShYIo8xVtzhypX2Ij1gQ1YXlJqhDkA=
-----END CERTIFICATE-----
";

/// 2027-01-01T00:00:00Z, within [`SELF_SIGNED`]'s validity.
const IN_VALIDITY: u64 = 1_798_761_600;

/// `verify` checks validity at its world's time: the anchor verifies
/// itself within its validity, and is not yet valid at the fixture's
/// default time, 2026-01-01, before it starts.
#[test]
fn verifies_at_the_world_time() {
    let verify_at = |world: Fixture| {
        let mut world = world.with_file("root.pem", SELF_SIGNED.as_bytes());
        let mut out = Outputs::default();
        let result = run(
            &os(&["-CAfile", "root.pem", "root.pem"]),
            &mut world,
            &mut out,
        );
        (result, String::from_utf8(out.stdout_bytes()).unwrap())
    };
    let (result, stdout) = verify_at(Fixture::default().with_time(IN_VALIDITY));
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(stdout, "root.pem: OK\n");
    let (result, _) = verify_at(Fixture::default());
    assert_eq!(exit_code_opt(&result), Some(VERIFY_FAILED));
}
