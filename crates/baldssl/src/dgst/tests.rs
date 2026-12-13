//! What `dgst` prints, and how its options combine. The digests are the
//! FIPS 180-4 examples for "abc"; the output formats are those the interop
//! tests compare with OpenSSL.

use std::ffi::OsString;

use baldssl_core::Error;
use baldssl_crypto::{hash::Algorithm, secret::SecretBytes};
use baldssl_x509::Compat;

use baldssl_pkey::{Algorithm as KeyAlgorithm, AnyPrivateKey};

use super::{
    Encoding, Escape, EscapedName, KeyKind, KeyRole, Labels, MAPPING_FAILED,
    ONESHOT_MAX, Operation, Options, Outcome, Separator, key_load_line,
    mapping_failure_opt, parse_options, prepare, process,
};
use crate::{
    digest::DigestChoice, line::compat as compat_built, load::LoadFailure,
    outputs::Outputs,
};

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn options(v: &[&str]) -> Options {
    parse_options("dgst", None, &os(v)).unwrap().unwrap()
}

/// SHA-256("abc"), FIPS 180-4 example (NIST CSRC, "Examples with
/// Intermediate Values").
const SHA256_ABC: &str =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// The text line `print` gives.
fn line(
    o: &Options,
    (key_type, digest): (Option<&str>, Option<&str>),
    file: &str,
) -> String {
    let mut out = Vec::new();
    let result = Algorithm::Sha256.digest(b"abc");
    let labels = Labels { key_type, digest };
    o.print(&mut out, &result, Encoding::Hex, labels, file);
    String::from_utf8(out).unwrap()
}

#[test]
fn formats() {
    let plain = options(&[]);
    assert_eq!(
        line(&plain, (None, Some("SHA2-256")), "f"),
        format!("SHA2-256(f)= {SHA256_ABC}\n")
    );
    assert_eq!(
        line(&plain, (Some("EC"), Some("SHA2-256")), "f"),
        format!("EC-SHA2-256(f)= {SHA256_ABC}\n")
    );
    assert_eq!(
        line(&plain, (Some("ED25519"), None), "f"),
        format!("ED25519(f)= {SHA256_ABC}\n")
    );
    assert_eq!(
        line(&plain, (None, None), "f"),
        format!("(f)= {SHA256_ABC}\n")
    );
    let colons = line(&options(&["-c"]), (None, Some("SHA1")), "f");
    assert!(colons.starts_with("SHA1(f)= ba:78:16:bf:"), "{colons}");
    assert_eq!(
        line(&options(&["-c", "-r"]), (Some("EC"), Some("SHA1")), "f"),
        format!("{SHA256_ABC} *f\n")
    );
    // A newline in the name is escaped, and the line marked with a
    // backslash, as coreutils does.
    assert_eq!(
        line(&options(&["-r"]), (None, None), "a\nb"),
        format!("\\{SHA256_ABC} *a\\nb\n")
    );
    assert_eq!(
        EscapedName::new("ab"),
        EscapedName {
            text: "ab".into(),
            escape: Escape::None
        }
    );
    let mut out = Vec::new();
    let none = Labels {
        key_type: None,
        digest: None,
    };
    plain.print(&mut out, b"\x01\x02", Encoding::Binary, none, "f");
    assert_eq!(out, [1, 2]);
}

/// The last of `-c` and `-r`, and of `-hex` and `-binary`, wins.
#[test]
fn last_wins() {
    assert_eq!(options(&["-r", "-c"]).separator, Separator::Colons);
    assert_eq!(options(&["-c", "-r"]).separator, Separator::Coreutils);
    assert_eq!(options(&["-binary", "-hex"]).encoding, Some(Encoding::Hex));
    assert_eq!(
        options(&["-hex", "-binary"]).encoding,
        Some(Encoding::Binary)
    );
    let o = options(&["-sign", "a", "-verify", "b"]);
    assert_eq!(o.role, Some(KeyRole::Verify));
    assert_eq!(o.key_file, Some("b".into()));
    // The flags OpenSSL sets are sticky: -sign after -verify still
    // verifies, with a public key; -prverify after -verify too.
    let o = options(&["-verify", "a", "-sign", "b"]);
    assert_eq!(o.role, Some(KeyRole::Verify));
    assert_eq!(
        options(&["-verify", "a", "-prverify", "b"]).role,
        Some(KeyRole::Verify)
    );
    assert_eq!(
        options(&["-prverify", "a", "-sign", "b"]).role,
        Some(KeyRole::PrVerify)
    );
}

/// The digest named prints as OpenSSL fetched it, OpenSSL's built-in
/// default as `SHA256`, and a key without a digest as its default fetched.
#[test]
fn digest_labels() {
    assert_eq!(
        options(&[]).digest_label_opt(&Operation::Digest),
        Some("SHA256")
    );
    assert_eq!(
        options(&["-sha384"]).digest_label_opt(&Operation::Digest),
        Some("SHA2-384")
    );
    let hmac = Operation::Hmac(SecretBytes::new(Vec::new()));
    assert_eq!(options(&[]).digest_label_opt(&hmac), Some("SHA256"));
    let preset = parse_options(
        "sha1",
        Algorithm::from_name_opt("sha1").map(DigestChoice::Hash),
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(preset.digest_label_opt(&Operation::Digest), Some("SHA1"));
}

/// The checks before any input is read, in OpenSSL's order.
#[test]
fn checks() {
    let refused = |v: &[&str]| {
        let mut out = Outputs::default();
        matches!(
            prepare(&mut out, "dgst", &options(v)),
            Err(Error::Reported { code: 1, .. })
        ) && !out.stderr_bytes().is_empty()
    };
    assert!(refused(&["-sign", "k", "a", "b"]));
    assert!(refused(&["-verify", "k"]));
    assert!(refused(&["-hmac", "x", "-sign", "k"]));
    assert!(refused(&["-xoflen", "3"]));
    assert!(matches!(
        parse_options("dgst", None, &os(&["-blake2b512"])),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        parse_options("dgst", None, &os(&["-mac", "x"])),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        parse_options("dgst", None, &os(&["-keyform", "XYZ"])),
        Err(Error::Usage(_))
    ));
}

/// The line for a key that does not load, by release line: the
/// public-key fallback of 3.2 and later, and each message. A build checks
/// the cases of the line it imitates (`make check-profiles` builds each).
#[test]
fn key_load_lines() {
    let cases = [
        (
            KeyKind::Public,
            LoadFailure::Missing,
            Compat::V30,
            "Could not open file or uri for loading public key from k",
        ),
        (
            KeyKind::Public,
            LoadFailure::Undecoded,
            Compat::V3,
            "Could not find private key of public key from k",
        ),
        (
            KeyKind::Private,
            LoadFailure::Missing,
            Compat::V36,
            "Could not open file or uri for loading private key from k: No \
             such file or directory",
        ),
        (
            KeyKind::Private,
            LoadFailure::Undecoded,
            Compat::V30,
            "Could not read private key from k",
        ),
        (
            KeyKind::Private,
            LoadFailure::Undecoded,
            Compat::V4,
            "Could not find or decode private key from k",
        ),
        (
            KeyKind::Private,
            LoadFailure::Undecoded,
            Compat::V41,
            "Could not find or decode private key from k",
        ),
    ];
    for (kind, failure, compat, expected) in cases {
        if compat == compat_built() {
            assert_eq!(key_load_line("k", kind, failure), expected);
        }
    }
}

/// One-shot inputs (Ed25519) by release line, as OpenSSL 3.5.9 and 4.1.0
/// sign them (`do_fp_oneshot_sign` in `apps/dgst.c`): to 4.0 an input over
/// 16 MiB is "Read error in <file>"; from 4.1 a named file of any length is
/// signed, standard input over 16 MiB fails with no message, and a named
/// file that is not a regular file (`/dev/null`) is refused before it is
/// read, on Unix systems. OpenSSL 3.0 signs no one-shot input in `dgst`
/// (`prepare`).
#[test]
fn oneshot_inputs() {
    let key =
        AnyPrivateKey::from_secret(KeyAlgorithm::Ed25519, &[1; 32]).unwrap();
    let operation = Operation::Sign(key);
    let o = options(&["-hex"]);
    let big = vec![0u8; ONESHOT_MAX + 1];
    let sign = |data: &[u8], file: Option<&str>| {
        let mut out = Outputs::default();
        let mut results = Vec::new();
        let outcome =
            process(&mut out, &mut results, &o, &operation, data, file)
                .unwrap();
        (
            outcome,
            !results.is_empty(),
            String::from_utf8(out.stderr_bytes()).unwrap(),
        )
    };
    let mapped = |path: &str| {
        let mut out = Outputs::default();
        let outcome =
            mapping_failure_opt(&mut out, &operation, &OsString::from(path));
        (outcome, String::from_utf8(out.stderr_bytes()).unwrap())
    };
    assert_eq!(sign(b"abc", Some("f")).0, Outcome::Done);
    // 4.1 maps files on Unix only, and reads them elsewhere as 4.0 does.
    match (compat_built(), cfg!(unix)) {
        (Compat::V30, _) => {}
        (Compat::V3 | Compat::V36 | Compat::V4, _) | (Compat::V41, false) => {
            assert_eq!(
                sign(&big, Some("f")),
                (Outcome::Failed, false, "Read error in f\n".into())
            );
            assert_eq!(
                sign(&big, None),
                (Outcome::Failed, false, "Read error in stdin\n".into())
            );
            assert_eq!(mapped("/dev/null"), (None, String::new()));
        }
        (Compat::V41, true) => {
            assert_eq!(
                sign(&big, Some("f")),
                (Outcome::Done, true, String::new())
            );
            assert_eq!(
                sign(&big, None),
                (Outcome::Failed, false, String::new())
            );
            assert_eq!(
                mapped("/dev/null"),
                (Some(Outcome::Failed), format!("{MAPPING_FAILED}\n"))
            );
        }
    }
}
