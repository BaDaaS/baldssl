//! `ecparam` against what OpenSSL 3.5.10 writes and reports: each curve's
//! parameters, named and loaded, their text and check, keys generated, the
//! curve list, who may read the output, and the failures.

use std::ffi::OsString;

use baldssl_cli::error::Error;
use baldssl_core::encoding::{Decodable as _, Encodable as _};
use baldssl_os::Access;
use baldssl_pkey::{Pkey, PkeyType};

use baldssl_cli::{
    line::{Apps as _, DerFiles, Line, MissingInput, OutputOpening},
    outputs::{Effect, Outputs},
    world::Fixture,
};

use super::{Key, Options, Task, read_options, run, specs};

/// `ecparam -name prime256v1`.
const P256: &str = "-----BEGIN EC PARAMETERS-----
BggqhkjOPQMBBw==
-----END EC PARAMETERS-----
";

/// `ecparam -name secp384r1`.
const P384: &str = "-----BEGIN EC PARAMETERS-----
BgUrgQQAIg==
-----END EC PARAMETERS-----
";

/// `ecparam -name prime256v1 -outform DER`.
const P256_DER: [u8; 10] =
    [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The exit of a failure that `apps/ecparam.c` reports itself.
fn failed() -> Result<(), Error> {
    Err(Error::Reported {
        code: 1,
        output: Vec::new(),
    })
}

/// The world: `p.pem`, `p.der` and `garbage.txt`.
fn world() -> Fixture {
    Fixture::default()
        .with_file("p.pem", P256)
        .with_file("p.der", P256_DER)
        .with_file("garbage.txt", "garbage")
}

/// What `ecparam` gives for `args` in [`world`]: its outputs, and how it
/// ends.
fn ecparam(args: &[&str]) -> (Outputs, Result<(), Error>) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut out = Outputs::default();
    let result = run(&args, &mut world(), &mut out);
    (out, result)
}

/// The options `args` give.
fn options(args: &[&str]) -> Options {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let parsed = baldssl_cli::args::parse_line(
        "ecparam",
        &args,
        &specs(),
        baldssl_cli::args::Unknown::Refused,
    )
    .unwrap();
    let (opts, _, _) = parsed.split();
    read_options(opts).unwrap().unwrap()
}

/// The parameters, named or loaded, in PEM and DER, as OpenSSL writes them;
/// the options that change nothing for a named curve change nothing.
#[test]
fn known_answers() {
    for (args, expected) in [
        (&["-name", "prime256v1"][..], P256.as_bytes()),
        (&["-name", "P-256"], P256.as_bytes()),
        (&["-name", "PRIME256V1"], P256.as_bytes()),
        (&["-name", "secp384r1"], P384.as_bytes()),
        (&["-name", "prime256v1", "-outform", "DER"], &P256_DER),
        (&["-name", "prime256v1", "-no_seed"], P256.as_bytes()),
        (
            &["-name", "prime256v1", "-param_enc", "named_curve"],
            P256.as_bytes(),
        ),
        (
            &["-name", "prime256v1", "-conv_form", "compressed"],
            P256.as_bytes(),
        ),
        (&["-in", "p.pem"], P256.as_bytes()),
        (&["-in", "p.der", "-inform", "DER"], P256.as_bytes()),
        (&["-in", "p.pem", "-name", "secp384r1"], P384.as_bytes()),
    ] {
        let (out, result) = ecparam(args);
        assert_eq!(result, Ok(()), "{args:?}");
        assert_eq!(out.stdout_bytes(), expected, "{args:?}");
        assert_eq!(out.stderr_bytes(), b"", "{args:?}");
    }
}

/// `secp256r1` is taken for `prime256v1`, with the line that says so.
#[test]
fn secg_names() {
    let (out, result) = ecparam(&["-name", "secp256r1"]);
    assert_eq!(result, Ok(()));
    assert_eq!(out.stdout_bytes(), P256.as_bytes());
    assert_eq!(
        out.stderr_bytes(),
        b"using curve name prime256v1 instead of secp256r1\n"
    );
}

/// The text comes before the parameters, and the check says on standard
/// error that they pass.
#[test]
fn text_and_check() {
    let (out, result) = ecparam(&["-name", "prime256v1", "-text", "-check"]);
    assert_eq!(result, Ok(()));
    let stdout = String::from_utf8(out.stdout_bytes()).unwrap();
    assert!(stdout.starts_with("EC-Parameters: (256 bit"), "{stdout}");
    assert!(
        stdout.ends_with(&format!(
            "ASN1 OID: prime256v1\nNIST CURVE: P-256\n{P256}"
        )),
        "{stdout}"
    );
    assert_eq!(
        out.stderr_bytes(),
        b"checking elliptic curve parameters: ok\n"
    );
    let (out, _) = ecparam(&["-name", "prime256v1", "-check_named", "-noout"]);
    assert_eq!(out.stdout_bytes(), b"");
    assert_eq!(
        out.stderr_bytes(),
        b"checking elliptic curve parameters: ok\n"
    );
}

/// `-genkey` writes the parameters, then the key in SEC 1, a valid key on
/// the curve, its point uncompressed whatever `-conv_form` says; in DER the
/// key alone; for its owner only.
#[test]
fn genkey() {
    for args in [
        &["-name", "secp384r1", "-genkey"][..],
        &["-name", "secp384r1", "-genkey", "-conv_form", "compressed"],
        &["-name", "secp384r1", "-genkey", "-conv_form", "hybrid"],
    ] {
        let (out, result) = ecparam(args);
        assert_eq!(result, Ok(()), "{args:?}");
        let stdout = String::from_utf8(out.stdout_bytes()).unwrap();
        let key = stdout.strip_prefix(P384).unwrap();
        assert!(key.starts_with("-----BEGIN EC PRIVATE KEY-----\n"), "{key}");
        let key = Pkey::from_pem(key.as_bytes()).unwrap();
        assert_eq!(key.key_type(), PkeyType::Ec);
        // A P-384 SubjectPublicKeyInfo with its point uncompressed: 120
        // bytes (it would be 72 compressed).
        assert_eq!(key.public().encode().len(), 120, "{args:?}");
    }
    let (out, result) = ecparam(&["-name", "prime256v1", "-genkey", "-noout"]);
    assert_eq!(result, Ok(()));
    assert!(
        out.stdout_bytes()
            .starts_with(b"-----BEGIN EC PRIVATE KEY-----\n")
    );

    let (out, result) =
        ecparam(&["-name", "prime256v1", "-genkey", "-outform", "DER"]);
    assert_eq!(result, Ok(()));
    let key = Pkey::decode(&out.stdout_bytes()).unwrap();
    assert_eq!(key.key_type(), PkeyType::Ec);
}

/// `-list_curves` lists every curve OpenSSL knows: 82 curves on 88 lines,
/// as OpenSSL 3.0.22 to 4.1.1 list them.
#[test]
fn list_curves() {
    let (out, result) = ecparam(&["-list_curves", "-name", "bogus"]);
    assert_eq!(result, Ok(()));
    let stdout = String::from_utf8(out.stdout_bytes()).unwrap();
    assert_eq!(stdout.lines().count(), 88);
    assert!(stdout.starts_with(
        "  secp112r1 : SECG/WTLS curve over a 112 bit prime field\n"
    ));
    assert!(stdout.contains(
        "  prime256v1: X9.62/SECG curve over a 256 bit prime field\n"
    ));
    assert!(
        stdout
            .ends_with("  SM2       : SM2 curve over a 256 bit prime field\n")
    );
}

/// The output is created readable by its owner only when it holds a key.
#[test]
fn access() {
    for (args, access) in [
        (&[][..], Access::Default),
        (&["-genkey"], Access::OwnerOnly),
        (&["-genkey", "-noout"], Access::OwnerOnly),
        (&["-list_curves"], Access::Default),
        (&["-list_curves", "-genkey"], Access::Default),
    ] {
        assert_eq!(options(args).access(), access, "{args:?}");
    }
    let o = options(&["-list_curves", "-genkey"]);
    assert_eq!((o.task, o.key), (Task::ListCurves, Key::Generated));
}

/// A name OpenSSL does not know fails as OpenSSL fails; a curve it knows
/// that baldssl does not implement, explicit parameters and the options
/// baldssl does not implement are said to be unsupported.
#[test]
fn names_and_unsupported() {
    for name in ["bogus", "p-256", "1.2.840.10045.3.1.7"] {
        let (out, result) = ecparam(&["-name", name]);
        assert_eq!(result, failed(), "{name}");
        assert_eq!(out.stderr_bytes(), b"unable to generate key\n", "{name}");
    }
    for args in [
        &["-name", "brainpoolP256r1"][..],
        &["-name", "P-224"],
        &["-name", "sm2"],
        &["-name", "prime256v1", "-param_enc", "explicit"],
        &["-name", "prime256v1", "-rand", "file"],
    ] {
        let (_, result) = ecparam(args);
        assert!(
            matches!(
                result,
                Err(Error::Library(baldssl_core::Error::Unsupported(_)))
            ),
            "{args:?}: {result:?}"
        );
    }
}

/// Parameters that do not load: one line naming the input, the null string
/// of the release line for standard input, after the loader's words for a
/// file that does not open (3.0) or a DER file that does not decode (4.x);
/// the output created first in 3.0 only.
#[test]
fn failures() {
    let missing = match Line::ECPARAM_MISSING_INPUT {
        MissingInput::Said => {
            "Could not open file or uri for loading".repeat(2)
        }
        MissingInput::Silent => String::new(),
    };
    let undecoded = |file: &str| match Line::ECPARAM_DER_FILES {
        DerFiles::AnyEncoding => {
            format!("Unable to decode file {file}\n").repeat(2)
        }
        DerFiles::Der => String::new(),
    };
    let null = Line::PRINTED_NULL;
    for (args, before, said) in [
        (&["-in", "missing.pem"][..], missing.clone(), "missing.pem"),
        (&["-in", "garbage.txt"], String::new(), "garbage.txt"),
        (&["-in", "p.der"], String::new(), "p.der"),
        (
            &["-in", "garbage.txt", "-inform", "DER"],
            undecoded("garbage.txt"),
            "garbage.txt",
        ),
        (&[], String::new(), null),
    ] {
        let (out, result) = ecparam(args);
        assert_eq!(result, failed(), "{args:?}");
        assert_eq!(
            String::from_utf8(out.stderr_bytes()).unwrap(),
            format!("{before}Unable to load parameters from {said}\n"),
            "{args:?}"
        );
    }
    // PEM given -inform DER: refused in 3.x, read by the 4.x decoder.
    let (out, result) = ecparam(&["-in", "p.pem", "-inform", "DER"]);
    match Line::ECPARAM_DER_FILES {
        DerFiles::AnyEncoding => {
            assert_eq!(out.stdout_bytes(), P256.as_bytes());
        }
        DerFiles::Der => assert_eq!(result, failed()),
    }
    let (out, _) = ecparam(&["-name", "bogus", "-out", "p.out"]);
    let created = out
        .effects()
        .iter()
        .any(|e| matches!(e, Effect::File { .. }));
    match Line::ECPARAM_OUTPUT {
        OutputOpening::First => assert!(created),
        OutputOpening::AfterParameters => assert!(!created),
    }
}
