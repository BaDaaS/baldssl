//! `genrsa` against what OpenSSL writes and reports: the key's form, size
//! and exponent, the messages of `-verbose`, and the errors of each line.

use std::ffi::OsString;

use baldssl_cli::error::Error;
use baldssl_core::pem::{self, PemBlock};
use baldssl_math::{algebra::natural::NaturalVartime, bignum::BigUint};
use baldssl_pkey::RsaPrivateKey;

use baldssl_cli::{
    line::{Apps as _, GenrsaExtraOperands, Line, NonPositiveBits},
    outputs::{Effect, Outputs},
    world::Fixture,
};

use super::run;

/// What `genrsa` gives for `args`: its outputs, and how it ends.
fn genrsa(args: &[&str]) -> (Outputs, Result<(), Error>) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut out = Outputs::default();
    let result = run(&args, &mut Fixture::default(), &mut out);
    (out, result)
}

/// The exit of a failure that `apps/genrsa.c` reports itself.
fn failed() -> Result<(), Error> {
    Err(Error::Reported {
        code: 1,
        output: Vec::new(),
    })
}

/// The key written on standard output, read back.
fn key_of(out: &Outputs) -> (String, RsaPrivateKey) {
    let text = String::from_utf8(out.stdout_bytes()).unwrap();
    let block: PemBlock =
        pem::decode_first(text.as_bytes(), &["PRIVATE KEY", "RSA PRIVATE KEY"])
            .unwrap();
    let label = block.label.clone();
    (label, RsaPrivateKey::try_from(&block).unwrap())
}

/// A key of the size and exponent asked for, in PKCS#8 or, with
/// `-traditional`, as `RSA PRIVATE KEY`.
#[test]
fn keys() {
    for (args, label, bits, e) in [
        (&["512"][..], "PRIVATE KEY", 512, 65_537u32),
        (&["-3", "512"], "PRIVATE KEY", 512, 3),
        (&["-3", "-f4", "512"], "PRIVATE KEY", 512, 65_537),
        (&["-traditional", "1024"], "RSA PRIVATE KEY", 1024, 65_537),
    ] {
        let (out, result) = genrsa(args);
        assert_eq!(result, Ok(()), "{args:?}");
        assert_eq!(out.stderr_bytes(), b"", "{args:?}: quiet by default");
        let (seen, key) = key_of(&out);
        assert_eq!(seen, label, "{args:?}");
        assert_eq!(key.key_pair().n().bits(), bits, "{args:?}");
        assert_eq!(*key.key_pair().e(), BigUint::from(e), "{args:?}");
    }
}

/// `-out` names a file only its owner may read.
#[test]
fn key_file() {
    let (out, result) = genrsa(&["-out", "k.pem", "512"]);
    assert_eq!(result, Ok(()));
    let files: Vec<_> = out
        .effects()
        .iter()
        .filter_map(|effect| match effect {
            Effect::File {
                path,
                access,
                bytes,
            } => Some((path.clone(), *access, bytes.is_empty())),
            Effect::Stdout(_) | Effect::Stderr(_) | Effect::Random { .. } => {
                None
            }
        })
        .collect();
    // The empty file OpenSSL opens first, then the key.
    assert_eq!(
        files,
        [
            ("k.pem".into(), baldssl_os::Access::OwnerOnly, true),
            ("k.pem".into(), baldssl_os::Access::OwnerOnly, false),
        ]
    );
}

/// `-verbose`: the announcement, a character per step, then `e`, with its
/// hexadecimal in whole bytes; `-quiet` after it silences it.
#[test]
fn verbose() {
    let (out, result) = genrsa(&["-verbose", "-3", "512"]);
    assert_eq!(result, Ok(()));
    let said = String::from_utf8(out.stderr_bytes()).unwrap();
    let steps = said
        .strip_prefix("Generating RSA key with 512 bits\n")
        .and_then(|rest| rest.strip_suffix("e is 3 (0x03)\n"))
        .unwrap_or_else(|| panic!("{said}"));
    assert_ne!(steps, "");
    assert!(steps.bytes().all(|b| b".+*\n".contains(&b)), "{steps}");
    let (out, _) = genrsa(&["-verbose", "512"]);
    let said = String::from_utf8(out.stderr_bytes()).unwrap();
    assert!(said.ends_with("e is 65537 (0x010001)\n"), "{said}");
}

/// The sizes OpenSSL refuses, each with its report.
#[test]
fn sizes() {
    let (out, result) = genrsa(&["256"]);
    assert_eq!(out.stderr_bytes(), b"Error setting RSA length\n");
    assert_eq!(result, failed());
    let (out, result) = genrsa(&["abc"]);
    assert_eq!(
        out.stderr_bytes(),
        b"genrsa: Can't parse \"abc\" as a number\n"
    );
    assert_eq!(result, failed());
    let (out, result) = genrsa(&["0"]);
    assert_eq!(result, failed());
    let said: &[u8] = match Line::GENRSA_NONPOSITIVE_BITS {
        NonPositiveBits::Silent => b"",
        NonPositiveBits::Said => b"genrsa: Invalid number of bits: 0\n",
    };
    assert_eq!(out.stderr_bytes(), said);
    let (out, result) = genrsa(&["-primes", "3", "512"]);
    assert_eq!(out.stderr_bytes(), b"genrsa: Error generating RSA key\n");
    assert_eq!(result, failed());
}

/// A second operand, as each line refuses it.
#[test]
fn two_operands() {
    let (out, result) = genrsa(&["512", "1024"]);
    match Line::GENRSA_EXTRA_OPERANDS {
        GenrsaExtraOperands::Said => {
            assert_eq!(
                out.stderr_bytes(),
                b"Extra arguments given.\ngenrsa: Use -help for summary.\n"
            );
            assert_eq!(result, failed());
        }
        GenrsaExtraOperands::Named => assert_eq!(
            result,
            Err(Error::Usage(
                "Extra option: \"512\"\ngenrsa: Use -help for summary.".into()
            ))
        ),
    }
}
