//! `ec` against what OpenSSL 3.5.10 writes and reports for one P-256 key:
//! each structure in each form, the point forms and the public-key field,
//! the check, who may read the output, and the failures.

use std::ffi::OsString;

use baldssl_cli::error::Error;
use baldssl_os::Access;

use baldssl_cli::{
    line::{Apps as _, EcProgress, Line},
    outputs::{Effect, Outputs},
    world::Fixture,
};

use super::{
    Check, Options, Structure, Text, Writing, read_options, run, specs,
};

/// A P-256 key OpenSSL 3.5.10 generated (`genpkey -algorithm EC -pkeyopt
/// ec_paramgen_curve:P-256`), in PKCS#8.
const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgewvAlWq6M1n3dma6
jBtb90MMOGJiX1gIJxE55QCuGH+hRANCAASYknctcnKl2MIerdkO8PMDNvbDDebR
B2RXB8aO7zL8apLm7hCi3bLTeXFybfW2lsB3Du3kQyMN5ycFMLLsTp10
-----END PRIVATE KEY-----
";

/// `ec -in key.pem`: the key in SEC 1, with its public key.
const SEC1: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIHsLwJVqujNZ93ZmuowbW/dDDDhiYl9YCCcROeUArhh/oAoGCCqGSM49
AwEHoUQDQgAEmJJ3LXJypdjCHq3ZDvDzAzb2ww3m0QdkVwfGju8y/GqS5u4Qot2y
03lxcm31tpbAdw7t5EMjDecnBTCy7E6ddA==
-----END EC PRIVATE KEY-----
";

/// `ec -in key.pem -outform DER`.
const SEC1_DER: &str = "307702010104207b0bc0956aba3359f77666ba8c1b5bf7430c\
     3862625f5808271139e500ae187fa00a06082a8648ce3d030107a144034200049892\
     772d7272a5d8c21eadd90ef0f30336f6c30de6d107645707c68eef32fc6a92e6ee10\
     a2ddb2d37971726df5b696c0770eede443230de7270530b2ec4e9d74";

/// `ec -in key.pem -no_public`: the key without its public key.
const SEC1_NO_PUBLIC: &str = "-----BEGIN EC PRIVATE KEY-----
MDECAQEEIHsLwJVqujNZ93ZmuowbW/dDDDhiYl9YCCcROeUArhh/oAoGCCqGSM49
AwEH
-----END EC PRIVATE KEY-----
";

/// `ec -in key.pem -conv_form compressed`.
const SEC1_COMPRESSED: &str = "-----BEGIN EC PRIVATE KEY-----
MFcCAQEEIHsLwJVqujNZ93ZmuowbW/dDDDhiYl9YCCcROeUArhh/oAoGCCqGSM49
AwEHoSQDIgACmJJ3LXJypdjCHq3ZDvDzAzb2ww3m0QdkVwfGju8y/Go=
-----END EC PRIVATE KEY-----
";

/// `ec -in key.pem -pubout`.
const SPKI: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmJJ3LXJypdjCHq3ZDvDzAzb2ww3m
0QdkVwfGju8y/GqS5u4Qot2y03lxcm31tpbAdw7t5EMjDecnBTCy7E6ddA==
-----END PUBLIC KEY-----
";

/// `ec -in key.pem -pubout -conv_form compressed`.
const SPKI_COMPRESSED: &str = "-----BEGIN PUBLIC KEY-----
MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgACmJJ3LXJypdjCHq3ZDvDzAzb2ww3m
0QdkVwfGju8y/Go=
-----END PUBLIC KEY-----
";

/// `ec -in key.pem -param_out`: P-256's named curve.
const PARAMETERS: &str = "-----BEGIN EC PARAMETERS-----
BggqhkjOPQMBBw==
-----END EC PARAMETERS-----
";

/// An Ed25519 key OpenSSL 3.5.10 generated, which has no form of its own.
const ED25519: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIP3TkOyw0qX5SIcB/X3Sr+aOdpyPZXtDie9P1zim9f+o
-----END PRIVATE KEY-----
";

/// The exit of a failure that `apps/ec.c` reports itself.
fn failed() -> Result<(), Error> {
    Err(Error::Reported {
        code: 1,
        output: Vec::new(),
    })
}

/// The world: `key.pem`, `pub.pem`, `nopub.pem` and `ed.pem`.
fn world() -> Fixture {
    Fixture::default()
        .with_file("key.pem", KEY)
        .with_file("pub.pem", SPKI)
        .with_file("nopub.pem", SEC1_NO_PUBLIC)
        .with_file("ed.pem", ED25519)
}

/// What `ec` gives for `args` in [`world`]: its outputs, and how it ends.
fn ec(args: &[&str]) -> (Outputs, Result<(), Error>) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut out = Outputs::default();
    let result = run(&args, &mut world(), &mut out);
    (out, result)
}

/// What the release line says on standard error around `between`, the
/// lines OpenSSL prints between loading and writing (`writing` when the key
/// is written).
fn progress(between: &str, writing: Writing) -> Vec<u8> {
    let (read, written) = match (Line::EC_PROGRESS, writing) {
        (EcProgress::Said, Writing::Written) => {
            ("read EC key\n", "writing EC key\n")
        }
        (EcProgress::Said, Writing::Nothing) => ("read EC key\n", ""),
        (EcProgress::Silent, _) => ("", ""),
    };
    format!("{read}{between}{written}").into_bytes()
}

/// The options `args` give.
fn options(args: &[&str]) -> Options {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let parsed = baldssl_cli::args::parse_line(
        "ec",
        &args,
        &specs(),
        baldssl_cli::args::Unknown::Ciphers,
    )
    .unwrap();
    let (opts, _, _) = parsed.split();
    read_options(opts).unwrap().unwrap()
}

/// Each structure, in PEM and DER, with the point forms and the public-key
/// field, as OpenSSL writes them; a key read without its public key is
/// written with it.
#[test]
fn known_answers() {
    let der: Vec<u8> = (0..SEC1_DER.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&SEC1_DER[i..i + 2], 16).unwrap())
        .collect();
    for (args, expected) in [
        (&["-in", "key.pem"][..], SEC1.as_bytes()),
        (&["-in", "nopub.pem"], SEC1.as_bytes()),
        (&["-in", "key.pem", "-outform", "DER"], &der),
        (&["-in", "key.pem", "-no_public"], SEC1_NO_PUBLIC.as_bytes()),
        (
            &["-in", "nopub.pem", "-no_public"],
            SEC1_NO_PUBLIC.as_bytes(),
        ),
        (
            &["-in", "key.pem", "-conv_form", "compressed"],
            SEC1_COMPRESSED.as_bytes(),
        ),
        (&["-in", "key.pem", "-pubout"], SPKI.as_bytes()),
        (
            &["-in", "key.pem", "-pubout", "-conv_form", "compressed"],
            SPKI_COMPRESSED.as_bytes(),
        ),
        (&["-in", "pub.pem", "-pubin"], SPKI.as_bytes()),
        (
            &["-in", "pub.pem", "-pubin", "-conv_form", "compressed"],
            SPKI_COMPRESSED.as_bytes(),
        ),
        (&["-in", "key.pem", "-param_out"], PARAMETERS.as_bytes()),
        (
            &["-in", "pub.pem", "-pubin", "-param_out"],
            PARAMETERS.as_bytes(),
        ),
        (
            &["-in", "key.pem", "-param_enc", "named_curve"],
            SEC1.as_bytes(),
        ),
    ] {
        let (out, result) = ec(args);
        assert_eq!(result, Ok(()), "{args:?}");
        assert_eq!(out.stdout_bytes(), expected, "{args:?}");
        assert_eq!(out.stderr_bytes(), progress("", Writing::Written));
    }
}

/// A key that is not EC passes through what only EC keys have (the point
/// form, even hybrid, and the parameter encoding, even explicit) and is
/// written as a public key; with no form of its own, it cannot be written
/// as a private key or as parameters, which fails after the text, with the
/// file `-out` names created.
#[test]
fn keys_other_than_ec() {
    for args in [
        &["-in", "ed.pem", "-pubout"][..],
        &["-in", "ed.pem", "-pubout", "-conv_form", "hybrid"],
        &["-in", "ed.pem", "-pubout", "-param_enc", "explicit"],
        &["-in", "ed.pem", "-pubout", "-no_public"],
    ] {
        let (out, result) = ec(args);
        assert_eq!(result, Ok(()), "{args:?}");
        assert!(
            out.stdout_bytes()
                .starts_with(b"-----BEGIN PUBLIC KEY-----\n")
        );
    }
    for args in [&["-in", "ed.pem"][..], &["-in", "ed.pem", "-param_out"]] {
        let (out, result) = ec(args);
        assert_eq!(result, failed(), "{args:?}");
        assert_eq!(out.stdout_bytes(), b"", "{args:?}");
        assert_eq!(
            out.stderr_bytes(),
            progress("", Writing::Written)
                .into_iter()
                .chain(*b"unable to write EC key\n")
                .collect::<Vec<u8>>(),
            "{args:?}"
        );
    }
    let (out, result) = ec(&["-in", "ed.pem", "-text", "-out", "k.txt"]);
    assert_eq!(result, failed());
    let Some(Effect::File { bytes, access, .. }) = out
        .effects()
        .iter()
        .rfind(|e| matches!(e, Effect::File { .. }))
    else {
        panic!("no file");
    };
    assert!(bytes.starts_with(b"ED25519 Private-Key:\n"));
    assert_eq!(*access, Access::OwnerOnly);
}

/// The hybrid form and explicit parameters of an EC key are not written,
/// and said to be unsupported.
#[test]
fn unsupported_for_ec() {
    for args in [
        &["-in", "key.pem", "-conv_form", "hybrid"][..],
        &["-in", "key.pem", "-param_enc", "explicit"],
        &["-in", "key.pem", "-passin", "pass:x"],
    ] {
        let (_, result) = ec(args);
        assert!(
            matches!(
                result,
                Err(Error::Library(baldssl_core::Error::Unsupported(_)))
            ),
            "{args:?}: {result:?}"
        );
    }
}

/// `-check` says "EC Key valid." of a key pair and "EC Key Invalid!" of a
/// public key, on standard error between loading and writing, and goes on.
#[test]
fn check() {
    for (args, said, writing) in [
        (
            &["-in", "key.pem", "-check", "-noout"][..],
            "EC Key valid.\n",
            Writing::Nothing,
        ),
        (
            &["-in", "ed.pem", "-check", "-noout"],
            "EC Key valid.\n",
            Writing::Nothing,
        ),
        (
            &["-in", "pub.pem", "-pubin", "-check"],
            "EC Key Invalid!\n",
            Writing::Written,
        ),
    ] {
        let (out, result) = ec(args);
        assert_eq!(result, Ok(()), "{args:?}");
        assert_eq!(out.stderr_bytes(), progress(said, writing), "{args:?}");
    }
}

/// The output is created readable by its owner only when it holds the
/// private key, as the key or as text: `private = !pubin && (text ||
/// (!param_out && !pubout))`.
#[test]
fn access() {
    for (args, access) in [
        (&[][..], Access::OwnerOnly),
        (&["-noout"], Access::OwnerOnly),
        (&["-pubout"], Access::Default),
        (&["-param_out"], Access::Default),
        (&["-pubout", "-text"], Access::OwnerOnly),
        (&["-param_out", "-text"], Access::OwnerOnly),
        (&["-pubin"], Access::Default),
        (&["-pubin", "-text"], Access::Default),
    ] {
        assert_eq!(options(args).access(), access, "{args:?}");
    }
}

/// The options only move what is written up its order: `-param_out` wins
/// over `-pubout` and `-pubin`, in either order; `-noout` is not undone.
#[test]
fn structure_is_a_maximum() {
    for (args, structure) in [
        (&[][..], Structure::Key),
        (&["-pubout"], Structure::Public),
        (&["-pubin"], Structure::Public),
        (&["-param_out", "-pubout"], Structure::Parameters),
        (&["-pubout", "-param_out"], Structure::Parameters),
        (&["-param_out", "-pubin"], Structure::Parameters),
    ] {
        assert_eq!(options(args).structure, structure, "{args:?}");
    }
    let o = options(&["-noout", "-text", "-check"]);
    assert_eq!(
        (o.writing, o.text, o.check),
        (Writing::Nothing, Text::Printed, Check::Checked)
    );
}

/// A key that does not load: the loader's line, then "unable to load Key",
/// and no output; a value `opt_string` refuses: its list, then the hint.
#[test]
fn failures() {
    let (out, result) = ec(&["-in", "missing.pem", "-out", "k.pem"]);
    assert_eq!(result, failed());
    assert!(
        out.effects()
            .iter()
            .all(|e| !matches!(e, Effect::File { .. }))
    );
    let stderr = String::from_utf8(out.stderr_bytes()).unwrap();
    assert!(
        stderr.ends_with("missing.pem\nunable to load Key\n")
            || stderr.ends_with(
                "missing.pem: No such file or directory\nunable to load Key\n"
            ),
        "{stderr}"
    );
    let (_, result) = ec(&["-in", "key.pem", "-conv_form", "bogus"]);
    assert_eq!(
        result,
        Err(Error::Usage(
            "Value must be one of:\n\tuncompressed\n\tcompressed\n\thybrid\n\
             ec: Use -help for summary."
                .into()
        ))
    );
    let (_, result) = ec(&["-in", "key.pem", "-param_enc", "bogus"]);
    assert_eq!(
        result,
        Err(Error::Usage(
            "Value must be one of:\n\tnamed_curve\n\texplicit\n\
             ec: Use -help for summary."
                .into()
        ))
    );
}
