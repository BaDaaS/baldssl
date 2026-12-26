//! `rsa` against what OpenSSL 3.5.10 writes and reports for one 512-bit
//! RSA key: each form of the private and the public key, the modulus, the
//! check, who may read the output, and the failures.

use std::ffi::OsString;

use baldssl_cli::error::Error;
use baldssl_os::Access;

use baldssl_cli::{
    outputs::{Effect, Outputs},
    world::Fixture,
};

use super::{
    Check, KeyInput, Modulus, Options, PrivateForm, PublicOutput, Text,
    Writing, read_options, run, specs,
};

/// A 512-bit RSA key OpenSSL 3.5.10 generated (`genpkey -algorithm RSA
/// -pkeyopt rsa_keygen_bits:512`), in PKCS#8: also what `rsa -in key.pem`
/// writes.
const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEAsLUaEQiY18tn5khn
b2VB/aQS79mPZJEHQka8tHBd734GU/TYPUCnoKNMOt2E4Aiz5b84qIzd/VGRToJI
bXuY8wIDAQABAkBOSt9Svrlhm0jcmiXiED4t0D1nscA7sZpCvi6rz8F+814ET7ep
atbT0A8acVKY+cScM6b5TrMoFcm5or19XH/5AiEA1xFGxQyS95xTNug1jzmlffLJ
w9YmGtZLKfcVewxqrEUCIQDSVs9dndH/+awpb/U1PVQuuo7yfYVFhYKcI4lpARdv
1wIhAIAZ7klYoAGUv4wo7B4PfB91CfD4EWJS2hp47faJAtDxAiBAtMXsFb3hkiwd
Pzze2PQJwAhznpueDHlmkSQXcmeEVwIgYVvmIHTwpu8EarkpohsE7QJfc8KiqyjB
Uj6iMYPL7HE=
-----END PRIVATE KEY-----
";

/// `rsa -in key.pem -traditional`.
const TRADITIONAL: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIBOgIBAAJBALC1GhEImNfLZ+ZIZ29lQf2kEu/Zj2SRB0JGvLRwXe9+BlP02D1A
p6CjTDrdhOAIs+W/OKiM3f1RkU6CSG17mPMCAwEAAQJATkrfUr65YZtI3Jol4hA+
LdA9Z7HAO7GaQr4uq8/BfvNeBE+3qWrW09APGnFSmPnEnDOm+U6zKBXJuaK9fVx/
+QIhANcRRsUMkvecUzboNY85pX3yycPWJhrWSyn3FXsMaqxFAiEA0lbPXZ3R//ms
KW/1NT1ULrqO8n2FRYWCnCOJaQEXb9cCIQCAGe5JWKABlL+MKOweD3wfdQnw+BFi
UtoaeO32iQLQ8QIgQLTF7BW94ZIsHT883tj0CcAIc56bngx5ZpEkF3JnhFcCIGFb
5iB08KbvBGq5KaIbBO0CX3PCoqsowVI+ojGDy+xx
-----END RSA PRIVATE KEY-----
";

/// `rsa -in key.pem -pubout`.
const SPKI: &str = "-----BEGIN PUBLIC KEY-----
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALC1GhEImNfLZ+ZIZ29lQf2kEu/Zj2SR
B0JGvLRwXe9+BlP02D1Ap6CjTDrdhOAIs+W/OKiM3f1RkU6CSG17mPMCAwEAAQ==
-----END PUBLIC KEY-----
";

/// `rsa -in key.pem -RSAPublicKey_out`.
const PKCS1: &str = "-----BEGIN RSA PUBLIC KEY-----
MEgCQQCwtRoRCJjXy2fmSGdvZUH9pBLv2Y9kkQdCRry0cF3vfgZT9Ng9QKego0w6
3YTgCLPlvziojN39UZFOgkhte5jzAgMBAAE=
-----END RSA PUBLIC KEY-----
";

/// `rsa -in key.pem -modulus -noout`.
const MODULUS: &str = "Modulus=B0B51A110898D7CB67E648676F6541FDA412EFD98F64\
     91074246BCB4705DEF7E0653F4D83D40A7A0A34C3ADD84E008B3E5BF38A88CDDFD5191\
     4E82486D7B98F3\n";

/// An Ed25519 key OpenSSL 3.5.10 generated, which is not RSA.
const ED25519: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIP3TkOyw0qX5SIcB/X3Sr+aOdpyPZXtDie9P1zim9f+o
-----END PRIVATE KEY-----
";

/// What `rsa` says before it writes a key.
const WRITING: &str = "writing RSA key\n";

/// The exit of a failure that `apps/rsa.c` reports itself.
fn failed() -> Result<(), Error> {
    Err(Error::Reported {
        code: 1,
        output: Vec::new(),
    })
}

/// The world: `key.pem`, `pub.pem`, `rpub.pem` and `ed.pem`.
fn world() -> Fixture {
    Fixture::default()
        .with_file("key.pem", KEY)
        .with_file("pub.pem", SPKI)
        .with_file("rpub.pem", PKCS1)
        .with_file("ed.pem", ED25519)
}

/// What `rsa` gives for `args` in [`world`]: its outputs, and how it ends.
fn rsa(args: &[&str]) -> (Outputs, Result<(), Error>) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut out = Outputs::default();
    let result = run(&args, &mut world(), &mut out);
    (out, result)
}

/// The options `args` give.
fn options(args: &[&str]) -> Options {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let parsed = baldssl_cli::args::parse_line(
        "rsa",
        &args,
        &specs(),
        baldssl_cli::args::Unknown::Ciphers,
    )
    .unwrap();
    let (opts, _, _) = parsed.split();
    read_options(opts).unwrap().unwrap()
}

/// Each form of the private and the public key, as OpenSSL writes them,
/// from a private key and from a public key in either form.
#[test]
fn known_answers() {
    for (args, expected) in [
        (&["-in", "key.pem"][..], KEY),
        (&["-in", "key.pem", "-traditional"], TRADITIONAL),
        (&["-in", "key.pem", "-pubout"], SPKI),
        (&["-in", "key.pem", "-pubout", "-traditional"], SPKI),
        (&["-in", "key.pem", "-RSAPublicKey_out"], PKCS1),
        (&["-in", "pub.pem", "-pubin"], SPKI),
        (&["-in", "rpub.pem", "-pubin"], SPKI),
        (&["-in", "rpub.pem", "-RSAPublicKey_in"], SPKI),
        (&["-in", "pub.pem", "-pubin", "-RSAPublicKey_out"], PKCS1),
        (&["-in", "rpub.pem", "-RSAPublicKey_in", "-pubout"], SPKI),
    ] {
        let (out, result) = rsa(args);
        assert_eq!(result, Ok(()), "{args:?}");
        assert_eq!(out.stdout_bytes(), expected.as_bytes(), "{args:?}");
        assert_eq!(out.stderr_bytes(), WRITING.as_bytes(), "{args:?}");
    }
}

/// DER is the same structure as PEM: what the PEM block holds.
#[test]
fn der_is_the_pem_contents() {
    for (args, pem) in [
        (&["-in", "key.pem"][..], KEY),
        (&["-in", "key.pem", "-traditional"], TRADITIONAL),
        (&["-in", "key.pem", "-pubout"], SPKI),
        (&["-in", "key.pem", "-RSAPublicKey_out"], PKCS1),
    ] {
        let label = pem.lines().next().unwrap();
        let label = label
            .trim_start_matches("-----BEGIN ")
            .trim_end_matches("-----");
        let block =
            baldssl_core::pem::decode_first(pem.as_bytes(), &[label]).unwrap();
        let args = [args, &["-outform", "DER"]].concat();
        let (out, result) = rsa(&args);
        assert_eq!(result, Ok(()), "{args:?}");
        assert_eq!(out.stdout_bytes(), block.contents, "{args:?}");
    }
}

/// The text, the modulus and the check come in that order, before the key,
/// on the output; `-noout` leaves the key out.
#[test]
fn text_modulus_and_check() {
    let (out, result) =
        rsa(&["-in", "key.pem", "-check", "-modulus", "-text", "-noout"]);
    assert_eq!(result, Ok(()));
    let stdout = String::from_utf8(out.stdout_bytes()).unwrap();
    assert!(stdout.starts_with("Private-Key: (512 bit, 2 primes)\n"));
    assert!(
        stdout.ends_with(&format!("{MODULUS}RSA key ok\n")),
        "{stdout}"
    );
    assert_eq!(out.stderr_bytes(), b"");

    let (out, result) = rsa(&["-in", "pub.pem", "-pubin", "-modulus"]);
    assert_eq!(result, Ok(()));
    assert_eq!(out.stdout_bytes(), format!("{MODULUS}{SPKI}").as_bytes());

    let (out, result) = rsa(&["-in", "rpub.pem", "-pubin", "-text", "-noout"]);
    assert_eq!(result, Ok(()));
    assert!(out.stdout_bytes().starts_with(b"Public-Key: (512 bit)\n"));
}

/// `-check` with a public key fails before the key is read, whichever
/// option makes the input public.
#[test]
fn only_private_keys_are_checked() {
    for args in [
        &["-in", "pub.pem", "-pubin", "-check"][..],
        &["-in", "missing.pem", "-RSAPublicKey_in", "-check"],
    ] {
        let (out, result) = rsa(args);
        assert_eq!(result, failed(), "{args:?}");
        assert_eq!(
            out.stderr_bytes(),
            b"Only private keys can be checked\n",
            "{args:?}"
        );
    }
}

/// A key that is not RSA is refused after it loads, with no output.
#[test]
fn not_an_rsa_key() {
    let (out, result) = rsa(&["-in", "ed.pem", "-out", "k.pem"]);
    assert_eq!(result, failed());
    assert_eq!(out.stderr_bytes(), b"Not an RSA key\n");
    assert!(
        out.effects()
            .iter()
            .all(|e| !matches!(e, Effect::File { .. }))
    );
}

/// The output is created readable by its owner only when it may hold the
/// private key: `private = (text && !pubin) || (!pubout && !noout)`, which
/// counts a public key input written whole.
#[test]
fn access() {
    for (args, access) in [
        (&[][..], Access::OwnerOnly),
        (&["-noout"], Access::Default),
        (&["-noout", "-text"], Access::OwnerOnly),
        (&["-pubout"], Access::Default),
        (&["-RSAPublicKey_out"], Access::Default),
        (&["-pubout", "-text"], Access::OwnerOnly),
        (&["-pubin"], Access::OwnerOnly),
        (&["-RSAPublicKey_in"], Access::OwnerOnly),
        (&["-pubin", "-pubout"], Access::Default),
        (&["-pubin", "-noout", "-text"], Access::Default),
        (&["-pubin", "-text"], Access::OwnerOnly),
    ] {
        assert_eq!(options(args).access(), access, "{args:?}");
    }
}

/// `-pubin` and `-RSAPublicKey_in`, and `-pubout` and `-RSAPublicKey_out`,
/// set one value each, the last given winning; the flags are not undone.
#[test]
fn option_orders() {
    for (args, input, output) in [
        (&[][..], KeyInput::Private, None),
        (&["-pubin"], KeyInput::Public, None),
        (&["-pubin", "-RSAPublicKey_in"], KeyInput::Pkcs1Public, None),
        (&["-RSAPublicKey_in", "-pubin"], KeyInput::Public, None),
        (
            &["-pubout", "-RSAPublicKey_out"],
            KeyInput::Private,
            Some(PublicOutput::Pkcs1),
        ),
        (
            &["-RSAPublicKey_out", "-pubout"],
            KeyInput::Private,
            Some(PublicOutput::Spki),
        ),
    ] {
        let o = options(args);
        assert_eq!((o.key_input, o.public_output), (input, output), "{args:?}");
    }
    let o = options(&["-noout", "-text", "-modulus", "-check", "-traditional"]);
    assert_eq!(
        (o.writing, o.text, o.modulus, o.check, o.private_form),
        (
            Writing::Nothing,
            Text::Printed,
            Modulus::Printed,
            Check::Checked,
            PrivateForm::Traditional
        )
    );
}

/// `-inform` binds a key read as private or with `-pubin`, not one read
/// with `-RSAPublicKey_in`.
#[test]
fn input_formats() {
    let (out, result) =
        rsa(&["-in", "rpub.pem", "-RSAPublicKey_in", "-inform", "DER"]);
    assert_eq!(result, Ok(()));
    assert_eq!(out.stdout_bytes(), SPKI.as_bytes());
    for args in [
        &["-in", "key.pem", "-inform", "DER"][..],
        &["-in", "pub.pem", "-pubin", "-inform", "DER"],
    ] {
        let (_, result) = rsa(args);
        assert_eq!(result, failed(), "{args:?}");
    }
}

/// What baldssl does not implement is said to be unsupported.
#[test]
fn unsupported() {
    for args in [
        &["-in", "key.pem", "-passin", "pass:x"][..],
        &["-in", "key.pem", "-passout", "pass:x"],
        &["-in", "key.pem", "-pvk-weak"],
        &["-in", "key.pem", "-provider", "default"],
    ] {
        let (_, result) = rsa(args);
        assert!(
            matches!(
                result,
                Err(Error::Library(baldssl_core::Error::Unsupported(_)))
            ),
            "{args:?}: {result:?}"
        );
    }
}

/// A key that does not load: the loader's line alone, and no output.
#[test]
fn failures() {
    let (out, result) = rsa(&["-in", "missing.pem", "-out", "k.pem"]);
    assert_eq!(result, failed());
    assert!(
        out.effects()
            .iter()
            .all(|e| !matches!(e, Effect::File { .. }))
    );
    let stderr = String::from_utf8(out.stderr_bytes()).unwrap();
    assert!(stderr.contains("missing.pem"), "{stderr}");
    assert!(!stderr.contains("unable to load"), "{stderr}");
}
