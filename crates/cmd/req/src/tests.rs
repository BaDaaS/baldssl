//! The options of `req`: what each sets, and what is refused.

use std::ffi::OsString;

use baldssl_cli::{error::Error, subj::InputEncoding, world::Fixture};
use baldssl_crypto::{Algorithm as Digest, randomness::SeededRandomness};

use baldssl_core::der::TimeKind;

use baldssl_os::Access;
use baldssl_pkey::AnyPrivateKey;
use baldssl_x509::{
    CertificationRequest, Compat, DistinguishedName, Extensions,
};

use super::{KeySource, Mode, Product, Verify, run, verify};
use baldssl_cli::{
    input::OutputForm,
    issuing::{SerialSource, ValidityTime},
    outputs::{Effect, Outputs},
};

/// The options of `raw`, with what they write to standard error dropped.
fn parse_options_quiet(
    raw: &[OsString],
) -> crate::Result<Option<super::Options>> {
    super::parse_options(raw, &mut Outputs::default())
}

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn options(v: &[&str]) -> super::Options {
    parse_options_quiet(&os(v)).unwrap().unwrap()
}

#[test]
fn defaults() {
    let o = options(&[]);
    assert_eq!(o.mode, Mode::Read);
    assert_eq!(o.output, OutputForm::Pem);
    assert_eq!(o.encoding, InputEncoding::Latin1);
    assert_eq!(o.verify, Verify::Skipped);
    assert_eq!(o.digest, None);
}

#[test]
fn creating() {
    let o = options(&[
        "-new", "-key", "k.pem", "-subj", "/CN=x", "-utf8", "-sha384",
    ]);
    assert_eq!(o.mode, Mode::Create);
    assert_eq!(o.encoding, InputEncoding::Utf8);
    assert_eq!(o.digest, Some(Digest::Sha384));
    assert_eq!(o.subj, Some(OsString::from("/CN=x")));
}

/// `-noout` wins over `-outform`, in either order.
#[test]
fn noout_wins() {
    assert_eq!(options(&["-outform", "DER"]).output, OutputForm::Der);
    assert_eq!(
        options(&["-noout", "-outform", "DER"]).output,
        OutputForm::Nothing
    );
    assert_eq!(
        options(&["-outform", "DER", "-noout"]).output,
        OutputForm::Nothing
    );
}

#[test]
fn help() {
    assert!(parse_options_quiet(&os(&["-help"])).unwrap().is_none());
}

/// What is not supported says so, and SHA-1 is not a request digest here.
#[test]
fn refused() {
    assert_eq!(
        parse_options_quiet(&os(&["-config", "c.cnf"])).err(),
        Some(Error::unsupported("req -config"))
    );
    assert_eq!(
        parse_options_quiet(&os(&["-x509", "-in", "r.pem"])).err(),
        Some(Error::unsupported("req -x509 -in"))
    );
    assert_eq!(
        parse_options_quiet(&os(&["-x509", "-verify"])).err(),
        Some(Error::unsupported("req -x509 -verify"))
    );
    assert_eq!(
        parse_options_quiet(&os(&["-newkey", "ed25519"])).err(),
        Some(Error::unsupported(
            "req -newkey without -noenc (encrypting the key)"
        ))
    );
    assert_eq!(
        parse_options_quiet(&os(&[
            "-key", "k.pem", "-newkey", "ed25519", "-noenc"
        ]))
        .err(),
        Some(Error::Usage(String::from(
            "-key and -newkey exclude each other"
        )))
    );
    assert_eq!(
        parse_options_quiet(&os(&["-sha1"])).err(),
        Some(Error::unsupported("digest sha1"))
    );
    assert_eq!(
        parse_options_quiet(&os(&["-outform", "XML"])).err(),
        Some(Error::Usage(String::from(
            "Bad format \"XML\"\nreq: Invalid format \"XML\" for option -outform\nreq: Use -help for summary."
        )))
    );
}

/// `-x509` implies `-new`, and its options set the certificate's fields.
#[test]
fn certificates() {
    let o = options(&["-x509"]);
    assert_eq!((o.mode, o.product), (Mode::Create, Product::Certificate));
    assert_eq!(o.lifetime.days, 30);
    assert_eq!(o.serial, SerialSource::Random);
    let o = options(&[
        "-x509",
        "-days",
        "365",
        "-set_serial",
        "0x0102",
        "-not_before",
        "261122000000Z",
        "-not_after",
        "20500101000000Z",
    ]);
    assert_eq!(o.lifetime.days, 365);
    assert!(
        matches!(&o.serial, SerialSource::Given(s) if s.as_integer().magnitude() == [1, 2])
    );
    let Some(ValidityTime::At(before)) = o.lifetime.not_before else {
        panic!("a time")
    };
    assert_eq!((before.kind(), before.year()), (TimeKind::Utc, 2026));
    let Some(ValidityTime::At(after)) = o.lifetime.not_after else {
        panic!("a time")
    };
    assert_eq!((after.kind(), after.year()), (TimeKind::Generalized, 2050));
    // A GeneralizedTime before 2050 is written as a UTCTime.
    let o = options(&["-x509", "-not_before", "20261122000000Z"]);
    assert!(matches!(
        o.lifetime.not_before,
        Some(ValidityTime::At(t)) if t.kind() == TimeKind::Utc
    ));
}

#[test]
fn certificate_rejections() {
    let help = "req: Use -help for summary.";
    for (args, message) in [
        (
            &["-x509", "-days", "-1"][..],
            format!("Non-positive number \"-1\" for option -days\n{help}"),
        ),
        (
            &["-x509", "-days", "x"],
            format!("Can't parse \"x\" as a number\n{help}"),
        ),
        (
            &["-x509", "-set_serial", "0xg"],
            "Use -help for summary.".into(),
        ),
        (
            &["-x509", "-set_serial", ""],
            "Use -help for summary.".into(),
        ),
        (
            &["-x509", "-not_before", "2026"],
            "-not_before: invalid time 2026".into(),
        ),
        (
            &["-x509", "-not_before", "20261122000000.5Z"],
            "-not_before: invalid time 20261122000000.5Z".into(),
        ),
        (
            &["-x509", "-not_after", "261332000000Z"],
            "-not_after: invalid time 261332000000Z".into(),
        ),
    ] {
        assert_eq!(
            parse_options_quiet(&os(args)).err(),
            Some(Error::Usage(message)),
            "{args:?}"
        );
    }
    // Zero, a negative number, and 20 bytes with the top bit set (21
    // octets once encoded) are serials OpenSSL writes, and so are they here.
    for serial in [
        "0",
        "-1",
        "0x00",
        "0x8000000000000000000000000000000000000000",
    ] {
        assert!(
            parse_options_quiet(&os(&["-x509", "-set_serial", serial])).is_ok(),
            "{serial}"
        );
    }
}

/// `-newkey` implies `-new`, with `privkey.pem` as the key file unless
/// `-keyout` names another; `-pkeyopt` may come before it.
#[test]
fn new_keys() {
    let o = options(&[
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-newkey",
        "ec",
        "-nodes",
    ]);
    assert_eq!(o.mode, Mode::Create);
    let Some(KeySource::New(new)) = o.key else {
        panic!("a new key")
    };
    assert_eq!(new.keyout, OsString::from("privkey.pem"));
    assert_eq!(
        new.parameters.algorithm(&mut Fixture::default()).unwrap(),
        baldssl_pkey::Algorithm::P256
    );
    let o =
        options(&["-x509", "-newkey", "ed25519", "-noenc", "-keyout", "k.pem"]);
    assert_eq!((o.mode, o.product), (Mode::Create, Product::Certificate));
    assert!(matches!(o.key, Some(KeySource::New(n)) if n.keyout == "k.pem"));
    assert!(matches!(
        options(&["-key", "k.pem"]).key,
        Some(KeySource::File(f)) if f == "k.pem"
    ));
}

/// `-addext`: one extension per name, as OpenSSL counts names.
#[test]
fn added_extensions() {
    let o = options(&[
        "-addext",
        "subjectAltName=DNS:a.example",
        "-addext",
        "keyUsage=critical,digitalSignature",
    ]);
    assert_eq!(o.extensions.as_slice().len(), 2);
    assert!(o.extensions.as_slice()[1].critical);
    assert_eq!(
        parse_options_quiet(&os(&[
            "-addext",
            "keyUsage=digitalSignature",
            "-addext",
            "keyUsage=cRLSign"
        ]))
        .err(),
        Some(Error::Usage("Duplicate extension name: keyUsage".into()))
    );
    assert_eq!(
        parse_options_quiet(&os(&["-addext", "fooBar=x"])).err(),
        Some(Error::Usage(String::from(
            "unknown extension name \"fooBar\""
        )))
    );
}

fn run_to_outputs(v: &[&str]) -> (Outputs, baldssl_cli::error::Result<()>) {
    let mut out = Outputs::default();
    let result = run(&os(v), &mut Fixture::default(), &mut out);
    (out, result)
}

/// `-newkey`: OpenSSL's line on standard error and the key in a file only
/// its owner reads, then the warning for a skipped `-subj` attribute, then
/// the request.
#[test]
fn new_key_effects() {
    let (out, result) = run_to_outputs(&[
        "-newkey",
        "ed25519",
        "-noenc",
        "-keyout",
        "k.pem",
        "-subj",
        "/CN=x/bogus=1",
    ]);
    result.unwrap();
    let [
        Effect::Stderr(line),
        Effect::File {
            path,
            access: Access::OwnerOnly,
            bytes: key,
        },
        Effect::Stderr(warning),
        Effect::Stdout(request),
    ] = out.effects()
    else {
        panic!("{:?}", out.effects())
    };
    assert_eq!(line, b"-----\n");
    assert_eq!(
        warning,
        b"req warning: Skipping unknown subject name attribute \"bogus\"\n"
    );
    assert_eq!(path, std::path::Path::new("k.pem"));
    assert!(key.starts_with(b"-----BEGIN PRIVATE KEY-----\n"));
    assert!(request.starts_with(b"-----BEGIN CERTIFICATE REQUEST-----\n"));
    // The key is written before the subject is read: a bad subject fails
    // after the key file, as in OpenSSL.
    let (out, result) =
        run_to_outputs(&["-newkey", "ed25519", "-nodes", "-subj", "CN=x"]);
    assert_eq!(
        result.err(),
        Some(Error::Usage(String::from(
            "subject name is expected to be in the format \
             /type0=value0/type1=value1/type2=... where characters may be \
             escaped by \\. This name is not in that format: 'CN=x'"
        )))
    );
    assert!(matches!(
        out.effects(),
        [Effect::Stderr(_), Effect::File { .. }]
    ));
}

/// `-verify`'s success goes to standard error in OpenSSL 3.0 and to
/// standard output from 3.2.
#[test]
fn verified_stream() {
    let key = AnyPrivateKey::generate(
        baldssl_pkey::Algorithm::Ed25519,
        &mut SeededRandomness::numbered(1),
    )
    .unwrap();
    let algorithm = key.default_signature_algorithm().unwrap();
    let request = CertificationRequest::sign(
        &DistinguishedName::default(),
        &key,
        algorithm,
        &Extensions::new(),
    )
    .unwrap();
    for (compat, stdout, stderr) in [
        (
            Compat::V30,
            &b""[..],
            &b"Certificate request self-signature verify OK\n"[..],
        ),
        (
            Compat::V3,
            b"Certificate request self-signature verify OK\n",
            b"",
        ),
        (
            Compat::V36,
            b"Certificate request self-signature verify OK\n",
            b"",
        ),
        (
            Compat::V4,
            b"Certificate request self-signature verify OK\n",
            b"",
        ),
        (
            Compat::V41,
            b"Certificate request self-signature verify OK\n",
            b"",
        ),
    ] {
        if compat != baldssl_cli::line::compat() {
            continue;
        }
        let mut out = Outputs::default();
        verify(&request, &mut out).unwrap();
        assert_eq!(out.stdout_bytes(), stdout, "{compat:?}");
        assert_eq!(out.stderr_bytes(), stderr, "{compat:?}");
    }
}

/// The time [`self_signed_follows_the_world`] dates at:
/// 2026-01-01T00:00:00Z.
const NOW: u64 = 1_767_225_600;

/// `req -x509 -newkey` in a world with a seeded source and a stopped clock
/// is a function of that world: the same world writes the same key and
/// certificate, byte for byte, and the certificate starts at the clock's
/// time; another time writes another certificate.
#[test]
fn self_signed_follows_the_world() {
    let issued = |now: u64| {
        let mut world = Fixture::default().with_time(now);
        let mut out = Outputs::default();
        run(
            &os(&["-x509", "-newkey", "ed25519", "-nodes", "-subj", "/CN=x"]),
            &mut world,
            &mut out,
        )
        .unwrap();
        out.effects().to_vec()
    };
    assert_eq!(issued(NOW), issued(NOW));
    assert_ne!(issued(NOW), issued(NOW + 1));
    let certificate = issued(NOW)
        .into_iter()
        .find_map(|e| match e {
            Effect::Stdout(bytes) => Some(bytes),
            Effect::Stderr(_) | Effect::Random { .. } | Effect::File { .. } => {
                None
            }
        })
        .unwrap();
    let der = baldssl_core::pem::decode_first(&certificate, &["CERTIFICATE"])
        .unwrap();
    let parsed = baldssl_x509::Certificate::from_der(&der.contents).unwrap();
    assert_eq!(
        parsed.validity.not_before.to_unix_seconds(),
        i64::try_from(NOW).unwrap()
    );
}

/// `req` reads its key and its request through its world: a request made
/// from `-key` in one world is read back from standard input with
/// `-verify` in another, and a missing key file is reported as missing.
#[test]
fn reads_through_its_world() {
    let mut randomness =
        baldssl_crypto::randomness::SeededRandomness::new(&[5; 32]).unwrap();
    let key = AnyPrivateKey::generate(
        baldssl_pkey::Algorithm::Ed25519,
        &mut randomness,
    )
    .unwrap();
    let key_pem = baldssl_core::pem::Pem::to_pem(&key);
    let mut world = Fixture::default().with_file("k.pem", key_pem.as_bytes());
    let mut out = Outputs::default();
    run(
        &os(&["-new", "-key", "k.pem", "-subj", "/CN=x"]),
        &mut world,
        &mut out,
    )
    .unwrap();
    let request = out.stdout_bytes();
    assert!(request.starts_with(b"-----BEGIN CERTIFICATE REQUEST-----\n"));

    let mut world = Fixture::default().with_stdin(request);
    let mut out = Outputs::default();
    run(&os(&["-verify", "-noout"]), &mut world, &mut out).unwrap();

    let missing = run(
        &os(&["-new", "-key", "missing.pem", "-subj", "/CN=x"]),
        &mut Fixture::default(),
        &mut Outputs::default(),
    );
    assert_eq!(
        missing.err(),
        Some(Error::NotFound {
            path: "missing.pem".into()
        })
    );
}
