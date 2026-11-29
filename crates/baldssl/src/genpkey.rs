//! `baldssl genpkey`: generate a private key, written as PKCS#8 like
//! `openssl genpkey`.
//!
//! Supported: `-algorithm EC` with `-pkeyopt ec_paramgen_curve:<curve>` for
//! P-256 (`prime256v1`), P-384 (`secp384r1`) and P-521 (`secp521r1`),
//! `-algorithm ED25519`, and `-algorithm RSA` with `-pkeyopt
//! rsa_keygen_bits:<n>` (default 2048), `rsa_keygen_pubexp:<e>` (default
//! 65537) and `rsa_keygen_primes:2`, for the keys OpenSSL generates by FIPS
//! 186-5 (two primes, at least 2048 bits, `e` above `2^16`); the options'
//! and the generation's errors are OpenSSL's lines and exit code, including
//! its truncation of the size to 32 bits after checking it (see
//! `keygen`'s `RsaOptions::spec`). Not supported: the other RSA keys
//! (OpenSSL's `rsa_multiprime_keygen`), and the progress OpenSSL 3.5 prints
//! on standard error while it generates an RSA key (`-verbose`, `-quiet`);
//! `-out`, `-outform PEM|DER` (in DER, the form
//! [`Apps::GENERATED_KEY_DER`](crate::line::Apps::GENERATED_KEY_DER)
//! names for the release line), and `-text`, which follows the key with its
//! text as `pkey -text` prints it, to the same output, as `apps/genpkey.c`
//! does with `EVP_PKEY_print_private`.
//! Algorithm names are case-insensitive, as in OpenSSL. The key file is
//! created readable by its owner only, as `apps/genpkey.c` opens it with
//! `bio_open_owner`. Anything else (X25519, encryption with a cipher,
//! parameter files) is reported as unsupported.

use std::ffi::OsString;

use baldssl_core::{Result, pem::Pem, text::Text as _};
use baldssl_fs::Access;
use baldssl_pkey::{
    AnyPrivateKey, PrivateKeyDer, RsaGenerationVartime, RsaPrivateKey,
};
use baldssl_x509::{Format, TextLayout};

use crate::{
    args::{self, Kind, Spec, Unknown},
    input::format_value,
    keygen::{KeyParameters, KeySpec},
    line::{Apps as _, Line},
    outputs::Outputs,
};

/// The name of the command.
const COMMAND: &str = "genpkey";

/// An option of `baldssl genpkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-algorithm`.
    Algorithm(OsString),
    /// `-pkeyopt`.
    Pkeyopt(OsString),
    /// `-out`.
    Out(OsString),
    /// `-outform`.
    Outform(OsString),
    /// `-text`.
    Text,
}

/// Every option `baldssl genpkey` accepts.
pub(crate) const SPECS: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "algorithm",
        kind: Kind::Value(Opt::Algorithm),
        help: "The key algorithm: EC, ED25519 or RSA",
    },
    Spec {
        name: "pkeyopt",
        kind: Kind::Value(Opt::Pkeyopt),
        help: "Algorithm option, e.g. ec_paramgen_curve:P-256",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output file (default stdout)",
    },
    Spec {
        name: "outform",
        kind: Kind::Value(Opt::Outform),
        help: "Output format: PEM or DER (default PEM)",
    },
    Spec {
        name: "text",
        kind: Kind::Flag(Opt::Text),
        help: "Print the key in text form after it",
    },
];

/// Whether the key is followed by its text. `-text` only moves it up: no
/// option clears it, as in `apps/genpkey.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Text {
    /// The key alone.
    Nothing,
    /// The key, then its text (`-text`).
    Printed,
}

/// A key `genpkey` generated: of a typed algorithm, or RSA.
enum Generated {
    /// An EC or Ed25519 key.
    Typed(AnyPrivateKey),
    /// An RSA key.
    Rsa(RsaPrivateKey),
}

impl Generated {
    /// A new key of the given kind, from the operating system's randomness.
    ///
    /// # Errors
    ///
    /// The randomness's errors, and an RSA key's (OpenSSL's reasons).
    fn new(spec: KeySpec) -> Result<Self> {
        Ok(match spec {
            KeySpec::Typed(algorithm) => {
                Generated::Typed(AnyPrivateKey::generate(algorithm)?)
            }
            KeySpec::Rsa(parameters) => {
                Generated::Rsa(RsaPrivateKey::generate_vartime(&parameters)?)
            }
        })
    }

    /// The key in DER, in the form the release line writes
    /// ([`Apps::GENERATED_KEY_DER`](crate::line::Apps::GENERATED_KEY_DER)).
    fn der(&self) -> Vec<u8> {
        match self {
            Generated::Typed(key) => {
                key.der(Line::GENERATED_KEY_DER).expose().to_vec()
            }
            Generated::Rsa(key) => match Line::GENERATED_KEY_DER {
                PrivateKeyDer::Traditional => key.traditional(),
                PrivateKeyDer::Pkcs8 => key.pkcs8(),
            }
            .expose()
            .to_vec(),
        }
    }

    /// The key in PEM: PKCS#8.
    fn pem(&self) -> Vec<u8> {
        match self {
            Generated::Typed(key) => key.to_pem().into_bytes(),
            Generated::Rsa(key) => key.to_pem().into_bytes(),
        }
    }

    /// The key's text, as `pkey -text` prints it in the release line.
    ///
    /// # Errors
    ///
    /// As the key's `Text`.
    fn text(&self) -> Result<Vec<u8>> {
        let layout = TextLayout::of::<Line>().key_layout();
        match self {
            Generated::Typed(key) => key.to_text(layout),
            Generated::Rsa(key) => key.to_text(layout),
        }
    }
}

/// Generates the key, and records where it is written.
///
/// # Errors
///
/// Usage errors, unsupported algorithms or options, and randomness errors.
pub(crate) fn run(raw: &[OsString], out: &mut Outputs) -> Result<()> {
    // As `apps/genpkey.c`: operands first, then the options; without an
    // algorithm, only the hint at -help; then the undeclared option, read
    // as a cipher.
    let parsed = args::parse_line(COMMAND, raw, SPECS, Unknown::Ciphers)?;
    parsed.check_no_operands(COMMAND)?;
    let (opts, _, pending) = parsed.split();
    let mut parameters = KeyParameters::default();
    let mut output = None;
    let mut format = Format::Pem;
    let mut text = Text::Nothing;
    for given in opts {
        match given.option {
            Opt::Help => {
                out.stdout(args::usage(COMMAND, SPECS));
                return Ok(());
            }
            Opt::Algorithm(v) => parameters.set_algorithm(&v)?,
            Opt::Pkeyopt(v) => parameters
                .pkeyopt(COMMAND, &v)
                .map_err(|e| e.report(COMMAND, out))?,
            Opt::Out(v) => output = Some(v),
            Opt::Outform(v) => format = format_value(&v, COMMAND, "outform")?,
            Opt::Text => text = text.max(Text::Printed),
        }
    }
    if !parameters.is_named() {
        return Err(args::opthelp(COMMAND, None));
    }
    pending.read(COMMAND, &mut Vec::new())?;
    let spec = parameters.key_spec().map_err(|e| e.report(COMMAND, out))?;
    let key = Generated::new(spec)?;
    let mut bytes = match format {
        Format::Der => key.der(),
        Format::Pem => key.pem(),
    };
    match text {
        Text::Nothing => {}
        Text::Printed => bytes.extend(key.text()?),
    }
    out.output(output.as_deref(), Access::OwnerOnly, bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use baldssl_core::{Error, der::parse_tlv, encoding::Decodable as _};

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn run_to_outputs(v: &[&str]) -> Result<Outputs> {
        let mut out = Outputs::default();
        run(&os(v), &mut out).map(|()| out)
    }

    #[test]
    fn outputs() {
        let pem = run_to_outputs(&["-algorithm", "ed25519"]).unwrap();
        assert!(
            pem.stdout_bytes()
                .starts_with(b"-----BEGIN PRIVATE KEY-----\n")
        );
        let der = run_to_outputs(&[
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-outform",
            "der",
        ])
        .unwrap();
        assert_eq!(der.stdout_bytes().first(), Some(&0x30));
        let file = run_to_outputs(&["-algorithm", "ED25519", "-out", "k.pem"])
            .unwrap();
        assert!(matches!(
            file.effects(),
            [crate::outputs::Effect::File {
                access: Access::OwnerOnly,
                ..
            }]
        ));
    }

    /// `-text` follows the key with the text of the key written, in PEM and
    /// in DER, and giving it twice changes nothing.
    #[test]
    fn text() {
        for alg in [
            &["-algorithm", "ED25519"][..],
            &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"],
        ] {
            for text in [&["-text"][..], &["-text", "-text"]] {
                let pem = run_to_outputs(&[alg, text].concat()).unwrap();
                let pem = pem.stdout_bytes();
                let key = AnyPrivateKey::from_pem(&pem).unwrap();
                let expected = [
                    key.to_pem().into_bytes(),
                    key.to_text(TextLayout::of::<Line>().key_layout()).unwrap(),
                ]
                .concat();
                assert_eq!(pem, expected);

                let der =
                    run_to_outputs(&[alg, text, &["-outform", "DER"]].concat())
                        .unwrap();
                let der = der.stdout_bytes();
                let (_, len) = parse_tlv(&der).unwrap();
                let key = AnyPrivateKey::decode(&der[..len]).unwrap();
                let expected = [
                    key.der(Line::GENERATED_KEY_DER).expose().to_vec(),
                    key.to_text(TextLayout::of::<Line>().key_layout()).unwrap(),
                ]
                .concat();
                assert_eq!(der, expected);
            }
        }
    }

    /// An RSA key, at the default size: PKCS#8 in PEM, the release line's
    /// form in DER, and `-text` that is the key's.
    #[test]
    fn rsa() {
        let pem = run_to_outputs(&["-algorithm", "RSA", "-text"]).unwrap();
        let pem = pem.stdout_bytes();
        let block =
            baldssl_core::pem::decode_first(&pem, &["PRIVATE KEY"]).unwrap();
        let key = RsaPrivateKey::try_from(&block).unwrap();
        assert_eq!(
            baldssl_crypto::algebra::natural::NaturalVartime::bits(
                key.key_pair().n()
            ),
            2048
        );
        let expected = [
            key.to_pem().into_bytes(),
            key.to_text(TextLayout::of::<Line>().key_layout()).unwrap(),
        ]
        .concat();
        assert_eq!(pem, expected);
        let der =
            run_to_outputs(&["-algorithm", "rsa", "-outform", "DER"]).unwrap();
        assert_eq!(der.stdout_bytes().first(), Some(&0x30));
    }

    /// RSA's errors: OpenSSL's line on standard error and exit code 1, for
    /// an option refused when it is set and for options the generation
    /// refuses; the keys of the other path are unsupported.
    #[test]
    fn rsa_errors() {
        for (pkeyopt, line) in [
            (
                "rsa_keygen_bits:511",
                "genpkey: Error setting rsa_keygen_bits:511 parameter:\n",
            ),
            (
                "rsa_keygen_bits:abc",
                "genpkey: Error setting rsa_keygen_bits:abc parameter:\n",
            ),
            (
                "RSA_KEYGEN_BITS:-5",
                "genpkey: Error setting RSA_KEYGEN_BITS:-5 parameter:\n",
            ),
            (
                "rsa_keygen_bits:18446744073709551616",
                "genpkey: Error setting rsa_keygen_bits:18446744073709551616 parameter:\n",
            ),
            ("foo:1", "genpkey: Error setting foo:1 parameter:\n"),
            (
                "rsa_keygen_bits:4294967296",
                "genpkey: Error generating RSA key\n",
            ),
            (
                "rsa_keygen_pubexp:65538",
                "genpkey: Error generating RSA key\n",
            ),
            ("rsa_keygen_pubexp:4", "genpkey: Error generating RSA key\n"),
            ("rsa_keygen_primes:6", "genpkey: Error generating RSA key\n"),
        ] {
            let mut out = Outputs::default();
            let err =
                run(&os(&["-algorithm", "RSA", "-pkeyopt", pkeyopt]), &mut out)
                    .unwrap_err();
            assert_eq!(err.exit_code(), 1, "{pkeyopt}");
            assert!(matches!(err, Error::Reported { .. }), "{pkeyopt}");
            assert_eq!(out.stderr_bytes(), line.as_bytes(), "{pkeyopt}");
        }
        for pkeyopt in [
            "rsa_keygen_bits:1024",
            "rsa_keygen_pubexp:3",
            "rsa_keygen_primes:3",
        ] {
            let err =
                run_to_outputs(&["-algorithm", "RSA", "-pkeyopt", pkeyopt])
                    .unwrap_err();
            assert!(matches!(err, Error::Unsupported(_)), "{pkeyopt}: {err:?}");
        }
    }

    #[test]
    fn errors() {
        for (args, usage) in [
            (&["-algorithm", "EC"][..], true),
            (&[][..], true),
            (&["-algorithm", "ED25519", "-outform", "XML"][..], true),
            (
                &[
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "ec_paramgen_curve:secp256r1",
                ][..],
                false,
            ),
            (&["-algorithm", "ED25519", "-pkeyopt", "x:y"][..], false),
        ] {
            let err = run_to_outputs(args).unwrap_err();
            assert_eq!(
                matches!(err, Error::Usage(_)),
                usage,
                "{args:?}: {err:?}"
            );
        }
    }
}
