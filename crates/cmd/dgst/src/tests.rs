//! What `dgst` prints, and how its options combine. The digests are the
//! FIPS 180-4 examples for "abc"; the output formats are those the interop
//! tests compare with OpenSSL.

use std::ffi::OsString;

use baldssl_cli::{error::Error, world::Fixture};
use baldssl_crypto::{
    hash::{Algorithm, LegacyAlgorithm},
    signature::{
        SignatureAlgorithm,
        rsa::pss::{PssParameters, SaltLength},
    },
};
use baldssl_math::secret::SecretBytes;
use baldssl_x509::{Compat, DigestWithRsa, Profile as _};

use baldssl_pkey::{Algorithm as KeyAlgorithm, AnyPrivateKey, Pkey};

use super::{
    DGST_FAILED, Encoding, Escape, EscapedName, KeyKind, KeyRole, Labels,
    MAPPING_FAILED, ONESHOT_MAX, Operation, Options, Outcome, PaddingMode,
    Prepared, RsaPadding, RsaParameter, Separator, SigoptRefusal,
    key_load_line, mapping_failure_opt, parse_options, prepare, process, run,
};
use baldssl_cli::{
    args,
    digest::{DigestChoice, Preset, Shortcut},
    line::{Apps as _, DigestNameTable, Line, compat as compat_built},
    load::LoadFailure,
    outputs::Outputs,
};

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn options(v: &[&str]) -> Options {
    parse_options("dgst", Preset::Nothing, &os(v))
        .unwrap()
        .unwrap()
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
        Preset::Digest(DigestChoice::Hash(Algorithm::Sha1)),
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
            prepare(&mut Fixture::default(), &mut out, "dgst", &options(v)),
            Err(Error::Reported { code: 1, .. })
        ) && !out.stderr_bytes().is_empty()
    };
    assert!(refused(&["-sign", "k", "a", "b"]));
    assert!(refused(&["-verify", "k"]));
    assert!(refused(&["-hmac", "x", "-sign", "k"]));
    assert!(refused(&["-xoflen", "3"]));
    assert!(matches!(
        parse_options("dgst", Preset::Nothing, &os(&["-md5-sha1"])),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
    assert!(matches!(
        parse_options("dgst", Preset::Nothing, &os(&["-mac", "x"])),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
    assert!(matches!(
        parse_options("dgst", Preset::Nothing, &os(&["-keyform", "XYZ"])),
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
/// file that is not a regular file (`/dev/null`, in the test's world) is
/// refused before it is read, on Unix systems. OpenSSL 3.0 signs no
/// one-shot input in `dgst` (`prepare`).
#[test]
fn oneshot_inputs() {
    let key =
        AnyPrivateKey::from_secret(KeyAlgorithm::Ed25519, &[1; 32]).unwrap();
    let prepared = Prepared {
        operation: Operation::Sign(Pkey::Typed(key)),
        padding: RsaPadding::default(),
    };
    let o = options(&["-hex"]);
    let big = vec![0u8; ONESHOT_MAX + 1];
    let sign = |data: &[u8], file: Option<&str>| {
        let mut out = Outputs::default();
        let mut results = Vec::new();
        let outcome =
            process(&mut out, &mut results, &o, &prepared, data, file).unwrap();
        (
            outcome,
            !results.is_empty(),
            String::from_utf8(out.stderr_bytes()).unwrap(),
        )
    };
    let mapped = |path: &str| {
        let mut out = Outputs::default();
        let mut world = Fixture::default().with_other("/dev/null");
        let outcome = mapping_failure_opt(
            &mut world,
            &mut out,
            &prepared.operation,
            &OsString::from(path),
        );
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

/// The padding after the `-sigopt`s, or how the first refused one is
/// refused.
fn padding(sigopts: &[&str]) -> Result<RsaPadding, SigoptRefusal> {
    let mut p = RsaPadding::default();
    for sigopt in sigopts {
        p.set(sigopt.as_bytes())?;
    }
    Ok(p)
}

/// `-sigopt` on an RSA key, as OpenSSL 3.5 and 4.1 take it (each row run
/// against both by the interop harness's dgst suite): the padding, which a
/// value it does not know leaves alone; the salt length and MGF1 digest, which only PSS
/// takes and which stay set; the parameter names, legacy ones ignoring
/// case and the provider's exact; and the refusals.
#[test]
fn sigopts() {
    let pss = |salt_length, mgf1| RsaPadding {
        mode: PaddingMode::Pss,
        salt_length,
        mgf1,
    };
    assert_eq!(padding(&[]).unwrap(), RsaPadding::default());
    assert_eq!(padding(&["rsa_padding_mode:pss"]).unwrap(), pss(None, None));
    assert_eq!(
        padding(&["rsa_padding_mode:pss", "rsa_pss_saltlen:32"]).unwrap(),
        pss(Some(SaltLength::Exact(32)), None)
    );
    assert_eq!(
        padding(&["pad-mode:pss", "saltlen:max", "mgf1-digest:SHA-1"]).unwrap(),
        pss(Some(SaltLength::Max), Some(Algorithm::Sha1))
    );
    assert_eq!(
        padding(&[
            "RSA_PADDING_MODE:pss",
            "Rsa_Mgf1_Md:2.16.840.1.101.3.4.2.1"
        ])
        .unwrap(),
        pss(None, Some(Algorithm::Sha256))
    );
    // Values that are not a padding's name change nothing.
    for value in ["oaep", "PSS", "", "pss:x", "1"] {
        let sigopt = format!("rsa_padding_mode:{value}");
        assert_eq!(padding(&[&sigopt]).unwrap(), RsaPadding::default());
    }
    // The PSS parameters stay when the padding changes and comes back.
    let back = padding(&[
        "rsa_padding_mode:pss",
        "rsa_pss_saltlen:20",
        "rsa_padding_mode:pkcs1",
    ])
    .unwrap();
    assert_eq!(back.mode, PaddingMode::Pkcs1);
    assert_eq!(back.salt_length, Some(SaltLength::Exact(20)));
    assert_eq!(
        padding(&["rsa_padding_mode:x931"]).unwrap().mode,
        PaddingMode::X931
    );
    for refused in [
        &["nocolon"][..],
        &[":pss"],
        &["foo:1"],
        &["PAD-MODE:pss"],
        &["digest:sha1"],
        &["rsa_padding_mode:none"],
        &["rsa_pss_saltlen:20"],
        &["rsa_mgf1_md:sha1"],
        &["rsa_padding_mode:pss", "rsa_pss_saltlen:-5"],
        &["rsa_padding_mode:pss", "rsa_mgf1_md:foo"],
    ] {
        assert!(
            matches!(padding(refused), Err(SigoptRefusal::Parameter)),
            "{refused:?}"
        );
    }
    // A digest baldssl has is an MGF1 digest, SHA-3 included; one it has
    // not is unsupported, where OpenSSL takes it.
    assert_eq!(
        padding(&["rsa_padding_mode:pss", "rsa_mgf1_md:sha3-256"]).unwrap(),
        pss(None, Some(Algorithm::Sha3_256))
    );
    assert!(matches!(
        padding(&["rsa_padding_mode:pss", "rsa_mgf1_md:md5-sha1"]),
        Err(SigoptRefusal::Unsupported(Error::Library(
            baldssl_core::Error::Unsupported(_)
        )))
    ));
    // What OpenSSL does not set on an RSA key is refused as a parameter:
    // BLAKE2, an extendable-output function, and SM3 in 3.0.
    for name in ["blake2b512", "BLAKE2s-256", "shake128"] {
        let mgf1 = format!("rsa_mgf1_md:{name}");
        let refused = padding(&["rsa_padding_mode:pss", &mgf1]);
        assert!(matches!(refused, Err(SigoptRefusal::Parameter)), "{name}");
    }
    let sm3 = padding(&["rsa_padding_mode:pss", "rsa_mgf1_md:sm3"]);
    match Line::SM3_WITH_RSA {
        DigestWithRsa::Allowed => {
            assert_eq!(sm3.unwrap(), pss(None, Some(Algorithm::Sm3)));
        }
        DigestWithRsa::Refused => {
            assert!(matches!(sm3, Err(SigoptRefusal::Parameter)));
        }
    }
    for (parameter, legacy, provider) in RsaParameter::ALL {
        assert_eq!(
            RsaParameter::from_name_opt(legacy.as_bytes()),
            Some(parameter)
        );
        let upper = legacy.to_ascii_uppercase();
        assert_eq!(
            RsaParameter::from_name_opt(upper.as_bytes()),
            Some(parameter)
        );
        assert_eq!(
            RsaParameter::from_name_opt(provider.as_bytes()),
            Some(parameter)
        );
    }
}

/// The algorithm each padding signs and verifies with: PKCS#1 v1.5 with
/// the digest, PSS with MGF1 on the digest and the salt length read from
/// the signature unless set, and X9.31 unsupported.
#[test]
fn padding_algorithms() {
    let d = Algorithm::Sha384;
    assert_eq!(
        RsaPadding::default().algorithm(d).unwrap(),
        SignatureAlgorithm::RsaPkcs1v15(d)
    );
    assert_eq!(
        padding(&["rsa_padding_mode:pss"])
            .unwrap()
            .algorithm(d)
            .unwrap(),
        SignatureAlgorithm::RsaPss(PssParameters {
            hash: d,
            mgf1: d,
            salt_length: SaltLength::Auto,
        })
    );
    assert!(matches!(
        padding(&["rsa_padding_mode:x931"]).unwrap().algorithm(d),
        Err(Error::Library(baldssl_core::Error::Unsupported(_)))
    ));
}

/// `dgst` reads its inputs through its world: standard input without an
/// operand, the files it names, and a missing file fails with OpenSSL's
/// exit code after the others are hashed.
#[test]
fn reads_through_its_world() {
    let run_in = |args: &[&str]| {
        let mut world = Fixture::default()
            .with_file("abc.txt", b"abc".to_vec())
            .with_stdin(b"abc".to_vec());
        let mut out = Outputs::default();
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let result = run("dgst", Preset::Nothing, &args, &mut world, &mut out);
        (result, String::from_utf8(out.stdout_bytes()).unwrap())
    };
    let (result, stdin) = run_in(&["-sha256"]);
    assert!(result.is_ok());
    assert!(stdin.contains(SHA256_ABC), "{stdin}");
    let (result, file) = run_in(&["-sha256", "abc.txt"]);
    assert!(result.is_ok());
    assert!(
        file.contains("abc.txt") && file.contains(SHA256_ABC),
        "{file}"
    );
    let (result, partial) = run_in(&["-sha256", "missing.txt", "abc.txt"]);
    assert!(matches!(
        result,
        Err(Error::Reported {
            code: DGST_FAILED,
            ..
        })
    ));
    assert!(partial.contains(SHA256_ABC), "{partial}");
}

/// MD4("abc"), from RFC 1320 appendix A.5.
const MD4_ABC: &str = "a448017aaf21d8525fc10ae87aa6729d";

/// A legacy digest is decided once every option is read: computed under
/// `-provider legacy` wherever it is; unknown under other providers;
/// without any, as the release line's table of names says.
#[test]
fn legacy_digests() {
    let md4 = Some(DigestChoice::Legacy(LegacyAlgorithm::Md4));
    for args in [
        &["-md4", "-provider", "legacy"][..],
        &["-provider", "legacy", "-MD4"][..],
        &[
            "-1.2.840.113549.2.4",
            "-provider",
            "default",
            "-provider",
            "legacy",
        ][..],
    ] {
        let o = options(args);
        assert_eq!((o.digest, o.unfetched), (md4, None), "{args:?}");
    }
    for args in [
        &["-md4", "-provider", "default"][..],
        &["-provider", "base", "-md4"][..],
    ] {
        assert_eq!(
            parse_options("dgst", Preset::Nothing, &os(args)).map(|_| ()),
            Err(args::unknown_digest("dgst", "md4")),
            "{args:?}"
        );
    }
    let alone = parse_options("dgst", Preset::Nothing, &os(&["-md4"]));
    match Line::DIGEST_NAME_TABLE {
        DigestNameTable::WithoutProviderOptions => {
            let o = alone.unwrap().unwrap();
            assert_eq!(
                (o.digest, o.unfetched),
                (None, Some(LegacyAlgorithm::Md4))
            );
        }
        DigestNameTable::Never => assert_eq!(
            alone.map(|_| ()),
            Err(args::unknown_digest("dgst", "md4"))
        ),
    }
    // A later digest of the default provider replaces it, and the default
    // provider stays in use under `-provider legacy`.
    let o = options(&["-provider", "legacy", "-sha256"]);
    assert_eq!(o.digest, Some(DigestChoice::Hash(Algorithm::Sha256)));
}

/// What `dgst` writes for the legacy provider's digests.
#[test]
fn legacy_runs() {
    let run_in = |args: &[&str]| {
        let mut world = Fixture::default().with_stdin(b"abc".to_vec());
        let mut out = Outputs::default();
        let result =
            run("dgst", Preset::Nothing, &os(args), &mut world, &mut out);
        (
            result,
            String::from_utf8(out.stdout_bytes()).unwrap(),
            String::from_utf8(out.stderr_bytes()).unwrap(),
        )
    };
    let (result, stdout, _) = run_in(&["-md4", "-provider", "legacy"]);
    assert_eq!(result, Ok(()));
    assert_eq!(stdout, format!("MD4(stdin)= {MD4_ABC}\n"));
    let (_, stdout, _) = run_in(&["-mdc2", "-provider", "legacy", "-r"]);
    assert_eq!(stdout, "3ff42120ee863f5d910cf2ee5064f82f *stdin\n");
    if let DigestNameTable::WithoutProviderOptions = Line::DIGEST_NAME_TABLE {
        for (args, line) in [
            (&["-md4"][..], "Error setting digest\n"),
            (&["-whirlpool", "-hmac", "k"][..], "Error setting context\n"),
        ] {
            let (result, stdout, stderr) = run_in(args);
            assert!(
                matches!(
                    result,
                    Err(Error::Reported {
                        code: DGST_FAILED,
                        ..
                    })
                ),
                "{args:?}"
            );
            assert_eq!((stdout.as_str(), stderr.as_str()), ("", line));
        }
    }
    let (result, _, _) = run_in(&["-md4", "-provider", "nosuch"]);
    assert_eq!(
        result,
        Err(Error::Usage(
            "unable to load provider nosuch\nHint: use -provider-path option \
             or OPENSSL_MODULES environment variable."
                .into()
        ))
    );
}

/// Whirlpool of `abc`, as OpenSSL computes it.
const WHIRLPOOL_ABC: &str = "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c\
                             7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5";

/// The legacy digests' shortcuts, as OpenSSL runs them on `abc`: to 3.6
/// `dgst -<name>`, the name resolved after the options, and a `-provider`
/// option leaves the default provider out unless it names it; from 4.0
/// `dgst` with no digest, which computes SHA-256.
#[test]
fn legacy_shortcuts() {
    let run_in = |name: &str, preset: Preset, args: &[&str]| {
        let mut world = Fixture::default().with_stdin(b"abc".to_vec());
        let mut out = Outputs::default();
        let result = run(name, preset, &os(args), &mut world, &mut out);
        (result, String::from_utf8(out.stdout_bytes()).unwrap())
    };
    let sha1_abc = "SHA1(stdin)= a9993e364706816aba3e25717850c26c9cd0d89d\n";
    let sha256_abc = format!("SHA256(stdin)= {SHA256_ABC}\n");
    let md4 = Shortcut::Legacy(LegacyAlgorithm::Md4);
    let sha256 = Shortcut::Default(DigestChoice::Hash(Algorithm::Sha256));
    let legacy = ["-provider", "legacy"];
    let (result, stdout) = run_in("md4", md4.preset(), &legacy);
    assert_eq!(result, Ok(()));
    let (sha1, sha1_stdout) =
        run_in("md4", md4.preset(), &["-provider", "legacy", "-sha1"]);
    let (default, _) = run_in("md4", md4.preset(), &["-provider", "default"]);
    let (sha256_legacy, sha256_stdout) =
        run_in("sha256", sha256.preset(), &legacy);
    let (hmac, hmac_stdout) =
        run_in("md4", md4.preset(), &["-provider", "legacy", "-hmac", "k"]);
    // Named, the default provider is in use on every line, and `dgst`
    // keeps it under `-provider legacy`.
    let (_, both) = run_in(
        "md4",
        md4.preset(),
        &["-provider", "legacy", "-provider", "default", "-sha1"],
    );
    assert_eq!(both, sha1_abc);
    let (_, dgst) = run_in("dgst", Preset::Nothing, &legacy);
    assert_eq!(dgst, sha256_abc);
    match Line::DIGEST_NAME_TABLE {
        DigestNameTable::WithoutProviderOptions => {
            assert_eq!(stdout, format!("MD4(stdin)= {MD4_ABC}\n"));
            assert_eq!(default, Err(args::unknown_digest("md4", "md4")));
            assert_eq!(sha1, Err(args::unknown_digest("md4", "sha1")));
            assert_eq!(
                sha256_legacy,
                Err(args::unknown_digest("sha256", "sha256"))
            );
            assert!(matches!(
                hmac,
                Err(Error::Reported {
                    code: DGST_FAILED,
                    ..
                })
            ));
            assert_eq!(
                (sha1_stdout, sha256_stdout, hmac_stdout),
                (String::new(), String::new(), String::new())
            );
            let whirlpool = Shortcut::Legacy(LegacyAlgorithm::Whirlpool);
            let (_, stdout) = run_in("whirlpool", whirlpool.preset(), &legacy);
            assert_eq!(stdout, format!("WHIRLPOOL(stdin)= {WHIRLPOOL_ABC}\n"));
            let (alone, _) = run_in("md4", md4.preset(), &[]);
            assert!(matches!(
                alone,
                Err(Error::Reported {
                    code: DGST_FAILED,
                    ..
                })
            ));
        }
        DigestNameTable::Never => {
            assert_eq!(stdout, sha256_abc);
            assert_eq!(default, Ok(()));
            assert_eq!((sha1, sha1_stdout.as_str()), (Ok(()), sha1_abc));
            assert_eq!(sha256_legacy, Ok(()));
            assert_eq!(
                sha256_stdout,
                format!("SHA2-256(stdin)= {SHA256_ABC}\n")
            );
            assert_eq!(hmac, Ok(()));
            // HMAC-SHA256 of `abc` under the key `k`, as OpenSSL 4.1 gives
            // it: no key type on standard input.
            assert_eq!(
                hmac_stdout,
                "SHA256(stdin)= 342e519ce0ad6c03a36b98eeb3f1d130db4813b9\
                 df4d1160eda488d712dc78ee\n"
            );
        }
    }
}

/// `-provider-path`: the providers loaded load the same, before or after
/// it, and, alone, it counts as a provider option, so a legacy digest named
/// without its provider is unknown on every line.
#[test]
fn provider_path() {
    let run_in = |name: &str, preset: Preset, args: &[&str]| {
        let mut world = Fixture::default().with_stdin(b"abc".to_vec());
        let mut out = Outputs::default();
        let result = run(name, preset, &os(args), &mut world, &mut out);
        (result, String::from_utf8(out.stdout_bytes()).unwrap())
    };
    let md4_abc = format!("MD4(stdin)= {MD4_ABC}\n");
    let path = "/nonexistent";
    for args in [
        &["-provider-path", path, "-provider", "legacy", "-md4"][..],
        &["-provider", "legacy", "-provider-path", path, "-md4"][..],
        &["-provider-path", "", "-provider", "legacy", "-md4"][..],
    ] {
        assert_eq!(
            run_in("dgst", Preset::Nothing, args),
            (Ok(()), md4_abc.clone()),
            "{args:?}"
        );
    }
    assert_eq!(
        run_in("dgst", Preset::Nothing, &["-provider-path", path, "-sha1"]),
        (
            Ok(()),
            "SHA1(stdin)= a9993e364706816aba3e25717850c26c9cd0d89d\n".into()
        )
    );
    let (alone, stdout) =
        run_in("dgst", Preset::Nothing, &["-provider-path", path, "-md4"]);
    assert_eq!(
        (alone, stdout),
        (Err(args::unknown_digest("dgst", "md4")), String::new())
    );
    let md4 = Shortcut::Legacy(LegacyAlgorithm::Md4);
    let (shortcut, stdout) =
        run_in("md4", md4.preset(), &["-provider-path", path]);
    match Line::DIGEST_NAME_TABLE {
        DigestNameTable::WithoutProviderOptions => assert_eq!(
            (shortcut, stdout),
            (Err(args::unknown_digest("md4", "md4")), String::new())
        ),
        DigestNameTable::Never => assert_eq!(
            (shortcut, stdout),
            (Ok(()), format!("SHA256(stdin)= {SHA256_ABC}\n"))
        ),
    }
}
