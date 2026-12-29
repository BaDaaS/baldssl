//! `pkeyutl -derive`: its options, its checks, and what it writes, on the
//! keys of RFC 7748's Diffie-Hellman example (section 6.1).

use std::{ffi::OsString, path::PathBuf};

use baldssl_cli::{
    args::opthelp,
    error::{Error, Result},
    line::{Apps as _, Line, PeerKeyOption, PeerTypeCheck, PublicKeyLoading},
    outputs::{Effect, Outputs},
    world::Fixture,
};
use baldssl_core::{hex, pem::Pem as _};
use baldssl_pkey::{Algorithm, AnyPrivateKey, PublicKey};
use baldssl_test_utils::hex as from_hex;

use super::{
    KeyInput, MISSING_PEER, NO_PEER_KEY, NO_PRIVATE_KEY, Operation,
    PEER_WITHOUT_DERIVE, Written, parse_options, run,
};

/// Alice's and Bob's private keys in RFC 7748's X25519 example, and the
/// secret they share.
const ALICE: &str =
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const BOB: &str =
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const SHARED: &str =
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn options(v: &[&str]) -> super::Options {
    parse_options(&os(v)).unwrap().unwrap()
}

#[test]
fn defaults_and_last_wins() {
    let o = options(&[]);
    assert_eq!(
        (o.operation, o.key_input, o.written),
        (Operation::Sign, KeyInput::Private, Written::Raw)
    );
    assert_eq!(options(&["-derive", "-sign"]).operation, Operation::Sign);
    assert_eq!(options(&["-sign", "-derive"]).operation, Operation::Derive);
    assert_eq!(
        options(&["-pubin", "-certin"]).key_input,
        KeyInput::Certificate
    );
    assert_eq!(options(&["-certin", "-pubin"]).key_input, KeyInput::Public);
    assert_eq!(options(&["-hexdump"]).written, Written::HexDump);
    assert!(parse_options(&os(&["-help"])).unwrap().is_none());
}

#[test]
fn refused() {
    for option in [
        &["-passin", "pass:x"][..],
        &["-rawin"],
        &["-digest", "sha256"],
        &["-pkeyopt", "x:y"],
        &["-kdf", "HKDF"],
        &["-kdflen", "32"],
        &["-asn1parse"],
        &["-rev"],
        &["-sigfile", "s"],
    ] {
        assert_eq!(
            parse_options(&os(option)).err(),
            Some(Error::Library(baldssl_core::Error::unsupported(format!(
                "pkeyutl {}",
                option[0]
            )))),
            "{option:?}"
        );
    }
    assert_eq!(
        parse_options(&os(&["-peerform", "XML"])).err(),
        Some(Error::Usage(String::from(
            "Bad format \"XML\"\npkeyutl: Invalid format \"XML\" for option -peerform\npkeyutl: Use -help for summary."
        )))
    );
}

/// The checks of the options, in OpenSSL's order, by the release line.
#[test]
fn checks() {
    let missing_peer = match Line::PKEYUTL_PEER_OPTION {
        PeerKeyOption::Checked => Some(MISSING_PEER),
        PeerKeyOption::Inverted => None,
    };
    let peer_without_derive = match Line::PKEYUTL_PEER_OPTION {
        PeerKeyOption::Checked => PEER_WITHOUT_DERIVE,
        PeerKeyOption::Inverted => NO_PEER_KEY,
    };
    for (args, exp_refusal) in [
        (&["-derive", "-peerkey", "p"][..], Some(NO_PRIVATE_KEY)),
        (&["-derive", "-inkey", "k"], missing_peer),
        (&["-inkey", "k", "-peerkey", "p"], Some(peer_without_derive)),
        (&["-derive", "-inkey", "k", "-peerkey", "p"], None),
        (&["-sign", "-inkey", "k"], None),
    ] {
        let o = options(args);

        let checked = o.check().map(|_| ());

        let exp = exp_refusal
            .map_or(Ok(()), |line| Err(opthelp(super::COMMAND, Some(line))));
        assert_eq!(checked, exp, "{args:?}");
    }
}

/// The files of a test's world, by name.
type Files = Vec<(&'static str, Vec<u8>)>;

/// The files `(name, contents)` of a test's world; the test's name is
/// kept for the reader.
fn scratch(_test: &str, files: &[(&'static str, Vec<u8>)]) -> Files {
    files.to_vec()
}

/// A private key of `algorithm` from `secret`, in PEM.
fn private_pem(algorithm: Algorithm, secret: &[u8]) -> Vec<u8> {
    let key = AnyPrivateKey::from_secret(algorithm, secret).unwrap();
    key.to_pem().into_bytes()
}

/// The public key of a private key of `algorithm` from `secret`, in PEM.
fn public_pem(algorithm: Algorithm, secret: &[u8]) -> Vec<u8> {
    let key = AnyPrivateKey::from_secret(algorithm, secret).unwrap();
    PublicKey::from(&key).to_pem().into_bytes()
}

/// What `run` gives: the result, standard output, standard error, and
/// the files written.
struct Ran {
    result: Result<()>,
    stdout: Vec<u8>,
    stderr: String,
    files: Vec<(PathBuf, Vec<u8>)>,
}

fn run_in(dir: &Files, args: &[&str]) -> Ran {
    let raw: Vec<OsString> = args
        .iter()
        .map(|a| OsString::from(a.strip_prefix('@').unwrap_or(a)))
        .collect();
    let mut world = dir
        .iter()
        .fold(Fixture::default(), |world, (name, contents)| {
            world.with_file(*name, contents.clone())
        });
    let mut out = Outputs::default();
    let result = run(&raw, &mut world, &mut out);
    let files = out
        .effects()
        .iter()
        .filter_map(|e| match e {
            Effect::File { path, bytes, .. } => {
                Some((path.clone(), bytes.clone()))
            }
            Effect::Stdout(_) | Effect::Stderr(_) | Effect::Random { .. } => {
                None
            }
        })
        .collect();
    Ran {
        result,
        stdout: out.stdout_bytes(),
        stderr: String::from_utf8(out.stderr_bytes()).unwrap(),
        files,
    }
}

fn failed(ran: &Ran) -> bool {
    matches!(ran.result, Err(Error::Reported { code: 1, .. }))
}

#[test]
fn derives_as_rfc7748() {
    let dir = scratch(
        "derives",
        &[
            (
                "alice.pem",
                private_pem(Algorithm::X25519, &from_hex(ALICE)),
            ),
            ("bob.pub", public_pem(Algorithm::X25519, &from_hex(BOB))),
            ("bob.pem", private_pem(Algorithm::X25519, &from_hex(BOB))),
        ],
    );
    let exp_shared = from_hex(SHARED);
    let exp_dump = hex::dump(&exp_shared);

    let raw = run_in(
        &dir,
        &["-derive", "-inkey", "@alice.pem", "-peerkey", "@bob.pub"],
    );
    let dumped = run_in(
        &dir,
        &[
            "-derive",
            "-inkey",
            "@alice.pem",
            "-peerkey",
            "@bob.pub",
            "-hexdump",
        ],
    );
    let to_file = run_in(
        &dir,
        &[
            "-derive",
            "-inkey",
            "@alice.pem",
            "-peerkey",
            "@bob.pub",
            "-out",
            "@secret.bin",
        ],
    );

    assert!(raw.result.is_ok());
    assert_eq!(raw.stdout, exp_shared);
    assert_eq!(dumped.stdout, exp_dump);
    assert_eq!(
        to_file.files,
        [(PathBuf::from("secret.bin"), exp_shared.clone())]
    );
    assert_eq!(to_file.stdout, b"");
}

/// From 3.5, the peer's file may hold its private key; 3.0 reads a public
/// key only.
#[test]
fn peer_private_key() {
    let dir = scratch(
        "peer-private",
        &[
            (
                "alice.pem",
                private_pem(Algorithm::X25519, &from_hex(ALICE)),
            ),
            ("bob.pem", private_pem(Algorithm::X25519, &from_hex(BOB))),
        ],
    );

    let ran = run_in(
        &dir,
        &["-derive", "-inkey", "@alice.pem", "-peerkey", "@bob.pem"],
    );

    match Line::PUBLIC_KEY_LOADING {
        PublicKeyLoading::PrivateFallback => {
            assert_eq!(ran.stdout, from_hex(SHARED));
        }
        PublicKeyLoading::PublicOnly => {
            assert!(failed(&ran));
            assert!(
                ran.stderr.ends_with("pkeyutl: Error setting up peer key\n")
            );
        }
    }
}

#[test]
fn refusals() {
    let ed25519 = vec![7; 32];
    let x448 = vec![9; 56];
    let dir = scratch(
        "refusals",
        &[
            (
                "alice.pem",
                private_pem(Algorithm::X25519, &from_hex(ALICE)),
            ),
            ("ed.pem", private_pem(Algorithm::Ed25519, &ed25519)),
            ("ed.pub", public_pem(Algorithm::Ed25519, &ed25519)),
            ("x448.pub", public_pem(Algorithm::X448, &x448)),
            ("garbage.pem", b"garbage".to_vec()),
        ],
    );
    let key_failure = format!("pkeyutl: {}\n", Line::PKEYUTL_KEY_FAILURE);
    let mismatch = match Line::PKEYUTL_PEER_TYPE {
        PeerTypeCheck::Named => {
            "Type of peer public key: X448 does not match type of private \
             key: X25519\npkeyutl: Error setting up peer key\n"
        }
        PeerTypeCheck::Library => "pkeyutl: Error setting up peer key\n",
    };

    let signing_key = run_in(
        &dir,
        &["-derive", "-inkey", "@ed.pem", "-peerkey", "@nope.pub"],
    );
    let public_input = run_in(
        &dir,
        &[
            "-derive",
            "-inkey",
            "@nope.pem",
            "-pubin",
            "-peerkey",
            "@ed.pub",
        ],
    );
    let garbage = run_in(
        &dir,
        &["-derive", "-inkey", "@garbage.pem", "-peerkey", "@ed.pub"],
    );
    let mismatched = run_in(
        &dir,
        &["-derive", "-inkey", "@alice.pem", "-peerkey", "@x448.pub"],
    );
    let missing_peer = run_in(
        &dir,
        &["-derive", "-inkey", "@alice.pem", "-peerkey", "@nope.pub"],
    );

    assert!(failed(&signing_key));
    assert_eq!(signing_key.stderr, "pkeyutl: Error initializing context\n");
    assert!(failed(&public_input));
    assert_eq!(
        public_input.stderr,
        format!("A private key is needed for this operation\n{key_failure}")
    );
    assert!(failed(&garbage));
    assert!(garbage.stderr.ends_with(&key_failure), "{}", garbage.stderr);
    assert!(failed(&mismatched));
    assert_eq!(mismatched.stderr, mismatch);
    assert!(failed(&missing_peer));
    assert!(
        missing_peer
            .stderr
            .ends_with("nope.pub\npkeyutl: Error setting up peer key\n"),
        "{}",
        missing_peer.stderr
    );
}

/// A peer key of small order (the u-coordinate 0): the derivation fails,
/// after the output file is created, empty.
#[test]
fn small_order_peer() {
    // SubjectPublicKeyInfo { id-X25519 (1.3.101.110), BIT STRING of 32
    // zero bytes }, RFC 8410 section 4, DER.
    let mut zero_spki = from_hex("302a300506032b656e032100");
    zero_spki.extend([0; 32]);
    let dir = scratch(
        "small-order",
        &[
            (
                "alice.pem",
                private_pem(Algorithm::X25519, &from_hex(ALICE)),
            ),
            ("zero.der", zero_spki),
        ],
    );

    let ran = run_in(
        &dir,
        &[
            "-derive",
            "-inkey",
            "@alice.pem",
            "-peerkey",
            "@zero.der",
            "-peerform",
            "DER",
            "-out",
            "@secret.bin",
        ],
    );

    assert!(failed(&ran));
    assert_eq!(ran.stderr, "Key derivation failed\n");
    assert_eq!(ran.files, [(PathBuf::from("secret.bin"), Vec::new())]);
}

#[test]
fn unsupported() {
    let p256 = vec![5; 32];
    let dir = scratch(
        "unsupported",
        &[
            ("ec.pem", private_pem(Algorithm::P256, &p256)),
            ("ec.pub", public_pem(Algorithm::P256, &p256)),
        ],
    );

    let ecdh = run_in(
        &dir,
        &["-derive", "-inkey", "@ec.pem", "-peerkey", "@ec.pub"],
    );
    let signing = run_in(&dir, &["-inkey", "@ec.pem"]);

    assert_eq!(
        ecdh.result.err(),
        Some(Error::Library(baldssl_core::Error::unsupported(
            "pkeyutl -derive with P256 keys"
        )))
    );
    assert_eq!(
        signing.result.err(),
        Some(Error::Library(baldssl_core::Error::unsupported(
            "pkeyutl -sign"
        )))
    );
}
