//! `enc` and `base64` as commands: options, encoding, and the errors.

use std::ffi::OsString;

use baldssl_core::Error;
use proptest::prelude::*;

use super::{Layout, Name, encode, run};
use baldssl_cli::outputs::Outputs;

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn run_to_outputs(name: Name, v: &[&str]) -> Result<Outputs, Error> {
    let mut out = Outputs::default();
    run(name, &os(v), &mut out).map(|()| out)
}

/// Encoding as OpenSSL writes it: nothing for nothing, 64 characters a
/// line with a newline after each, and with `-A` one line without one.
/// The expected bytes are `openssl base64`'s.
#[test]
fn encoding() {
    assert_eq!(encode(b"", Layout::Lines), b"");
    assert_eq!(encode(b"", Layout::OneLine), b"");
    assert_eq!(encode(b"abc", Layout::Lines), b"YWJj\n");
    assert_eq!(encode(b"abc", Layout::OneLine), b"YWJj");
    assert_eq!(encode(b"a", Layout::Lines), b"YQ==\n");
    assert_eq!(encode(b"ab", Layout::Lines), b"YWI=\n");
    let long = encode(&[0u8; 48], Layout::Lines);
    assert_eq!(long, [vec![b'A'; 64], vec![b'\n']].concat());
    let longer = encode(&[0u8; 49], Layout::Lines);
    assert_eq!(longer, [&[b'A'; 64][..], b"\nAA==\n"].concat());
}

proptest! {
    /// In lines, every line but the last has 64 characters, the last at
    /// most 64, and the output ends with a newline; with `-A` there is no
    /// newline at all.
    #[test]
    fn line_lengths(data in prop::collection::vec(any::<u8>(), 1..5000)) {
        let lines = encode(&data, Layout::Lines);
        prop_assert_eq!(lines.last(), Some(&b'\n'));
        let split: Vec<&[u8]> = lines[..lines.len() - 1].split(|&b| b == b'\n').collect();
        let (last, full) = split.split_last().unwrap();
        prop_assert!(full.iter().all(|l| l.len() == 64));
        prop_assert!(!last.is_empty() && last.len() <= 64);
        let one = encode(&data, Layout::OneLine);
        prop_assert!(!one.contains(&b'\n'));
        prop_assert_eq!(one.len(), data.len().div_ceil(3) * 4);
    }
}

/// The two commands: `base64` encodes by default, `enc` copies unless
/// `-a` or `-base64`; of `-e` and `-d` the last wins.
#[test]
fn commands() {
    let stdin_free = |name, args: &[&str]| {
        run_to_outputs(name, args).map(|o| o.stdout_bytes())
    };
    // Without `-in` the input is standard input, which a test cannot give,
    // so the input is a file of its own.
    let path = std::env::temp_dir()
        .join(format!("baldssl-enc-commands-{}.txt", std::process::id()));
    std::fs::write(&path, b"abc, and some more bytes to encode\n").unwrap();
    let abc = path.to_str().unwrap();
    let expected_b64 = encode(&std::fs::read(abc).unwrap(), Layout::Lines);
    assert_eq!(
        stdin_free(Name::Base64, &["-in", abc]).unwrap(),
        expected_b64
    );
    assert_eq!(
        stdin_free(Name::Enc, &["-a", "-in", abc]).unwrap(),
        expected_b64
    );
    assert_eq!(
        stdin_free(Name::Enc, &["-base64", "-in", abc]).unwrap(),
        expected_b64
    );
    assert_eq!(
        stdin_free(Name::Enc, &["-in", abc]).unwrap(),
        std::fs::read(abc).unwrap()
    );
    assert_eq!(
        stdin_free(Name::Base64, &["-d", "-e", "-in", abc]).unwrap(),
        expected_b64
    );
    assert_eq!(
        stdin_free(Name::Base64, &["-A", "-in", abc]).unwrap(),
        encode(&std::fs::read(abc).unwrap(), Layout::OneLine)
    );
    std::fs::remove_file(&path).unwrap();
}

/// `-help`, the unsupported options, an unknown option (read as a cipher),
/// an operand, and a missing file.
#[test]
fn errors() {
    let help = run_to_outputs(Name::Base64, &["-help"]).unwrap();
    assert!(
        String::from_utf8(help.stdout_bytes())
            .unwrap()
            .contains("-in")
    );
    for args in [
        &["-k", "pass"][..],
        &["-pbkdf2"],
        &["-K", "00"],
        &["-bufsize", "10"],
        &["-list"],
    ] {
        let err = run_to_outputs(Name::Enc, args).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{args:?}: {err:?}");
    }
    for args in [&["-aes-128-cbc"][..], &["extra"]] {
        let err = run_to_outputs(Name::Base64, args).unwrap_err();
        assert!(matches!(err, Error::Usage(_)), "{args:?}: {err:?}");
    }
    let missing = run_to_outputs(Name::Base64, &["-in", "/nonexistent/x"]);
    assert!(matches!(missing, Err(Error::NotFound { .. })));
}
