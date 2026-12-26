//! `enc` and `base64` as commands: options, encoding, and the errors.

use std::ffi::OsString;

use baldssl_cli::error::Error;
use proptest::prelude::*;

use baldssl_cli::{
    line::{Apps as _, ExtraOperands, Line},
    outputs::Outputs,
    world::Fixture,
};

use super::{Layout, Name, encode, run};

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

/// The file the tests read, and its contents.
const FILE: (&str, &[u8]) =
    ("abc.txt", b"abc, and some more bytes to encode\n");

/// What `name` records on `v`, in a world holding [`FILE`] and with
/// [`FILE`]'s contents on standard input too.
fn run_to_outputs(name: Name, v: &[&str]) -> Result<Outputs, Error> {
    let mut world = Fixture::default()
        .with_file(FILE.0, FILE.1)
        .with_stdin(FILE.1);
    let mut out = Outputs::default();
    run(name, &os(v), &mut world, &mut out).map(|()| out)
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
/// `-a` or `-base64`; of `-e` and `-d` the last wins; without `-in`, the
/// input is standard input.
#[test]
fn commands() {
    let stdout = |name, args: &[&str]| {
        run_to_outputs(name, args)
            .map(|o| o.stdout_bytes())
            .unwrap()
    };
    let (path, contents) = FILE;
    let lines = encode(contents, Layout::Lines);
    assert_eq!(stdout(Name::Base64, &["-in", path]), lines);
    assert_eq!(stdout(Name::Base64, &[]), lines);
    assert_eq!(stdout(Name::Enc, &["-a", "-in", path]), lines);
    assert_eq!(stdout(Name::Enc, &["-base64", "-in", path]), lines);
    assert_eq!(stdout(Name::Enc, &["-in", path]), contents);
    assert_eq!(stdout(Name::Enc, &[]), contents);
    assert_eq!(stdout(Name::Base64, &["-d", "-e", "-in", path]), lines);
    assert_eq!(
        stdout(Name::Base64, &["-A", "-in", path]),
        encode(contents, Layout::OneLine)
    );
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
        assert_eq!(
            err,
            Error::Library(baldssl_core::Error::unsupported(format!(
                "enc {}",
                args[0]
            ))),
            "{args:?}"
        );
    }
    let help = "base64: Use -help for summary.";
    let unknown =
        format!("{}: aes-128-cbc\n{help}", Line::UNKNOWN_CIPHER_MESSAGE);
    let extra = match Line::EXTRA_OPERANDS {
        ExtraOperands::HintOnly => "Use -help for summary.".to_owned(),
        ExtraOperands::Named => format!("Extra option: \"extra\"\n{help}"),
    };
    for (args, message) in
        [(&["-aes-128-cbc"][..], unknown), (&["extra"], extra)]
    {
        let err = run_to_outputs(Name::Base64, args).unwrap_err();
        assert_eq!(err, Error::Usage(message), "{args:?}");
    }
    let missing = run_to_outputs(Name::Base64, &["-in", "/nonexistent/x"]);
    assert_eq!(
        missing.err(),
        Some(Error::NotFound {
            path: "/nonexistent/x".into()
        })
    );
}
