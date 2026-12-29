//! `rand`: the forms of its output, its count, and its errors, against
//! what `openssl rand` 3.5.10 and 4.1.1 print.

use std::ffi::OsString;

use baldssl_cli::error::Error;
use baldssl_core::base64;
use baldssl_crypto::randomness::SeededRandomness;
use proptest::prelude::*;

use super::{MAX_BYTES, count, run};
use baldssl_cli::{
    line::{Apps as _, Line, RandOptions},
    outputs::Outputs,
    random::{CHUNK, Form, Newline, RandomOutput},
};

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn stdout(args: &[&str]) -> Vec<u8> {
    let mut out = Outputs::default();
    run(&os(args), &mut out).unwrap();
    out.stdout_bytes()
}

/// The error, and what went to standard error.
fn failure(args: &[&str]) -> (Error, String) {
    let mut out = Outputs::default();
    let err = run(&os(args), &mut out).unwrap_err();
    (err, String::from_utf8(out.stderr_bytes()).unwrap())
}

fn output(count: u64, form: Form) -> Vec<u8> {
    let output = RandomOutput {
        count,
        form,
        newline: Newline::Written,
    };
    let mut randomness = SeededRandomness::new(&[0; 32]).unwrap();
    output
        .chunks(&mut randomness)
        .flat_map(Result::unwrap)
        .collect()
}

/// The count `operand` asks for, or the error and what went to standard
/// error.
fn counted(operand: &str) -> Result<u64, (Error, String)> {
    let mut out = Outputs::default();
    count(&OsString::from(operand), &mut out)
        .map_err(|e| (e, String::from_utf8(out.stderr_bytes()).unwrap()))
}

proptest! {
    /// Raw output is `num` bytes; `-hex` is `2 num` lower-case digits and
    /// a newline; `-base64` decodes to `num` bytes, in lines of at most 64
    /// characters. The lengths cross chunks.
    #[test]
    fn forms(num in 1u64..(3 * 48 * 1024)) {
        let len = usize::try_from(num).unwrap();
        prop_assert_eq!(output(num, Form::Raw).len(), len);
        let hex = output(num, Form::Hex);
        prop_assert_eq!(hex.len(), 2 * len + 1);
        prop_assert_eq!(hex.last(), Some(&b'\n'));
        prop_assert!(
            hex[..2 * len].iter().all(|c| b"0123456789abcdef".contains(c))
        );
        let b64 = output(num, Form::Base64);
        let body = b64.strip_suffix(b"\n").unwrap();
        let lines: Vec<&[u8]> = body.split(|&c| c == b'\n').collect();
        prop_assert!(lines.iter().all(|l| !l.is_empty() && l.len() <= 64));
        prop_assert_eq!(base64::decode(&lines.concat()).unwrap().len(), len);
    }

    /// A count with a suffix is the number times a power of 1024, and a
    /// count that would overflow or pass `2^61 - 1` is refused, never wrapped.
    #[test]
    fn suffixes(num in 1u64..u64::MAX / 2, index in 0usize..4) {
        let (suffix, shift) = [("K", 10), ("M", 20), ("G", 30), ("T", 40)][index];
        let operand = format!("{num}{suffix}");
        let refused = |line: String| {
            Some((
                Error::Reported { code: 1, output: Vec::new() },
                format!("{line}\nrand: Use -help for summary.\n"),
            ))
        };
        match num.checked_shl(shift).filter(|s| s >> shift == num) {
            Some(scaled) if scaled <= MAX_BYTES => {
                prop_assert_eq!(counted(&operand).ok(), Some(scaled));
            }
            Some(_) => prop_assert_eq!(
                counted(&operand).err(),
                refused("Request exceeds max allowed output".into())
            ),
            None => prop_assert_eq!(
                counted(&operand).err(),
                refused(format!("{num} bytes with suffix overflows"))
            ),
        }
    }
}

/// Base64 padding at 1 to 3 bytes, and one line exactly at 48 bytes, then
/// two at 49, as OpenSSL writes them.
#[test]
fn base64_edges() {
    for (num, shape) in [
        (1, &[4][..]),
        (2, &[4]),
        (3, &[4]),
        (48, &[64]),
        (49, &[64, 4]),
    ] {
        let b64 = output(num, Form::Base64);
        let lengths: Vec<usize> = b64
            .strip_suffix(b"\n")
            .unwrap()
            .split(|&c| c == b'\n')
            .map(<[u8]>::len)
            .collect();
        assert_eq!(lengths, shape, "{num}");
    }
    assert!(output(1, Form::Base64).ends_with(b"==\n"));
    assert!(output(2, Form::Base64).ends_with(b"=\n"));
}

/// Without `num`, nothing is written but the newline of `-hex`; of `-hex`
/// and `-base64` the last wins.
#[test]
fn command_line_forms() {
    assert_eq!(stdout(&[]), b"");
    assert_eq!(stdout(&["-hex"]), b"\n");
    assert_eq!(stdout(&["-base64"]), b"");
    assert_eq!(stdout(&["-base64", "-hex", "3"]).len(), 7);
    assert_eq!(stdout(&["-hex", "-base64", "3"]).len(), 5);
    assert_eq!(stdout(&["32"]).len(), 32);
    assert_eq!(stdout(&["010"]).len(), 8, "010 is octal");
}

/// `-n` drops the newline of `-hex` in the line that declares it (4.1),
/// and is an unknown option elsewhere.
#[test]
fn no_newline() {
    match Line::RAND_OPTIONS {
        RandOptions::NoNewline => {
            assert_eq!(stdout(&["-n", "-hex", "3"]).len(), 6);
            assert_eq!(stdout(&["-hex", "-n"]), b"");
        }
        RandOptions::Engine | RandOptions::Neither => {
            let (err, _) = failure(&["-n", "-hex", "3"]);
            assert!(matches!(err, Error::Usage(_)));
        }
    }
}

/// `rand` records what it writes, and the bytes are drawn when the output
/// is: from the same seed the same bytes, from another seed others, and
/// two draws from the operating system differ (a failure has probability
/// `2^-256`).
#[test]
#[allow(
    clippy::disallowed_types,
    reason = "the test checks the operating system's own draws"
)]
fn bytes_follow_the_source() {
    let mut out = Outputs::default();
    run(&os(&["32"]), &mut out).unwrap();
    let seeded = |seed: u8| {
        out.stdout_bytes_from(&mut SeededRandomness::new(&[seed; 32]).unwrap())
    };
    assert_eq!(seeded(1).len(), 32);
    assert_eq!(seeded(1), seeded(1));
    assert_ne!(seeded(1), seeded(2));
    let mut system = baldssl_os::OsRandomness;
    assert_ne!(
        out.stdout_bytes_from(&mut system),
        out.stdout_bytes_from(&mut system)
    );
}

/// Every chunk holds at most [`CHUNK`] drawn bytes, so memory does not
/// grow with the count: across a count of many chunks, no chunk is larger
/// than one chunk's encoding.
#[test]
fn chunks_are_bounded() {
    let output = RandomOutput {
        count: 100 * 48 * 1024 + 7,
        form: Form::Hex,
        newline: Newline::Written,
    };
    let mut randomness = SeededRandomness::new(&[0; 32]).unwrap();
    let mut total = 0;
    for chunk in output.chunks(&mut randomness) {
        let chunk = chunk.unwrap();
        assert!(chunk.len() <= 2 * CHUNK);
        total += chunk.len();
    }
    assert_eq!(total, 2 * (100 * 48 * 1024 + 7) + 1);
}

/// The counts OpenSSL reads, and what it prints for those it refuses,
/// without the command's name where it prints none.
#[test]
fn counts() {
    assert_eq!(counted("1"), Ok(1));
    assert_eq!(counted("1K"), Ok(1024));
    assert_eq!(counted("2M"), Ok(2 << 20));
    assert_eq!(counted("1G"), Ok(1 << 30));
    assert_eq!(counted("1T"), Ok(1 << 40));
    assert_eq!(counted("max"), Ok((1 << 61) - 1));
    assert_eq!(counted("2097151T"), Ok(2_097_151 << 40));
    assert_eq!(
        counted("0x10").map_err(|(_, s)| s).unwrap_err(),
        "Invalid size suffix x10\nrand: Use -help for summary.\n"
    );
    for (operand, stderr) in [
        ("1k", "Invalid size suffix k\n"),
        ("1KB", "Invalid size suffix KB\n"),
        ("1K2", "Invalid size suffix K2\n"),
        ("+5", "Invalid size suffix +5\n"),
        (" 5", "Invalid size suffix  5\n"),
        ("abc", "Invalid size suffix abc\n"),
        (
            "18014398509481984K",
            "18014398509481984 bytes with suffix overflows\n",
        ),
        ("2097152T", "Request exceeds max allowed output\n"),
    ] {
        let (err, seen) = counted(operand).unwrap_err();
        assert!(matches!(err, Error::Reported { code: 1, .. }), "{operand}");
        assert_eq!(seen, format!("{stderr}rand: Use -help for summary.\n"));
    }
    // `opt_long`'s refusals, and a count that is not positive, are usage
    // errors with the command's name.
    for operand in ["0", "00", "", "K", "09", "9223372036854775808"] {
        let (err, seen) = counted(operand).unwrap_err();
        assert!(matches!(err, Error::Usage(_)), "{operand:?}: {err:?}");
        assert_eq!(seen, "");
    }
}

/// A second operand, a negative count (read as an option), and the
/// unsupported options.
#[test]
fn errors() {
    for args in [&["1", "2"][..], &["-5"], &["-bogus", "3"]] {
        let (err, _) = failure(args);
        assert!(matches!(err, Error::Usage(_)), "{args:?}: {err:?}");
    }
    for args in [&["-rand", "f", "3"][..], &["-provider", "p", "3"]] {
        let (err, _) = failure(args);
        assert!(
            matches!(err, Error::Library(baldssl_core::Error::Unsupported(_))),
            "{args:?}: {err:?}"
        );
    }
}
