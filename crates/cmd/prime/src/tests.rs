//! `prime` against known primes and composites, the formats OpenSSL writes,
//! the reading of `-in`'s lines, and the properties of generated primes.

use std::ffi::OsString;

use baldssl_cli::error::Error;
use baldssl_crypto::randomness::SeededRandomness;
use baldssl_math::{
    algebra::natural::NaturalVartime,
    bignum::{
        BigUint,
        prime::{Primality, PrimalityVartime},
    },
    numeral::{FromDecimal, FromHex},
};
use proptest::prelude::*;

use baldssl_cli::{
    line::{Apps as _, Line, PrimeMissingNumbers, PrimeUnreadable, PrimeValue},
    outputs::Outputs,
    world::Fixture,
};

use super::{Base, FileLine, LINE_READ, file_lines, run};

/// What `prime` writes on standard output and standard error for `args`,
/// and how it ends.
fn prime(args: &[&str]) -> (String, String, Result<(), Error>) {
    prime_in(args, &mut Fixture::default())
}

/// As [`prime`], in `world`.
fn prime_in(
    args: &[&str],
    world: &mut Fixture,
) -> (String, String, Result<(), Error>) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut out = Outputs::default();
    let result = run(&args, world, &mut out);
    (
        String::from_utf8(out.stdout_bytes()).unwrap(),
        String::from_utf8(out.stderr_bytes()).unwrap(),
        result,
    )
}

/// The exit of a failure that `apps/prime.c` reports itself.
fn failed() -> Result<(), Error> {
    Err(Error::Reported {
        code: 1,
        output: Vec::new(),
    })
}

/// Primes and composites, with what OpenSSL 3.5.10 wrote for each: the
/// Carmichael numbers below 10^4, and one past 2^31, are composite.
#[test]
fn known_numbers() {
    let (out, err, result) = prime(&[
        "0",
        "1",
        "2",
        "3",
        "4",
        "97",
        "00013",
        "561",
        "1105",
        "1729",
        "3215031751",
    ]);
    assert_eq!(result, Ok(()));
    assert_eq!(err, "");
    assert_eq!(
        out,
        "0 (0) is not prime\n1 (1) is not prime\n2 (2) is prime\n\
         3 (3) is prime\n4 (4) is not prime\n61 (97) is prime\n\
         D (00013) is prime\n231 (561) is not prime\n\
         451 (1105) is not prime\n6C1 (1729) is not prime\n\
         BFA17DC7 (3215031751) is not prime\n"
    );
    let (out, _, result) = prime(&["-hex", "ff", "1F", "00a"]);
    assert_eq!(result, Ok(()));
    assert_eq!(
        out,
        "FF (ff) is not prime\n1F (1F) is prime\nA (00a) is not prime\n"
    );
}

/// A number that cannot be read is reported, and the lines either stop
/// there or go on ([`Line::PRIME_UNREADABLE`]); 3.0 reads `12a` as 12
/// ([`Line::PRIME_VALUE`]).
#[test]
fn unreadable_numbers() {
    let (out, err, result) = prime(&["7", "12a", "11"]);
    match (Line::PRIME_VALUE, Line::PRIME_UNREADABLE) {
        (PrimeValue::Prefix, _) => {
            assert_eq!(err, "");
            assert_eq!(
                out,
                "7 (7) is prime\nC (12a) is not prime\nB (11) is prime\n"
            );
            assert_eq!(result, Ok(()));
        }
        (PrimeValue::Whole, PrimeUnreadable::Stops) => {
            assert_eq!(err, "Failed to process value (12a)\n");
            assert_eq!(out, "7 (7) is prime\n");
            assert_eq!(result, failed());
        }
        (PrimeValue::Whole, PrimeUnreadable::Skipped) => {
            assert_eq!(err, "Failed to process value (12a)\n");
            assert_eq!(out, "7 (7) is prime\nB (11) is prime\n");
            assert_eq!(result, Ok(()));
        }
    }
}

/// Without a number, the hint, after the line's message
/// ([`Line::PRIME_MISSING_NUMBERS`]).
#[test]
fn no_number() {
    let (_, err, result) = prime(&[]);
    match Line::PRIME_MISSING_NUMBERS {
        PrimeMissingNumbers::HintOnly => {
            assert_eq!(err, "");
            assert_eq!(
                result,
                Err(Error::Usage("Use -help for summary.".into()))
            );
        }
        PrimeMissingNumbers::Said => {
            assert_eq!(
                err,
                "Missing number (s) to check\nprime: Use -help for summary.\n"
            );
            assert_eq!(result, failed());
        }
    }
}

/// `BN_bn2hex` writes whole bytes in upper case, `BN_bn2dec` decimal.
#[test]
fn generated_formats() {
    let n = |hex| BigUint::from_hex(hex).unwrap();
    assert_eq!(Base::Hexadecimal.write(&n("d")), "0D");
    assert_eq!(Base::Hexadecimal.write(&n("f29")), "0F29");
    assert_eq!(
        Base::Hexadecimal.write(&n("e90c4823801229cf")),
        "E90C4823801229CF"
    );
    assert_eq!(Base::Decimal.write(&n("f29")), "3881");
}

/// The errors of `-generate`, with OpenSSL's messages.
#[test]
fn generation_errors() {
    let (_, err, result) = prime(&["-generate"]);
    assert_eq!(
        (err.as_str(), result),
        ("Specify the number of bits.\n", failed())
    );
    for args in [
        &["-generate", "-bits", "1"][..],
        &["-generate", "-safe", "-bits", "5"],
    ] {
        let (out, err, result) = prime(args);
        assert_eq!(out, "", "{args:?}");
        assert_eq!(err, "Failed to generate prime.\n", "{args:?}");
        assert_eq!(result, failed(), "{args:?}");
    }
    let (_, _, result) = prime(&["-generate", "-bits", "abc"]);
    assert_eq!(
        result,
        Err(Error::Usage(
            "Can't parse \"abc\" as a number\nprime: Use -help for summary."
                .into()
        ))
    );
    let (_, _, result) = prime(&["-generate", "-bits", "-3"]);
    assert_eq!(
        result,
        Err(Error::Usage(
            "Non-positive number \"-3\" for option -bits\nprime: Use -help \
             for summary."
                .into()
        ))
    );
}

/// The lines `-in` reads: each cut at its first character that is not a
/// hexadecimal digit; a line that fills the buffer without its newline is
/// too long, and skipped with the full reads after it.
#[test]
fn lines_of_a_file() {
    assert_eq!(
        file_lines(b"7\n12a\n\n11 x\nff\n13"),
        [
            FileLine::Number(b"7"),
            FileLine::Number(b"12a"),
            FileLine::Number(b""),
            FileLine::Number(b"11"),
            FileLine::Number(b"ff"),
            FileLine::Number(b"13"),
        ]
    );
    let mut long = vec![b'1'; 5000];
    long.extend_from_slice(b"\n7\n");
    assert_eq!(
        file_lines(&long),
        [FileLine::TooLong, FileLine::Number(b"7")]
    );
    // A line of exactly the buffer, newline included, fits.
    let mut fits = vec![b'3'; LINE_READ - 1];
    fits.push(b'\n');
    assert_eq!(
        file_lines(&fits),
        [FileLine::Number(&fits[..LINE_READ - 1])]
    );
    assert_eq!(file_lines(b""), []);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// A generated prime has exactly the bits asked for, its top two set
    /// (as `BN_generate_prime_ex` draws its candidates), and is prime; a
    /// safe one has `(p - 1) / 2` prime too. Its decimal output reads back.
    #[test]
    fn generated_primes(bits in 6usize..96, safe in any::<bool>(), seed in any::<u64>()) {
        let bits_arg = bits.to_string();
        let mut args = vec!["-generate", "-bits", bits_arg.as_str()];
        if safe {
            args.push("-safe");
        }
        let mut seed_bytes = [0u8; 32];
        seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
        let mut world = Fixture::default().with_seed(&seed_bytes);
        let (out, err, result) = prime_in(&args, &mut world);
        prop_assert_eq!(result, Ok(()));
        prop_assert_eq!(err, "");
        let p = BigUint::from_decimal(out.trim_end()).unwrap();
        prop_assert_eq!(p.bits(), bits);
        let mut randomness = SeededRandomness::numbered(seed);
        let mut check = |n: &BigUint| {
            n.check_prime_vartime(|b| baldssl_crypto::randomness::Randomness::fill(&mut randomness, b))
                .unwrap()
        };
        prop_assert_eq!(check(&p), Primality::ProbablyPrime);
        if safe {
            let half = p.shr_vartime(1);
            prop_assert_eq!(check(&half), Primality::ProbablyPrime);
        }
    }
}
