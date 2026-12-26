//! The options of `pkey`: what each sets, and what is refused.

use std::ffi::OsString;

use baldssl_cli::{error::Error, outputs::Outputs, world::Fixture};
use baldssl_core::{encoding::Decodable, pem::Pem as _};
use baldssl_crypto::randomness::SeededRandomness;
use baldssl_os::Access;
use baldssl_pkey::{Algorithm, AnyPrivateKey, Pkey};

use super::{Check, Checked, Key, Text, Written, parse_options, run};

/// The `RSAPrivateKey` of `n = 35 * 11`, `e = 3`, whose parts agree and
/// whose first factor is composite: 0, 385, 3, 57, 35, 11, 23, 7, 16.
const COMPOSITE_FACTOR: &[u8] = &[
    0x30, 0x1c, 0x02, 0x01, 0x00, 0x02, 0x02, 0x01, 0x81, 0x02, 0x01, 0x03,
    0x02, 0x01, 0x39, 0x02, 0x01, 0x23, 0x02, 0x01, 0x0b, 0x02, 0x01, 0x17,
    0x02, 0x01, 0x07, 0x02, 0x01, 0x10,
];
/// The same of `n = 17 * 11`, whose factors are prime: 0, 187, 3, 27, 17,
/// 11, 11, 7, 14.
const PRIME_FACTORS: &[u8] = &[
    0x30, 0x1c, 0x02, 0x01, 0x00, 0x02, 0x02, 0x00, 0xbb, 0x02, 0x01, 0x03,
    0x02, 0x01, 0x1b, 0x02, 0x01, 0x11, 0x02, 0x01, 0x0b, 0x02, 0x01, 0x0b,
    0x02, 0x01, 0x07, 0x02, 0x01, 0x0e,
];

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn options(v: &[&str]) -> super::Options {
    parse_options(&os(v)).unwrap().unwrap()
}

#[test]
fn defaults() {
    let o = options(&[]);
    assert_eq!(
        (o.written, o.text, o.check),
        (Written::AsRead, Text::Nothing, Check::Skipped)
    );
}

/// `-noout` wins over `-pubout`; `-pubin` implies `-pubout` and public
/// text, as in OpenSSL's pkey.c.
#[test]
fn implications() {
    assert_eq!(options(&["-pubout"]).written, Written::Public);
    let o = options(&["-pubin", "-text"]);
    assert_eq!((o.written, o.text), (Written::Public, Text::Public));
    assert_eq!(options(&["-pubin", "-noout"]).written, Written::Nothing);
    assert_eq!(options(&["-pubin"]).text, Text::Nothing);
    assert_eq!(options(&["-pubcheck"]).check, Check::Public);
    assert_eq!(options(&["-check"]).check, Check::Key);
}

/// `-pubout` with `-text` prints the public key only, also under `-noout`,
/// which hides what `-pubout` writes, wherever each is given.
#[test]
fn public_output_has_public_text() {
    for given in [
        ["-pubout", "-noout", "-text"],
        ["-noout", "-pubout", "-text"],
        ["-text", "-noout", "-pubout"],
        ["-noout", "-text", "-pubout"],
    ] {
        let o = options(&given);
        let exp_outputs = (Written::Nothing, Text::Public);
        assert_eq!((o.written, o.text), exp_outputs, "{given:?}");
    }
    let o = options(&["-noout", "-text"]);
    assert_eq!((o.written, o.text), (Written::Nothing, Text::AsRead));
}

/// The output is its owner's only exactly when it has the private key, as
/// the key or as text.
#[test]
fn private_output_is_the_owners() {
    for (given, exp_access) in [
        (&[][..], Access::OwnerOnly),
        (&["-text"], Access::OwnerOnly),
        (&["-text_pub"], Access::OwnerOnly),
        (&["-noout", "-text"], Access::OwnerOnly),
        (&["-noout"], Access::Default),
        (&["-noout", "-text_pub"], Access::Default),
        (&["-noout", "-text", "-text_pub"], Access::Default),
        (&["-pubout"], Access::Default),
        (&["-pubout", "-text"], Access::Default),
        (&["-pubin"], Access::Default),
        (&["-pubin", "-noout", "-text"], Access::Default),
    ] {
        let access = options(given).access();
        assert_eq!(access, exp_access, "{given:?}");
    }
}

/// `-check` wins over `-pubcheck` in either order; with `-pubin` the public
/// key is checked, whichever is given and wherever `-pubin` is.
#[test]
fn check_orders() {
    for (given, exp_check) in [
        (&["-check", "-pubcheck"][..], Check::Key),
        (&["-pubcheck", "-check"], Check::Key),
        (&["-pubin", "-check"], Check::Public),
        (&["-check", "-pubin"], Check::Public),
        (&["-pubin", "-pubcheck"], Check::Public),
        (&["-pubin"], Check::Skipped),
    ] {
        let check = options(given).check;
        assert_eq!(check, exp_check, "{given:?}");
    }
}

/// What each check finds of each key: an RSA key's factors are tested, its
/// public key's check is refused rather than reported valid, and the other
/// keys are valid once read.
#[test]
fn checked() {
    let composite = Pkey::decode(COMPOSITE_FACTOR).unwrap();
    let prime = Pkey::decode(PRIME_FACTORS).unwrap();
    let ec = Pkey::Typed(
        AnyPrivateKey::generate(
            Algorithm::P256,
            &mut SeededRandomness::numbered(1),
        )
        .unwrap(),
    );
    let rsa_public = Key::Public(prime.public());
    let ec_public = Key::Public(ec.public());
    let [composite, prime, ec] = [composite, prime, ec].map(Key::Private);

    for (key, check, exp_checked) in [
        (&composite, Check::Skipped, Checked::Nothing),
        (&composite, Check::Key, Checked::Invalid),
        (&prime, Check::Key, Checked::Valid),
        (&ec, Check::Key, Checked::Valid),
        (&ec, Check::Public, Checked::Valid),
        (&ec_public, Check::Public, Checked::Valid),
    ] {
        let checked = key
            .checked(check, &mut SeededRandomness::numbered(2))
            .unwrap();
        assert_eq!(checked, exp_checked, "{check:?}");
    }
    for (key, check) in [
        (&prime, Check::Public),
        (&rsa_public, Check::Public),
        (&rsa_public, Check::Key),
    ] {
        let refused = key.checked(check, &mut SeededRandomness::numbered(3));
        assert_eq!(
            refused.err(),
            Some(Error::Library(baldssl_core::Error::unsupported(
                "pkey: the check of an RSA public key"
            ))),
            "{check:?}"
        );
    }
}

/// The sticky options give the same result in every order: the maximum of
/// what each asks for.
#[test]
fn option_orders() {
    for (orders, written, text) in [
        (
            [["-pubout", "-noout"], ["-noout", "-pubout"]],
            Written::Nothing,
            Text::Nothing,
        ),
        (
            [["-text", "-text_pub"], ["-text_pub", "-text"]],
            Written::AsRead,
            Text::Public,
        ),
        (
            [["-text", "-pubout"], ["-pubout", "-text"]],
            Written::Public,
            Text::Public,
        ),
    ] {
        for order in orders {
            let o = options(&order);
            assert_eq!((o.written, o.text), (written, text), "{order:?}");
        }
    }
}

#[test]
fn refused() {
    for option in [&["-passin", "pass:x"][..], &["-traditional"]] {
        assert_eq!(
            parse_options(&os(option)).err(),
            Some(Error::Library(baldssl_core::Error::unsupported(format!(
                "pkey {}",
                option[0]
            )))),
            "{option:?}"
        );
    }
    assert_eq!(
        parse_options(&os(&["-outform", "XML"])).err(),
        Some(Error::Usage(String::from(
            "Bad format \"XML\"\npkey: Invalid format \"XML\" for option -outform\npkey: Use -help for summary."
        )))
    );
    assert!(parse_options(&os(&["-help"])).unwrap().is_none());
}

/// What `pkey` writes for `args` in `world`, or its error.
fn pkey_in(args: &[&str], world: &mut Fixture) -> Result<Vec<u8>, Error> {
    let mut out = Outputs::default();
    run(&os(args), world, &mut out).map(|()| out.stdout_bytes())
}

/// `pkey` reads its key through its world: from standard input without
/// `-in`, from the file `-in` names, and a missing file is reported as
/// missing; it writes the key back as read, and `-pubout` its public key.
#[test]
fn reads_through_its_world() {
    let mut randomness = SeededRandomness::new(&[3; 32]).unwrap();
    let key = AnyPrivateKey::generate(Algorithm::P256, &mut randomness)
        .unwrap()
        .to_pem();
    let world = || {
        Fixture::default()
            .with_file("key.pem", key.as_bytes())
            .with_stdin(key.as_bytes())
    };
    assert_eq!(pkey_in(&[], &mut world()).unwrap(), key.as_bytes());
    assert_eq!(
        pkey_in(&["-in", "key.pem"], &mut world()).unwrap(),
        key.as_bytes()
    );
    let public = pkey_in(&["-pubout"], &mut world()).unwrap();
    assert!(public.starts_with(b"-----BEGIN PUBLIC KEY-----\n"));
    assert_eq!(
        pkey_in(&["-in", "missing.pem"], &mut world()).err(),
        Some(Error::NotFound {
            path: "missing.pem".into()
        })
    );
}
