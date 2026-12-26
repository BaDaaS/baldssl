//! Ed25519 and Ed448 against C2SP's [Wycheproof] verification vectors
//! (`ed25519_test.json` and `ed448_test.json` of `testvectors_v1`,
//! unchanged in the fixtures under `wycheproof/eddsa/`).
//!
//! [Wycheproof]: https://github.com/C2SP/wycheproof

use baldssl_math::algebra::encoding::Decodable;
use baldssl_test_utils::{
    fixture, hex,
    json::{self, Value},
};

use super::{
    Ed448Parameters, Ed25519Parameters, EdDSA, EddsaParameters, PublicKey,
    Signature,
};
use crate::signature::Verifier;

/// The flags Wycheproof puts on an `acceptable` case: a public key of small
/// order, or of mixed order (a point of the prime subgroup plus a torsion
/// point), which Wycheproof leaves to the implementation.
const ACCEPTABLE_FLAGS: [&str; 2] =
    ["SmallOrderPublicKey", "MixedOrderPublicKey"];

/// What a case of a Wycheproof file expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    /// The signature verifies.
    Valid,
    /// The signature, or the key, is refused.
    Invalid,
}

impl Expected {
    /// The verdict a case expects: Wycheproof's `valid` and `invalid`, and
    /// for an `acceptable` case OpenSSL's verdict, which is `valid` for
    /// every one: OpenSSL 3.5.10 and 4.1.1 accept the small-order and
    /// mixed-order public keys (3.5's `pkeyutl` refuses the empty message,
    /// a bug of its application, not of its verification).
    fn of(case: &Value) -> Self {
        match case.get("result").str() {
            "valid" => Expected::Valid,
            "invalid" => Expected::Invalid,
            "acceptable" => {
                let flags = case.get("flags").array();
                assert!(
                    flags.iter().all(|f| ACCEPTABLE_FLAGS.contains(&f.str())),
                    "tcId {}: an acceptable case of another kind",
                    case.get("tcId").u64()
                );
                Expected::Valid
            }
            other => panic!("result {other}"),
        }
    }
}

/// baldssl's verdict on a case: the group's public key and the case's
/// signature decode, and the signature verifies the message.
fn verdict<P>(key: &[u8], case: &Value) -> Expected
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]>,
{
    let verified = PublicKey::<P>::decode(key).is_ok_and(|key| {
        Signature::<P>::decode(&hex(case.get("sig").str())).is_ok_and(|s| {
            EdDSA::<P>::verify(&key, &hex(case.get("msg").str()), &s)
        })
    });
    if verified {
        Expected::Valid
    } else {
        Expected::Invalid
    }
}

/// The cases of a Wycheproof file: how many there are, and the `tcId`s
/// whose verdict is not the expected one.
fn run<P>(path: &str) -> (usize, Vec<u64>)
where
    P: EddsaParameters,
    P::Seed: AsMut<[u8]>,
{
    let file = json::parse(&fixture(path));
    let mut cases = 0;
    let mut wrong = Vec::new();
    for group in file.get("testGroups").array() {
        let key = hex(group.get("publicKey").get("pk").str());
        for case in group.get("tests").array() {
            cases += 1;
            if verdict::<P>(&key, case) != Expected::of(case) {
                wrong.push(case.get("tcId").u64());
            }
        }
    }
    (cases, wrong)
}

/// Every Ed25519 case gets its expected verdict: Wycheproof's for the 117
/// valid and 64 invalid ones (malformed or non-canonical keys and
/// signatures, $S \geq \ell$, truncated or extended signatures), and
/// OpenSSL's for the 29 acceptable ones.
#[test]
fn ed25519() {
    let (cases, wrong) =
        run::<Ed25519Parameters>("wycheproof/eddsa/ed25519_test.json");
    assert_eq!(wrong, Vec::<u64>::new());
    assert_eq!(cases, 210, "every case of the file");
}

/// Every Ed448 case gets Wycheproof's verdict: 17 valid and 70 invalid.
#[test]
fn ed448() {
    let (cases, wrong) =
        run::<Ed448Parameters>("wycheproof/eddsa/ed448_test.json");
    assert_eq!(wrong, Vec::<u64>::new());
    assert_eq!(cases, 87, "every case of the file");
}
