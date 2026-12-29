//! ML-KEM against NIST's ACVP vectors (key generation, encapsulation,
//! decapsulation and the key checks of FIPS 203 section 7), its rejection
//! rules, and its laws as properties: decapsulation inverts encapsulation,
//! a modified ciphertext gives $J(z \| c)$, and the decoders are inverse to
//! the encoders.

use baldssl_core::encoding::{Decodable, Encodable};
use baldssl_test_utils::{
    array, fixture, hex,
    json::{self, Value},
};
use proptest::prelude::*;

use super::{
    Ciphertext, DecapsulationKey, EncapsulationKey, KEY_SEED_BYTES, MlKem,
    MlKem512, MlKem768, MlKem1024, MlKemError, ParameterSet, SEED_BYTES, Seed,
    WithMlKem, g, j,
};
use crate::{
    hash::{Shake128, Xof},
    lattice::XofStream,
};

/// The test groups of an ACVP file.
fn groups(name: &str) -> Vec<Value> {
    let text = fixture(&format!("acvp/ml-kem/{name}"));
    json::parse(&text).get("testGroups").array().to_vec()
}

/// One ACVP key generation case: the keys of the seed $d \| z$.
fn key_generation<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
>(
    t: &Value,
) {
    let seed = Seed::new(&array(t.get("d").str()), &array(t.get("z").str()));
    let (ek, dk) = MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::key_pair(&seed);
    let id = t.get("tcId").u64();
    assert_eq!(ek.encode(), hex(t.get("ek").str()), "tcId {id}: ek");
    assert_eq!(dk.expose(), hex(t.get("dk").str()), "tcId {id}: dk");
}

/// One ACVP case of the encapsulation and decapsulation file, by the
/// group's function.
fn encapsulation_case<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
>(
    function: &str,
    t: &Value,
) {
    let id = t.get("tcId").u64();
    match function {
        "encapsulation" => {
            let ek = EncapsulationKey::<K, ETA1, ETA1_BYTES, DU, DV>::decode(
                &hex(t.get("ek").str()),
            )
            .unwrap();
            let (key, c) = ek.encapsulate_with(&array(t.get("m").str()));
            assert_eq!(c.encode(), hex(t.get("c").str()), "tcId {id}: c");
            assert_eq!(key.expose(), hex(t.get("k").str()), "tcId {id}: k");
        }
        "decapsulation" => {
            let dk = DecapsulationKey::<K, ETA1, ETA1_BYTES, DU, DV>::decode(
                &hex(t.get("dk").str()),
            )
            .unwrap();
            let c = Ciphertext::decode(&hex(t.get("c").str())).unwrap();
            let key = dk.decapsulate(&c);
            assert_eq!(key.expose(), hex(t.get("k").str()), "tcId {id}: k");
        }
        "encapsulationKeyCheck" => {
            let ek = EncapsulationKey::<K, ETA1, ETA1_BYTES, DU, DV>::decode(
                &hex(t.get("ek").str()),
            );
            assert_eq!(ek.is_ok(), t.get("testPassed").bool(), "tcId {id}");
        }
        "decapsulationKeyCheck" => {
            let dk = DecapsulationKey::<K, ETA1, ETA1_BYTES, DU, DV>::decode(
                &hex(t.get("dk").str()),
            );
            assert_eq!(dk.is_ok(), t.get("testPassed").bool(), "tcId {id}");
        }
        _ => panic!("tcId {id}: unknown function {function}"),
    }
}

/// An ACVP key generation case, run on the parameter set its group names.
struct KeyGeneration<'a>(&'a Value);

impl WithMlKem for KeyGeneration<'_> {
    type Output = ();

    fn run<
        const K: usize,
        const ETA1: usize,
        const ETA1_BYTES: usize,
        const DU: u32,
        const DV: u32,
    >(
        self,
    ) {
        key_generation::<K, ETA1, ETA1_BYTES, DU, DV>(self.0);
    }
}

/// An ACVP encapsulation or decapsulation case and its group's function,
/// run on the parameter set its group names.
struct EncapsulationCase<'a> {
    /// The group's function.
    function: &'a str,
    /// The case.
    case: &'a Value,
}

impl WithMlKem for EncapsulationCase<'_> {
    type Output = ();

    fn run<
        const K: usize,
        const ETA1: usize,
        const ETA1_BYTES: usize,
        const DU: u32,
        const DV: u32,
    >(
        self,
    ) {
        encapsulation_case::<K, ETA1, ETA1_BYTES, DU, DV>(
            self.function,
            self.case,
        );
    }
}

/// The parameter set a group names, by OpenSSL's names.
fn parameter_set(group: &Value) -> ParameterSet {
    let name = group.get("parameterSet").str();
    ParameterSet::from_name_opt(name)
        .unwrap_or_else(|| panic!("unknown parameter set {name}"))
}

/// Every key generation case of NIST's ACVP file, 25 per parameter set.
#[test]
fn acvp_key_generation() {
    let mut cases = 0;
    for group in groups("keyGen-FIPS203.json") {
        let set = parameter_set(&group);
        for t in group.get("tests").array() {
            set.with(KeyGeneration(t));
            cases += 1;
        }
    }
    assert_eq!(cases, 75);
}

/// Every encapsulation, decapsulation and key check case of NIST's ACVP
/// file.
#[test]
fn acvp_encapsulation_decapsulation() {
    let mut cases = 0;
    for group in groups("encapDecap-FIPS203.json") {
        let set = parameter_set(&group);
        let function = group.get("function").str();
        for case in group.get("tests").array() {
            set.with(EncapsulationCase { function, case });
            cases += 1;
        }
    }
    assert_eq!(cases, 165);
}

/// Each name and the object identifier find their parameter set, in any
/// case; the identifier is the last name; and the two lookups are the
/// inverses of [`ParameterSet::names`] and [`ParameterSet::oid`].
#[test]
fn names_and_identifiers() {
    for set in ParameterSet::ALL {
        for name in set.names() {
            assert_eq!(ParameterSet::from_name_opt(name), Some(set));
            assert_eq!(
                ParameterSet::from_name_opt(&name.to_ascii_lowercase()),
                Some(set)
            );
        }
        assert_eq!(
            set.names().last().copied(),
            Some(set.oid().to_dotted().unwrap().as_str())
        );
        assert_eq!(ParameterSet::from_oid_opt(&set.oid()), Some(set));
    }
    assert_eq!(ParameterSet::MlKem768.name(), "ML-KEM-768");
    assert_eq!(ParameterSet::from_name_opt("ML-KEM-2048"), None);
}

/// The sizes and the key pair of a fixed seed, on a parameter set.
struct SizesAndKeys;

impl WithMlKem for SizesAndKeys {
    type Output = ([usize; 3], Vec<u8>, Vec<u8>);

    fn run<
        const K: usize,
        const ETA1: usize,
        const ETA1_BYTES: usize,
        const DU: u32,
        const DV: u32,
    >(
        self,
    ) -> Self::Output {
        typed::<K, ETA1, ETA1_BYTES, DU, DV>()
    }
}

/// [`SizesAndKeys`] on the type.
fn typed<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
>() -> ([usize; 3], Vec<u8>, Vec<u8>) {
    let (ek, dk) = MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::key_pair(&Seed::new(
        &[3; SEED_BYTES],
        &[4; SEED_BYTES],
    ));
    (
        [
            MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::EK_BYTES,
            MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::DK_BYTES,
            MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::CT_BYTES,
        ],
        ek.encode(),
        dk.expose().to_vec(),
    )
}

/// The run-time dispatch gives what the typed path gives, for every
/// member.
#[test]
fn dispatch_is_the_typed_path() {
    assert_eq!(
        ParameterSet::MlKem512.with(SizesAndKeys),
        typed::<2, 3, 192, 10, 4>()
    );
    assert_eq!(
        ParameterSet::MlKem768.with(SizesAndKeys),
        typed::<3, 2, 128, 10, 4>()
    );
    assert_eq!(
        ParameterSet::MlKem1024.with(SizesAndKeys),
        typed::<4, 2, 128, 11, 5>()
    );
}

/// The four kinds of Wycheproof file for ML-KEM.
#[derive(Clone, Copy, Debug)]
enum Wycheproof {
    /// `mlkem_*_test.json`: keys from a seed, then decapsulation.
    Decapsulation,
    /// `mlkem_*_encaps_test.json`: encapsulation, with the modulus check.
    Encapsulation,
    /// `mlkem_*_keygen_seed_test.json`: keys from a seed.
    KeyGeneration,
    /// `mlkem_*_semi_expanded_decaps_test.json`: decapsulation with a
    /// decapsulation key in its encoding of FIPS 203.
    ExpandedDecapsulation,
}

impl Wycheproof {
    /// Every kind, with its file's suffix.
    const ALL: [(Wycheproof, &'static str); 4] = [
        (Wycheproof::Decapsulation, "test"),
        (Wycheproof::Encapsulation, "encaps_test"),
        (Wycheproof::KeyGeneration, "keygen_seed_test"),
        (
            Wycheproof::ExpandedDecapsulation,
            "semi_expanded_decaps_test",
        ),
    ];
}

/// A Wycheproof case and its file's kind, run on the parameter set its
/// group names: `Ok` when every input decodes, after checking every
/// output; the error of the first input that does not.
struct WycheproofCase<'a> {
    /// The file's kind.
    kind: Wycheproof,
    /// The case.
    case: &'a Value,
}

impl WithMlKem for WycheproofCase<'_> {
    type Output = Result<(), MlKemError>;

    fn run<
        const K: usize,
        const ETA1: usize,
        const ETA1_BYTES: usize,
        const DU: u32,
        const DV: u32,
    >(
        self,
    ) -> Result<(), MlKemError> {
        let t = self.case;
        let field = |name: &str| hex(t.get(name).str());
        let id = t.get("tcId").u64();
        match self.kind {
            Wycheproof::Decapsulation | Wycheproof::KeyGeneration => {
                let seed = Seed::try_from(field("seed").as_slice())?;
                let (ek, dk) =
                    MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::key_pair(&seed);
                assert_eq!(ek.encode(), field("ek"), "tcId {id}: ek");
                if let Some(expected) = t.get_opt("dk") {
                    assert_eq!(dk.expose(), hex(expected.str()), "tcId {id}");
                }
                if t.get_opt("c").is_some() {
                    let c = Ciphertext::decode(&field("c"))?;
                    let key = dk.decapsulate(&c);
                    assert_eq!(key.expose(), field("K"), "tcId {id}: K");
                }
            }
            Wycheproof::Encapsulation => {
                let ek =
                    EncapsulationKey::<K, ETA1, ETA1_BYTES, DU, DV>::decode(
                        &field("ek"),
                    )?;
                let (key, c) = ek.encapsulate_with(&array(t.get("m").str()));
                assert_eq!(c.encode(), field("c"), "tcId {id}: c");
                assert_eq!(key.expose(), field("K"), "tcId {id}: K");
            }
            Wycheproof::ExpandedDecapsulation => {
                let dk =
                    DecapsulationKey::<K, ETA1, ETA1_BYTES, DU, DV>::decode(
                        &field("dk"),
                    )?;
                let c = Ciphertext::decode(&field("c"))?;
                assert_eq!(dk.encapsulation_key().encode(), field("ek"));
                let key = dk.decapsulate(&c);
                assert_eq!(key.expose(), field("K"), "tcId {id}: K");
            }
        }
        Ok(())
    }
}

/// Every ML-KEM case of C2SP's Wycheproof: a case is valid exactly when
/// every input decodes, and then every output is the expected one.
#[test]
fn wycheproof() {
    let mut cases = 0;
    for (kind, suffix) in Wycheproof::ALL {
        for size in ["512", "768", "1024"] {
            let path = format!("wycheproof/ml-kem/mlkem_{size}_{suffix}.json");
            let file = json::parse(&fixture(&path));
            for group in file.get("testGroups").array() {
                let set = parameter_set(group);
                for case in group.get("tests").array() {
                    let valid = match case.get("result").str() {
                        "valid" => true,
                        "invalid" => false,
                        other => panic!("{path}: result {other}"),
                    };
                    let outcome = set.with(WycheproofCase { kind, case });
                    assert_eq!(
                        outcome.is_ok(),
                        valid,
                        "{path} tcId {}: {outcome:?}",
                        case.get("tcId").u64()
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 1725);
}

/// `n` bytes of the stream.
fn take(stream: &mut XofStream<Shake128>, n: usize) -> Vec<u8> {
    (0..n).map(|_| stream.next_byte()).collect()
}

/// The accumulated test of C2SP's CCTV for ML-KEM, over `count` tests: from
/// one SHAKE128 stream on the empty input, each test draws $d$, $z$, $m$
/// and an invalid ciphertext, and writes $\mathrm{ek}$, $\mathrm{dk}$, the
/// ciphertext, the key of encapsulation (checked against decapsulation)
/// and the key of decapsulating the invalid ciphertext to a running
/// SHAKE128, whose first 32 bytes are the result.
///
/// CCTV's hashes predate the final FIPS 203: its key generation starts
/// with the draft's $G(d)$, where the standard has $G(d \| k)$. The test
/// gives the rest of key generation the draft's $G(d)$, so that it checks
/// everything else; the ACVP vectors check the standard's line.
fn accumulated<
    const K: usize,
    const ETA1: usize,
    const ETA1_BYTES: usize,
    const DU: u32,
    const DV: u32,
>(
    count: usize,
) -> Vec<u8> {
    let mut rng = XofStream::<Shake128>::new(Vec::new());
    let mut out = Shake128::new();
    for _ in 0..count {
        let d = take(&mut rng, SEED_BYTES);
        let z = take(&mut rng, SEED_BYTES);
        let m = take(&mut rng, SEED_BYTES);
        let invalid =
            take(&mut rng, MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::CT_BYTES);
        let (ek, dk) =
            MlKem::<K, ETA1, ETA1_BYTES, DU, DV>::key_pair_from(&g(&[&d]), &z);
        let (key, c) = ek.encapsulate_with(&m.try_into().unwrap());
        let decapsulated = dk.decapsulate(&c);
        assert_eq!(decapsulated.expose(), key.expose());
        let rejected = dk.decapsulate(&Ciphertext::decode(&invalid).unwrap());
        out.update(&ek.encode());
        out.update(dk.expose());
        out.update(&c.encode());
        out.update(key.expose());
        out.update(rejected.expose());
    }
    out.finalize_xof(32)
}

/// The stream of CCTV's accumulated test starts as its README says.
#[test]
fn accumulated_stream() {
    let mut rng = XofStream::<Shake128>::new(Vec::new());
    assert_eq!(take(&mut rng, 16), hex("7f9c2ba4e88f827d616045507605853e"));
}

/// The accumulated vectors of C2SP's CCTV for ML-KEM-512, 10 000 tests:
/// the hash its README publishes, derived from the reference
/// implementation of pq-crystals.
#[test]
fn cctv_accumulated_512() {
    assert_eq!(
        accumulated::<2, 3, 192, 10, 4>(10_000),
        hex("845913ea5a308b803c764a9ed8e9d814ca1fd9c82ba43c7b1e64b79c7a6ec8e4")
    );
}

/// The accumulated vectors of C2SP's CCTV for ML-KEM-768, 10 000 tests.
#[test]
fn cctv_accumulated_768() {
    assert_eq!(
        accumulated::<3, 2, 128, 10, 4>(10_000),
        hex("f7db260e1137a742e05fe0db9525012812b004d29040a5b606aad3d134b548d3")
    );
}

/// The accumulated vectors of C2SP's CCTV for ML-KEM-1024, 10 000 tests.
#[test]
fn cctv_accumulated_1024() {
    assert_eq!(
        accumulated::<4, 2, 128, 11, 5>(10_000),
        hex("47ac888fe61544efc0518f46094b4f8a600965fc89822acb06dc7169d24f3543")
    );
}

/// The sizes of Table 3 of FIPS 203: encapsulation key, decapsulation key
/// and ciphertext.
#[test]
fn sizes() {
    assert_eq!(
        (MlKem512::EK_BYTES, MlKem512::DK_BYTES, MlKem512::CT_BYTES),
        (800, 1632, 768)
    );
    assert_eq!(
        (MlKem768::EK_BYTES, MlKem768::DK_BYTES, MlKem768::CT_BYTES),
        (1184, 2400, 1088)
    );
    assert_eq!(
        (
            MlKem1024::EK_BYTES,
            MlKem1024::DK_BYTES,
            MlKem1024::CT_BYTES
        ),
        (1568, 3168, 1568)
    );
}

/// A key pair of ML-KEM-512 from a fixed seed.
fn keys_512() -> (
    EncapsulationKey<2, 3, 192, 10, 4>,
    DecapsulationKey<2, 3, 192, 10, 4>,
) {
    MlKem512::key_pair(&Seed::new(&[1; SEED_BYTES], &[2; SEED_BYTES]))
}

/// Each decoder refuses a wrong length, the encapsulation key a
/// coefficient of $q$, the decapsulation key a hash that does not match.
#[test]
fn rejections() {
    let (ek, dk) = keys_512();
    let ek_bytes = ek.encode();
    assert_eq!(
        EncapsulationKey::<2, 3, 192, 10, 4>::decode(&ek_bytes[1..]),
        Err(MlKemError::Length {
            expected: 800,
            actual: 799
        })
    );
    // The first coefficient set to 3329 = 0xd01, at 12 bits little-endian.
    let mut bad = ek_bytes.clone();
    bad[0] = 0x01;
    bad[1] = (bad[1] & 0xf0) | 0x0d;
    assert_eq!(
        EncapsulationKey::<2, 3, 192, 10, 4>::decode(&bad),
        Err(MlKemError::Modulus)
    );
    let mut dk_bytes = dk.expose().to_vec();
    assert_eq!(
        DecapsulationKey::<2, 3, 192, 10, 4>::decode(&dk_bytes[1..]).err(),
        Some(MlKemError::Length {
            expected: 1632,
            actual: 1631
        })
    );
    // A byte of the stored hash, at 768 + 800.
    dk_bytes[768 + 800] ^= 1;
    assert_eq!(
        DecapsulationKey::<2, 3, 192, 10, 4>::decode(&dk_bytes).err(),
        Some(MlKemError::Hash)
    );
    assert_eq!(
        Ciphertext::<2, 3, 192, 10, 4>::decode(&[0; 767]).err(),
        Some(MlKemError::Length {
            expected: 768,
            actual: 767
        })
    );
    assert_eq!(
        Seed::try_from(&[0u8; KEY_SEED_BYTES - 1][..]).err(),
        Some(MlKemError::Length {
            expected: KEY_SEED_BYTES,
            actual: KEY_SEED_BYTES - 1
        })
    );
}

/// The secrets show nothing of themselves.
#[test]
fn secrets_are_not_shown() {
    let (_, dk) = keys_512();
    assert_eq!(format!("{dk:?}"), "DecapsulationKey(..)");
    let seed = Seed::new(&[1; SEED_BYTES], &[2; SEED_BYTES]);
    assert_eq!(format!("{seed:?}"), "Seed(..)");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Decapsulation inverts encapsulation, for every seed and message.
    #[test]
    fn decapsulation_inverts_encapsulation(
        d in any::<[u8; 32]>(),
        z in any::<[u8; 32]>(),
        m in any::<[u8; 32]>(),
    ) {
        let (ek, dk) = MlKem768::key_pair(&Seed::new(&d, &z));
        let (key, c) = ek.encapsulate_with(&m);
        let decapsulated = dk.decapsulate(&c);
        prop_assert_eq!(decapsulated.expose(), key.expose());
        prop_assert_eq!(dk.encapsulation_key(), &ek);
    }

    /// A modified ciphertext gives $J(z \| c)$, the implicit rejection, not
    /// the key.
    #[test]
    fn implicit_rejection(
        z in any::<[u8; 32]>(),
        m in any::<[u8; 32]>(),
        at in 0usize..768,
        flip in 1u8..,
    ) {
        let (ek, dk) = MlKem512::key_pair(&Seed::new(&[7; 32], &z));
        let (key, c) = ek.encapsulate_with(&m);
        let mut bytes = c.encode();
        bytes[at] ^= flip;
        let modified = Ciphertext::decode(&bytes).unwrap();
        let rejected = dk.decapsulate(&modified);
        let expected = j(&[&z, &bytes]);
        prop_assert_eq!(rejected.expose(), expected.expose());
        prop_assert_ne!(rejected.expose(), key.expose());
    }

    /// The decoders are inverse to the encoders: a ciphertext's on every
    /// string of its length, a key's on every encoding it accepts.
    #[test]
    fn decoders_invert_encoders(
        bytes in prop::collection::vec(any::<u8>(), 768),
        d in any::<[u8; 32]>(),
    ) {
        let c = Ciphertext::<2, 3, 192, 10, 4>::decode(&bytes).unwrap();
        prop_assert_eq!(c.encode(), bytes);
        let (ek, dk) = MlKem512::key_pair(&Seed::new(&d, &[0; 32]));
        let ek2 = EncapsulationKey::<2, 3, 192, 10, 4>::decode(&ek.encode())
            .unwrap();
        prop_assert_eq!(&ek2, &ek);
        let dk2 = DecapsulationKey::<2, 3, 192, 10, 4>::decode(dk.expose())
            .unwrap();
        prop_assert_eq!(dk2.expose(), dk.expose());
    }
}
