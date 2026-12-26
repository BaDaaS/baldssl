//! ML-DSA against NIST's ACVP vectors (key generation, signing and
//! verification of FIPS 204, through the external, internal and external-mu
//! interfaces), its rejection rules, and its laws as properties.

use core::fmt::Write as _;

use baldssl_core::encoding::{Decodable, Encodable};
use baldssl_math::{
    algebra::field::PrimeField,
    lattice::{poly::Poly, rounding::Compressed},
};
use baldssl_test_utils::{
    array, fixture, hex,
    json::{self, Value},
};
use proptest::prelude::*;

use super::{
    MlDsa, MlDsa44, MlDsa65, MlDsa87, MlDsaError, MlDsaParams, ParameterSet,
    Params44, Params65, Params87, SEED_BYTES, Seed, Signature, SigningKey,
    VerifyingKey, WithMlDsa,
};
use crate::{
    hash::{Shake128, Xof},
    lattice::{
        XofStream,
        mldsa::{FieldMlDsa, Gamma2Over32, Gamma2Over88},
    },
    signature::{Signer, Verifier},
};

/// The test groups of an ACVP file.
fn groups(name: &str) -> Vec<Value> {
    let text = fixture(&format!("acvp/ml-dsa/{name}"));
    json::parse(&text).get("testGroups").array().to_vec()
}

/// How a group signs or verifies: FIPS 204's external interface with a
/// context, its internal one on $M'$ as given, or a precomputed $\mu$.
#[derive(Clone, Copy, Debug)]
enum Interface {
    /// Algorithm 2 or 3, with a context.
    External,
    /// Algorithm 7 or 8 on $M'$.
    Internal,
    /// From $\mu$.
    Mu,
}

impl Interface {
    /// The interface of a group, `None` for pre-hash ML-DSA, which OpenSSL
    /// does not offer and baldssl does not have.
    fn of_opt(group: &Value) -> Option<Self> {
        let interface = group.get("signatureInterface").str();
        let pre_hash = group.get_opt("preHash").map_or("none", Value::str);
        let mu = group.get_opt("externalMu").is_some_and(Value::bool);
        match (interface, pre_hash, mu) {
            ("external", "pure", false) => Some(Interface::External),
            ("external", "preHash", _) => None,
            ("internal", _, true) => Some(Interface::Mu),
            ("internal", _, false) => Some(Interface::Internal),
            other => panic!("unknown group {other:?}"),
        }
    }
}

/// One key generation case.
fn key_generation<P, const K: usize, const L: usize, const W1: u32>(t: &Value)
where
    P: MlDsaParams,
{
    let id = t.get("tcId").u64();
    let (vk, sk) =
        MlDsa::<P, K, L, W1>::key_pair(&Seed::new(&array(t.get("seed").str())));
    assert_eq!(vk.encode(), hex(t.get("pk").str()), "tcId {id}: pk");
    assert_eq!(sk.expose(), hex(t.get("sk").str()), "tcId {id}: sk");
    assert_eq!(sk.verifying_key(), vk, "tcId {id}: pk from sk");
}

/// One signing case: deterministic groups sign with 32 zero bytes.
fn signing<P, const K: usize, const L: usize, const W1: u32>(
    interface: Interface,
    t: &Value,
) where
    P: MlDsaParams,
{
    let id = t.get("tcId").u64();
    let sk =
        SigningKey::<P, K, L, W1>::decode(&hex(t.get("sk").str())).unwrap();
    let rnd: [u8; SEED_BYTES] =
        t.get_opt("rnd").map_or([0; SEED_BYTES], |r| array(r.str()));
    let signature = match interface {
        Interface::External => sk
            .sign_with(
                &hex(t.get("message").str()),
                &hex(t.get("context").str()),
                &rnd,
            )
            .unwrap(),
        Interface::Internal => {
            sk.sign_internal(&hex(t.get("message").str()), &rnd)
        }
        Interface::Mu => sk.sign_mu_with(&array(t.get("mu").str()), &rnd),
    };
    assert_eq!(
        signature.encode(),
        hex(t.get("signature").str()),
        "tcId {id}"
    );
}

/// One verification case: a signature that does not decode verifies
/// nothing.
fn verification<P, const K: usize, const L: usize, const W1: u32>(
    interface: Interface,
    t: &Value,
) where
    P: MlDsaParams,
{
    let id = t.get("tcId").u64();
    let vk =
        VerifyingKey::<P, K, L, W1>::decode(&hex(t.get("pk").str())).unwrap();
    let verdict =
        Signature::<P, K, L, W1>::decode(&hex(t.get("signature").str()))
            .is_ok_and(|s| match interface {
                Interface::External => vk.verify_with_context(
                    &hex(t.get("message").str()),
                    &hex(t.get("context").str()),
                    &s,
                ),
                Interface::Internal => {
                    vk.verify_internal(&hex(t.get("message").str()), &s)
                }
                Interface::Mu => vk.verify_mu(&array(t.get("mu").str()), &s),
            });
    assert_eq!(verdict, t.get("testPassed").bool(), "tcId {id}");
}

/// A case and how its group signs or verifies, run on the parameter set
/// its group names.
#[derive(Clone, Copy)]
enum Case<'a> {
    /// A key generation case.
    KeyGeneration(&'a Value),
    /// A signing case.
    Signing(Interface, &'a Value),
    /// A verification case.
    Verification(Interface, &'a Value),
}

impl WithMlDsa for Case<'_> {
    type Output = ();

    fn run<P, const K: usize, const L: usize, const W1: u32>(self)
    where
        P: MlDsaParams,
    {
        match self {
            Case::KeyGeneration(t) => key_generation::<P, K, L, W1>(t),
            Case::Signing(interface, t) => signing::<P, K, L, W1>(interface, t),
            Case::Verification(interface, t) => {
                verification::<P, K, L, W1>(interface, t);
            }
        }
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
    for group in groups("keyGen-FIPS204.json") {
        let set = parameter_set(&group);
        for t in group.get("tests").array() {
            set.with(Case::KeyGeneration(t));
            cases += 1;
        }
    }
    assert_eq!(cases, 75);
}

/// Every signing case of NIST's ACVP file but the pre-hash groups.
#[test]
fn acvp_signing() {
    let mut cases = 0;
    for group in groups("sigGen-FIPS204.json") {
        let Some(interface) = Interface::of_opt(&group) else {
            continue;
        };
        let set = parameter_set(&group);
        for t in group.get("tests").array() {
            set.with(Case::Signing(interface, t));
            cases += 1;
        }
    }
    assert_eq!(cases, 270);
}

/// Every verification case of NIST's ACVP file but the pre-hash groups.
#[test]
fn acvp_verification() {
    let mut cases = 0;
    for group in groups("sigVer-FIPS204.json") {
        let Some(interface) = Interface::of_opt(&group) else {
            continue;
        };
        let set = parameter_set(&group);
        for t in group.get("tests").array() {
            set.with(Case::Verification(interface, t));
            cases += 1;
        }
    }
    assert_eq!(cases, 135);
}

/// Each name and the object identifier find their parameter set, in any
/// case; the identifier's dotted form is one of the names.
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
        let dotted = set.oid().to_dotted().unwrap();
        assert!(set.names().contains(&dotted.as_str()));
        assert_eq!(ParameterSet::from_oid_opt(&set.oid()), Some(set));
    }
    assert_eq!(ParameterSet::MlDsa65.name(), "ML-DSA-65");
    assert_eq!(ParameterSet::from_name_opt("ML-DSA-128"), None);
}

/// The sizes and the encodings of a fixed seed's key pair and deterministic
/// signature, on a parameter set.
struct SizesAndOutputs;

impl WithMlDsa for SizesAndOutputs {
    type Output = ([usize; 3], Vec<u8>);

    fn run<P, const K: usize, const L: usize, const W1: u32>(
        self,
    ) -> Self::Output
    where
        P: MlDsaParams,
    {
        typed::<P, K, L, W1>()
    }
}

/// [`SizesAndOutputs`] on the type.
fn typed<P, const K: usize, const L: usize, const W1: u32>()
-> ([usize; 3], Vec<u8>)
where
    P: MlDsaParams,
{
    let (vk, sk) = MlDsa::<P, K, L, W1>::key_pair(&Seed::new(&[9; SEED_BYTES]));
    let s = sk.sign_deterministic(b"m", b"").unwrap();
    let mut out = vk.encode();
    out.extend_from_slice(sk.expose());
    out.extend_from_slice(&s.encode());
    (
        [
            MlDsa::<P, K, L, W1>::PUBLIC_KEY_BYTES,
            MlDsa::<P, K, L, W1>::PRIVATE_KEY_BYTES,
            MlDsa::<P, K, L, W1>::SIGNATURE_BYTES,
        ],
        out,
    )
}

/// The run-time dispatch gives what the typed path gives, for every
/// member.
#[test]
fn dispatch_is_the_typed_path() {
    assert_eq!(
        ParameterSet::MlDsa44.with(SizesAndOutputs),
        typed::<Params44, 4, 4, 6>()
    );
    assert_eq!(
        ParameterSet::MlDsa65.with(SizesAndOutputs),
        typed::<Params65, 6, 5, 4>()
    );
    assert_eq!(
        ParameterSet::MlDsa87.with(SizesAndOutputs),
        typed::<Params87, 8, 7, 4>()
    );
}

/// The two kinds of Wycheproof file for ML-DSA.
#[derive(Clone, Copy, Debug)]
enum Wycheproof {
    /// `mldsa_*_sign_seed_test.json` and `mldsa_*_sign_noseed_test.json`:
    /// a group's key, from its seed or its encoding, signs each case
    /// deterministically.
    Signing,
    /// `mldsa_*_verify_test.json`: a group's public key verifies each case.
    Verification,
}

/// A Wycheproof group and its file's kind, run on the parameter set its
/// file names: the cases whose verdict is not Wycheproof's.
struct WycheproofGroup<'a> {
    /// The file's kind.
    kind: Wycheproof,
    /// The group.
    group: &'a Value,
}

impl WithMlDsa for WycheproofGroup<'_> {
    type Output = Vec<u64>;

    fn run<P, const K: usize, const L: usize, const W1: u32>(self) -> Vec<u64>
    where
        P: MlDsaParams,
    {
        let g = self.group;
        let tests = g.get("tests").array();
        let mut wrong = Vec::new();
        for t in tests {
            let valid = match t.get("result").str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("result {other}"),
            };
            let verdict = match self.kind {
                Wycheproof::Signing => wycheproof_sign::<P, K, L, W1>(g, t),
                Wycheproof::Verification => {
                    wycheproof_verify::<P, K, L, W1>(g, t)
                }
            };
            if verdict != valid {
                wrong.push(t.get("tcId").u64());
            }
        }
        wrong
    }
}

/// A field of a case, as bytes; the empty string where it is absent.
fn bytes_of(t: &Value, name: &str) -> Vec<u8> {
    t.get_opt(name).map_or_else(Vec::new, |v| hex(v.str()))
}

/// Whether a signing case succeeds as Wycheproof expects: the key decodes
/// (or comes from its seed) and gives the group's public key, signing
/// accepts the inputs, and the signature is the expected one (or, for a
/// randomized case, verifies).
fn wycheproof_sign<P, const K: usize, const L: usize, const W1: u32>(
    g: &Value,
    t: &Value,
) -> bool
where
    P: MlDsaParams,
{
    let sk = match g.get_opt("privateSeed") {
        Some(seed) => match Seed::try_from(hex(seed.str()).as_slice()) {
            Ok(seed) => MlDsa::<P, K, L, W1>::key_pair(&seed).1,
            Err(_) => return false,
        },
        None => match SigningKey::<P, K, L, W1>::decode(&hex(g
            .get("privateKey")
            .str()))
        {
            Ok(sk) => sk,
            Err(_) => return false,
        },
    };
    if sk.verifying_key().encode() != hex(g.get("publicKey").str()) {
        return false;
    }
    let signature = match t.get_opt("mu") {
        Some(mu) => Ok(sk.sign_mu_with(&array(mu.str()), &[0; SEED_BYTES])),
        None => sk.sign_deterministic(&bytes_of(t, "msg"), &bytes_of(t, "ctx")),
    };
    let Ok(signature) = signature else {
        return false;
    };
    let randomized = t
        .get_opt("flags")
        .is_some_and(|f| f.array().iter().any(|x| x.str() == "Randomized"));
    if randomized {
        let expected = Signature::<P, K, L, W1>::decode(&bytes_of(t, "sig"));
        let vk = sk.verifying_key();
        return expected.is_ok_and(|s| {
            vk.verify_with_context(&bytes_of(t, "msg"), &bytes_of(t, "ctx"), &s)
        });
    }
    signature.encode() == bytes_of(t, "sig")
}

/// Whether a verification case verifies: the public key and the signature
/// decode, and the signature verifies the message under the context.
fn wycheproof_verify<P, const K: usize, const L: usize, const W1: u32>(
    g: &Value,
    t: &Value,
) -> bool
where
    P: MlDsaParams,
{
    let Ok(vk) =
        VerifyingKey::<P, K, L, W1>::decode(&hex(g.get("publicKey").str()))
    else {
        return false;
    };
    Signature::<P, K, L, W1>::decode(&bytes_of(t, "sig")).is_ok_and(|s| {
        vk.verify_with_context(&bytes_of(t, "msg"), &bytes_of(t, "ctx"), &s)
    })
}

/// Every ML-DSA case of C2SP's Wycheproof gets Wycheproof's verdict.
#[test]
fn wycheproof() {
    let mut cases = 0;
    let mut wrong = Vec::new();
    for size in ["44", "65", "87"] {
        let set =
            ParameterSet::from_name_opt(&format!("ML-DSA-{size}")).unwrap();
        for (kind, suffix) in [
            (Wycheproof::Signing, "sign_seed"),
            (Wycheproof::Signing, "sign_noseed"),
            (Wycheproof::Verification, "verify"),
        ] {
            let path =
                format!("wycheproof/ml-dsa/mldsa_{size}_{suffix}_test.json");
            let file = json::parse(&fixture(&path));
            for group in file.get("testGroups").array() {
                cases += group.get("tests").array().len();
                for id in set.with(WycheproofGroup { kind, group }) {
                    wrong.push(format!("{path} tcId {id}"));
                }
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
    assert_eq!(cases, 1138);
}

/// The accumulated key generation and signing test of C2SP's CCTV for
/// ML-DSA over `count` seeds: seeds of 32 bytes from one SHAKE128 stream on
/// the empty input, and for each the public key and the deterministic
/// signature of the empty message, with the empty context, written to a
/// running SHAKE128, whose first 32 bytes are the result. Each signature
/// verifies.
fn accumulated<P, const K: usize, const L: usize, const W1: u32>(
    count: usize,
) -> Vec<u8>
where
    P: MlDsaParams,
{
    let mut seeds = XofStream::<Shake128>::new(Vec::new());
    let mut out = Shake128::new();
    for _ in 0..count {
        let seed: [u8; SEED_BYTES] =
            core::array::from_fn(|_| seeds.next_byte());
        let (vk, sk) = MlDsa::<P, K, L, W1>::key_pair(&Seed::new(&seed));
        let signature = sk.sign_deterministic(b"", b"").unwrap();
        assert!(vk.verify_with_context(b"", b"", &signature));
        out.update(&vk.encode());
        out.update(&signature.encode());
    }
    out.finalize_xof(32)
}

/// CCTV's accumulated vectors for ML-DSA-44, 100 iterations: the hash its
/// README publishes for interactive runs.
#[test]
fn cctv_accumulated_44() {
    assert_eq!(
        accumulated::<Params44, 4, 4, 6>(100),
        hex("d51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4")
    );
}

/// The same over 10 000 iterations, the count CCTV suggests for CI: about a
/// minute per parameter set here, so run on request with
/// `cargo test -p baldssl-crypto -- --ignored`.
#[test]
#[ignore = "about a minute per parameter set; run with --ignored"]
fn cctv_accumulated_44_10000() {
    assert_eq!(
        accumulated::<Params44, 4, 4, 6>(10_000),
        hex("e7fd21f6a59bcba60d65adc44404bb29a7c00e5d8d3ec06a732c00a306a7d143")
    );
}

/// CCTV's accumulated vectors for ML-DSA-65, 100 iterations.
#[test]
fn cctv_accumulated_65() {
    assert_eq!(
        accumulated::<Params65, 6, 5, 4>(100),
        hex("8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199")
    );
}

/// The same over 10 000 iterations, the count CCTV suggests for CI: about a
/// minute per parameter set here, so run on request with
/// `cargo test -p baldssl-crypto -- --ignored`.
#[test]
#[ignore = "about a minute per parameter set; run with --ignored"]
fn cctv_accumulated_65_10000() {
    assert_eq!(
        accumulated::<Params65, 6, 5, 4>(10_000),
        hex("5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329")
    );
}

/// CCTV's accumulated vectors for ML-DSA-87, 100 iterations.
#[test]
fn cctv_accumulated_87() {
    assert_eq!(
        accumulated::<Params87, 8, 7, 4>(100),
        hex("8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b")
    );
}

/// The same over 10 000 iterations, the count CCTV suggests for CI: about a
/// minute per parameter set here, so run on request with
/// `cargo test -p baldssl-crypto -- --ignored`.
#[test]
#[ignore = "about a minute per parameter set; run with --ignored"]
fn cctv_accumulated_87_10000() {
    assert_eq!(
        accumulated::<Params87, 8, 7, 4>(10_000),
        hex("80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60")
    );
}

/// A residue as its centred integer, in $(-q/2, q/2]$.
fn centred(x: FieldMlDsa) -> i64 {
    let q = i64::try_from(FieldMlDsa::MODULUS[0]).unwrap();
    let v = i64::try_from(u64::from(&x)).unwrap();
    if v > q / 2 { v - q } else { v }
}

/// The twelve lines CCTV's field operation test writes for each residue of
/// a polynomial of degree 8, as ASCII decimals, one per line.
fn field_lines(r: &Poly<FieldMlDsa, 8>, take: usize, out: &mut String) {
    let ones = Compressed::<1, 8>::decode(&[0xff]).unwrap();
    let (r1, r0) = r.power2round::<13, 10>();
    let (h88, l88) = r.decompose::<Gamma2Over88, 6>();
    let u88 = Poly::use_hint::<Gamma2Over88, 6>(&ones, r);
    let (h32, l32) = r.decompose::<Gamma2Over32, 4>();
    let u32_ = Poly::use_hint::<Gamma2Over32, 4>(&ones, r);
    for i in 0..take {
        let c = &r.coefficients()[i];
        let norm = Poly::<FieldMlDsa, 1>::from([*c]).infinity_norm();
        let low88 = centred(l88.coefficients()[i]);
        let low32 = centred(l32.coefficients()[i]);
        writeln!(
            out,
            "{}\n{norm}\n{}\n{}\n{}\n{}\n{low88}\n{}\n{}\n{}\n{low32}\n{}",
            centred(*c),
            r1.values()[i],
            u64::from(&r0.coefficients()[i]),
            h88.values()[i],
            u88.values()[i],
            low88.unsigned_abs(),
            h32.values()[i],
            u32_.values()[i],
            low32.unsigned_abs(),
        )
        .unwrap();
    }
}

/// The worked example of CCTV's field operation test, r = 6 010 000.
#[test]
fn cctv_field_example() {
    let r = Poly::<FieldMlDsa, 8>::from([FieldMlDsa::from_u64(6_010_000); 8]);
    let mut out = String::new();
    field_lines(&r, 1, &mut out);
    assert_eq!(
        out,
        "-2370417\n2370417\n734\n8377489\n32\n31\n-84848\n84848\n11\n12\n248464\n248464\n"
    );
}

/// CCTV's field operation test, on every residue of $\mathbb{Z}_q$:
/// centred value, norm, Power2Round, and HighBits, UseHint(1, ·), LowBits
/// and its norm at both decompositions, hashed with SHAKE128.
#[test]
fn cctv_field_operations() {
    let q = FieldMlDsa::MODULUS[0];
    let mut hash = Shake128::new();
    let mut out = String::new();
    let mut r = 0;
    while r < q {
        let take = usize::try_from((q - r).min(8)).unwrap();
        let poly = Poly::<FieldMlDsa, 8>::from(core::array::from_fn(|i| {
            FieldMlDsa::from_u64((r + u64::try_from(i).unwrap()).min(q - 1))
        }));
        out.clear();
        field_lines(&poly, take, &mut out);
        hash.update(out.as_bytes());
        r += 8;
    }
    assert_eq!(
        hash.finalize_xof(32),
        hex("f930663417278156ab05d940294a77210a809c924d8ab63ec72f4526247602c7")
    );
}

/// The sizes of Table 2 of FIPS 204: public key, private key and
/// signature.
#[test]
fn sizes() {
    assert_eq!(
        (
            MlDsa44::PUBLIC_KEY_BYTES,
            MlDsa44::PRIVATE_KEY_BYTES,
            MlDsa44::SIGNATURE_BYTES
        ),
        (1312, 2560, 2420)
    );
    assert_eq!(
        (
            MlDsa65::PUBLIC_KEY_BYTES,
            MlDsa65::PRIVATE_KEY_BYTES,
            MlDsa65::SIGNATURE_BYTES
        ),
        (1952, 4032, 3309)
    );
    assert_eq!(
        (
            MlDsa87::PUBLIC_KEY_BYTES,
            MlDsa87::PRIVATE_KEY_BYTES,
            MlDsa87::SIGNATURE_BYTES
        ),
        (2592, 4896, 4627)
    );
}

/// A key pair of ML-DSA-44 from a fixed seed.
fn keys_44() -> (
    VerifyingKey<Params44, 4, 4, 6>,
    SigningKey<Params44, 4, 4, 6>,
) {
    MlDsa44::key_pair(&Seed::new(&[5; SEED_BYTES]))
}

/// The decoders' rejections, and the context bound.
#[test]
fn rejections() {
    let (vk, sk) = keys_44();
    assert_eq!(
        VerifyingKey::<Params44, 4, 4, 6>::decode(&vk.encode()[1..]).err(),
        Some(MlDsaError::Length {
            expected: 1312,
            actual: 1311
        })
    );
    // The first coefficient of s1 packed as 7, above 2 eta = 4.
    let mut bad = sk.expose().to_vec();
    bad[128] |= 0x07;
    assert_eq!(
        SigningKey::<Params44, 4, 4, 6>::decode(&bad).err(),
        Some(MlDsaError::SecretRange)
    );
    let signature = sk.sign_deterministic(b"message", b"").unwrap();
    // The last hint count above omega = 80.
    let mut bad = signature.encode();
    let last = bad.len() - 1;
    bad[last] = 81;
    assert_eq!(
        Signature::<Params44, 4, 4, 6>::decode(&bad).err(),
        Some(MlDsaError::Hints)
    );
    assert_eq!(
        sk.sign_deterministic(b"message", &[0; 256]),
        Err(MlDsaError::Context)
    );
    assert!(!vk.verify_with_context(b"message", &[0; 256], &signature));
    assert_eq!(format!("{sk:?}"), "SigningKey(..)");
    assert_eq!(format!("{:?}", Seed::new(&[1; SEED_BYTES])), "Seed(..)");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// A signature verifies under its key, message and context, and not
    /// under another message, context or key; signing through mu is
    /// signing the message; the traits sign and verify with the empty
    /// context.
    #[test]
    fn signatures_verify_exactly(
        seed in any::<[u8; 32]>(),
        other in any::<[u8; 32]>(),
        message in prop::collection::vec(any::<u8>(), 0..64),
        context in prop::collection::vec(any::<u8>(), 0..8),
        rnd in any::<[u8; 32]>(),
    ) {
        let (vk, sk) = MlDsa65::key_pair(&Seed::new(&seed));
        let s = sk.sign_with(&message, &context, &rnd).unwrap();
        prop_assert!(vk.verify_with_context(&message, &context, &s));
        let mut changed = message.clone();
        changed.push(0);
        prop_assert!(!vk.verify_with_context(&changed, &context, &s));
        let mut context2 = context.clone();
        context2.push(1);
        prop_assert!(!vk.verify_with_context(&message, &context2, &s));
        if seed != other {
            let (vk2, _) = MlDsa65::key_pair(&Seed::new(&other));
            prop_assert!(!vk2.verify_with_context(&message, &context, &s));
        }
        let mu = vk.mu(&message, &context).unwrap();
        prop_assert_eq!(sk.sign_mu_with(&mu, &rnd), s);
        let t = MlDsa65::sign(&sk, &message).unwrap();
        prop_assert!(MlDsa65::verify(&vk, &message, &t));
        prop_assert_eq!(t, sk.sign_deterministic(&message, b"").unwrap());
    }

    /// The decoders invert the encoders.
    #[test]
    fn decoders_invert_encoders(seed in any::<[u8; 32]>()) {
        let (vk, sk) = MlDsa44::key_pair(&Seed::new(&seed));
        let s = sk.sign_deterministic(b"m", b"").unwrap();
        prop_assert_eq!(&VerifyingKey::decode(&vk.encode()).unwrap(), &vk);
        let decoded = SigningKey::<Params44, 4, 4, 6>::decode(sk.expose()).unwrap();
        prop_assert_eq!(decoded.expose(), sk.expose());
        prop_assert_eq!(&Signature::decode(&s.encode()).unwrap(), &s);
    }
}
