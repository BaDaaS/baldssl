//! RSA keys against OpenSSL's and NIST's, the laws of their parts, and the
//! errors.

use core::convert::Infallible;

use baldssl_math::{
    algebra::{
        natural::{NaturalVartime, SemiringVartime},
        neutral::{One, Zero},
    },
    bignum::{
        BigUint,
        modular::{Modulus, ModulusVartime, ResidueVartime},
        prime::{
            Primality, PrimalityVartime, PrimeGenerationVartime, PrimeKind,
            fips186::{MIN_KEY_BITS, RsaPrimesError},
            miller_rabin_rounds,
            progress::{Step, candidates_opt},
        },
    },
    numeral::FromHex,
    secret::Wipe,
};
use proptest::prelude::*;

use super::{
    DEFAULT_BITS, Derivation, ExponentModulus, F4, FactorPrimalityVartime,
    Generation, MAX_PRIMES, OtherPrime, RsaKeyCheck, RsaKeyError, RsaKeyPair,
    RsaKeyParameters, RsaParts, TWO_PRIMES, max_primes,
};
use crate::{
    keys::KeyPair,
    test_bases::{bases, counter_seed},
};

fn from_hex(h: &str) -> BigUint {
    BigUint::from_hex(h).unwrap()
}

/// An RSA private key's parts, RFC 8017's names in OpenSSL's order.
struct Key {
    n: &'static str,
    e: &'static str,
    d: &'static str,
    p: &'static str,
    q: &'static str,
    dp: &'static str,
    dq: &'static str,
    qinv: &'static str,
}

/// A 2048-bit key `openssl genpkey -algorithm RSA` generated (3.5.9), as
/// `openssl rsa -text` prints its parts.
const OPENSSL_3_5_9: Key = Key {
    n: concat!(
        "c527f887ae53fb0526b333bfb3bb1fe20a74a7455f31d77dc3246983d83df3c8",
        "555787fdc2a6d1b1a9f3692aa9fc3f860dd5703e88e27141c6717b1da7b0dbc5",
        "48c073bf88067462a0bc64c37e6a310d548be557dec94475e50e25c6dbaf20da",
        "1e767e7a21f34e8e885da7641c766c14700add200a383fa92a1f819c5312d119",
        "a51b811582f83f2e9e6732e7ebf3b9e811d8e542ae19ce701f36f56a52259ab4",
        "dcf86bf1a1299d90826cda8df3d3a888b16d34f94458292d547aae91f60b129a",
        "39bb2e2051ed7a7011ffbd83d9fe0dfcb3f76cd369d38fffcacf7d49697bd861",
        "270dd4b73fdd9bb0faf4869a2ee8dff44ebc8a99293b3d4e00bfb79c3c8af9c1",
    ),
    e: "010001",
    d: concat!(
        "918df0ee3ac5c58d0805452f4281e407fdb021ce1579b69e2273bf72973325c7",
        "c139de2c7a88ae477c313873470bf3da045c8f819b8d920ffd71ca731a5a77e6",
        "2ecfe6a480c843248d8688ddcb769ac03cab0ba6d3d3c3b746642b7fa4b0a690",
        "61ed1973119d8f61ab4b79496fb9fe1118a6ec99baf1cc0e180b2aa53eafa5ae",
        "fb4601ebf3d1addf5ed04b0c3584e4ac826ab6528d16e42b67abd85dfce8eba7",
        "ab604619a5725071fc2cdfd5d9c39ea5d3ce69d86d2355029d7a61f075e6c5fe",
        "e63deb3c2f9c1dde8c2d93837abd173514e3d593ce5f595eaa897f764ed30c5f",
        "8b541be4d1f6875a62662ff0fae983631b65589b2555f910a37cf161210a05",
    ),
    p: concat!(
        "fc29bbb1cadaae15a1d139581f069b2f0bd80e76695a4de7ad31bd1d2cb4183c",
        "8a06aecaa731653de09fd47778d75f484e777a5ce7a32ca93d8c3209af3f7604",
        "321b602109ead2c50da37fec8d85f239eb81cdb08c35e23f70637f8f20d2dc73",
        "c7cda0937c1ff1cb3b1c375db2e23245cded4104de012753a0785c61f17683db",
    ),
    q: concat!(
        "c827f73dd8f97e8d68042517ecaa9c6dfb0b5ff48bfa802ea5b4f73bc38b5e7c",
        "f160e26edf7e5e6530897d44e7e344a14e0702def31420e2f9d3664b8961a4da",
        "32a578048ea77e62543625a0b46c80111c4e748385a43dad5e9c87e32e89591e",
        "af91f177d6e5d375719ea5768049bc2cfc5ce5580794ad238984e025e0dcb993",
    ),
    dp: concat!(
        "0c795c099d8957d7461bfd843874b13490976d8fba02779c205b3789bbee64cc",
        "89df6ec223a733e4edb9ba5ef6a160db48d66c3d305048234f22224f8c55cd56",
        "c3cbcae39784004d333185608457bdf5d38aa64c37836adfcc857f87eb0dc34e",
        "0ef2432148a0a3eb73cf1f8609155b7b4c869212d590a50b6402d03f201cc6c5",
    ),
    dq: concat!(
        "6f7010ef964612779859f66d038f59d8c1d4eb6fb41f9c0e5ca40ca27194bede",
        "c16537ac9332404c06620624bf1681b76d41ea0f473705b8596fa19c9cb88898",
        "136a9d0fac7d0498aa5a1b49062b028284480a06cff9497da5177170c3102556",
        "385a011ebfbee5a495c5c649dbd331b9ba27de68cc8fb275feb2c43952a09191",
    ),
    qinv: concat!(
        "70d5d812c8c40cf0c2d72a454ce834a2078858f73b6c765b942694926c32a8fe",
        "0377da992c63d2c7d76be5f592d003101c659b2dcf37434d5388fbbc7f3a78bf",
        "1a12b75282b601f49d4aa2f35d72907ca4c46c8115ad5834a834f37e49bd6f71",
        "ac1f6525e3a4d46f0346c6664d44bd2d5b03deafeaff8a51b1794904e6a46d40",
    ),
};

/// A 2048-bit key `openssl genpkey -algorithm RSA` generated (4.1.0), as
/// `openssl rsa -text` prints its parts.
const OPENSSL_4_1_0: Key = Key {
    n: concat!(
        "d1a0df7c3208a0de6651727f124333648d94a6345a132dd68a653a8ce206e8df",
        "776b6f083e2c4d51f4b953d57c047ef591a85d9f082fec9a3dc8f077c8eec481",
        "b07c28e0e90eed5743295647cced89c5897f51f75335a8b3019b240840c347e2",
        "ebe85b7c9bf6e63aec66908ed7bed4954dc3644c09f80c4677906a22af488b41",
        "cd2660aee47cdba703eb302aa4e37099f8f3a0f0e3ea50d519bb904621c98fc6",
        "b86d083f541a3f8200f08f15ce91bf5dde04b842401016e80c29ae848dca176a",
        "135d47d64e849cec3c09329843f52fdd712eabe211c19dd2330f9c01faa4768c",
        "c25b97bfcfd251120e51a6d5658cba40905ee412772b50ebc5a912e2eb223b2f",
    ),
    e: "010001",
    d: concat!(
        "40e94d3ab26d8c8ec165280ca4158e04ed7861ace5557a04ac6f231dbbe1c2db",
        "6ba9a74488a8043b4409dd25469547d0f7cd084c75e70d1f47d18070bf15fc60",
        "624b580728f3b7d7a512d8463c75338ba90375589dfa082681f14dcb866e51c4",
        "b92306ad43c844cb6b27694cea0e8bda3dadaad186e6b9ba5a4cac28d85920d1",
        "6c0fa723807f9d7876c5e4302863395013a29f3daff6b4b005e137362c3c1101",
        "83d0f8a6d84eee1657c67194e808ad9abc509c2e6dfec9b274b1385d08a97c43",
        "2529ac67c549dc36efcb361c2356907ecc61c7bc49b2104069a3683cbc3d32ed",
        "ecb2654c5c10817852ca9b30ebd2492e3c356771ca0b03ec333567b7fe295b51",
    ),
    p: concat!(
        "f7cdcd92c002cd1922e1e385567a47fa238a6ecb6d3a0b35bef566cb6181fa71",
        "f91785f5d41e7d5748028d8b1b42b8ef05196a515f12dd67ae7756a78ce4ad6f",
        "6fb0790370c5e2d1b47764a38ef1067ea64c0ea289257333ab1df4f039d08469",
        "51d7edf224560826d9b38d855cbfd92a4ac5844d3e5d14301ca8723504da053f",
    ),
    q: concat!(
        "d88fd4e3648a3ac17887bb846b19373749db392b3eb61df6f869b19ee317fa61",
        "a9352bcd44e5efa0a10a321e0594f4363ed2f6cf39f8c4e628268cfe73972221",
        "1f3a3845abf70f045565f81292cef77e27974874d8500c8a156daa2bba41a2ea",
        "5b088fa30d5f50788ee8d127baccc73ec2be454baf1c42bc29c13ec054d59e11",
    ),
    dp: concat!(
        "531ceecf42a16de2f96524278baab5cb7af22a5906888a4bfb815979eb7969e3",
        "a23536940e122fddff6403cf5d5452acb05c26e1a5eeb0ddde915e3a12327ccd",
        "3c7bc70ad55f39c5362f394cf65b76df31ad9ed6fb02d991c1d9e9564d3dd7bb",
        "6f5cea0ce60d08ece6e5a718ccd3f7e58c709500476376aaf061baf4776d1c87",
    ),
    dq: concat!(
        "7eb8a35d303ec6a4e16fa36597f9d85a8ce82feac3367410494a27ba8eae4040",
        "17705aa231d7cec1929a51bb498ee0dc4124d771693dcd91d41ac2d43e3548ae",
        "5304915b0b86750e171ea4ebd166346268ae58a2aed52091487ab462040a5657",
        "864f5b2591349df4fdc2f468a8211dd1f6c8b9e9d09cdbdc191ed026613de2d1",
    ),
    qinv: concat!(
        "c63998458fe1d625e83ff94c3001345d79b1492ba33660fbcc496cf0d3d51fc4",
        "709026298cc4ab176810b9aa14f4bf4689f89781b58a746aabed7fa56cde1e37",
        "4a51086dcf73bd592c88381b18e10154582a6468223e8599a058592cb1de4443",
        "5ce3baef627b1684d8f00f63821804cc900da3eb4fc3b142b6acb1a26a62b5d7",
    ),
};

/// A 777-bit key `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:777`
/// generated (4.1.0), by `rsa_multiprime_keygen` (below 2048 bits).
const MULTIPRIME_777: Key = Key {
    n: concat!(
        "01de51347c9eb9ea46d225f6dc457166eace9bc417d0649f81091b28c9909aa3",
        "a04bd1fa1f35ab2447603cad1c87efff134f493fb6d35d33636ab415ec09ef63",
        "46d46275394c974f01d1b9ccb27131e628d2bfa7393757b7ae3ed22d823c30c7",
        "d223",
    ),
    e: "010001",
    d: concat!(
        "db56f7afb205e565e6965c36b46d855965b74e5bf1474351a3c05d9ad901e0c8",
        "f01bf10c00cb634e8bd627382f2a22193e4c3ace07965d7a252913fea53013fe",
        "b553a4ae7a195d4a93625478d3ea0ee821049c7bf70f1a044077a05cecd3ccb0",
        "a9",
    ),
    p: concat!(
        "1fb564c7b7ca0765fd348357ca97f524ee6bbd7a5b44eb26c2ae2bd3d82533f7",
        "a5af4af7d7833df6b8de1258577de3299f",
    ),
    q: concat!(
        "0f15b50226b8d2755c17f47082fcd1d50d573d059cba651dee18f5f2e4c50427",
        "4746e1b2a9b331a1d4e28f54d0bbfa50fd",
    ),
    dp: concat!(
        "08340a95acd3c4a43b24a9d23da4a09464665547e172ec0f44108160362c31cc",
        "a0fdbfbc6cf21446cf3f0ca9f440aa536b",
    ),
    dq: concat!(
        "044bc248e28e30218c20a65484794ba8c92bd70d0a1d6b3ea2d828f30b83b033",
        "1f716845615ecefbaf8cf614c97d3f4461",
    ),
    qinv: concat!(
        "0f07b9c4a66a34580d48b0479c67e85e9ca1b962f53142df206334d00d720a8d",
        "f6278183a5a4417b37f197e8cb720b03f6",
    ),
};

/// A 1024-bit key with `e = 3` OpenSSL 3.5.9 generated, by
/// `rsa_multiprime_keygen` (`e` up to `2^16`).
const MULTIPRIME_1024_E3: Key = Key {
    n: concat!(
        "eaa9a157d476ef4f9af9c68f36c281b33e4ca2a658c9eabde62d3ee1eeb7e9fd",
        "ea3494cd2ecdf5c41275ab152c5acaf339da4697bc3d0671f525cfc2b277de6f",
        "41408bb0798d8306b1f3dd80f919ba58271e0342bb4bc16b0f988088957b54a6",
        "7beaace1f6bf4d55478ea8d17d1869cc6da21a44c559042433e7311866d64533",
    ),
    e: "03",
    d: concat!(
        "9c71163a8da49f8a67512f0a2481abccd433171990869c7e99737f4149cff153",
        "f178633374894e82b6f91cb8c83c874cd13c2f0fd2d359a14e19352c76fa9448",
        "e49e180b51aaeaf2917b671fd9316064efcb04517b1110b3e22dfbc547f6a57e",
        "88bd8d099f4aa1c98500a4c7977b4f4d4b326e7062748ad4adc12cd3038649fb",
    ),
    p: concat!(
        "fac009467a6edc7277d27d5c49f5a47df20588fcc7300f8912522ef35137bf66",
        "d2dfe29ad1087fcb31869cd6ec33cd3ccd17e381d1f6bc15b0457a616be80a15",
    ),
    q: concat!(
        "ef935e59049e46285fe84574e95a0542cd67f3cbbb8218d42a0157ed58519d01",
        "dbee76b8b6c6dadbce8714cf2daba59bafbe911a5fb377cf7efff37a75a4cc27",
    ),
    dp: concat!(
        "a72ab0d9a6f492f6fa8c5392dbf91853f6ae5b532f755fb0b6e174a236252a44",
        "8c9541bc8b5affdccbaf1339f2cd337dde0fed0136a47d63cad8fc40f29ab163",
    ),
    dq: concat!(
        "9fb7943b5869841aea9ad8f89b9158d7339aa287d256bb381c00e548e58bbe01",
        "3d49a47b248491e7df04b88a1e726e67ca7f0b66ea77a534ff554cfc4e6ddd6f",
    ),
    qinv: concat!(
        "8913324b99a436ac119d48c03d91f2bd1a352cc0e515271e91ea6c7051e27cfd",
        "c20d5e4c45633ba828c55824a1c083c12c1bcbc17c20ab80ba5bc15806a02103",
    ),
};

/// NIST's ACVP key-generation vector (`rsa_keygen0`, OpenSSL's
/// `test/acvp_test.inc`): its primes, modulus and private exponent. Its `p`
/// is below its `q`; OpenSSL keeps ACVP's order, and `d` does not depend on
/// it.
struct Acvp {
    p: &'static str,
    q: &'static str,
    n: &'static str,
    d: &'static str,
}

const ACVP: Acvp = Acvp {
    p: concat!(
        "cf721b9afd0d221a7450972276d8c0c2fd088105dd18219996d65c79e30281d7",
        "0e3f3b34da61c92d8486621e3d5dbf922ecd353d6eb95916c9825041304567aa",
        "b7beecea4b9ea0c305bc4c01a54bbda420b520d5596f825c8f4fe03a4e7efe44",
        "f33cc00e142b32e6288b638700c3534a5b717a5b2840c418b6770bab59a4967d",
    ),
    q: concat!(
        "feabf27c164af08d31c60a82e2aebb037e7b204e64b016ad3c011ad354bf2ba4",
        "029ec30d603d1fb9c00de69768bb8c81d5c154960f99f0a8a2f3c68eecbc3117",
        "709824a33651a854c444ddf77eda474a67445d4e75f04d0068e14aec1f45f9e6",
        "ca3895486fdc9d1ba34bfd084b54cdeb3def33116ecee45defa9585c874dc8cf",
    ),
    n: concat!(
        "ce5e8d1aa3087a2db44948f006b6feba2f397c7be05d092d574e54609ce5084b",
        "e11a73c15e2fb646d781cabc98d2f9ef1c928c8d99852852d6d5ab707e9ea987",
        "82c89564ebf06c0f3fe902292e6da1ecbfdc23df824fab398dccac215114f8ef",
        "ec738086a3cf8fd5cf221fcc232fbacbf617cd3a1fd984b988a7780faac90401",
        "20725d2afe5bdd165aed83029639463730c10d87c2c83338ed3572e529f81f23",
        "60e12a5b1d6b533f07c4d9bb040c5c3f0bc4d4619694f10f4a49acded2e842b3",
        "4a0b647a325f2b5b0f8b8be033233464f8b57f6960b871e9ff9242b1f723a8a7",
        "92043d6bfff7abbb141f4c1097d56b7112fd93a04a3b757240961c5f40405713",
    ),
    d: concat!(
        "4747491d662a4b68f5d84a24fd6cbf56b770f79a21c8809ef484cd880128ea50",
        "ab1363dfea1438b50742812fdae924027eafef74090e80fafbd11941e5ba0f7c",
        "0aa41555a2588c3a482cc6de4a76fb72b661e6d210444c33b8d274b19d3bcd2f",
        "b14fc398bd83b77e75e8a76aeecc518c9917677f27f90d6ab7d4801789399cf3",
        "d70fdfb055801daf572ed0f04f426955bc83d697837ae6c6306d3db521a7c462",
        "0a20ce5e5a1798b36f6b9aeb6ba3c475d82bdc5c6fec5d49aca8a42fb88c4f2e",
        "4621ee726a0e228071c87640446116bfa5f889c7e987dfbd2e4b4ec29753e949",
        "1c05b00b9b9f211941e9f561d7332e2c94b8a89a3acc6a248d1913eeb9b04861",
    ),
};

fn derive(p: &BigUint, q: &BigUint, e: &BigUint, nbits: usize) -> Derivation {
    RsaKeyPair::from_primes::<Infallible>(p.clone(), q.clone(), e, nbits)
        .unwrap()
}

fn key(d: Derivation) -> RsaKeyPair {
    match d {
        Derivation::Key(k) => *k,
        Derivation::SmallExponent => panic!("d too small"),
    }
}

/// Known answers from OpenSSL: from the primes and the exponent of a key
/// 3.5.9 and 4.1.0 generated, every other part is OpenSSL's, so `d` is the
/// inverse modulo `lambda(n)` and `qInv` that of the smaller prime.
#[test]
fn openssl_keys() {
    for k in [OPENSSL_3_5_9, OPENSSL_4_1_0] {
        let (p, q, e) = (from_hex(k.p), from_hex(k.q), from_hex(k.e));
        assert!(p > q);
        let key = key(derive(&p, &q, &e, 2048));
        assert_eq!(*key.n(), from_hex(k.n));
        assert_eq!(*key.d(), from_hex(k.d));
        assert_eq!(*key.dp(), from_hex(k.dp));
        assert_eq!(*key.dq(), from_hex(k.dq));
        assert_eq!(*key.qinv(), from_hex(k.qinv));
        assert_eq!(key.pairwise_test::<Infallible>(), Ok(()));
    }
}

/// The known answer from the standard: NIST's `n` and `d`, whichever prime
/// comes first.
#[test]
fn acvp_key() {
    let (p, q) = (from_hex(ACVP.p), from_hex(ACVP.q));
    let e = BigUint::from(65_537u64);
    for (a, b) in [(&p, &q), (&q, &p)] {
        let key = key(derive(a, b, &e, 2048));
        assert_eq!(*key.n(), from_hex(ACVP.n));
        assert_eq!(*key.d(), from_hex(ACVP.d));
    }
}

/// The errors and the small-exponent outcome: `e = 3` divides
/// `lambda(35) = 12`; a `d` of at most `nbits / 2` bits starts over; a
/// composite `p = 9` breaks the pairwise test.
#[test]
fn edges() {
    let n = BigUint::from;
    assert!(matches!(
        RsaKeyPair::from_primes::<Infallible>(n(7u64), n(5), &n(3), 6),
        Err(RsaKeyError::NoInverse)
    ));
    assert!(matches!(
        derive(&n(7), &n(5), &n(5), 2048),
        Derivation::SmallExponent
    ));
    let broken = key(derive(&n(9), &n(5), &n(3), 2));
    assert_eq!(
        broken.pairwise_test::<Infallible>(),
        Err(RsaKeyError::PairwiseTestFailure)
    );
    // Below 2048 bits, OpenSSL's other generation makes the key.
    let small = RsaKeyPair::generate_vartime(
        &RsaKeyParameters {
            bits: 2047,
            e: n(65_537),
            primes: TWO_PRIMES,
        },
        bases(counter_seed(1)),
    )
    .unwrap();
    assert_eq!(small.n().bits(), 2047);
    for (error, message) in [
        (RsaKeyError::<&str>::NoInverse, "no inverse"),
        (RsaKeyError::PairwiseTestFailure, "pairwise test failure"),
        (
            RsaKeyError::Primes(RsaPrimesError::KeySizeTooSmall),
            "key size too small",
        ),
    ] {
        assert_eq!(error.to_string(), message);
    }
    assert_eq!(
        format!("{:?}", key(derive(&n(7), &n(5), &n(5), 2))),
        "RsaKeyPair(n: 6 bits, e: 3 bits)"
    );
}

/// The laws of a generated key: `n` has the key's bits and is `p q` with
/// `p > q` probable primes; `e d = 1 mod lambda(n)` with `d` above
/// `2^(nbits/2)`; the CRT parts are `d` reduced, and `q qInv = 1 mod p`.
#[test]
fn generated_key() {
    let one = BigUint::one();
    let e = BigUint::from(65_537u64);
    let k = RsaKeyPair::generate_vartime(
        &RsaKeyParameters {
            bits: MIN_KEY_BITS,
            e: e.clone(),
            primes: TWO_PRIMES,
        },
        bases(counter_seed(2)),
    )
    .unwrap();
    assert_eq!(k.n().bits(), MIN_KEY_BITS);
    assert_eq!(*k.n(), k.p().mul_vartime(k.q()));
    assert!(k.p() > k.q());
    for prime in [k.p(), k.q()] {
        assert_eq!(
            prime.check_prime_vartime(bases(counter_seed(3))),
            Ok(Primality::ProbablyPrime)
        );
    }
    let p1 = k.p().sub_vartime_opt(&one).unwrap();
    let q1 = k.q().sub_vartime_opt(&one).unwrap();
    let lambda = p1
        .mul_vartime(&q1)
        .div_rem_vartime(&p1.gcd_vartime(&q1))
        .unwrap()
        .0;
    assert_eq!(e.mul_vartime(k.d()).rem_vartime(&lambda), Ok(one.clone()));
    assert!(k.d().bits() > MIN_KEY_BITS / 2);
    assert_eq!(k.d().rem_vartime(&p1).as_ref(), Ok(k.dp()));
    assert_eq!(k.d().rem_vartime(&q1).as_ref(), Ok(k.dq()));
    assert_eq!(k.q().mul_vartime(k.qinv()).rem_vartime(k.p()), Ok(one));
}

fn parts(k: &Key) -> RsaParts {
    RsaParts {
        n: from_hex(k.n),
        e: from_hex(k.e),
        d: from_hex(k.d),
        p: from_hex(k.p),
        q: from_hex(k.q),
        dp: from_hex(k.dp),
        dq: from_hex(k.dq),
        qinv: from_hex(k.qinv),
        others: Vec::new(),
    }
}

/// The parts of a key, in RFC 8017's order, to compare two keys (a key does
/// not compare: its parts are secret).
fn parts_of(k: &RsaKeyPair) -> [&BigUint; 8] {
    [k.n(), k.e(), k.d(), k.p(), k.q(), k.dp(), k.dq(), k.qinv()]
}

/// OpenSSL's keys read back as written, and equal to the key derived from
/// their primes.
#[test]
fn openssl_keys_from_parts() {
    for k in [OPENSSL_3_5_9, OPENSSL_4_1_0] {
        let read = RsaKeyPair::from_parts(parts(&k)).unwrap();
        let derived =
            key(derive(&from_hex(k.p), &from_hex(k.q), &from_hex(k.e), 2048));
        assert_eq!(parts_of(&read), parts_of(&derived));
    }
}

/// Keys other tools write are accepted and kept as written: another `d`
/// congruent modulo `lambda(n)` (`d + lambda(n)`, which the inverse modulo
/// `phi(n)` is when `gcd(p - 1, q - 1) > 2` and half the time otherwise;
/// `dP` and `dQ` are unchanged, as `p - 1` and `q - 1` divide `lambda(n)`),
/// and the primes in the other order (with the CRT parts of that order).
#[test]
fn other_writers() {
    let one = BigUint::one();
    let k = parts(&OPENSSL_3_5_9);
    let p1 = k.p.sub_vartime_opt(&one).unwrap();
    let q1 = k.q.sub_vartime_opt(&one).unwrap();
    let lambda = p1
        .mul_vartime(&q1)
        .div_rem_vartime(&p1.gcd_vartime(&q1))
        .unwrap()
        .0;
    let exp_d = k.d.add_vartime(&lambda);
    let mut larger = parts(&OPENSSL_3_5_9);
    larger.d = exp_d.clone();
    assert_eq!(*RsaKeyPair::from_parts(larger).unwrap().d(), exp_d);
    let mut swapped = parts(&OPENSSL_3_5_9);
    swapped.qinv = k.p.inverse_mod_vartime_opt(&k.q).unwrap();
    swapped.p = k.q.clone();
    swapped.q = k.p.clone();
    swapped.dp = k.dq.clone();
    swapped.dq = k.dp.clone();
    let read = RsaKeyPair::from_parts(swapped).unwrap();
    assert!(read.p() < read.q());
}

/// The factors' primality, which reading does not test: OpenSSL's keys have
/// prime factors, and a key whose parts agree can have a composite one, as
/// either factor.
#[test]
fn factor_primality() {
    let small = |p: u64, q: u64, dp: u64, dq: u64, qinv: u64| RsaParts {
        n: BigUint::from(p * q),
        e: BigUint::from(3u64),
        // 3 * 57 = 1 mod lcm(34, 10).
        d: BigUint::from(57u64),
        p: BigUint::from(p),
        q: BigUint::from(q),
        dp: BigUint::from(dp),
        dq: BigUint::from(dq),
        qinv: BigUint::from(qinv),
        others: Vec::new(),
    };
    let cases = [
        (parts(&OPENSSL_3_5_9), Primality::ProbablyPrime),
        (parts(&OPENSSL_4_1_0), Primality::ProbablyPrime),
        // 35 = 5 * 7.
        (small(35, 11, 23, 7, 16), Primality::Composite),
        (small(11, 35, 7, 23, 6), Primality::Composite),
    ];
    for (parts, exp_primality) in cases {
        let key = RsaKeyPair::from_parts(parts).unwrap();

        let primality = {
            let seed = counter_seed(1);
            key.check_factors_vartime(bases(seed)).unwrap()
        };

        assert_eq!(primality, exp_primality);
    }
    let key = RsaKeyPair::from_parts(parts(&OPENSSL_3_5_9)).unwrap();
    let failing = |_: &mut [u8]| Err::<(), _>("no entropy");
    assert_eq!(key.check_factors_vartime(failing), Err("no entropy"));
}

/// Each check, by one part broken, with OpenSSL's reason string.
#[test]
fn checks() {
    let one = BigUint::one();
    let bump = |v: &BigUint| v.add_vartime(&one);
    // OpenSSL 4.1.0's key with one part changed.
    let with = |change: &dyn Fn(&mut RsaParts)| {
        let mut parts = parts(&OPENSSL_4_1_0);
        change(&mut parts);
        parts
    };
    let cases: [(RsaParts, RsaKeyCheck, &str); 9] = [
        (
            with(&|p| p.e = one.clone()),
            RsaKeyCheck::BadE,
            "bad e value",
        ),
        (
            with(&|p| p.e = BigUint::from(65_536u64)),
            RsaKeyCheck::BadE,
            "bad e value",
        ),
        (
            with(&|p| p.p = one.clone()),
            RsaKeyCheck::PNotPrime,
            "p not prime",
        ),
        (
            with(&|p| p.q = BigUint::zero()),
            RsaKeyCheck::QNotPrime,
            "q not prime",
        ),
        (
            with(&|p| p.n = bump(&p.n)),
            RsaKeyCheck::NDoesNotEqualPq,
            "n does not equal p q",
        ),
        (
            with(&|p| p.d = bump(&p.d)),
            RsaKeyCheck::DeNotCongruentTo1,
            "d e not congruent to 1",
        ),
        (
            with(&|p| p.dp = bump(&p.dp)),
            RsaKeyCheck::Dmp1NotCongruentToD,
            "dmp1 not congruent to d",
        ),
        (
            with(&|p| p.dq = bump(&p.dq)),
            RsaKeyCheck::Dmq1NotCongruentToD,
            "dmq1 not congruent to d",
        ),
        // An inverse plus p: right modulo p, but not reduced.
        (
            with(&|p| p.qinv = p.qinv.add_vartime(&p.p)),
            RsaKeyCheck::IqmpNotInverseOfQ,
            "iqmp not inverse of q",
        ),
    ];
    for (broken, check, message) in cases {
        let got = RsaKeyPair::from_parts(broken).err();
        assert_eq!(got, Some(check));
        assert_eq!(check.to_string(), message);
    }
}

/// Known answers from OpenSSL's other generation: from the primes and the
/// exponent of keys `rsa_multiprime_keygen` made (3.5.9 and 4.1.0), every
/// other part is OpenSSL's, `d` being the inverse modulo `phi(n)`; and the
/// keys read back as written.
#[test]
fn multiprime_openssl_keys() {
    for k in [MULTIPRIME_777, MULTIPRIME_1024_E3] {
        let (p, q, e) = (from_hex(k.p), from_hex(k.q), from_hex(k.e));
        assert!(p > q);
        let key = RsaKeyPair::derive::<Infallible>(
            p,
            q,
            Vec::new(),
            &e,
            ExponentModulus::Euler,
        )
        .unwrap();
        assert_eq!(*key.n(), from_hex(k.n));
        assert_eq!(*key.d(), from_hex(k.d));
        assert_eq!(*key.dp(), from_hex(k.dp));
        assert_eq!(*key.dq(), from_hex(k.dq));
        assert_eq!(*key.qinv(), from_hex(k.qinv));
        let read = RsaKeyPair::from_parts(parts(&k)).unwrap();
        assert_eq!(parts_of(&read), parts_of(&key));
    }
}

/// OpenSSL's choice of generation (`rsa_keygen`), each variant reached at
/// its boundaries: 2048 bits and `e` of 17 bits for FIPS 186-5.
#[test]
fn generation_choice() {
    let of = |bits, e: u64| {
        Generation::of(&RsaKeyParameters {
            bits,
            e: BigUint::from(e),
            primes: TWO_PRIMES,
        })
    };
    assert_eq!(of(2048, 65_537), Generation::Fips186);
    assert_eq!(of(4096, 0x1_0001), Generation::Fips186);
    assert_eq!(of(2047, 65_537), Generation::Multiprime);
    assert_eq!(of(2048, 65_535), Generation::Multiprime);
    assert_eq!(of(4096, 3), Generation::Multiprime);
}

/// The other generation's errors, in OpenSSL's order: the size, then `e`.
#[test]
fn multiprime_errors() {
    let n = BigUint::from;
    let generate = |bits, e| {
        RsaKeyPair::generate_vartime(
            &RsaKeyParameters {
                bits,
                e,
                primes: TWO_PRIMES,
            },
            bases(counter_seed(1)),
        )
    };
    assert!(matches!(
        generate(511, n(4)),
        Err(RsaKeyError::Primes(RsaPrimesError::KeySizeTooSmall))
    ));
    for e in [0u64, 1, 4, 65_536] {
        assert!(
            matches!(
                generate(1024, n(e)),
                Err(RsaKeyError::Primes(RsaPrimesError::PubExponentOutOfRange))
            ),
            "{e}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// On distinct random primes of 16 to 64 bits and e = 65537, wherever a
    /// key exists: `e d = 1 mod lambda(n)`, the CRT parts are `d` reduced,
    /// `q qInv = 1 mod p`, and decryption inverts encryption,
    /// `(x^e)^d = x mod n`, for any `x`, which is the reason for the
    /// inverse modulo `lambda(n)`.
    #[test]
    fn rsa_laws(bits in 16usize..=64, seed in any::<u64>(), x in any::<u128>()) {
        let one = BigUint::one();
        let e = BigUint::from(65_537u64);
        let prime = |s: u64| {
            BigUint::generate_prime_vartime(bits, PrimeKind::Any, bases(counter_seed(s)), &mut ())
                .unwrap()
        };
        let (a, b) = (prime(seed), prime(!seed));
        prop_assume!(a != b);
        let (p, q) = if a > b { (a, b) } else { (b, a) };
        let Ok(Derivation::Key(k)) = RsaKeyPair::from_primes::<Infallible>(p, q, &e, 0) else {
            // e divides p - 1 or q - 1: no key, as OpenSSL.
            return Ok(());
        };
        let p1 = k.p().sub_vartime_opt(&one).unwrap();
        let q1 = k.q().sub_vartime_opt(&one).unwrap();
        let lambda = p1.mul_vartime(&q1).div_rem_vartime(&p1.gcd_vartime(&q1)).unwrap().0;
        prop_assert_eq!(e.mul_vartime(k.d()).rem_vartime(&lambda), Ok(one.clone()));
        prop_assert!(*k.d() < lambda);
        prop_assert_eq!(k.d().rem_vartime(&p1), Ok(k.dp().clone()));
        prop_assert_eq!(k.d().rem_vartime(&q1), Ok(k.dq().clone()));
        prop_assert_eq!(k.q().mul_vartime(k.qinv()).rem_vartime(k.p()), Ok(one));
        let m = Modulus::new(k.n()).unwrap();
        let x = BigUint::from(x).rem_vartime(k.n()).unwrap();
        let c = m.residue_vartime(&x).pow_vartime(&e);
        prop_assert_eq!(c.pow_vartime(k.d()).to_biguint_vartime(), x);
    }

    /// The other generation's laws, at sizes from 512 bits with a small and
    /// the usual exponent: `n` of the size asked, `p > q` of `ceil(bits/2)`
    /// and `floor(bits/2)` bits, probable primes by an independent test,
    /// `gcd(p - 1, e) = gcd(q - 1, e) = 1`, `e d = 1 mod phi(n)` with
    /// `d < phi(n)`, and the CRT parts.
    #[test]
    fn multiprime_laws(bits in 512usize..=600, small in any::<bool>(), seed in any::<u64>()) {
        let one = BigUint::one();
        let e = BigUint::from(if small { 3u64 } else { 65_537 });
        let parameters = RsaKeyParameters { bits, e: e.clone(), primes: TWO_PRIMES };
        prop_assert_eq!(Generation::of(&parameters), Generation::Multiprime);
        let k = RsaKeyPair::generate_vartime(&parameters, bases(counter_seed(seed))).unwrap();
        prop_assert_eq!(k.n().bits(), bits);
        prop_assert!(k.p() > k.q());
        prop_assert_eq!(k.p().bits(), bits.div_ceil(2));
        prop_assert_eq!(k.q().bits(), bits / 2);
        let p1 = k.p().sub_vartime_opt(&one).unwrap();
        let q1 = k.q().sub_vartime_opt(&one).unwrap();
        for (prime, minus) in [(k.p(), &p1), (k.q(), &q1)] {
            prop_assert_eq!(prime.check_prime_vartime(bases(counter_seed(!seed))), Ok(Primality::ProbablyPrime));
            prop_assert_eq!(minus.gcd_vartime(&e), one.clone());
        }
        let phi = p1.mul_vartime(&q1);
        prop_assert_eq!(e.mul_vartime(k.d()).rem_vartime(&phi), Ok(one.clone()));
        prop_assert!(*k.d() < phi);
        prop_assert_eq!(k.d().rem_vartime(&p1), Ok(k.dp().clone()));
        prop_assert_eq!(k.d().rem_vartime(&q1), Ok(k.dq().clone()));
        prop_assert_eq!(k.q().mul_vartime(k.qinv()).rem_vartime(k.p()), Ok(one));
    }
}

/// Wiping overwrites the secret parts and leaves the public ones.
#[test]
fn wipe() {
    let n = BigUint::from;
    let mut key = key(derive(&n(7u64), &n(5), &n(5), 2));
    key.wipe();
    let zero = BigUint::zero();
    for part in [key.d(), key.p(), key.q(), key.dp(), key.dq(), key.qinv()] {
        assert_eq!(*part, zero);
    }
    assert_eq!((key.n(), key.e()), (&n(35), &n(5)));
}

/// The steps of a key of two primes below 2048 bits, as
/// `rsa_multiprime_keygen` reports them: each prime's searches (a prime
/// drawn again closes one with a [`Step::Found`]), closed by a
/// [`Step::Prime`]; the candidates are sieved, so the last one passes its
/// rounds alone. Reporting changes nothing drawn.
#[test]
fn two_prime_steps() {
    let parameters = RsaKeyParameters {
        bits: 1024,
        e: BigUint::from(65_537u64),
        primes: TWO_PRIMES,
    };
    let mut steps = Vec::new();
    let key = RsaKeyPair::generate_with_progress_vartime(
        &parameters,
        bases(counter_seed(4)),
        &mut steps,
    )
    .unwrap();
    let unreported =
        RsaKeyPair::generate_vartime(&parameters, bases(counter_seed(4)))
            .unwrap();
    assert_eq!(key.n(), unreported.n());
    let primes: Vec<&[Step]> =
        steps.split(|s| matches!(s, Step::Prime)).collect();
    assert_eq!(primes.len(), 3);
    assert_eq!(primes.last(), Some(&[].as_slice()));
    for prime in primes.iter().take(2) {
        for search in prime.split(|s| matches!(s, Step::Found)) {
            let passed = candidates_opt(search).unwrap();
            assert_eq!(passed.last(), Some(&miller_rabin_rounds(512)));
        }
    }
}

/// A 1024-bit key of three primes `openssl genpkey -algorithm RSA -pkeyopt
/// rsa_keygen_bits:1024 -pkeyopt rsa_keygen_primes:3` generated (3.5.10),
/// its INTEGERs as its traditional encoding holds them.
const OPENSSL_3_5_10_THREE_PRIMES: Key = Key {
    n: concat!(
        "b5325929970ffd98ceb2effa9600b0d7bfa0f58b421af964f2c06cd3a3d43ce1",
        "25303593d03ea274cf0708bbbbe79dba4ea07a9d671eba0be1d2c67cad54eea5",
        "c346cfc7c7f699f12b6fd8baf13cf6403a74fb3a971a18138a15daab0bfc635b",
        "a82b9aa0537280f167d5754b4eec3f89f8351aeae0555653c357ae135ce11ca7",
    ),
    e: "010001",
    d: concat!(
        "79a988bca835906d5dbc3feddd72314b6bdbc382f1abf2f0991e22f427f885b8",
        "16a43c1537aa16a29faf6ab0f8ac25e3dcc0f957e31a20e56ca8f0ec37819b0b",
        "54323852cb375ae05897d3e40b815be4d0b8b20669af23fe3c9406cc73563a8a",
        "a60b5d9d714df1243defa4aafa4efb6146870b0d3138a830d3c1d9324e63c901",
    ),
    p: concat!(
        "3a64b2ab0bfc1b1e72935a9c9bad22e95c43d8c3d88f42d3c996882ae5244f85",
        "8641f2aea48f8debf06e69",
    ),
    q: concat!(
        "1b3ea585f2f5990220a3417990bef61df88f49048c31e02c231d24963b49b09f",
        "ab436e1a76ba400ba165f5",
    ),
    dp: concat!(
        "37e08e5c416eb0a0b5312e7f383538782873402540c0ee48edd99f59b4c5c756",
        "d57f9bf3e4c2fe22ed8329",
    ),
    dq: concat!(
        "0902d36456537ce4033f7bec653f83cfade2565836b6585ac0d266c379a089d6",
        "85a2abcbfcf0e535f38ff1",
    ),
    qinv: concat!(
        "295f937d4ba49a3f81543115ae4751b3abfb29f3a2e7524c8e36d623d8a69072",
        "b5cc6e2e968158f495e694",
    ),
};
/// That key's third prime, its exponent and its coefficient.
const OPENSSL_3_5_10_OTHER_PRIMES: [[&str; 3]; 1] = [[
    concat!(
        "1d2838a96b8dc826ad83f79ad2e1867015d75b8979a1f6b0ba87fa155cc47259",
        "9e81da7edc27256fbae5f3",
    ),
    concat!(
        "037cb1fa2130ddc5326f5c079a3cfab52107969d047d0861ee8d20adb9608d44",
        "869e852132f74394ef475d",
    ),
    concat!(
        "022172f84036406f07cb8bf7d3b9610122f5ac93ef6b26c6c6a418ff0e1963f5",
        "8c65e244089684c2d98307",
    ),
]];

/// The parts of [`OPENSSL_3_5_10_THREE_PRIMES`] with its other prime.
fn three_prime_parts() -> RsaParts {
    let mut parts = parts(&OPENSSL_3_5_10_THREE_PRIMES);
    parts.others = OPENSSL_3_5_10_OTHER_PRIMES
        .iter()
        .map(|[r, d, t]| OtherPrime {
            r: from_hex(r),
            d: from_hex(d),
            t: from_hex(t),
        })
        .collect();
    parts
}

/// OpenSSL's key of three primes, for the signature's tests.
pub(crate) fn three_primes() -> RsaKeyPair {
    RsaKeyPair::from_parts(three_prime_parts()).unwrap()
}

/// The most primes by size, as `ossl_rsa_multip_cap` allows them.
#[test]
fn most_primes() {
    for (bits, expected) in [
        (0, 2),
        (1023, 2),
        (1024, 3),
        (4095, 3),
        (4096, 4),
        (8191, 4),
        (8192, MAX_PRIMES),
        (usize::MAX, MAX_PRIMES),
    ] {
        assert_eq!(max_primes(bits), expected, "{bits}");
    }
}

/// OpenSSL's key of three primes reads, its primes are prime, and from its
/// primes and `e` every other part is OpenSSL's: `d` modulo `phi(n)`, the
/// CRT parts, and the third prime's exponent and coefficient.
#[test]
fn three_primes_known_answers() {
    let read = three_primes();
    assert_eq!(
        read.check_factors_vartime(bases(counter_seed(5))),
        Ok(Primality::ProbablyPrime)
    );
    let expected = three_prime_parts();
    let derived = RsaKeyPair::derive::<Infallible>(
        expected.p.clone(),
        expected.q.clone(),
        expected.others.iter().map(|o| o.r.clone()).collect(),
        &expected.e,
        ExponentModulus::Euler,
    )
    .unwrap();
    assert_eq!(parts_of(&derived), parts_of(&read));
    let [other] = derived.others() else {
        panic!("{} other primes", derived.others().len());
    };
    let [known] = expected.others.as_slice() else {
        panic!("{} other primes", expected.others.len());
    };
    assert_eq!(
        (&other.r, &other.d, &other.t),
        (&known.r, &known.d, &known.t)
    );
}

/// Each check of the other primes, by one part broken, with OpenSSL's
/// reason string; too many primes for the size comes first.
#[test]
fn other_prime_checks() {
    let one = BigUint::one();
    let with = |change: &dyn Fn(&mut RsaParts)| {
        let mut parts = three_prime_parts();
        change(&mut parts);
        parts
    };
    let bump = |v: &BigUint| v.add_vartime(&one);
    let cases: [(RsaParts, RsaKeyCheck, &str); 5] = [
        (
            with(&|p| {
                let extra = p.others[0].clone();
                p.others.push(extra);
            }),
            RsaKeyCheck::InvalidMultiPrimeKey,
            "invalid multi-prime key",
        ),
        (
            with(&|p| p.others[0].r = one.clone()),
            RsaKeyCheck::MpRNotPrime,
            "mp r not prime",
        ),
        (
            with(&|p| p.n = bump(&p.n)),
            RsaKeyCheck::NDoesNotEqualProductOfPrimes,
            "n does not equal product of primes",
        ),
        (
            with(&|p| p.others[0].d = bump(&p.others[0].d)),
            RsaKeyCheck::MpExponentNotCongruentToD,
            "mp exponent not congruent to d",
        ),
        // An inverse plus r: right modulo r, but not reduced.
        (
            with(&|p| {
                p.others[0].t = p.others[0].t.add_vartime(&p.others[0].r);
            }),
            RsaKeyCheck::MpCoefficientNotInverseOfR,
            "mp coefficient not inverse of r",
        ),
    ];
    for (broken, check, message) in cases {
        assert_eq!(RsaKeyPair::from_parts(broken).err(), Some(check));
        assert_eq!(check.to_string(), message);
    }
}

/// Keys of three and four primes, as `rsa_multiprime_keygen` generates
/// them: their parts agree as `from_parts` checks, every prime is prime,
/// each prime kept reports a [`Step::Prime`]; and the counts OpenSSL
/// refuses, with its reason.
#[test]
fn more_primes() {
    let e = BigUint::from(65_537u64);
    for (bits, primes, seed) in [(1024, 3, 6), (4096, 4, 7)] {
        let parameters = RsaKeyParameters {
            bits,
            e: e.clone(),
            primes,
        };
        let mut steps = Vec::new();
        let key = RsaKeyPair::generate_with_progress_vartime(
            &parameters,
            bases(counter_seed(seed)),
            &mut steps,
        )
        .unwrap();
        assert_eq!(key.n().bits(), bits);
        assert_eq!(key.others().len(), primes - TWO_PRIMES);
        assert!(key.p() > key.q());
        let checked = RsaKeyPair::from_parts(key.parts().clone()).unwrap();
        assert_eq!(parts_of(&checked), parts_of(&key));
        assert_eq!(
            key.check_factors_vartime(bases(counter_seed(8))),
            Ok(Primality::ProbablyPrime)
        );
        // At least one per prime: those kept before all are drawn again
        // report one too, as in OpenSSL.
        let kept = steps.iter().filter(|s| matches!(s, Step::Prime)).count();
        assert!(kept >= primes, "{kept} for {primes}");
    }
    for (bits, primes) in [(1024, 1), (1024, 4), (512, 3), (8192, 6)] {
        let parameters = RsaKeyParameters {
            bits,
            e: e.clone(),
            primes,
        };
        let refused =
            RsaKeyPair::generate_vartime(&parameters, bases(counter_seed(9)));
        assert_eq!(refused.err(), Some(RsaKeyError::KeyPrimeNumInvalid));
    }
    assert_eq!(
        RsaKeyError::<Infallible>::KeyPrimeNumInvalid.to_string(),
        "key prime num invalid"
    );
}

/// The default parameters are OpenSSL's, and take the FIPS 186-5
/// generation, as `genpkey -algorithm RSA` does without options.
#[test]
fn default_parameters() {
    let default = RsaKeyParameters::default();
    assert_eq!(
        default,
        RsaKeyParameters {
            bits: DEFAULT_BITS,
            e: BigUint::from(F4),
            primes: TWO_PRIMES,
        }
    );
    assert_eq!((DEFAULT_BITS, F4), (2048, 65_537));
    assert_eq!(Generation::of(&default), Generation::Fips186);
}
