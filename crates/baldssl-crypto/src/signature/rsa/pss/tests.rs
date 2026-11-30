//! RSASSA-PSS verification against OpenSSL's signatures at every salt
//! length, the encodings it refuses, and MGF1's definition.

use proptest::prelude::*;

use super::{
    Mgf1, PssKey, PssParameters, RsaPss, SaltLength, SaltLengthSyntax,
};
use crate::{
    bignum::{BigUint, modular::Modulus},
    hash::{Algorithm, Digest, Sha1, Sha256, Sha512},
    signature::{
        SignatureAlgorithm, Verifier,
        rsa::{PublicKey, Signature},
    },
};

fn hex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// The message OpenSSL signed.
const MESSAGE: &[u8] = b"baldssl signs with RSA";

/// The 1024-bit key with `e = 3` of the PKCS#1 v1.5 tests: its modulus and
/// private exponent.
const N: &str = concat!(
    "b278896625ad3a317996574542c1089161301f893de17ecb01b408d2035e44b8",
    "a658150fcc25b1ecbcca10116ccdcde4fdf7449ed32e08668d4dcede2a170542",
    "1d794b360d23463125794d6adf519aaa35e93e534d3cde4bc5b6e2b47845d8b8",
    "0271f8c645daeffbe4dd9a1050eab0b86b1ad4f5e2138aa4556bfc3c74ad1781",
);
const D: &str = concat!(
    "76fb0644191e26cba6643a2e2c80b060eb756a5b7e965487567805e157942dd0",
    "6ee5635fdd6e769dd331600b9dde894353fa2dbf37740599b38934941c0f58d5",
    "a0d4d39dd916c7b435b514b81fdf3bad459ac81013b959fb11d4a96717169887",
    "47232ad4c36ac08b73cf2857898195a6959c05f9920ee77cfdadec63baabc203",
);

/// The modulus of a 1025-bit key OpenSSL 3.5.9 generated, `e = 65537`: with
/// `modBits - 1` a multiple of 8, `EM` loses its first byte.
const N_1025: &str = concat!(
    "01733829fbb186be75b7f0e5ce7fbc2cbf47e3d305c92c53596fcc0c0d66898a4",
    "a1c1cd8e37256b503dc7144beab3dad096d626529070842075be7655fbd2b050",
    "2cd1d20f7c64f33665a2aed5fcbbd09a6ddc1b7284377605c2bcfb05caad2997",
    "5e0c890850bceda39975b1829efc0c7d0291934dd4e18dac8e7d914f13d4500e",
    "9",
);

/// `openssl dgst -sign -sigopt rsa_padding_mode:pss` of `MESSAGE` (3.5.9; 4.1.0
/// verifies it): SHA-256, `rsa_pss_saltlen:0`.
const PSS_S256_SALT0: &str = concat!(
    "ade9daa0ea09972a42275e3af94f693179f7a32664472945e45043153adb46af",
    "c62f302301665e60e55a2631f0d3052984abe93f7208f2ca342488f467b8b3af",
    "12c9dfe780d5657b5d8d1079582c44d9a807dc31fb2a8fbcd812593e42fac490",
    "744112694e9790beda784fab0ff04a4250ebc5a14e072186488cfff99cbc416a",
);

/// `openssl dgst -sign -sigopt rsa_padding_mode:pss` of `MESSAGE` (3.5.9; 4.1.0
/// verifies it): SHA-256, `rsa_pss_saltlen:20`.
const PSS_S256_SALT20: &str = concat!(
    "692525c415e9f0fa885fd6b33f70f303972cc4facd546fe4b4aeaf24cfa12b39",
    "cd2152402702d19e25315c7771044b37e35b06fb28e774131cd37807f28a0f4d",
    "2daa3c3f1661627f83ca85ae9b87f56d2cfdf497dc11b028897abc59a42f6749",
    "335079c6950a4b3d068408cd5bf66369ac1891a68db7efca82008e8d4506f4e2",
);

/// `openssl dgst -sign -sigopt rsa_padding_mode:pss` of `MESSAGE` (3.5.9; 4.1.0
/// verifies it): SHA-256, `rsa_pss_saltlen:digest` (32).
const PSS_S256_DIGEST: &str = concat!(
    "36dabcea490aab55826f26e044af7c402064d66aef371043e5d34cfb6bd13985",
    "38226f36818cfdabfa5f3be350a9b145d1f3fc497a270cde39c73ed3dcc40a5e",
    "cc4ca4b69dd5b992144a5c72f4224e6ff0585d0299a32b962e48d2bd34c69fa0",
    "78a85c7abaf243eb5977c25a600e4aaf202ef2ed29ccbbc262ab1d845f3800b0",
);

/// `openssl dgst -sign -sigopt rsa_padding_mode:pss` of `MESSAGE` (3.5.9; 4.1.0
/// verifies it): SHA-256, `rsa_pss_saltlen:max` (94 for this key).
const PSS_S256_MAX: &str = concat!(
    "2972078775843d6eb5fac5fe1ed1669709dcb98080a219d174c956bd8d9d5ba7",
    "cd3c15265f6e85a480a84396b97daef6e68f902cfc6f65004c6643c5574f83d2",
    "89c0164e950a7dd05ec81a1e2f59d11869fab992f664d50286b3cca590a19464",
    "6e2593df04e5fed89b38948924ed4cc2ae50130e075a3aeb038122fe9f794f0d",
);

/// `openssl dgst -sign -sigopt rsa_padding_mode:pss` of `MESSAGE` (3.5.9; 4.1.0
/// verifies it): SHA-256, MGF1 with SHA-1 (`rsa_mgf1_md:sha1`), `rsa_pss_saltlen:digest`.
const PSS_S256_MGF1SHA1: &str = concat!(
    "aa91a61e92f8abbaec25a62cf0d3d1453485048985670202e5d3b258c4660f69",
    "5ba31ca515a841a3421ed8d390d73406f7ccb238b371db3643fa29ae054bdbde",
    "ad84f00b8e037f7719b4a6301cb574d51f5d198f267b078332cb25eb3127c8e9",
    "a74eb5fb7dccf8cb257941d2cdfbea9dd3f86958c1eab36cad7debab58441fe2",
);

/// `openssl dgst -sign -sigopt rsa_padding_mode:pss` of `MESSAGE` (3.5.9; 4.1.0
/// verifies it): SHA-512, `rsa_pss_saltlen:max` (62).
const PSS_S512_MAX: &str = concat!(
    "627cfdbd93de2c36c494c498442178b63c2cece0fb05caa7fb71ba90618a53b3",
    "657549c6ce2d73092c903fad993467d8e066c9672bbdc5d1e5fd1bbcda2aa783",
    "733da0c7df497dc5557b284586323616c2cda7267a78d303bf4463388f17fee5",
    "8dc9145ee662c3013f67ce54d23cfef8059adb3cefcfd75eb10438c0ee7cbdf1",
);

/// `openssl dgst -sign -sigopt rsa_padding_mode:pss` of `MESSAGE` (3.5.9; 4.1.0
/// verifies it): SHA-256, `rsa_pss_saltlen:digest`, under the 1025-bit key [`N_1025`].
const PSS_K1025_S256: &str = concat!(
    "00a7655b002ba525ee9f59ee13b195c6222b7e1353b83ff031d531608c0aef0a",
    "ff6c0592febcb36bfb6cbee1f71cd783aa22eb137513ae4e72b86b4c4e18ec7a",
    "23c213db0f3f1e9f369738d93e64bb6a822df17065a7478a4a1f9275f3c236e5",
    "c0ba4aeb5d17d35ce628266b4f5bee5a7f5bd83d000b4a27e4d64b4de92e9af4",
    "be",
);

fn key(n: &str, e: u64, salt_length: SaltLength) -> PssKey {
    PssKey {
        public: PublicKey::new(
            BigUint::from_be_bytes(&hex(n)),
            BigUint::from_u64(e),
        ),
        salt_length,
    }
}

fn sig(h: &str) -> Signature {
    Signature::new(hex(h))
}

/// EMSA-PSS-ENCODE (RFC 8017 section 9.1.1) with a given salt, written from
/// the RFC's steps, independently of the verifier: `None` when it does not
/// fit.
fn encode_opt<H, M>(
    message: &[u8],
    salt: &[u8],
    mod_bits: usize,
) -> Option<Vec<u8>>
where
    H: Digest,
    M: Digest,
{
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let h_len = H::OUTPUT_LEN;
    if em_len < h_len + salt.len() + 2 {
        return None;
    }
    let h = H::digest_parts(&[&[0; 8], &H::digest(message), salt]);
    let mut db = vec![0u8; em_len - salt.len() - h_len - 2];
    db.push(0x01);
    db.extend_from_slice(salt);
    let mask = Mgf1::<M>::mask_opt(&h, db.len()).unwrap();
    let mut masked: Vec<u8> =
        db.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
    masked[0] &= 0xff >> (8 * em_len - em_bits);
    Some([masked, h, vec![0xbc]].concat())
}

/// `em^d mod n` as `k` bytes: an RSA signature of any encoding.
fn sign_raw(em: &[u8]) -> Signature {
    let n = BigUint::from_be_bytes(&hex(N));
    let m = Modulus::new(&n).unwrap();
    let s = m.pow_vartime(
        &m.residue(&BigUint::from_be_bytes(em)),
        &BigUint::from_be_bytes(&hex(D)),
    );
    Signature::new(m.value_of(&s).to_be_bytes_padded_opt(n.byte_len()).unwrap())
}

/// Known answers from OpenSSL: each signature verifies with its salt
/// length, given exactly, by its name, and recovered; and not with another
/// length, another hash or another MGF1 hash.
#[test]
fn openssl_signatures() {
    type S256 = RsaPss<Sha256>;
    for (s, exact, named) in [
        (PSS_S256_SALT0, 0, None),
        (PSS_S256_SALT20, 20, None),
        (PSS_S256_DIGEST, 32, Some(SaltLength::Digest)),
        (PSS_S256_MAX, 94, Some(SaltLength::Max)),
    ] {
        let mut lengths = vec![
            SaltLength::Exact(exact),
            SaltLength::Auto,
            SaltLength::AutoDigestMax,
        ];
        lengths.extend(named);
        for length in lengths {
            assert!(
                S256::verify(&key(N, 3, length), MESSAGE, &sig(s)),
                "{exact} {length:?}"
            );
        }
        assert!(!S256::verify(
            &key(N, 3, SaltLength::Exact(exact + 1)),
            MESSAGE,
            &sig(s)
        ));
        assert!(!S256::verify(
            &key(N, 3, SaltLength::Auto),
            b"another",
            &sig(s)
        ));
        assert!(!RsaPss::<Sha512>::verify(
            &key(N, 3, SaltLength::Auto),
            MESSAGE,
            &sig(s)
        ));
    }
    assert!(!S256::verify(
        &key(N, 3, SaltLength::Digest),
        MESSAGE,
        &sig(PSS_S256_SALT0)
    ));
    let mgf1 = sig(PSS_S256_MGF1SHA1);
    assert!(RsaPss::<Sha256, Sha1>::verify(
        &key(N, 3, SaltLength::Digest),
        MESSAGE,
        &mgf1
    ));
    assert!(!S256::verify(
        &key(N, 3, SaltLength::Digest),
        MESSAGE,
        &mgf1
    ));
    assert!(RsaPss::<Sha512>::verify(
        &key(N, 3, SaltLength::Max),
        MESSAGE,
        &sig(PSS_S512_MAX)
    ));
    assert!(RsaPss::<Sha512>::verify(
        &key(N, 3, SaltLength::Exact(62)),
        MESSAGE,
        &sig(PSS_S512_MAX)
    ));
    // modBits = 1025: EM's first byte, all above emBits, is dropped.
    assert!(S256::verify(
        &key(N_1025, 65_537, SaltLength::Digest),
        MESSAGE,
        &sig(PSS_K1025_S256)
    ));
}

/// Encodings OpenSSL refuses, signed correctly as RSA: the wrong trailer,
/// a bit above `emBits`, a byte other than `0x01` after `PS`, a nonzero
/// byte in `PS`, and a salt longer than the room.
#[test]
fn refusals() {
    type S256 = RsaPss<Sha256>;
    let auto = key(N, 3, SaltLength::Auto);
    let salt = [0x5a; 20];
    let good = encode_opt::<Sha256, Sha256>(MESSAGE, &salt, 1024).unwrap();
    assert!(S256::verify(&auto, MESSAGE, &sign_raw(&good)));
    let mut trailer = good.clone();
    *trailer.last_mut().unwrap() = 0xbb;
    let mut top_bit = good.clone();
    top_bit[0] |= 0x80;
    assert!(BigUint::from_be_bytes(&top_bit) < BigUint::from_be_bytes(&hex(N)));
    // DB's byte after PS, and a byte of PS, through the mask: XOR into the
    // masked DB changes DB the same way.
    let separator = 128 - 32 - 1 - salt.len() - 1;
    let mut not_one = good.clone();
    not_one[separator] ^= 0x03;
    let mut ps = good.clone();
    ps[10] ^= 0x01;
    for (name, em) in [
        ("trailer", trailer),
        ("top bit", top_bit),
        ("separator", not_one),
        ("PS", ps),
    ] {
        assert!(!S256::verify(&auto, MESSAGE, &sign_raw(&em)), "{name}");
    }
    // The room for a salt with SHA-256 and a 1024-bit key is 94 bytes.
    let at_max = encode_opt::<Sha256, Sha256>(MESSAGE, &[7; 94], 1024).unwrap();
    assert!(S256::verify(
        &key(N, 3, SaltLength::Exact(94)),
        MESSAGE,
        &sign_raw(&at_max)
    ));
    assert!(!S256::verify(
        &key(N, 3, SaltLength::Exact(95)),
        MESSAGE,
        &sign_raw(&at_max)
    ));
    // Too short for the hash and two bytes.
    assert!(!RsaPss::<Sha512>::verify_message_hash(
        &[0; 64],
        &[0; 65],
        520,
        SaltLength::Auto
    ));
    assert!(!RsaPss::<Sha512>::verify_message_hash(
        &[0; 64],
        &[],
        0,
        SaltLength::Auto
    ));
}

/// The run-time eliminator for PSS: the parameters' hashes and salt length
/// select the typed scheme, so OpenSSL's MGF1-SHA-1 signature verifies with
/// those and not with MGF1-SHA-256.
#[test]
fn run_time_dispatch() {
    let k = key(N, 3, SaltLength::Auto).public;
    let alg = |mgf1, salt_length| {
        SignatureAlgorithm::RsaPss(PssParameters {
            hash: Algorithm::Sha256,
            mgf1,
            salt_length,
        })
    };
    let s = hex(PSS_S256_MGF1SHA1);
    assert!(k.verify(alg(Algorithm::Sha1, SaltLength::Digest), MESSAGE, &s));
    assert!(k.verify(alg(Algorithm::Sha1, SaltLength::Exact(32)), MESSAGE, &s));
    assert!(!k.verify(
        alg(Algorithm::Sha1, SaltLength::Exact(20)),
        MESSAGE,
        &s
    ));
    assert!(!k.verify(alg(Algorithm::Sha256, SaltLength::Digest), MESSAGE, &s));
    assert!(!k.verify(
        SignatureAlgorithm::RsaPkcs1v15(Algorithm::Sha256),
        MESSAGE,
        &s
    ));
}

/// `rsa_pss_saltlen`'s text, as OpenSSL 3.5 (`atoi`) and 4.1
/// (`ossl_strtoint`) read it: each row was run against both, with the
/// result each gives (`None` where OpenSSL reports a parameter error).
/// OpenSSL 3.0 differs from 3.5 on `auto-digestmax` and -4 only, the name
/// it does not have (`rsa_set_ctx_params` in its
/// `providers/implementations/signature/rsa_sig.c`).
#[test]
fn salt_length_text() {
    type S = SaltLength;
    let cases: [(&[u8], Option<SaltLength>, Option<SaltLength>); 22] = [
        (b"digest", Some(S::Digest), Some(S::Digest)),
        (b"max", Some(S::Max), Some(S::Max)),
        (b"auto", Some(S::Auto), Some(S::Auto)),
        (
            b"auto-digestmax",
            Some(S::AutoDigestMax),
            Some(S::AutoDigestMax),
        ),
        (b"MAX", Some(S::Exact(0)), None),
        (b"32", Some(S::Exact(32)), Some(S::Exact(32))),
        (b"+32", Some(S::Exact(32)), Some(S::Exact(32))),
        (b" 32", Some(S::Exact(32)), Some(S::Exact(32))),
        (b"  7", Some(S::Exact(7)), Some(S::Exact(7))),
        (b"32 ", Some(S::Exact(32)), None),
        (b"32abc", Some(S::Exact(32)), None),
        (b"abc", Some(S::Exact(0)), None),
        (b"0x20", Some(S::Exact(0)), None),
        (b"", Some(S::Exact(0)), None),
        (b"-", Some(S::Exact(0)), None),
        (b"-0", Some(S::Exact(0)), Some(S::Exact(0))),
        (b"-1", Some(S::Digest), Some(S::Digest)),
        (b"-2", Some(S::Auto), Some(S::Auto)),
        (b"-3", Some(S::Max), Some(S::Max)),
        (b"-4", Some(S::AutoDigestMax), Some(S::AutoDigestMax)),
        (b"-5", None, None),
        // Past an int: 3.5 keeps the low 32 bits.
        (b"4294967328", Some(S::Exact(32)), None),
    ];
    for (text, atoi, strict) in cases {
        let shown = String::from_utf8_lossy(text);
        assert_eq!(
            SaltLength::from_text_opt(text, SaltLengthSyntax::Atoi),
            atoi,
            "atoi {shown:?}"
        );
        // OpenSSL 3.0 reads as atoi, without auto-digestmax: the name is
        // atoi's 0, and -4 is below its floor of -3.
        let without = match text {
            b"auto-digestmax" => Some(S::Exact(0)),
            b"-4" => None,
            _ => atoi,
        };
        assert_eq!(
            SaltLength::from_text_opt(
                text,
                SaltLengthSyntax::AtoiWithoutDigestMax
            ),
            without,
            "atoi without auto-digestmax {shown:?}"
        );
        assert_eq!(
            SaltLength::from_text_opt(text, SaltLengthSyntax::Strict),
            strict,
            "strict {shown:?}"
        );
    }
    // 2^31 is INT_MIN for atoi, -2^31 - 1 is INT_MAX, and a long's
    // overflow saturates before the cut: LONG_MAX's low bits are -1, the
    // digest's length, as OpenSSL 3.5 verifies.
    assert_eq!(
        SaltLength::from_text_opt(b"2147483648", SaltLengthSyntax::Atoi),
        None
    );
    assert_eq!(
        SaltLength::from_text_opt(b"-2147483649", SaltLengthSyntax::Atoi),
        Some(S::Exact(2_147_483_647))
    );
    assert_eq!(
        SaltLength::from_text_opt(
            b"99999999999999999999",
            SaltLengthSyntax::Atoi
        ),
        Some(S::Digest)
    );
    for text in [&b"2147483648"[..], b"-2147483649", b"99999999999999999999"] {
        assert_eq!(
            SaltLength::from_text_opt(text, SaltLengthSyntax::Strict),
            None
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// MGF1's definition: the first block is `Hash(seed || 0^4)`, and a
    /// shorter mask is a prefix of a longer one.
    #[test]
    fn mgf1(seed in prop::collection::vec(any::<u8>(), 0..64), a in 0usize..200, b in 0usize..200) {
        let (short, long) = (a.min(b), a.max(b));
        let s = Mgf1::<Sha256>::mask_opt(&seed, short).unwrap();
        let l = Mgf1::<Sha256>::mask_opt(&seed, long).unwrap();
        prop_assert_eq!(s.len(), short);
        prop_assert_eq!(&l[..short], &s[..]);
        let first = Sha256::digest_parts(&[&seed, &[0, 0, 0, 0]]);
        let block = Mgf1::<Sha256>::mask_opt(&seed, 32).unwrap();
        prop_assert_eq!(block, first);
    }

    /// Correctness at every salt length: the signature of any encoding
    /// verifies with its exact length and recovered, not with another
    /// length, and not once a byte changes.
    #[test]
    fn sign_then_verify(
        message in prop::collection::vec(any::<u8>(), 0..100),
        salt in prop::collection::vec(any::<u8>(), 0..=94),
        i in 0usize..128,
        flip in 1u8..,
    ) {
        type S256 = RsaPss<Sha256>;
        let em = encode_opt::<Sha256, Sha256>(&message, &salt, 1024).unwrap();
        let s = sign_raw(&em);
        prop_assert!(S256::verify(&key(N, 3, SaltLength::Exact(salt.len())), &message, &s));
        prop_assert!(S256::verify(&key(N, 3, SaltLength::Auto), &message, &s));
        prop_assert!(!S256::verify(&key(N, 3, SaltLength::Exact(salt.len() + 1)), &message, &s));
        let mut bad = s.as_bytes().to_vec();
        bad[i] ^= flip;
        prop_assert!(!S256::verify(&key(N, 3, SaltLength::Auto), &message, &Signature::new(bad)));
    }
}
