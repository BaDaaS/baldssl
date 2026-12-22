//! RSASSA-PKCS1-v1_5 verification against OpenSSL's signatures, RFC 8017's
//! encodings, and the forgeries that lenient parsers accept.

use baldssl_math::{
    algebra::{
        encoding::Encodable,
        natural::{NaturalVartime, SemiringVartime},
        neutral::One,
    },
    bignum::{
        BigUint,
        modular::{Modulus, ModulusVartime, ResidueVartime},
    },
    numeral::BigEndianBytes,
};
use baldssl_test_utils::hex;
use proptest::prelude::*;

use super::{PublicKey, RsaPkcs1v15, Signature, SigningError};
use crate::{
    hash::{
        Algorithm, HashOid, Md5, Ripemd160, Sha1, Sha3_224, Sha3_256, Sha3_384,
        Sha3_512, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256, Sm3,
        WithHashOid,
    },
    keys::{
        KeyPair,
        rsa::{RsaKeyPair, RsaKeyParameters, RsaParts, TWO_PRIMES},
    },
    signature::{SignatureAlgorithm, Signer, Verifier, VerifyEncoded},
};

/// The message OpenSSL signed.
const MESSAGE: &[u8] = b"baldssl signs with RSA";

/// The modulus of a 1024-bit key with `e = 3` OpenSSL 3.5.9 generated.
pub(super) const N: &str = concat!(
    "b278896625ad3a317996574542c1089161301f893de17ecb01b408d2035e44b8",
    "a658150fcc25b1ecbcca10116ccdcde4fdf7449ed32e08668d4dcede2a170542",
    "1d794b360d23463125794d6adf519aaa35e93e534d3cde4bc5b6e2b47845d8b8",
    "0271f8c645daeffbe4dd9a1050eab0b86b1ad4f5e2138aa4556bfc3c74ad1781",
);

/// Its private exponent, to make the test signatures OpenSSL would not.
const D: &str = concat!(
    "76fb0644191e26cba6643a2e2c80b060eb756a5b7e965487567805e157942dd0",
    "6ee5635fdd6e769dd331600b9dde894353fa2dbf37740599b38934941c0f58d5",
    "a0d4d39dd916c7b435b514b81fdf3bad459ac81013b959fb11d4a96717169887",
    "47232ad4c36ac08b73cf2857898195a6959c05f9920ee77cfdadec63baabc203",
);

/// `openssl dgst -md5 -sign` of [`MESSAGE`] (3.5.9; 4.1.0 verifies it).
const SIG_MD5: &str = concat!(
    "4a2fa15a7b214aeccc28137c549115f428cc3ebff9f2f58016c76986639110a5",
    "3cd2833b1ddf86815d09e5d1b70bed3746b7a51ed5c1f4c4aede05a26de6db57",
    "b2ceff9f6e091b095abecb996e444577a73a03d1dd45b3763a86051aee90996f",
    "d819d30201fbb3c8d95cd8f6b01b2c7fac84fb479ea3e6049807c903a42c2cce",
);

/// `openssl dgst -sha1 -sign` of [`MESSAGE`] (3.5.9; 4.1.0 verifies it).
const SIG_SHA1: &str = concat!(
    "843a59a94a15dc10f536e42ccb88706ab02671c71dc6e0a4a908891d6e3adfd0",
    "70287c1e82867f791aea556d243468c0eadc658b8029b6c35949e75a87442da9",
    "2bc4e5d45b895160338766e24a9442d30edd946eac62bd417d78ab36cbd3aa3a",
    "859c11952af0b43fa1401fc5e30e18ef6943c0577dc8ea11e73c3e48e06a9eda",
);

/// `openssl dgst -sha224 -sign` of [`MESSAGE`] (3.5.9; 4.1.0 verifies it).
const SIG_SHA224: &str = concat!(
    "799abf5b18dcf712f9189a49106db10cdce2fccdd9ca6d8f6f006a1e8c36040e",
    "a1edfb7376744da9ae49f0d287e08cc7f8c46c9a644e6979a7facb2cd1fdf005",
    "735a2aae1669ba2565425e28935339e0a12915685e96ecbfeb214424c2bfd88b",
    "a7c75aaa4351acf310b4b60b39590d0f5e022b4df96433523c35ad2febdfe6f6",
);

/// `openssl dgst -sha256 -sign` of [`MESSAGE`] (3.5.9; 4.1.0 verifies it).
const SIG_SHA256: &str = concat!(
    "2db515205f767a0d48c0e29081049954f4ce0e564e4a8cf66e79d886667c9a7e",
    "3c66c2f6da327bc9d163295909caac4e4db0b9f547187c22e3eb061d2978edd4",
    "2226b95038bdaaea02257c971369d8829bc093c9a01d97c9529683c23784c4b9",
    "27337ad3d4b4cab9d0acc56f948cd54a29489126ef99bf8cd2db2fd3ad3c4c68",
);

/// `openssl dgst -sha384 -sign` of [`MESSAGE`] (3.5.9; 4.1.0 verifies it).
const SIG_SHA384: &str = concat!(
    "2b3b3371b61bc070abb3cdd6afb7515ee1e1845c96000ad9cbf5941c968cfe71",
    "17dbe8c5fdfdca198a2cb148dd22c936fd87421b306838f2a6e9833e6b67ac4b",
    "7c06b02412c536f9b9d03ee6cb00b08047b1b660f2b235d3b0b330ef9ee72448",
    "70da51840e0498e0966ddbc9bc5cd3b9817611115a94ad3ac635fb80400a6882",
);

/// `openssl dgst -sha512 -sign` of [`MESSAGE`] (3.5.9; 4.1.0 verifies it).
const SIG_SHA512: &str = concat!(
    "932dbfd162778622031e71c43a71001bc9a09a895b69034ba4e61d28af0322b6",
    "b249e88ce682b47597498d27e4e31d94eb6ca473a0d9f5bbbac6736909f81019",
    "9f23cfabfef7687aebc75730a82a65944ddd9cff80fbfccf20eb7e9625054449",
    "5c02f4ecfa25c372a45de9c5b71faf4d2cf31c7641f747d8cf445b04d0315313",
);

/// `openssl dgst -sha512-224 -sign` of [`MESSAGE`] (3.5.9; 4.1.0 verifies it).
const SIG_SHA512_224: &str = concat!(
    "54572c1b73a82054656f9133d9c11ce0478ab1c80d27e421efda8f880609d44b",
    "35c88f1c0990dfdf21729c9e7cd76ce9d6684de26bca56fa6e8f0d0f5bd197df",
    "ce5b8a72077d22ea63b5b4bebb96757c49d4af1b27507273fb44053b7be09115",
    "176a4a7ab7ecb6b5c519f129e910913b3a4a76f7918910902a1f4b60f0a02de0",
);

/// `openssl dgst -sha512-256 -sign` of [`MESSAGE`] (3.5.9; 4.1.0 verifies it).
const SIG_SHA512_256: &str = concat!(
    "97b84aad262b963d4a856628b17c96026be5f628b6371419b4cc6b360bea3f3c",
    "775cebb1a34c9d1d6b0cf5eea91736a040e994ec98a9585e6736efea2660136f",
    "4a347e4bf4e5c4a31e1e9230fd04db676e717280a5f9fb87cee45c8cfc79efc7",
    "76a217b0718e374863b4e6ffc1fdaeff938d9042b4cc4ac38e2781460175bdb0",
);

/// A Bleichenbacher forgery for `e = 3` (CVE-2006-4339): the integer cube root,
/// rounded up, of `00 01 FF 00 || DigestInfo(MD5(MESSAGE)) || 00...`, whose cube
/// is that prefix followed by 90 bytes of garbage. A parser that stops at the
/// end of the `DigestInfo` accepts it.
const FORGERY_MD5: &str = concat!(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000142546f0c953574b36513",
    "f96271332127fdbc401f34beca7ef8bea306bacf162179d70e75911b645efc01",
);

/// The key's other parts, for signing.
const P: &str = concat!(
    "e29a85ca05a1defbbf0f9b418827606c1643a38c1b33ebdcbae87ecac3156ad4",
    "9cd99f6c3bdd3dfe4ffc1f334023db830274762e753137f9a68f77fe65e0281f",
);
const Q: &str = concat!(
    "c99f87ff41df3ba715da1315275b60ba373d6eaf1472eb76700f65cf128e8918",
    "7ae3991ae4dd912c672abe59c28474bb883c55d111cbf76f3257a1a876cb4c5f",
);
const DP: &str = concat!(
    "9711ae86ae6be9fd2a0a6781056f959d642d17b2bccd47e87c9aff31d7639c8d",
    "bde66a4827e8d3fedffd6a222ac2925756f84ec9a376255119b4faa999401abf",
);
const DQ: &str = concat!(
    "866a5aaa2bea27c4b93c0cb8c4e795d17a28f474b84c9cf9a00a43df61b45b65",
    "a7426611ede90b72ef71d43bd702f87d057d8e8b6132a4f4cc3a6bc5a487883f",
);
const QINV: &str = concat!(
    "6ea00e51f14be79c2b3ef1b9bf6db8179058c7e6502da19e32e24fac8a73c742",
    "c856177f11def8ca655ff198074317352070b186752656ccc892c01e8f3fa201",
);

fn key_pair() -> RsaKeyPair {
    let b = |h: &str| BigUint::from_be_bytes(&hex(h));
    RsaKeyPair::from_parts(RsaParts {
        n: b(N),
        e: BigUint::from(3u64),
        d: b(D),
        p: b(P),
        q: b(Q),
        dp: b(DP),
        dq: b(DQ),
        qinv: b(QINV),
        others: Vec::new(),
    })
    .unwrap()
}

fn key() -> PublicKey {
    PublicKey::new(BigUint::from_be_bytes(&hex(N)), BigUint::from(3u64))
}

fn signature(h: &str) -> Signature {
    Signature::new(hex(h))
}

/// `em^d mod n`, the RSA signature of any encoding `em`: what a signer
/// that encodes wrongly would produce.
pub(super) fn sign_raw(em: &[u8]) -> Signature {
    let n = BigUint::from_be_bytes(&hex(N));
    let m = Modulus::new(&n).unwrap();
    let s = m
        .residue_vartime(&BigUint::from_be_bytes(em))
        .pow_vartime(&BigUint::from_be_bytes(&hex(D)));
    Signature::new(
        s.to_biguint_vartime()
            .to_be_bytes_padded_opt(n.byte_len())
            .unwrap(),
    )
}

/// The `DigestInfo` prefixes RFC 8017 lists (section 9.2, note 1), each
/// followed by the digest: the encoding builds exactly them.
#[test]
fn rfc8017_digest_infos() {
    fn prefix<H>(expected: &str)
    where
        H: HashOid,
    {
        let em = RsaPkcs1v15::<H>::encode_opt(MESSAGE, 128).unwrap();
        let t = [hex(expected), H::digest(MESSAGE)].concat();
        assert_eq!(em[em.len() - t.len()..], t[..]);
        assert_eq!(em[..2], [0x00, 0x01]);
        assert!(em[2..em.len() - t.len() - 1].iter().all(|&b| b == 0xff));
        assert_eq!(em[em.len() - t.len() - 1], 0x00);
    }
    prefix::<Md5>("3020300c06082a864886f70d020505000410");
    prefix::<Sha1>("3021300906052b0e03021a05000414");
    prefix::<Sha224>("302d300d06096086480165030402040500041c");
    prefix::<Sha256>("3031300d060960864801650304020105000420");
    prefix::<Sha384>("3041300d060960864801650304020205000430");
    prefix::<Sha512>("3051300d060960864801650304020305000440");
    prefix::<Sha512_224>("302d300d06096086480165030402050500041c");
    prefix::<Sha512_256>("3031300d060960864801650304020605000420");
}

/// The `DigestInfo` prefixes OpenSSL writes beyond RFC 8017's
/// (`crypto/rsa/rsa_sign.c`): SHA-3 (`ENCODE_DIGESTINFO_SHA` 0x07 to 0x0a),
/// RIPEMD-160, and SM3 under `sm3WithRSAEncryption`'s identifier, as
/// `openssl dgst -sm3 -sign` writes it in 3.5.9 and 4.1.0 (OpenSSL's bug,
/// reproduced).
#[test]
fn openssl_digest_infos() {
    fn prefix<H>(expected: &str)
    where
        H: HashOid,
    {
        let em = RsaPkcs1v15::<H>::encode_opt(MESSAGE, 128).unwrap();
        let t = [hex(expected), H::digest(MESSAGE)].concat();
        assert_eq!(em[em.len() - t.len()..], t[..]);
    }
    prefix::<Sha3_224>("302d300d06096086480165030402070500041c");
    prefix::<Sha3_256>("3031300d060960864801650304020805000420");
    prefix::<Sha3_384>("3041300d060960864801650304020905000430");
    prefix::<Sha3_512>("3051300d060960864801650304020a05000440");
    prefix::<Ripemd160>("3021300906052b2403020105000414");
    prefix::<Sm3>("3030300c06082a811ccf5501837805000420");
}

/// The encoding needs 8 bytes of padding: `em_len` of `tLen + 11` is the
/// shortest (RFC 8017 section 9.2, step 3).
#[test]
fn encoding_length() {
    let t_len = 51; // SHA-256's DigestInfo.
    assert!(RsaPkcs1v15::<Sha256>::encode_opt(MESSAGE, t_len + 11).is_some());
    assert!(RsaPkcs1v15::<Sha256>::encode_opt(MESSAGE, t_len + 10).is_none());
    assert!(RsaPkcs1v15::<Sha256>::encode_opt(MESSAGE, 0).is_none());
}

/// Known answers from OpenSSL: its signatures under every hash verify, and
/// not under another hash or of another message.
#[test]
fn openssl_signatures() {
    let k = key();
    assert!(RsaPkcs1v15::<Md5>::verify(&k, MESSAGE, &signature(SIG_MD5)));
    assert!(RsaPkcs1v15::<Sha1>::verify(
        &k,
        MESSAGE,
        &signature(SIG_SHA1)
    ));
    assert!(RsaPkcs1v15::<Sha224>::verify(
        &k,
        MESSAGE,
        &signature(SIG_SHA224)
    ));
    assert!(RsaPkcs1v15::<Sha256>::verify(
        &k,
        MESSAGE,
        &signature(SIG_SHA256)
    ));
    assert!(RsaPkcs1v15::<Sha384>::verify(
        &k,
        MESSAGE,
        &signature(SIG_SHA384)
    ));
    assert!(RsaPkcs1v15::<Sha512>::verify(
        &k,
        MESSAGE,
        &signature(SIG_SHA512)
    ));
    assert!(RsaPkcs1v15::<Sha512_224>::verify(
        &k,
        MESSAGE,
        &signature(SIG_SHA512_224)
    ));
    assert!(RsaPkcs1v15::<Sha512_256>::verify(
        &k,
        MESSAGE,
        &signature(SIG_SHA512_256)
    ));
    assert!(RsaPkcs1v15::<Sha256>::verify_encoded(
        &k,
        MESSAGE,
        &hex(SIG_SHA256)
    ));
    assert!(!RsaPkcs1v15::<Sha384>::verify(
        &k,
        MESSAGE,
        &signature(SIG_SHA256)
    ));
    assert!(!RsaPkcs1v15::<Sha256>::verify(
        &k,
        b"another message",
        &signature(SIG_SHA256)
    ));
}

/// Forgeries, refused because the encoding is recomputed and compared:
/// Bleichenbacher's for `e = 3`; and signatures, correct as RSA, of
/// encodings a lenient parser accepts: BERserk's long-form length
/// (CVE-2014-1568), the `DigestInfo` without NULL parameters, padding
/// shorter than 8 bytes with garbage after, and the wrong block type.
#[test]
fn forgeries() {
    let k = key();
    let forgery = signature(FORGERY_MD5);
    // The forgery's cube does start as a valid encoding would.
    let n = BigUint::from_be_bytes(&hex(N));
    let s = BigUint::from_be_bytes(forgery.as_bytes());
    let cube = s.mul_vartime(&s).mul_vartime(&s);
    assert!(cube < n);
    let digest_info = [
        hex("3020300c06082a864886f70d020505000410"),
        <Md5 as crate::hash::Digest>::digest(MESSAGE),
    ]
    .concat();
    let prefix = [vec![0x00, 0x01, 0xff, 0x00], digest_info.clone()].concat();
    assert!(
        cube.to_be_bytes_padded_opt(128)
            .unwrap()
            .starts_with(&prefix)
    );
    assert!(!RsaPkcs1v15::<Md5>::verify(&k, MESSAGE, &forgery));

    let good = RsaPkcs1v15::<Sha256>::encode_opt(MESSAGE, 128).unwrap();
    assert!(RsaPkcs1v15::<Sha256>::verify(&k, MESSAGE, &sign_raw(&good)));
    let t_start = good.len() - 51;
    // BERserk: 30 81 31 for 30 31, one padding byte fewer.
    let berserk = [
        &good[..t_start - 2],
        &[0x00, 0x30, 0x81][..],
        &good[t_start + 1..],
    ]
    .concat();
    // The AlgorithmIdentifier without its NULL: 30 2f 30 0b, two bytes
    // shorter, the padding two longer.
    let digest = <Sha256 as crate::hash::Digest>::digest(MESSAGE);
    let no_null_t =
        [hex("302f300b0609608648016503040201"), hex("0420"), digest].concat();
    let no_null = [
        vec![0x00, 0x01],
        vec![0xff; 128 - 3 - no_null_t.len()],
        vec![0x00],
        no_null_t,
    ]
    .concat();
    // Seven bytes of padding, then the DigestInfo, then garbage.
    let short_pad = {
        let mut em = [
            vec![0x00, 0x01],
            vec![0xff; 7],
            vec![0x00],
            good[t_start..].to_vec(),
        ]
        .concat();
        em.resize(128, 0x42);
        em
    };
    let mut block_type_2 = good.clone();
    block_type_2[1] = 0x02;
    for (name, em) in [
        ("berserk", berserk),
        ("no NULL", no_null),
        ("short padding", short_pad),
        ("block type 2", block_type_2),
    ] {
        assert_eq!(em.len(), 128, "{name}");
        assert!(
            !RsaPkcs1v15::<Sha256>::verify(&k, MESSAGE, &sign_raw(&em)),
            "{name}"
        );
    }
}

/// The signature's length and value (RFC 8017 section 8.2.2, steps 1 and
/// 2): exactly `k` bytes, below `n`. A signature with its leading zero
/// byte removed, or with one more, is refused.
#[test]
fn signature_representative() {
    let k = key();
    let n_bytes = hex(N);
    let good = hex(SIG_SHA256);
    assert!(!RsaPkcs1v15::<Sha256>::verify(
        &k,
        MESSAGE,
        &Signature::new(good[1..].to_vec())
    ));
    assert!(!RsaPkcs1v15::<Sha256>::verify(
        &k,
        MESSAGE,
        &Signature::new([&[0][..], &good].concat())
    ));
    assert!(!RsaPkcs1v15::<Sha256>::verify(
        &k,
        MESSAGE,
        &Signature::new(n_bytes.clone())
    ));
    assert!(!RsaPkcs1v15::<Sha256>::verify(
        &k,
        MESSAGE,
        &Signature::new(vec![0xff; 128])
    ));
    // A valid signature plus n has the same residue, and is refused.
    let plus_n = BigUint::from_be_bytes(&good)
        .add_vartime(&BigUint::from_be_bytes(&n_bytes));
    assert!(!RsaPkcs1v15::<Sha256>::verify(
        &k,
        MESSAGE,
        &Signature::new(plus_n.encode())
    ));
}

/// OpenSSL's limits on the key (`rsa_ossl_public_decrypt`), at their
/// boundaries: 16384 bits, `e < n`, and `e` of 64 bits above 3072.
#[test]
fn key_limits() {
    let two = BigUint::from(2u64);
    let pow2 = |b: usize| BigUint::one().shl_vartime(b);
    let odd = |b: usize| pow2(b - 1).add_vartime(&BigUint::one());
    let e64 = pow2(63).add_vartime(&BigUint::one());
    let e65 = pow2(64).add_vartime(&BigUint::one());
    for (n, e, verifies) in [
        (odd(16_384), BigUint::from(3u64), true),
        (odd(16_385), BigUint::from(3u64), false),
        (odd(3072), e65.clone(), true),
        (odd(3073), e65, false),
        (odd(3073), e64, true),
        (odd(1024), odd(1024), false),
        (odd(1024), odd(1024).sub_vartime_opt(&two).unwrap(), true),
    ] {
        assert_eq!(
            PublicKey::new(n.clone(), e.clone()).verifies(),
            verifies,
            "{} {}",
            n.bits(),
            e.bits()
        );
    }
    // An even modulus: OpenSSL's Montgomery exponentiation refuses it.
    let even = PublicKey::new(
        BigUint::from_be_bytes(&hex(N)).add_vartime(&BigUint::one()),
        BigUint::from(3u64),
    );
    assert!(!RsaPkcs1v15::<Sha256>::verify(
        &even,
        MESSAGE,
        &signature(SIG_SHA256)
    ));
    // e >= n with OpenSSL's signature.
    let big_e = PublicKey::new(
        BigUint::from_be_bytes(&hex(N)),
        BigUint::from_be_bytes(&hex(N)),
    );
    assert!(!RsaPkcs1v15::<Sha256>::verify(
        &big_e,
        MESSAGE,
        &signature(SIG_SHA256)
    ));
}

/// Known answers from OpenSSL: a PKCS#1 v1.5 signature is deterministic,
/// so baldssl's, blinded and by the CRT, is OpenSSL's byte for byte, under
/// every hash.
#[test]
fn signs_as_openssl() {
    let k = key_pair();
    let sign =
        |s: Result<Signature, SigningError>| s.unwrap().as_bytes().to_vec();
    assert_eq!(sign(RsaPkcs1v15::<Md5>::sign(&k, MESSAGE)), hex(SIG_MD5));
    assert_eq!(sign(RsaPkcs1v15::<Sha1>::sign(&k, MESSAGE)), hex(SIG_SHA1));
    assert_eq!(
        sign(RsaPkcs1v15::<Sha224>::sign(&k, MESSAGE)),
        hex(SIG_SHA224)
    );
    assert_eq!(
        sign(RsaPkcs1v15::<Sha256>::sign(&k, MESSAGE)),
        hex(SIG_SHA256)
    );
    assert_eq!(
        sign(RsaPkcs1v15::<Sha384>::sign(&k, MESSAGE)),
        hex(SIG_SHA384)
    );
    assert_eq!(
        sign(RsaPkcs1v15::<Sha512>::sign(&k, MESSAGE)),
        hex(SIG_SHA512)
    );
    assert_eq!(
        sign(RsaPkcs1v15::<Sha512_224>::sign(&k, MESSAGE)),
        hex(SIG_SHA512_224)
    );
    assert_eq!(
        sign(RsaPkcs1v15::<Sha512_256>::sign(&k, MESSAGE)),
        hex(SIG_SHA512_256)
    );
}

/// The fault check: with a wrong `dP` the CRT gives a wrong signature,
/// which the check catches, and the signature computed without the CRT is
/// OpenSSL's.
#[test]
fn fault_check() {
    let faulty = key_pair().with_dp_for_tests(BigUint::from(12_345u64));
    let s = RsaPkcs1v15::<Sha256>::sign(&faulty, MESSAGE).unwrap();
    assert_eq!(s.as_bytes(), &hex(SIG_SHA256)[..]);
}

/// A key too short for the hash: 512 bits leave 53 bytes for SHA-512's
/// 83-byte `DigestInfo` and 11 more. And the error's message.
#[test]
fn digest_too_big() {
    let parameters = RsaKeyParameters {
        bits: 512,
        e: BigUint::from(65_537u64),
        primes: TWO_PRIMES,
    };
    let mut state = 7u64;
    let fill = |buf: &mut [u8]| -> Result<(), core::convert::Infallible> {
        for b in buf.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state.to_le_bytes()[0];
        }
        Ok(())
    };
    let small = RsaKeyPair::generate_vartime(&parameters, fill).unwrap();
    assert_eq!(
        RsaPkcs1v15::<Sha512>::sign(&small, MESSAGE),
        Err(SigningError::DigestTooBigForRsaKey)
    );
    assert!(RsaPkcs1v15::<Sha256>::sign(&small, MESSAGE).is_ok());
    assert_eq!(
        SigningError::DigestTooBigForRsaKey.to_string(),
        "digest too big for rsa key"
    );
}

/// The run-time eliminator is the typed scheme: OpenSSL's signatures under
/// every hash verify through `PublicKey::verify`, exactly where the typed
/// scheme accepts them, and the other algorithms are refused.
#[test]
fn run_time_dispatch() {
    let k = key();
    let sigs = [
        (Algorithm::Md5, SIG_MD5),
        (Algorithm::Sha1, SIG_SHA1),
        (Algorithm::Sha224, SIG_SHA224),
        (Algorithm::Sha256, SIG_SHA256),
        (Algorithm::Sha384, SIG_SHA384),
        (Algorithm::Sha512, SIG_SHA512),
        (Algorithm::Sha512_224, SIG_SHA512_224),
        (Algorithm::Sha512_256, SIG_SHA512_256),
    ];
    for (hash, sig) in sigs {
        for (other, _) in sigs {
            let verified = k.verify(
                SignatureAlgorithm::RsaPkcs1v15(other),
                MESSAGE,
                &hex(sig),
            );
            assert_eq!(verified, other == hash, "{hash:?} under {other:?}");
        }
        assert!(!k.verify(SignatureAlgorithm::Ecdsa(hash), MESSAGE, &hex(sig)));
    }
    assert!(!k.verify(SignatureAlgorithm::Ed25519, MESSAGE, &hex(SIG_SHA256)));
}

/// The run-time eliminator runs the scheme of the hash it names, for every
/// hash: a signature made with the typed scheme verifies under its own name
/// and no other. The BLAKE2 digests have no `DigestInfo`, so nothing
/// verifies under them.
#[test]
fn run_time_hashes() {
    struct Sign(RsaKeyPair);
    impl WithHashOid for Sign {
        type Output = Vec<u8>;
        fn run<H>(self) -> Vec<u8>
        where
            H: HashOid,
        {
            let signature = RsaPkcs1v15::<H>::sign(&self.0, MESSAGE);
            signature.unwrap().as_bytes().to_vec()
        }
    }
    let k = key();
    for hash in Algorithm::ALL {
        let Some(signature) = hash.with_oid_opt(Sign(key_pair())) else {
            let algorithm = SignatureAlgorithm::RsaPkcs1v15(hash);
            assert!(!k.verify(algorithm, MESSAGE, &hex(SIG_SHA256)));
            continue;
        };
        for other in Algorithm::ALL {
            let algorithm = SignatureAlgorithm::RsaPkcs1v15(other);
            let verified = k.verify(algorithm, MESSAGE, &signature);
            assert_eq!(verified, other == hash, "{hash:?} under {other:?}");
        }
    }
}

/// Signing with a run-time algorithm is the typed scheme: OpenSSL's
/// signature under every hash, and [`SigningError::Algorithm`] for the
/// algorithms the key does not sign with.
#[test]
fn run_time_signing() {
    let k = key_pair();
    for (hash, sig) in [
        (Algorithm::Md5, SIG_MD5),
        (Algorithm::Sha1, SIG_SHA1),
        (Algorithm::Sha224, SIG_SHA224),
        (Algorithm::Sha256, SIG_SHA256),
        (Algorithm::Sha384, SIG_SHA384),
        (Algorithm::Sha512, SIG_SHA512),
        (Algorithm::Sha512_224, SIG_SHA512_224),
        (Algorithm::Sha512_256, SIG_SHA512_256),
    ] {
        let s = k.sign(SignatureAlgorithm::RsaPkcs1v15(hash), MESSAGE);
        assert_eq!(s.unwrap().as_bytes(), &hex(sig)[..], "{hash:?}");
        assert_eq!(
            k.sign(SignatureAlgorithm::Ecdsa(hash), MESSAGE),
            Err(SigningError::Algorithm)
        );
    }
    let pss = super::pss::PssParameters {
        hash: Algorithm::Sha256,
        mgf1: Algorithm::Sha256,
        salt_length: super::pss::SaltLength::Digest,
    };
    assert_eq!(
        k.sign(SignatureAlgorithm::RsaPss(pss), MESSAGE),
        Err(SigningError::Algorithm)
    );
    for refused in [
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::RsaPkcs1v15(Algorithm::Blake2b512),
        SignatureAlgorithm::RsaPkcs1v15(Algorithm::Blake2s256),
    ] {
        let signed = k.sign(refused, MESSAGE);
        assert_eq!(signed, Err(SigningError::Algorithm), "{refused:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Correctness: the signature of the encoding of any message verifies,
    /// and changing a byte of the message or of the signature breaks it.
    #[test]
    fn sign_then_verify(message in prop::collection::vec(any::<u8>(), 0..200), i in 0usize..128, flip in 1u8..) {
        let k = key();
        let em = RsaPkcs1v15::<Sha384>::encode_opt(&message, 128).unwrap();
        let s = sign_raw(&em);
        prop_assert!(RsaPkcs1v15::<Sha384>::verify(&k, &message, &s));
        let mut bad = s.as_bytes().to_vec();
        bad[i] ^= flip;
        prop_assert!(!RsaPkcs1v15::<Sha384>::verify(&k, &message, &Signature::new(bad)));
        let mut other = message.clone();
        other.push(0);
        prop_assert!(!RsaPkcs1v15::<Sha384>::verify(&k, &other, &s));
    }

    /// Correctness of the signer: what it signs verifies, the same message
    /// signs the same way (the blinding changes nothing), and another
    /// message does not verify.
    #[test]
    fn signer_then_verifier(message in prop::collection::vec(any::<u8>(), 0..200)) {
        let k = key_pair();
        let s = RsaPkcs1v15::<Sha256>::sign(&k, &message).unwrap();
        prop_assert!(RsaPkcs1v15::<Sha256>::verify(&key(), &message, &s));
        prop_assert_eq!(RsaPkcs1v15::<Sha256>::sign(&k, &message).unwrap(), s.clone());
        let mut other = message.clone();
        other.push(1);
        prop_assert!(!RsaPkcs1v15::<Sha256>::verify(&key(), &other, &s));
    }
}

/// A key of three primes signs as OpenSSL does (`openssl dgst -sha256
/// -sign` of "abc", 3.5.10): the CRT over the three primes gives `m^d mod
/// n`.
#[test]
fn three_primes_sign_as_openssl() {
    let key = crate::keys::rsa::tests::three_primes();
    let expected = concat!(
        "509ca364ea5a26907ae4a1cb405cf9b908564fca8776c03c72eb4b0adf64a21a",
        "001fb034b1eb864e5a9fed881c2a7812fbe5d6921578678ccca081a0bbf84f44",
        "a3104b70d2199dba50a38670b7e2db570424505349230adac492b245fb73bdc6",
        "bc7f358891cecd369d3d14afa937cede3b6093c07b511aa4339debaed5526c86",
    );
    let signature = RsaPkcs1v15::<Sha256>::sign(&key, b"abc").unwrap();
    assert_eq!(signature.as_bytes(), hex(expected));
    assert!(RsaPkcs1v15::<Sha256>::verify(
        &PublicKey::from(&key),
        b"abc",
        &signature
    ));
}
