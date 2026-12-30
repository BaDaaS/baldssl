//! DES against its standards: the sample round outputs of NIST SP 800-17
//! (Appendix A), the Known Answer Tests of the same publication, and the
//! structural properties of the cipher.

use proptest::prelude::*;

use super::{Des, f};
use crate::cipher::BlockCipher;

/// The sample round outputs of [NIST SP 800-17 Appendix A][sp800-17]: the
/// key, then `(L_n, R_n)` after each of the sixteen iterations on a zero
/// plaintext, then the output.
///
/// [sp800-17]: https://csrc.nist.gov/pubs/sp/800/17/final
const SAMPLE_KEY: [u8; 8] = [0x10, 0x31, 0x6e, 0x02, 0x8c, 0x8f, 0x3b, 0x4a];
/// See [`SAMPLE_KEY`].
const SAMPLE_ROUNDS: [(u32, u32); 16] = [
    (0x0000_0000, 0x4709_2b5b),
    (0x4709_2b5b, 0x53f3_72af),
    (0x53f3_72af, 0x9f1d_158b),
    (0x9f1d_158b, 0x8109_cbee),
    (0x8109_cbee, 0x6044_8698),
    (0x6044_8698, 0x29eb_b1a4),
    (0x29eb_b1a4, 0x620c_c3a3),
    (0x620c_c3a3, 0xdeeb_3d8a),
    (0xdeeb_3d8a, 0xa1a0_354d),
    (0xa1a0_354d, 0x9f03_03dc),
    (0x9f03_03dc, 0xfd89_8ee8),
    (0xfd89_8ee8, 0x2d1a_e1dd),
    (0x2d1a_e1dd, 0xcbc8_29fa),
    (0xcbc8_29fa, 0xb367_dec9),
    (0xb367_dec9, 0x3f6c_3efd),
    (0x3f6c_3efd, 0x5a1e_5228),
];
/// See [`SAMPLE_KEY`].
const SAMPLE_OUTPUT: [u8; 8] = [0x82, 0xdc, 0xba, 0xfb, 0xde, 0xab, 0x66, 0x02];

#[test]
fn sample_round_outputs() {
    let des = Des::new(&SAMPLE_KEY);
    // IP of the zero block is zero.
    let (mut l, mut r) = (0u32, 0u32);
    for (n, (&k, &(expected_l, expected_r))) in
        des.round_keys.iter().zip(SAMPLE_ROUNDS.iter()).enumerate()
    {
        let next = l ^ f(r, k);
        l = r;
        r = next;
        assert_eq!((l, r), (expected_l, expected_r), "round {}", n + 1);
    }
    let mut block = [0u8; 8];
    des.encrypt_block(&mut block);
    assert_eq!(block, SAMPLE_OUTPUT);
    des.decrypt_block(&mut block);
    assert_eq!(block, [0; 8]);
}

/// The Variable Plaintext Known Answer Test of NIST SP 800-17 (section
/// 5.1.1.1, Appendix B Table 1): under the key `0101010101010101`, the
/// ciphertext of each plaintext with one bit set, from the first. Computed
/// with OpenSSL 3.5.10's legacy provider (`enc -des-ecb -nopad`); its first
/// thirteen rows checked against the publication's table.
const VARIABLE_PLAINTEXT: [&str; 64] = [
    "95f8a5e5dd31d900",
    "dd7f121ca5015619",
    "2e8653104f3834ea",
    "4bd388ff6cd81d4f",
    "20b9e767b2fb1456",
    "55579380d77138ef",
    "6cc5defaaf04512f",
    "0d9f279ba5d87260",
    "d9031b0271bd5a0a",
    "424250b37c3dd951",
    "b8061b7ecd9a21e5",
    "f15d0f286b65bd28",
    "add0cc8d6e5deba1",
    "e6d5f82752ad63d1",
    "ecbfe3bd3f591a5e",
    "f356834379d165cd",
    "2b9f982f20037fa9",
    "889de068a16f0be6",
    "e19e275d846a1298",
    "329a8ed523d71aec",
    "e7fce22557d23c97",
    "12a9f5817ff2d65d",
    "a484c3ad38dc9c19",
    "fbe00a8a1ef8ad72",
    "750d079407521363",
    "64feed9c724c2faf",
    "f02b263b328e2b60",
    "9d64555a9a10b852",
    "d106ff0bed5255d7",
    "e1652c6b138c64a5",
    "e428581186ec8f46",
    "aeb5f5ede22d1a36",
    "e943d7568aec0c5c",
    "df98c8276f54b04b",
    "b160e4680f6c696f",
    "fa0752b07d9c4ab8",
    "ca3a2b036dbc8502",
    "5e0905517bb59bcf",
    "814eeb3b91d90726",
    "4d49db1532919c9f",
    "25eb5fc3f8cf0621",
    "ab6a20c0620d1c6f",
    "79e90dbc98f92cca",
    "866ecedd8072bb0e",
    "8b54536f2f3e64a8",
    "ea51d3975595b86b",
    "caffc6ac4542de31",
    "8dd45a2ddf90796c",
    "1029d55e880ec2d0",
    "5d86cb23639dbea9",
    "1d1ca853ae7c0c5f",
    "ce332329248f3228",
    "8405d1abe24fb942",
    "e643d78090ca4207",
    "48221b9937748a23",
    "dd7c0bbd61fafd54",
    "2fbc291a570db5c4",
    "e07c30d7e4e26e12",
    "0953e2258e8e90a1",
    "5b711bc4ceebf2ee",
    "cc083f1e6d9e85f6",
    "d2fd8867d50d2dfe",
    "06e7ea22ce92708f",
    "166b40b44aba4bd6",
];

/// The Variable Key Known Answer Test of NIST SP 800-17 (section 5.1.1.3,
/// Appendix B Table 2): the ciphertext of the zero plaintext under each key
/// with one of its 56 key bits set, its other bytes `01` (odd parity), the
/// bits in order. Computed with OpenSSL 3.5.10's legacy provider; its first
/// fourteen rows checked against the publication's table.
const VARIABLE_KEY: [&str; 56] = [
    "95a8d72813daa94d",
    "0eec1487dd8c26d5",
    "7ad16ffb79c45926",
    "d3746294ca6a6cf3",
    "809f5f873c1fd761",
    "c02faffec989d1fc",
    "4615aa1d33e72f10",
    "2055123350c00858",
    "df3b99d6577397c8",
    "31fe17369b5288c9",
    "dfdd3cc64dae1642",
    "178c83ce2b399d94",
    "50f636324a9b7f80",
    "a8468ee3bc18f06d",
    "a2dc9e92fd3cde92",
    "cac09f797d031287",
    "90ba680b22aeb525",
    "ce7a24f350e280b6",
    "882bff0aa01a0b87",
    "25610288924511c2",
    "c71516c29c75d170",
    "5199c29a52c9f059",
    "c22f0a294a71f29f",
    "ee371483714c02ea",
    "a81fbd448f9e522f",
    "4f644c92e192dfed",
    "1afa9a66a6df92ae",
    "b3c1cc715cb879d8",
    "19d032e64ab0bd8b",
    "3cfaa7a7dc8720dc",
    "b7265f7f447ac6f3",
    "9db73b3c0d163f54",
    "8181b65babf4a975",
    "93c9b64042eaa240",
    "5570530829705592",
    "8638809e878787a0",
    "41b9a79af79ac208",
    "7a9be42f2009a892",
    "29038d56ba6d2745",
    "5495c6abf1e5df51",
    "ae13dbd561488933",
    "024d1ffa8904e389",
    "d1399712f99bf02e",
    "14c1d7c1cffec79e",
    "1de5279dae3bed6f",
    "e941a33f85501303",
    "da99dbbc9a03f379",
    "b7fc92f91d8e92e9",
    "ae8e5caa3ca04e85",
    "9cc62df43b6eed74",
    "d863dbb5c59a91a0",
    "a1ab2190545b91d7",
    "0875041e64c570f7",
    "5a594528bebef1cc",
    "fcdb3291de21f0c0",
    "869efd7f9f265a09",
];

/// The bytes of a hexadecimal block.
fn block(hex: &str) -> [u8; 8] {
    baldssl_test_utils::hex(hex).try_into().unwrap()
}

#[test]
fn variable_plaintext_known_answer_test() {
    let des = Des::new(&[0x01; 8]);
    for (i, ciphertext) in VARIABLE_PLAINTEXT.iter().enumerate() {
        let mut b = (1u64 << (63 - i)).to_be_bytes();
        des.encrypt_block(&mut b);
        assert_eq!(b, block(ciphertext), "bit {}", i + 1);
        des.decrypt_block(&mut b);
        assert_eq!(b, (1u64 << (63 - i)).to_be_bytes());
    }
}

#[test]
fn variable_key_known_answer_test() {
    let keys = (0..8).flat_map(|byte| (0..7).map(move |bit| (byte, bit)));
    for ((byte, bit), ciphertext) in keys.zip(VARIABLE_KEY.iter()) {
        let mut key = [0x01u8; 8];
        // One bit set: odd parity already, so the parity bit is clear.
        key[byte] = 0x80 >> bit;
        let mut b = [0u8; 8];
        Des::new(&key).encrypt_block(&mut b);
        assert_eq!(b, block(ciphertext), "key {key:02x?}");
    }
}

/// The self-dual keys of [FIPS 74 section 3.6][fips74] (often called the
/// weak keys): `C` and `D` are each all zeros or all ones after `PC-1`, so
/// the sixteen round keys are equal and encryption is its own inverse.
///
/// [fips74]: https://csrc.nist.gov/pubs/fips/74/final
const SELF_DUAL_KEYS: [[u8; 8]; 4] = [
    [0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01],
    [0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe],
    [0x1f, 0x1f, 0x1f, 0x1f, 0x0e, 0x0e, 0x0e, 0x0e],
    [0xe0, 0xe0, 0xe0, 0xe0, 0xf1, 0xf1, 0xf1, 0xf1],
];

/// The dual keys of FIPS 74 section 3.6 (often called semi-weak): for each
/// pair, encryption under one is decryption under the other.
const DUAL_KEYS: [([u8; 8], [u8; 8]); 6] = [
    (
        [0xe0, 0x01, 0xe0, 0x01, 0xf1, 0x01, 0xf1, 0x01],
        [0x01, 0xe0, 0x01, 0xe0, 0x01, 0xf1, 0x01, 0xf1],
    ),
    (
        [0xfe, 0x1f, 0xfe, 0x1f, 0xfe, 0x0e, 0xfe, 0x0e],
        [0x1f, 0xfe, 0x1f, 0xfe, 0x0e, 0xfe, 0x0e, 0xfe],
    ),
    (
        [0xe0, 0x1f, 0xe0, 0x1f, 0xf1, 0x0e, 0xf1, 0x0e],
        [0x1f, 0xe0, 0x1f, 0xe0, 0x0e, 0xf1, 0x0e, 0xf1],
    ),
    (
        [0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe],
        [0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01],
    ),
    (
        [0x01, 0x1f, 0x01, 0x1f, 0x01, 0x0e, 0x01, 0x0e],
        [0x1f, 0x01, 0x1f, 0x01, 0x0e, 0x01, 0x0e, 0x01],
    ),
    (
        [0xe0, 0xfe, 0xe0, 0xfe, 0xf1, 0xfe, 0xf1, 0xfe],
        [0xfe, 0xe0, 0xfe, 0xe0, 0xfe, 0xf1, 0xfe, 0xf1],
    ),
];

#[test]
fn self_dual_keys() {
    for key in SELF_DUAL_KEYS {
        let des = Des::new(&key);
        assert!(des.round_keys.iter().all(|k| *k == des.round_keys[0]));
        let mut b = *b"weak key";
        des.encrypt_block(&mut b);
        des.encrypt_block(&mut b);
        assert_eq!(&b, b"weak key");
    }
}

proptest! {
    /// Decryption undoes encryption, and encryption undoes decryption.
    #[test]
    fn decryption_is_the_inverse(key: [u8; 8], plaintext: [u8; 8]) {
        let des = Des::new(&key);
        let mut b = plaintext;
        des.encrypt_block(&mut b);
        des.decrypt_block(&mut b);
        prop_assert_eq!(b, plaintext);
        des.decrypt_block(&mut b);
        des.encrypt_block(&mut b);
        prop_assert_eq!(b, plaintext);
    }

    /// The complementation property: complementing the key and the
    /// plaintext complements the ciphertext, since `E` and the key addition
    /// commute with complement and the S-boxes then see the same input.
    #[test]
    fn complementation(key: [u8; 8], plaintext: [u8; 8]) {
        let mut b = plaintext;
        Des::new(&key).encrypt_block(&mut b);
        let mut c = plaintext.map(|x| !x);
        Des::new(&key.map(|x| !x)).encrypt_block(&mut c);
        prop_assert_eq!(c, b.map(|x| !x));
    }

    /// Encryption under a key of a dual pair is decryption under the other.
    #[test]
    fn dual_keys(plaintext: [u8; 8], pair in 0usize..6) {
        let (k, dual) = DUAL_KEYS[pair];
        let (mut a, mut b) = (plaintext, plaintext);
        Des::new(&k).encrypt_block(&mut a);
        Des::new(&dual).decrypt_block(&mut b);
        prop_assert_eq!(a, b);
    }

    /// The parity bits are not read: changing them changes nothing.
    #[test]
    fn parity_bits_are_not_read(key: [u8; 8], parity: u8, plaintext: [u8; 8]) {
        let mut flipped = key;
        for (i, byte) in flipped.iter_mut().enumerate() {
            *byte ^= (parity >> i) & 1;
        }
        let (mut a, mut b) = (plaintext, plaintext);
        Des::new(&key).encrypt_block(&mut a);
        Des::new(&flipped).encrypt_block(&mut b);
        prop_assert_eq!(a, b);
    }
}
