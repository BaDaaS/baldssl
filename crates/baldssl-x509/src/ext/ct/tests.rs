//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates carrying each value (added with
//! `-addext 1.3.6.1.4.1.11129.2.4.2=DER:...`), between the extension's
//! header line and the newline `X509V3_extensions_print` adds.

use baldssl_core::der::syntax::RawTlv;

use super::*;

/// The indentation of an extension's value under a certificate.
const VALUE_INDENT: usize = 16;

/// The log ID the tests' SCTs carry: the octets 0xA0 to 0xBF.
fn log_id() -> [u8; LOG_ID_OCTETS] {
    std::array::from_fn(|i| 0xa0 + u8::try_from(i).unwrap())
}

/// A timestamp: 2023-11-14T22:13:20.123Z.
const TIMESTAMP: u64 = 1_700_000_000_123;

/// The octets `start`, `start + 1`, ... (`len` of them), modulo 256.
fn counting(start: u8, len: usize) -> Vec<u8> {
    std::iter::successors(Some(start), |b| Some(b.wrapping_add(1)))
        .take(len)
        .collect()
}

/// `bytes` after its big-endian length of two octets.
fn prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// A version 1 SCT with these fields, then `trailing`.
fn sct(
    timestamp: u64,
    extensions: &[u8],
    algorithms: [u8; 2],
    signature: &[u8],
    trailing: &[u8],
) -> Vec<u8> {
    let mut out = vec![SCT_VERSION_V1];
    out.extend_from_slice(&log_id());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend(prefixed(extensions));
    out.extend_from_slice(&algorithms);
    out.extend(prefixed(signature));
    out.extend_from_slice(trailing);
    out
}

/// A version 1 SCT signed with ECDSA, without extensions, at `timestamp`.
fn ecdsa_sct(timestamp: u64) -> Vec<u8> {
    sct(
        timestamp,
        &[],
        [HASH_SHA256, SIGNATURE_ECDSA],
        &counting(0, 71),
        &[],
    )
}

/// The SCT list extension value holding `scts`.
fn list(scts: &[Vec<u8>]) -> Vec<u8> {
    let entries: Vec<u8> = scts.iter().flat_map(|s| prefixed(s)).collect();
    RawTlv::from_tag_and_contents(tag::OCTET_STRING, &prefixed(&entries))
        .as_bytes()
        .to_vec()
}

/// Why a value is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// `o2i_SCT_LIST` fails and OpenSSL prints the contents raw, which
    /// baldssl does not reproduce; or a timestamp where the release lines
    /// differ.
    Unsupported,
    /// Bytes after the value, which OpenSSL ignores, refused as in every
    /// extension baldssl prints.
    Der,
}

/// The refusal a result carries, `None` for a text or another error.
fn refusal_opt<T>(result: &Result<T>) -> Option<Refusal> {
    match result {
        Err(Error::Core(baldssl_core::Error::Unsupported(_))) => {
            Some(Refusal::Unsupported)
        }
        Err(Error::Core(baldssl_core::Error::Der(_))) => Some(Refusal::Der),
        Ok(_) | Err(_) => None,
    }
}

/// Two SCTs: ECDSA without extensions; RSA with 17 octets of extensions,
/// a signature of 256 octets and a whole second.
const EXP_TWO_SCTS: &str = concat!(
    "                Signed Certificate Timestamp:\n",
    "                    Version   : v1 (0x0)\n",
    "                    Log ID    : A0:A1:A2:A3:A4:A5:A6:A7:A8:A9:AA:AB:AC:AD:AE:AF:\n",
    "                                B0:B1:B2:B3:B4:B5:B6:B7:B8:B9:BA:BB:BC:BD:BE:BF\n",
    "                    Timestamp : Nov 14 22:13:20.123 2023 GMT\n",
    "                    Extensions: none\n",
    "                    Signature : ecdsa-with-SHA256\n",
    "                                00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:\n",
    "                                10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:\n",
    "                                20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:\n",
    "                                30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F:\n",
    "                                40:41:42:43:44:45:46\n",
    "                Signed Certificate Timestamp:\n",
    "                    Version   : v1 (0x0)\n",
    "                    Log ID    : A0:A1:A2:A3:A4:A5:A6:A7:A8:A9:AA:AB:AC:AD:AE:AF:\n",
    "                                B0:B1:B2:B3:B4:B5:B6:B7:B8:B9:BA:BB:BC:BD:BE:BF\n",
    "                    Timestamp : Nov 14 22:13:20.000 2023 GMT\n",
    "                    Extensions: 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:\n",
    "                                10\n",
    "                    Signature : sha256WithRSAEncryption\n",
    "                                10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:\n",
    "                                20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:\n",
    "                                30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F:\n",
    "                                40:41:42:43:44:45:46:47:48:49:4A:4B:4C:4D:4E:4F:\n",
    "                                50:51:52:53:54:55:56:57:58:59:5A:5B:5C:5D:5E:5F:\n",
    "                                60:61:62:63:64:65:66:67:68:69:6A:6B:6C:6D:6E:6F:\n",
    "                                70:71:72:73:74:75:76:77:78:79:7A:7B:7C:7D:7E:7F:\n",
    "                                80:81:82:83:84:85:86:87:88:89:8A:8B:8C:8D:8E:8F:\n",
    "                                90:91:92:93:94:95:96:97:98:99:9A:9B:9C:9D:9E:9F:\n",
    "                                A0:A1:A2:A3:A4:A5:A6:A7:A8:A9:AA:AB:AC:AD:AE:AF:\n",
    "                                B0:B1:B2:B3:B4:B5:B6:B7:B8:B9:BA:BB:BC:BD:BE:BF:\n",
    "                                C0:C1:C2:C3:C4:C5:C6:C7:C8:C9:CA:CB:CC:CD:CE:CF:\n",
    "                                D0:D1:D2:D3:D4:D5:D6:D7:D8:D9:DA:DB:DC:DD:DE:DF:\n",
    "                                E0:E1:E2:E3:E4:E5:E6:E7:E8:E9:EA:EB:EC:ED:EE:EF:\n",
    "                                F0:F1:F2:F3:F4:F5:F6:F7:F8:F9:FA:FB:FC:FD:FE:FF:\n",
    "                                00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F",
);

/// One octet of extensions and of signature.
const EXP_SHORT_FIELDS: &str = concat!(
    "                Signed Certificate Timestamp:\n",
    "                    Version   : v1 (0x0)\n",
    "                    Log ID    : A0:A1:A2:A3:A4:A5:A6:A7:A8:A9:AA:AB:AC:AD:AE:AF:\n",
    "                                B0:B1:B2:B3:B4:B5:B6:B7:B8:B9:BA:BB:BC:BD:BE:BF\n",
    "                    Timestamp : Nov 14 22:13:20.123 2023 GMT\n",
    "                    Extensions: 01\n",
    "                    Signature : ecdsa-with-SHA256\n",
    "                                42",
);

/// One ECDSA SCT without extensions: what follows its signature is ignored.
const EXP_ONE_ECDSA_SCT: &str = concat!(
    "                Signed Certificate Timestamp:\n",
    "                    Version   : v1 (0x0)\n",
    "                    Log ID    : A0:A1:A2:A3:A4:A5:A6:A7:A8:A9:AA:AB:AC:AD:AE:AF:\n",
    "                                B0:B1:B2:B3:B4:B5:B6:B7:B8:B9:BA:BB:BC:BD:BE:BF\n",
    "                    Timestamp : Nov 14 22:13:20.123 2023 GMT\n",
    "                    Extensions: none\n",
    "                    Signature : ecdsa-with-SHA256\n",
    "                                00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:\n",
    "                                10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:\n",
    "                                20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:\n",
    "                                30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F:\n",
    "                                40:41:42:43:44:45:46",
);

/// An empty signature, its line left with its spaces.
const EXP_EMPTY_SIGNATURE: &str = concat!(
    "                Signed Certificate Timestamp:\n",
    "                    Version   : v1 (0x0)\n",
    "                    Log ID    : A0:A1:A2:A3:A4:A5:A6:A7:A8:A9:AA:AB:AC:AD:AE:AF:\n",
    "                                B0:B1:B2:B3:B4:B5:B6:B7:B8:B9:BA:BB:BC:BD:BE:BF\n",
    "                    Timestamp : Nov 14 22:13:20.123 2023 GMT\n",
    "                    Extensions: none\n",
    "                    Signature : ecdsa-with-SHA256\n",
    "                                ",
);

/// An SCT of an unknown version, dumped whole.
const EXP_LONG_UNKNOWN: &str = concat!(
    "                Signed Certificate Timestamp:\n",
    "                    Version   : unknown\n",
    "                                01:00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:\n",
    "                                0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:\n",
    "                                1F:20:21:22:23:24:25:26:27",
);

/// A one-octet SCT of an unknown version.
const EXP_SHORT_UNKNOWN: &str = concat!(
    "                Signed Certificate Timestamp:\n",
    "                    Version   : unknown\n",
    "                                07",
);

/// SCT lists and the text OpenSSL prints for them: two SCTs (ECDSA
/// without extensions; RSA with 17 octets of extensions, a signature of 256
/// octets and a whole second); one octet of extensions and of signature;
/// what follows a signature ignored; an empty signature, its line left
/// with its spaces; SCTs of an unknown version, dumped whole; no SCT.
fn sct_list_vectors() -> [(Vec<u8>, &'static str); 7] {
    let mut long = vec![1];
    long.extend(counting(0, 40));
    [
        (
            list(&[
                ecdsa_sct(TIMESTAMP),
                sct(
                    1_700_000_000_000,
                    &counting(0, 17),
                    [HASH_SHA256, SIGNATURE_RSA],
                    &counting(0x10, 256),
                    &[],
                ),
            ]),
            EXP_TWO_SCTS,
        ),
        (
            list(&[sct(
                TIMESTAMP,
                &[0x01],
                [HASH_SHA256, SIGNATURE_ECDSA],
                &[0x42],
                &[],
            )]),
            EXP_SHORT_FIELDS,
        ),
        (
            list(&[sct(
                TIMESTAMP,
                &[],
                [HASH_SHA256, SIGNATURE_ECDSA],
                &counting(0, 71),
                &[1, 2, 3],
            )]),
            EXP_ONE_ECDSA_SCT,
        ),
        (
            list(&[sct(
                TIMESTAMP,
                &[],
                [HASH_SHA256, SIGNATURE_ECDSA],
                &[],
                &[9],
            )]),
            EXP_EMPTY_SIGNATURE,
        ),
        (list(&[long]), EXP_LONG_UNKNOWN),
        (list(&[vec![7]]), EXP_SHORT_UNKNOWN),
        (list(&[]), ""),
    ]
}

#[test]
fn sct_lists() {
    for (value, exp_text) in sct_list_vectors() {
        let text = SctList::try_from(value.as_slice())
            .and_then(|list| list.to_text(VALUE_INDENT))
            .unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), exp_text, "{value:02x?}");
    }
}

/// Timestamps and the text `timestamp_print` writes: the epoch, a whole
/// second, the last millisecond of 9999, the first of 10000 (no time), a
/// day count that wraps to 2024, and one past 2^31 days that stays above
/// 9999 (no time).
const TIMESTAMPS: [(u64, &str); 6] = [
    (0, "Jan  1 00:00:00.000 1970 GMT"),
    (1_700_000_000_000, "Nov 14 22:13:20.000 2023 GMT"),
    (253_402_300_799_999, "Dec 31 23:59:59.999 9999 GMT"),
    (253_402_300_800_000, ""),
    (
        (1 << 32) * MS_PER_DAY + 20_000 * MS_PER_DAY + 5_000,
        "Oct  4 00:00:05.000 2024 GMT",
    ),
    (((1 << 31) - 1) * MS_PER_DAY, ""),
];

#[test]
fn timestamps() {
    for (timestamp, exp_text) in TIMESTAMPS {
        let text = SctTimestamp(timestamp).to_text(()).unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), exp_text, "{timestamp}");
    }
}

/// Timestamps whose day count wraps below zero, where the release lines
/// differ.
const REFUSED_TIMESTAMPS: [u64; 2] =
    [((1 << 32) - 1) * MS_PER_DAY + 1_234, u64::MAX];

#[test]
fn refused_timestamps() {
    for timestamp in REFUSED_TIMESTAMPS {
        let text = SctTimestamp(timestamp).to_text(());
        assert_eq!(
            refusal_opt(&text),
            Some(Refusal::Unsupported),
            "{timestamp}"
        );
    }
}

/// Values `o2i_SCT_LIST` refuses, where OpenSSL prints the contents raw:
/// an unknown signature or hash algorithm, a list length that disagrees,
/// an empty SCT, a version 1 SCT too short for its header or for its
/// extensions, something other than an OCTET STRING; and bytes after the
/// value.
fn refused_sct_lists() -> [(Vec<u8>, Refusal); 8] {
    let mut short = vec![SCT_VERSION_V1];
    short.extend([0; 42]);
    let mut overflow = vec![SCT_VERSION_V1];
    overflow.extend_from_slice(&log_id());
    overflow.extend([0; 8]);
    overflow.extend(500u16.to_be_bytes());
    let mut bad_length = list(&[ecdsa_sct(TIMESTAMP)]);
    // The low octet of the list's length, after the OCTET STRING's tag and
    // length (one octet, the contents being shorter than 128).
    if let Some(octet) = bad_length.get_mut(3) {
        *octet = 5;
    }
    let mut trailing = list(&[ecdsa_sct(TIMESTAMP)]);
    trailing.extend([tag::NULL, 0]);
    [
        (
            list(&[sct(TIMESTAMP, &[], [HASH_SHA256, 7], &[1], &[])]),
            Refusal::Unsupported,
        ),
        (
            list(&[sct(TIMESTAMP, &[], [2, SIGNATURE_ECDSA], &[1], &[])]),
            Refusal::Unsupported,
        ),
        (bad_length, Refusal::Unsupported),
        (
            RawTlv::from_tag_and_contents(tag::OCTET_STRING, &[0, 2, 0, 0])
                .as_bytes()
                .to_vec(),
            Refusal::Unsupported,
        ),
        (list(&[short]), Refusal::Unsupported),
        (list(&[overflow]), Refusal::Unsupported),
        (vec![tag::NULL, 0], Refusal::Unsupported),
        (trailing, Refusal::Der),
    ]
}

#[test]
fn sct_list_refusals() {
    for (value, exp_refusal) in refused_sct_lists() {
        let text = SctList::try_from(value.as_slice())
            .and_then(|list| list.to_text(VALUE_INDENT));
        assert_eq!(refusal_opt(&text), Some(exp_refusal), "{value:02x?}");
    }
}

/// The poison, a NULL, and its text.
const POISON: (&[u8], &str) = (&[tag::NULL, 0], "NULL");

/// Poison values refused: a NULL with contents, an INTEGER.
const REFUSED_POISONS: [&[u8]; 2] = [&[tag::NULL, 1, 0], &[tag::INTEGER, 1, 1]];

#[test]
fn poison() {
    let (value, exp_text) = POISON;
    let text = PrecertificatePoison::try_from(value)
        .and_then(|poison| poison.to_text(0))
        .unwrap();
    assert_eq!(text, exp_text.as_bytes());
    for value in REFUSED_POISONS {
        let text = PrecertificatePoison::try_from(value)
            .and_then(|poison| poison.to_text(0));
        assert_eq!(
            refusal_opt(&text),
            Some(Refusal::Unsupported),
            "{value:02x?}"
        );
    }
}
