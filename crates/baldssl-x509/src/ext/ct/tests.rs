//! Known answers from OpenSSL 3.5.10 and 4.1.1, which print the same text:
//! `openssl x509 -text` of certificates carrying each value (added with
//! `-addext 1.3.6.1.4.1.11129.2.4.2=DER:...`), between the extension's
//! header line and the newline `X509V3_extensions_print` adds.

use baldssl_core::{Error, der::syntax::RawTlv};

use super::*;
use crate::oid::{ID_CT_PRECERT_POISON, ID_CT_PRECERT_SCTS};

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

/// What [`sct_list`] writes for the value `value`.
fn written(value: &[u8]) -> Result<String> {
    let oid = ID_CT_PRECERT_SCTS;
    let ext = Extension {
        oid: oid.as_oid(),
        critical: false,
        value,
    };
    match sct_list(&ext, VALUE_INDENT)? {
        Printed::Written(bytes) => Ok(String::from_utf8(bytes).unwrap()),
        Printed::Line(_) | Printed::Values { .. } | Printed::Raw => {
            panic!("an SCT list is written by its i2r method")
        }
    }
}

/// Two SCTs: ECDSA without extensions; RSA with 17 octets of extensions,
/// a signature of 256 octets and a whole second.
#[test]
fn two_scts_as_openssl() {
    let value = list(&[
        ecdsa_sct(TIMESTAMP),
        sct(
            1_700_000_000_000,
            &counting(0, 17),
            [HASH_SHA256, SIGNATURE_RSA],
            &counting(0x10, 256),
            &[],
        ),
    ]);
    let want = concat!(concat!(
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
    ));
    assert_eq!(written(&value).unwrap(), want);
}

/// One octet of extensions and of signature; what follows the signature
/// ignored; an empty signature, its line left with its spaces.
#[test]
fn short_fields_as_openssl() {
    let one = list(&[sct(
        TIMESTAMP,
        &[0x01],
        [HASH_SHA256, SIGNATURE_ECDSA],
        &[0x42],
        &[],
    )]);
    let want = concat!(concat!(
        "                Signed Certificate Timestamp:\n",
        "                    Version   : v1 (0x0)\n",
        "                    Log ID    : A0:A1:A2:A3:A4:A5:A6:A7:A8:A9:AA:AB:AC:AD:AE:AF:\n",
        "                                B0:B1:B2:B3:B4:B5:B6:B7:B8:B9:BA:BB:BC:BD:BE:BF\n",
        "                    Timestamp : Nov 14 22:13:20.123 2023 GMT\n",
        "                    Extensions: 01\n",
        "                    Signature : ecdsa-with-SHA256\n",
        "                                42",
    ));
    assert_eq!(written(&one).unwrap(), want);
    let trailing = list(&[sct(
        TIMESTAMP,
        &[],
        [HASH_SHA256, SIGNATURE_ECDSA],
        &counting(0, 71),
        &[1, 2, 3],
    )]);
    assert_eq!(written(&trailing), written(&list(&[ecdsa_sct(TIMESTAMP)])));
    let empty = list(&[sct(
        TIMESTAMP,
        &[],
        [HASH_SHA256, SIGNATURE_ECDSA],
        &[],
        &[9],
    )]);
    let want = concat!(concat!(
        "                Signed Certificate Timestamp:\n",
        "                    Version   : v1 (0x0)\n",
        "                    Log ID    : A0:A1:A2:A3:A4:A5:A6:A7:A8:A9:AA:AB:AC:AD:AE:AF:\n",
        "                                B0:B1:B2:B3:B4:B5:B6:B7:B8:B9:BA:BB:BC:BD:BE:BF\n",
        "                    Timestamp : Nov 14 22:13:20.123 2023 GMT\n",
        "                    Extensions: none\n",
        "                    Signature : ecdsa-with-SHA256\n",
        "                                ",
    ));
    assert_eq!(written(&empty).unwrap(), want);
}

/// SCTs of an unknown version, dumped whole; and no SCT at all.
#[test]
fn other_versions_as_openssl() {
    let mut long = vec![1];
    long.extend(counting(0, 40));
    let want = concat!(concat!(
        "                Signed Certificate Timestamp:\n",
        "                    Version   : unknown\n",
        "                                01:00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:\n",
        "                                0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:\n",
        "                                1F:20:21:22:23:24:25:26:27",
    ));
    assert_eq!(written(&list(&[long])).unwrap(), want);
    let want = concat!(concat!(
        "                Signed Certificate Timestamp:\n",
        "                    Version   : unknown\n",
        "                                07",
    ));
    assert_eq!(written(&list(&[vec![7]])).unwrap(), want);
    assert_eq!(written(&list(&[])).unwrap(), "");
}

/// `timestamp_print` on the epoch, a whole second, the last millisecond of
/// 9999, the first of 10000 (no time), a day count that wraps to 2024, and
/// one past 2^31 days that stays above 9999 (no time).
#[test]
fn timestamps_as_openssl() {
    const DAY: u64 = MS_PER_DAY;
    let cases = [
        (0, "Jan  1 00:00:00.000 1970 GMT"),
        (1_700_000_000_000, "Nov 14 22:13:20.000 2023 GMT"),
        (253_402_300_799_999, "Dec 31 23:59:59.999 9999 GMT"),
        (253_402_300_800_000, ""),
        (
            (1 << 32) * DAY + 20_000 * DAY + 5_000,
            "Oct  4 00:00:05.000 2024 GMT",
        ),
        (((1 << 31) - 1) * DAY, ""),
    ];
    for (timestamp, want) in cases {
        assert_eq!(timestamp_text(timestamp).unwrap(), want, "{timestamp}");
    }
}

/// A day count that wraps below zero, where the release lines differ.
#[test]
fn refuses_timestamps_before_1970() {
    for timestamp in [((1 << 32) - 1) * MS_PER_DAY + 1_234, u64::MAX] {
        assert!(matches!(
            timestamp_text(timestamp),
            Err(Error::Unsupported(_))
        ));
    }
}

/// Where `o2i_SCT_LIST` fails and OpenSSL prints the contents raw: an
/// unknown signature or hash algorithm, a list length that disagrees, an
/// empty SCT, a version 1 SCT too short for its header or for its
/// extensions, something other than an OCTET STRING.
#[test]
fn refuses_what_openssl_does_not_decode() {
    let mut short = vec![SCT_VERSION_V1];
    short.extend([0; 42]);
    let mut overflow = vec![SCT_VERSION_V1];
    overflow.extend_from_slice(&log_id());
    overflow.extend([0; 8]);
    overflow.extend(500u16.to_be_bytes());
    let mut bad_length = list(&[ecdsa_sct(TIMESTAMP)]);
    // The low octet of the list's length, after the OCTET STRING's tag and
    // length (one octet, the contents being shorter than 128).
    bad_length[3] = 5;
    let cases = [
        list(&[sct(TIMESTAMP, &[], [HASH_SHA256, 7], &[1], &[])]),
        list(&[sct(TIMESTAMP, &[], [2, SIGNATURE_ECDSA], &[1], &[])]),
        bad_length,
        RawTlv::from_tag_and_contents(tag::OCTET_STRING, &[0, 2, 0, 0])
            .as_bytes()
            .to_vec(),
        list(&[short]),
        list(&[overflow]),
        vec![tag::NULL, 0],
    ];
    for value in cases {
        assert!(
            matches!(written(&value), Err(Error::Unsupported(_))),
            "{value:02x?}: {:?}",
            written(&value)
        );
    }
    let mut trailing = list(&[ecdsa_sct(TIMESTAMP)]);
    trailing.extend([tag::NULL, 0]);
    assert!(matches!(written(&trailing), Err(Error::Der(_))));
}

/// The poison is a NULL, printed `NULL`; anything else is refused.
#[test]
fn poison_as_openssl() {
    let poison = |value: &[u8]| {
        let oid = ID_CT_PRECERT_POISON;
        let ext = Extension {
            oid: oid.as_oid(),
            critical: true,
            value,
        };
        precertificate_poison(&ext)
    };
    assert!(matches!(
        poison(&[tag::NULL, 0]),
        Ok(Printed::Line(text)) if text == b"NULL"
    ));
    for value in [&[tag::NULL, 1, 0][..], &[tag::INTEGER, 1, 1]] {
        assert!(matches!(poison(value), Err(Error::Unsupported(_))));
    }
}
