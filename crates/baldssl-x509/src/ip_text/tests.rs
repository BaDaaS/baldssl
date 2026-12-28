//! IP addresses from text against OpenSSL's `X509_check_ip_asc`, which
//! returns -2 exactly when `a2i_ipadd` reads no address: asked of libcrypto
//! 3.0.22, 3.5.10, 3.6.5 and 4.1.1 (the same harness as the identity
//! checks'), on a certificate for `192.0.2.1`, `2001:db8::1` and
//! `::ffff:192.0.2.2`, so that a match also says which address was read.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use super::ip_from_text_opt;
use crate::{Compat, Profile, WithProfile};

/// What a text reads as: in OpenSSL 3.0, and from 3.5.
struct Row {
    /// The text.
    text: &'static str,
    /// OpenSSL 3.0's address.
    scanf: Option<IpAddr>,
    /// OpenSSL 3.5 to 4.1's address.
    strict: Option<IpAddr>,
}

/// An IPv4 address.
fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

/// An IPv6 address.
fn v6(groups: [u16; 8]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(groups))
}

/// A text both readings agree on.
fn same(text: &'static str, address: Option<IpAddr>) -> Row {
    Row {
        text,
        scanf: address,
        strict: address,
    }
}

/// A text only OpenSSL 3.0 reads.
fn scanf_only(text: &'static str, address: Option<IpAddr>) -> Row {
    Row {
        text,
        scanf: address,
        strict: None,
    }
}

/// The rows: OpenSSL's verdicts (address or -2) for each.
fn rows() -> Vec<Row> {
    let doc = [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1];
    let mapped = [0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0202];
    vec![
        same("192.0.2.1", Some(v4(192, 0, 2, 1))),
        scanf_only("192.000.2.1", Some(v4(192, 0, 2, 1))),
        scanf_only("192.0.2.01", Some(v4(192, 0, 2, 1))),
        scanf_only(" 192.0.2.1", Some(v4(192, 0, 2, 1))),
        scanf_only("192.0.2.1 ", Some(v4(192, 0, 2, 1))),
        scanf_only("192.0.2.1 x", Some(v4(192, 0, 2, 1))),
        scanf_only("+192.0.2.1", Some(v4(192, 0, 2, 1))),
        scanf_only("192. 0.2.1", Some(v4(192, 0, 2, 1))),
        same("192.0.2.1x", None),
        same("1.2.3", None),
        same("256.0.0.1", None),
        same("0.0.0.0", Some(v4(0, 0, 0, 0))),
        same("1.2.3.4.5", None),
        same("", None),
        same("2001:db8::1", Some(v6(doc))),
        same("2001:DB8::0001", Some(v6(doc))),
        same("2001:db8:0:0:0:0:0:1", Some(v6(doc))),
        same("::", Some(v6([0; 8]))),
        same(":::", None),
        same("::ffff:192.0.2.2", Some(v6(mapped))),
        scanf_only("::ffff:192.000.2.2", Some(v6(mapped))),
        scanf_only("::ffff:192.0.2.2 ", Some(v6(mapped))),
        same("2001:db8::1::", None),
        same("1:2:3:4:5:6:7:8:9", None),
        same("12345::", None),
        same("::1:2:3:4:5:6:7", Some(v6([0, 1, 2, 3, 4, 5, 6, 7]))),
        same("1::", Some(v6([1, 0, 0, 0, 0, 0, 0, 0]))),
        same("::1", Some(v6([0, 0, 0, 0, 0, 0, 0, 1]))),
        same("2001:db8::00001", None),
        same("2001:db8:::1", None),
        same(":1::", None),
        same("1:2:3:4:5:6:7:8", Some(v6([1, 2, 3, 4, 5, 6, 7, 8]))),
        same(
            "1:2:3:4:5:6:1.2.3.4",
            Some(v6([1, 2, 3, 4, 5, 6, 0x0102, 0x0304])),
        ),
        same("1:2:3:4:5:6:7:1.2.3.4", None),
        same("g::1", None),
    ]
}

/// The address of a text, for the profile it is applied to.
struct Read(&'static str);

impl WithProfile for Read {
    type Output = Option<IpAddr>;

    fn call<P>(self) -> Option<IpAddr>
    where
        P: Profile,
    {
        ip_from_text_opt::<P>(self.0.as_bytes())
    }
}

/// The release lines compiled in.
fn lines() -> Vec<Compat> {
    Compat::ALL
        .into_iter()
        .filter(|c| c.run(Read("")).is_ok())
        .collect()
}

/// Every row, on every line compiled in.
#[test]
fn matches_openssl() {
    for row in rows() {
        for compat in lines() {
            let expected = match compat {
                Compat::V30 => row.scanf,
                Compat::V3 | Compat::V36 | Compat::V4 | Compat::V41 => {
                    row.strict
                }
            };
            assert_eq!(
                compat.run(Read(row.text)).unwrap(),
                expected,
                "{:?} {compat:?}",
                row.text
            );
        }
    }
}

/// The text ends at its first NUL byte, as a C string does.
#[test]
fn nul_ends_the_text() {
    assert_eq!(
        ip_from_text_opt::<crate::profile::AnyProfile>(b"192.0.2.1\0junk"),
        Some(v4(192, 0, 2, 1))
    );
}

/// The address of a text written by `Display`, which every line reads.
struct ReadBack(IpAddr);

impl WithProfile for ReadBack {
    type Output = Option<IpAddr>;

    fn call<P>(self) -> Option<IpAddr>
    where
        P: Profile,
    {
        ip_from_text_opt::<P>(self.0.to_string().as_bytes())
    }
}

proptest! {
    /// Every address reads back from its standard text, on every line.
    #[test]
    fn display_reads_back(octets in any::<[u8; 16]>(), short in any::<bool>()) {
        let address = if short {
            let [a, b, c, d, ..] = octets;
            IpAddr::from([a, b, c, d])
        } else {
            IpAddr::from(octets)
        };
        for compat in lines() {
            prop_assert_eq!(compat.run(ReadBack(address)).unwrap(), Some(address));
        }
    }
}
