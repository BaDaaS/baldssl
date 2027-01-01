//! Name constraints: OpenSSL's encodings, and what the constructors refuse.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use baldssl_test_utils::hex;

use super::{IpRange, NameConstraints, SubtreeBase};
use crate::{
    DistinguishedName, Error, Extension, ExtensionError, ExtensionValue,
};

/// An IA5String base from ASCII text.
fn ia5(text: &str) -> crate::Ia5String {
    text.parse().unwrap()
}

/// The range `address/prefix`.
fn range(address: &str, prefix: u8) -> IpRange {
    IpRange::new(address.parse().unwrap(), prefix).unwrap()
}

/// The contents of `extnValue` OpenSSL 4.1.1 writes for
/// `nameConstraints = critical,permitted;DNS:example.com,
/// permitted;email:example.org,permitted;URI:.example.com,
/// permitted;IP:192.0.2.0/255.255.255.0,permitted;IP:2001:db8::/ffff:ffff::,
/// permitted;dirName:dir,excluded;DNS:bad.example.com,
/// excluded;IP:0.0.0.0/0.0.0.0`, with `dir` the name `C = XX, O = Example`
/// (`x509 -req -extfile`).
const EVERY_KIND: &str = "3081a7a08183300d820b6578616d706c652e636f6d300d81\
    0b6578616d706c652e6f7267300e860c2e6578616d706c652e636f6d300a8708c00002\
    00ffffff003022872020010db8000000000000000000000000ffffffff000000000000\
    0000000000003023a421301f310b30090603550406130258583110300e060355040a0c\
    074578616d706c65a11f3011820f6261642e6578616d706c652e636f6d300a87080000\
    000000000000";

/// What OpenSSL 4.1.1 writes for `permitted;DNS:example.com` alone: no
/// `excludedSubtrees`.
const PERMITTED_ONLY: &str = "3011a00f300d820b6578616d706c652e636f6d";

/// What OpenSSL 4.1.1 writes for `excluded;IP:192.0.2.128/255.255.255.128`
/// alone: no `permittedSubtrees`.
const EXCLUDED_ONLY: &str = "300ea10c300a8708c0000280ffffff80";

#[test]
fn matches_openssl() -> Result<(), Error> {
    // `NameError` does not convert into `Error`: unwrapped here.
    let dir = DistinguishedName::builder()
        .country("XX")
        .and_then(|b| b.organization("Example"))
        .unwrap()
        .build();
    let every = NameConstraints::new(
        vec![
            SubtreeBase::Dns(ia5("example.com")),
            SubtreeBase::Email(ia5("example.org")),
            SubtreeBase::Uri(ia5(".example.com")),
            SubtreeBase::Ip(range("192.0.2.0", 24)),
            SubtreeBase::Ip(range("2001:db8::", 32)),
            SubtreeBase::Directory(dir),
        ],
        vec![
            SubtreeBase::Dns(ia5("bad.example.com")),
            SubtreeBase::Ip(range("0.0.0.0", 0)),
        ],
    )?;
    assert_eq!(every.to_raw().as_bytes(), hex(EVERY_KIND));
    let permitted = NameConstraints::new(
        vec![SubtreeBase::Dns(ia5("example.com"))],
        Vec::new(),
    )?;
    assert_eq!(permitted.to_raw().as_bytes(), hex(PERMITTED_ONLY));
    let excluded = NameConstraints::new(
        Vec::new(),
        vec![SubtreeBase::Ip(range("192.0.2.128", 25))],
    )?;
    assert_eq!(excluded.to_raw().as_bytes(), hex(EXCLUDED_ONLY));
    // As an extension value, the same contents, under its identifier.
    let extension =
        Extension::critical(ExtensionValue::NameConstraints(permitted));
    let der = extension.to_raw();
    let tail = hex(PERMITTED_ONLY);
    assert!(der.as_bytes().ends_with(&tail));
    Ok(())
}

/// Both lists empty is refused: RFC 5280 requires one to be present.
#[test]
fn empty_refused() {
    assert_eq!(
        NameConstraints::new(Vec::new(), Vec::new()),
        Err(Error::from(ExtensionError::EmptyNameConstraints))
    );
}

/// A prefix longer than the address, and bits after the prefix, are
/// refused.
#[test]
fn range_refusals() {
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0));
    let v6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    assert_eq!(
        IpRange::new(v4, 33),
        Err(Error::from(ExtensionError::IpRangePrefix {
            prefix: 33,
            max: 32
        }))
    );
    assert_eq!(
        IpRange::new(v6, 129),
        Err(Error::from(ExtensionError::IpRangePrefix {
            prefix: 129,
            max: 128
        }))
    );
    let host = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(
        IpRange::new(host, 24),
        Err(Error::from(ExtensionError::IpRangeHostBits {
            address: host,
            prefix: 24
        }))
    );
    // Every bit fixed: any address.
    assert_eq!(IpRange::new(host, 32).map(|r| r.prefix()), Ok(32));
}

/// The address `bits` with every bit after `prefix` cleared.
fn network(bits: u128, prefix: u8, width: u8) -> u128 {
    let host = width - prefix;
    bits.checked_shr(u32::from(host))
        .and_then(|b| b.checked_shl(u32::from(host)))
        .unwrap_or(0)
}

proptest! {
    /// A range of every prefix length is accepted with its host bits
    /// cleared; its encoding is the address, then a mask of exactly
    /// `prefix` leading ones (contiguous), each as long as the address.
    #[test]
    fn range_encoding(bits in any::<u128>(), v6 in any::<bool>(), p in 0u8..=128) {
        let width: u8 = if v6 { 128 } else { 32 };
        let prefix = p % (width + 1);
        let address = if v6 {
            IpAddr::V6(Ipv6Addr::from(network(bits, prefix, width)))
        } else {
            let low = bits & u128::from(u32::MAX);
            let v4 = u32::try_from(network(low, prefix, width)).unwrap();
            IpAddr::V4(Ipv4Addr::from(v4))
        };
        let range = IpRange::new(address, prefix).unwrap();
        prop_assert_eq!(range.address(), address);
        let octets = range.octets();
        let len = usize::from(width / 8);
        prop_assert_eq!(octets.len(), 2 * len);
        let (head, mask) = octets.split_at(len);
        let head_expected = match address {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        prop_assert_eq!(head, &head_expected[..]);
        let ones: u32 = mask.iter().map(|b| b.count_ones()).sum();
        prop_assert_eq!(ones, u32::from(prefix));
        let leading = mask
            .iter()
            .map(|b| b.leading_ones())
            .scan(true, |full, n| {
                let counted = if *full { Some(n) } else { Some(0) };
                *full = *full && n == 8;
                counted
            })
            .sum::<u32>();
        prop_assert_eq!(leading, u32::from(prefix));
    }
}
