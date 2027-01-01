//! The value of a name constraints extension ([RFC 5280 section 4.2.1.10]),
//! as a CA writes it: the subtrees its subordinates' names must fall in,
//! and those they must not.
//!
//! Each subtree is written with its `base` alone: `minimum` and `maximum`
//! are never written, as RFC 5280 requires of conforming CAs and as
//! OpenSSL refuses them when it verifies (`nc_minmax_valid` in
//! `crypto/x509/v3_ncons.c`).
//!
//! [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use baldssl_core::der::syntax::{
    Any, Explicit, Implicit, OctetString, Optional, RawTlv, Sequence,
    SequenceOf,
};

use super::{GeneralName, Ia5String, general_name_tag};
use crate::{
    dn::DistinguishedName,
    error::{ExtensionError, Result},
};

/// The bits of an IPv4 address.
const IPV4_BITS: u8 = 32;
/// The bits of an IPv6 address.
const IPV6_BITS: u8 = 128;

/// `permittedSubtrees [0]`, IMPLICIT.
const PERMITTED: u8 = 0;
/// `excludedSubtrees [1]`, IMPLICIT.
const EXCLUDED: u8 = 1;

/// A range of IP addresses, a CIDR block: an address and the length of its
/// prefix, the bits after the prefix zero. Its encoding in a constraint is
/// the address, then the mask of `prefix` leading ones, four octets each
/// for IPv4 and sixteen for IPv6, big-endian (RFC 5280 section 4.2.1.10).
/// A value is a contiguous mask by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRange {
    /// The first address of the range.
    address: IpAddr,
    /// How many leading bits the range fixes.
    prefix: u8,
}

impl IpRange {
    /// Every IPv4 address: 0.0.0.0/0, encoded as eight zero octets.
    pub const ALL_V4: IpRange = IpRange {
        address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix: 0,
    };

    /// Every IPv6 address: ::/0, encoded as thirty-two zero octets.
    pub const ALL_V6: IpRange = IpRange {
        address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix: 0,
    };

    /// The range of the addresses whose first `prefix` bits are those of
    /// `address` (`192.0.2.0` and 24 for `192.0.2.0/24`).
    ///
    /// # Errors
    ///
    /// [`ExtensionError::IpRangePrefix`] for a prefix longer than the
    /// address (32 bits, or 128), and [`ExtensionError::IpRangeHostBits`]
    /// for an address with a bit set after the prefix, which would give
    /// one range two encodings.
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self> {
        let max = match address {
            IpAddr::V4(_) => IPV4_BITS,
            IpAddr::V6(_) => IPV6_BITS,
        };
        if prefix > max {
            return Err(ExtensionError::IpRangePrefix { prefix, max }.into());
        }
        let range = IpRange { address, prefix };
        let host_bits_set = match address {
            IpAddr::V4(a) => u32::from(a) & !range.mask_v4() != 0,
            IpAddr::V6(a) => u128::from(a) & !range.mask_v6() != 0,
        };
        if host_bits_set {
            return Err(
                ExtensionError::IpRangeHostBits { address, prefix }.into()
            );
        }
        Ok(range)
    }

    /// The first address of the range.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// How many leading bits the range fixes.
    #[must_use]
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// The IPv4 mask: `prefix` leading ones.
    fn mask_v4(self) -> u32 {
        // A shift by the whole width (a prefix of 0) is `None`: no bit is
        // fixed, and the mask is zero.
        u32::MAX
            .checked_shl(u32::from(IPV4_BITS.saturating_sub(self.prefix)))
            .unwrap_or(0)
    }

    /// The IPv6 mask: `prefix` leading ones.
    fn mask_v6(self) -> u128 {
        // As for IPv4: a prefix of 0 fixes no bit.
        u128::MAX
            .checked_shl(u32::from(IPV6_BITS.saturating_sub(self.prefix)))
            .unwrap_or(0)
    }

    /// The address, then the mask, big-endian.
    fn octets(self) -> Vec<u8> {
        match self.address {
            IpAddr::V4(a) => {
                [a.octets(), self.mask_v4().to_be_bytes()].concat()
            }
            IpAddr::V6(a) => {
                [a.octets(), self.mask_v6().to_be_bytes()].concat()
            }
        }
    }
}

/// The base of a subtree: the names it holds, of one kind
/// ([RFC 5280 section 4.2.1.10]).
///
/// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubtreeBase {
    /// `rfc822Name [1]`: a mailbox, a host (its mailboxes), or a domain
    /// with a leading period (the mailboxes of its subdomains).
    Email(Ia5String),
    /// `dNSName [2]`: a host name and the names below it.
    Dns(Ia5String),
    /// `uniformResourceIdentifier [6]`: the URIs whose host is this host,
    /// or, with a leading period, in this domain.
    Uri(Ia5String),
    /// `directoryName [4]`, EXPLICIT: the names that begin with these
    /// RDNs.
    Directory(DistinguishedName),
    /// `iPAddress [7]`: the addresses of a range.
    Ip(IpRange),
}

impl SubtreeBase {
    /// The DER `GeneralName` of the base.
    fn to_raw(&self) -> RawTlv {
        match self {
            SubtreeBase::Email(s) => GeneralName::Email(s.clone()).to_raw(),
            SubtreeBase::Dns(s) => GeneralName::Dns(s.clone()).to_raw(),
            SubtreeBase::Uri(s) => GeneralName::Uri(s.clone()).to_raw(),
            SubtreeBase::Directory(name) => RawTlv::encode(
                &Explicit::<{ general_name_tag::DIRECTORY_NAME }, _>(Any),
                &name.to_raw(),
            ),
            SubtreeBase::Ip(range) => RawTlv::encode(
                &Implicit::<{ general_name_tag::IP_ADDRESS }, _>(OctetString),
                &range.octets(),
            ),
        }
    }
}

/// What a name constraints extension says: the permitted subtrees and the
/// excluded ones, at least one of them, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameConstraints {
    /// `permittedSubtrees`.
    permitted: Vec<SubtreeBase>,
    /// `excludedSubtrees`.
    excluded: Vec<SubtreeBase>,
}

impl NameConstraints {
    /// The constraints of these subtrees.
    ///
    /// # Errors
    ///
    /// [`ExtensionError::EmptyNameConstraints`] when both lists are empty,
    /// as RFC 5280 requires at least one to be present, and present lists
    /// not to be empty.
    pub fn new(
        permitted: Vec<SubtreeBase>,
        excluded: Vec<SubtreeBase>,
    ) -> Result<Self> {
        if permitted.is_empty() && excluded.is_empty() {
            return Err(ExtensionError::EmptyNameConstraints.into());
        }
        Ok(NameConstraints {
            permitted,
            excluded,
        })
    }

    /// The constraints of an authority for these DNS names and nothing
    /// else: each name a permitted `dNSName` subtree (the name and the
    /// names below it), and every IPv4 and every IPv6 address excluded
    /// ([`IpRange::ALL_V4`], [`IpRange::ALL_V6`]), since "Restrictions apply
    /// only when the specified name form is present" ([RFC 5280 section
    /// 4.2.1.10]): without the exclusions, the authority could still
    /// certify any address.
    ///
    /// No other name form is excluded, because no subtree excludes it
    /// whole, as OpenSSL compares names (`crypto/x509/v3_ncons.c`):
    ///
    /// - an empty `rfc822Name` base holds only the addresses with an empty
    ///   domain, and an empty URI base only the URIs with an empty host;
    /// - an empty `directoryName` base holds every name, and every
    ///   certificate's subject is checked as a directory name, so
    ///   excluding it would refuse every certificate below.
    ///
    /// Email addresses, URIs and directory names below the authority are
    /// therefore not constrained. Add the extension with
    /// [`CertificateTemplate::with_name_constraints`](crate::CertificateTemplate::with_name_constraints),
    /// which marks it critical.
    ///
    /// # Errors
    ///
    /// [`ExtensionError::NoDnsName`] for no name, which would permit every
    /// DNS name.
    ///
    /// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
    pub fn dns_only<I>(names: I) -> Result<Self>
    where
        I: IntoIterator<Item = Ia5String>,
    {
        let permitted: Vec<SubtreeBase> =
            names.into_iter().map(SubtreeBase::Dns).collect();
        if permitted.is_empty() {
            return Err(ExtensionError::NoDnsName.into());
        }
        NameConstraints::new(
            permitted,
            vec![
                SubtreeBase::Ip(IpRange::ALL_V4),
                SubtreeBase::Ip(IpRange::ALL_V6),
            ],
        )
    }

    /// The permitted subtrees.
    #[must_use]
    pub fn permitted(&self) -> &[SubtreeBase] {
        &self.permitted
    }

    /// The excluded subtrees.
    #[must_use]
    pub fn excluded(&self) -> &[SubtreeBase] {
        &self.excluded
    }

    /// The DER `NameConstraints`: each list that is not empty, as a
    /// `GeneralSubtrees` of subtrees holding their base alone.
    pub(crate) fn to_raw(&self) -> RawTlv {
        let subtrees = |list: &[SubtreeBase]| {
            Some(list)
                .filter(|l| !l.is_empty())
                .map(|l| l.iter().map(|b| (b.to_raw(), ())).collect())
        };
        let subtree = || SequenceOf(Sequence((Any, ())));
        RawTlv::encode(
            &Sequence((
                Optional(Implicit::<PERMITTED, _>(subtree())),
                (Optional(Implicit::<EXCLUDED, _>(subtree())), ()),
            )),
            &(subtrees(&self.permitted), (subtrees(&self.excluded), ())),
        )
    }
}

#[cfg(test)]
mod tests;
