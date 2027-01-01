//! The comparisons of names with subtrees, against OpenSSL's answers (the
//! `name constraints` cases of the interop suite verify the same names
//! under real certificates) and their laws.

use proptest::prelude::*;

use super::{
    DnsId, Placed, directory_inside, dns_id, dns_inside, email_inside,
    host_after_slashes_opt, ip_inside, parsed_host_opt, port_accepted,
};
use crate::verify::VerifyError;

const INSIDE: Placed = Placed::Inside;
const OUTSIDE: Placed = Placed::Outside;
const SYNTAX: Placed = Placed::Refused(VerifyError::UnsupportedNameSyntax);

/// `nc_dns`, as OpenSSL 3.0.22, 3.5.10 and 4.1.1 answer under
/// `permitted;DNS:example.com` and `permitted;DNS:.example.com`.
#[test]
fn dns_names() {
    for (name, base, placed) in [
        ("www.example.com", "example.com", INSIDE),
        ("example.com", "example.com", INSIDE),
        ("WWW.EXAMPLE.COM", "example.com", INSIDE),
        ("wwwexample.com", "example.com", OUTSIDE),
        ("other.test", "example.com", OUTSIDE),
        ("www.example.com", ".example.com", INSIDE),
        ("example.com", ".example.com", OUTSIDE),
        ("wwwexample.com", ".example.com", OUTSIDE),
        ("anything", "", INSIDE),
        ("", "", INSIDE),
        ("com", "example.com", OUTSIDE),
    ] {
        assert_eq!(
            dns_inside(name.as_bytes(), base.as_bytes()),
            placed,
            "{name} under {base}"
        );
    }
}

/// `nc_email`, as OpenSSL answers under `email:example.com`,
/// `email:user@example.com`, `email:.example.com` and `email:@example.com`.
#[test]
fn email_addresses() {
    for (name, base, placed) in [
        ("user@example.com", "example.com", INSIDE),
        ("user@sub.example.com", "example.com", OUTSIDE),
        ("user@EXAMPLE.com", "example.com", INSIDE),
        ("user.example.com", "example.com", SYNTAX),
        ("user@other.test", "example.com", OUTSIDE),
        ("user@example.com", "user@example.com", INSIDE),
        ("other@example.com", "user@example.com", OUTSIDE),
        ("User@example.com", "user@example.com", OUTSIDE),
        ("user@EXAMPLE.com", "user@example.com", INSIDE),
        ("user@example.com", ".example.com", OUTSIDE),
        ("user@sub.example.com", ".example.com", INSIDE),
        ("user@example.com", "@example.com", INSIDE),
        ("user@sub.example.com", "@example.com", OUTSIDE),
        ("u\0@example.com", "u\0@example.com", SYNTAX),
        ("user@", "", INSIDE),
    ] {
        assert_eq!(
            email_inside(name.as_bytes(), base.as_bytes()),
            placed,
            "{name:?} under {base:?}"
        );
    }
}

/// The host of a URI in OpenSSL 3.0 (`nc_uri`): `None` where it answers
/// error 53.
#[test]
fn uri_hosts_after_slashes() {
    for (uri, host) in [
        ("http://example.com/", Some("example.com")),
        (
            "https://user@www.example.com:8443/p?q#f",
            Some("user@www.example.com"),
        ),
        ("example.com", None),
        ("http://example.com:99999/", Some("example.com")),
        ("http://example.com:/", Some("example.com")),
        ("http://example.com/a:b", Some("example.com/a")),
        ("http://[2001:db8::1]/", Some("[2001")),
        ("http:///x", None),
        ("a:/", None),
    ] {
        assert_eq!(
            host_after_slashes_opt(uri.as_bytes()),
            host.map(str::as_bytes),
            "{uri}"
        );
    }
}

/// The host of a URI from OpenSSL 3.5 (`OSSL_parse_url`): `None` where it
/// answers error 53.
#[test]
fn uri_hosts_parsed() {
    for (uri, host) in [
        ("http://example.com/", Some("example.com")),
        (
            "https://user@www.example.com:8443/p?q#f",
            Some("www.example.com"),
        ),
        ("example.com", None),
        ("http://example.com:99999/", None),
        ("http://example.com:4294967296/", Some("example.com")),
        ("http://example.com:65535", Some("example.com")),
        ("http://example.com:65536", None),
        ("http://example.com:/", None),
        ("http://example.com:+80/", None),
        ("http://example.com:80x", None),
        ("http://example.com/a:b", Some("example.com")),
        ("http://[2001:db8::1]/", Some("[2001:db8::1]")),
        ("http://[2001:db8::1/", None),
        ("http:///x", Some("")),
        ("http://example.com\0.test/", Some("example.com")),
        ("1http://example.com/", None),
        ("h+t-t.p://example.com?q", Some("example.com")),
    ] {
        assert_eq!(
            parsed_host_opt(uri.as_bytes()),
            host.map(str::as_bytes),
            "{uri}"
        );
    }
}

/// `sscanf("%u")`'s reading of a port: overflow past 64 bits saturates,
/// and the value is truncated to 32 bits.
#[test]
fn ports() {
    for (digits, accepted) in [
        ("", false),
        ("0", true),
        ("65535", true),
        ("65536", false),
        ("4294967296", true),
        ("4294967297", true),
        ("4295032832", false),
        ("99999999999999999999", false),
    ] {
        assert_eq!(port_accepted(digits.as_bytes()), accepted, "{digits}");
    }
}

/// `nc_ip`, as OpenSSL answers under 192.0.2.0/24, 2001:db8::/32 and the
/// exclusion 192.0.2.128/25.
#[test]
fn ip_addresses() {
    let v4 = [192, 0, 2, 0, 255, 255, 255, 0];
    let upper = [192, 0, 2, 128, 255, 255, 255, 128];
    let mut v6 = [0u8; 32];
    v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    v6[16..20].copy_from_slice(&[0xff; 4]);
    let doc6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for (name, base, placed) in [
        (&[192, 0, 2, 5][..], &v4[..], INSIDE),
        (&[192, 0, 2, 200], &v4, INSIDE),
        (&[198, 51, 100, 1], &v4, OUTSIDE),
        (&doc6, &v4, OUTSIDE),
        (&[192, 0, 2, 5], &upper, OUTSIDE),
        (&[192, 0, 2, 200], &upper, INSIDE),
        (&doc6, &v6, INSIDE),
        (&[192, 0, 2, 5], &v6, OUTSIDE),
        (&[192, 0, 2], &v4, SYNTAX),
        (&[192, 0, 2, 5], &v4[..7], SYNTAX),
    ] {
        assert_eq!(ip_inside(name, base), placed, "{name:?} under {base:?}");
    }
}

/// `cn2dnsid`: which common names are checked as host names.
#[test]
fn common_names() {
    for (cn, id) in [
        ("www.example.com", DnsId::Host(b"www.example.com")),
        ("other.test", DnsId::Host(b"other.test")),
        ("localhost", DnsId::NotHost),
        ("a..test", DnsId::NotHost),
        ("a.-b.test", DnsId::NotHost),
        ("a-.b.test", DnsId::NotHost),
        (".a.test", DnsId::NotHost),
        ("a.test.", DnsId::NotHost),
        ("my_host.test", DnsId::Host(b"my_host.test")),
        ("a b.test", DnsId::NotHost),
        ("a.test\0\0", DnsId::Host(b"a.test")),
        ("a\0.test", DnsId::EmbeddedNul),
        ("", DnsId::NotHost),
    ] {
        assert_eq!(dns_id(cn.as_bytes()), id, "{cn:?}");
    }
}

proptest! {
    /// An empty `dNSName` base holds every name; every name holds itself,
    /// in any case; and a name with a label added on the left is inside
    /// the base.
    #[test]
    fn dns_laws(
        base in "[a-z0-9]{1,8}(\\.[a-z0-9]{1,8}){0,3}",
        label in "[a-zA-Z0-9]{1,8}",
    ) {
        prop_assert_eq!(dns_inside(base.as_bytes(), b""), INSIDE);
        prop_assert_eq!(
            dns_inside(base.to_uppercase().as_bytes(), base.as_bytes()),
            INSIDE
        );
        let longer = format!("{label}.{base}");
        prop_assert_eq!(dns_inside(longer.as_bytes(), base.as_bytes()), INSIDE);
        let glued = format!("{label}{base}");
        prop_assert_eq!(dns_inside(glued.as_bytes(), base.as_bytes()), OUTSIDE);
    }

    /// Directory names: inside exactly when the base's encoding starts the
    /// name's; so a name holds itself, and the empty base holds every name.
    #[test]
    fn directory_laws(
        name in proptest::collection::vec(any::<u8>(), 0..24),
        cut in any::<prop::sample::Index>(),
    ) {
        let prefix = &name[..cut.index(name.len() + 1)];
        prop_assert_eq!(directory_inside(&name, prefix), INSIDE);
        prop_assert_eq!(directory_inside(&name, &[]), INSIDE);
        let mut longer = name.clone();
        longer.push(0);
        prop_assert_eq!(directory_inside(&name, &longer), OUTSIDE);
    }

    /// An IP range with an all-zero mask holds every address of its family,
    /// and one with an all-ones mask exactly its own address.
    #[test]
    fn ip_laws(address in any::<[u8; 4]>(), other in any::<[u8; 4]>()) {
        let mut any_range = address.to_vec();
        any_range.extend([0; 4]);
        prop_assert_eq!(ip_inside(&other, &any_range), INSIDE);
        let mut exact = address.to_vec();
        exact.extend([0xff; 4]);
        prop_assert_eq!(
            ip_inside(&other, &exact),
            Placed::from_inside(address == other)
        );
    }

    /// An email base without `@` or a leading dot is the domain: every
    /// local part is inside, any case of the domain.
    #[test]
    fn email_laws(
        local in "[a-z0-9.]{1,8}",
        domain in "[a-z0-9]{1,8}\\.[a-z]{2,4}",
    ) {
        let address = format!("{local}@{}", domain.to_uppercase());
        prop_assert_eq!(email_inside(address.as_bytes(), domain.as_bytes()), INSIDE);
        let whole = format!("{local}@{domain}");
        prop_assert_eq!(email_inside(address.as_bytes(), whole.as_bytes()), INSIDE);
    }
}
