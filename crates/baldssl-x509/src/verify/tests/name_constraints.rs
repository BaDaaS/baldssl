//! Name constraints in verification, on chains built here with the shapes
//! of the interop suite's `name constraints` cases, whose answers OpenSSL
//! 3.0.22, 3.5.10, 3.6.5, 4.0.4 and 4.1.1 give: each error, at its depth,
//! the common name by release line, and what baldssl refuses.

use baldssl_core::der::syntax::{ObjectId, RawTlv};
use baldssl_test_utils::hex;

use super::{DAY, errors, errors_as, key, lines, name, parse, root};
use crate::{
    Certificate, CertificateTemplate, CertificationRequest, Compat,
    DefaultKeyIdentifiers, Extension, ExtensionFile, ExtensionValue,
    Extensions, GeneralName, IssuedExtensions, NameConstraints, Profile,
    SelfSignedAuthorityKeyId, SerialNumber, SignatureAlgorithm, StopAtFirst,
    SubtreeBase, TrustStore, Validity, WithProfile,
    oid::{ID_CE_NAME_CONSTRAINTS, ID_CE_SUBJECT_ALT_NAME},
};
use baldssl_core::der::Integer;
use baldssl_pkey::{Pkey, PkeyPublic};

/// The validity of every certificate here, and a time within it.
const SPAN: (u64, u64) = (DAY, 100 * DAY);
const NOW: i64 = 10 * 86_400;

/// `nameConstraints` DER of the interop suite: `permitted;DNS:example.com`
/// with a `minimum` of 1.
const MINIMUM_ONE: &str = "3014a0123010820b6578616d706c652e636f6d800101";
/// `permitted;otherName:1.2.3.4;UTF8:x`.
const OTHER_NAME_CONSTRAINT: &str = "3010a00e300ca00a06032a0304a0030c0178";
/// `subjectAltName` DER: `otherName:1.2.3.4;UTF8:x`.
const OTHER_NAME: &str = "300ca00a06032a0304a0030c0178";
/// `subjectAltName` DER: an `SmtpUTF8Mailbox` ([RFC 8398 section 3]),
/// `u@example.com`.
///
/// [RFC 8398 section 3]: https://www.rfc-editor.org/rfc/rfc8398#section-3
const MAILBOX: &str =
    "301da01b06082b06010505070809a00f0c0d75406578616d706c652e636f6d";

fn ia5(text: &str) -> crate::Ia5String {
    text.parse().unwrap()
}

fn dns(text: &str) -> GeneralName {
    GeneralName::Dns(ia5(text))
}

/// A `nameConstraints` extension, critical, of these subtrees.
fn constraints(
    permitted: Vec<SubtreeBase>,
    excluded: Vec<SubtreeBase>,
) -> Extension {
    Extension::critical(ExtensionValue::NameConstraints(
        NameConstraints::new(permitted, excluded).unwrap(),
    ))
}

/// An extension of `oid` whose value is the DER `der`, in hex.
fn raw(oid: ObjectId, der: &str) -> Extension {
    Extension::new(ExtensionValue::Other {
        oid,
        der: RawTlv::parse(&hex(der)).unwrap(),
    })
}

/// A certificate for `subject` on `k`, issued by `ca` with `ca_key`, a CA
/// or not, with these extensions besides basic constraints.
fn issue_with(
    subject: &str,
    k: &Pkey,
    (ca, ca_key): (&[u8], &Pkey),
    is_ca: bool,
    more: Vec<Extension>,
) -> Vec<u8> {
    let request = CertificationRequest::sign(
        &name(subject),
        k,
        SignatureAlgorithm::Ed25519,
        &Extensions::new(),
    )
    .unwrap();
    let extensions: Extensions = std::iter::once(Extension::critical(
        ExtensionValue::BasicConstraints {
            ca: is_ca,
            path_length: None,
        },
    ))
    .chain(more)
    .collect();
    CertificateTemplate::issued(
        &request,
        &Certificate::from_der(ca).unwrap(),
        ca_key,
        SerialNumber::from(Integer::from_sign_magnitude(false, &[3])),
        Validity::from_unix_seconds(SPAN.0, SPAN.1),
        &IssuedExtensions {
            extensions,
            extension_file: ExtensionFile::Given,
            key_identifiers: DefaultKeyIdentifiers::AtSigning,
        },
    )
    .unwrap()
    .sign(ca_key, SignatureAlgorithm::Ed25519)
    .unwrap()
}

/// A leaf of `subject` with these alternative names, under a CA issued by
/// a root with the constraint `nc`; the errors of verifying it as `compat`
/// does.
fn under(
    nc: Extension,
    subject: &str,
    alt: Vec<Extension>,
    compat: Compat,
) -> Vec<(u32, usize)> {
    let (rk, ck, lk) = (key(1), key(2), key(3));
    let root = root(&rk, SPAN.0, SPAN.1);
    let ca = issue_with("/CN=NC", &ck, (&root, &rk), true, vec![nc]);
    let leaf = issue_with(subject, &lk, (&ca, &ck), false, alt);
    errors_as(&leaf, &[&root], &[&ca], NOW, compat)
}

fn alt(names: Vec<GeneralName>) -> Vec<Extension> {
    vec![Extension::new(ExtensionValue::SubjectAltName(names))]
}

fn dns_constraint() -> Extension {
    constraints(vec![SubtreeBase::Dns(ia5("example.com"))], vec![])
}

/// Each error of the name constraints, as every release line reports it.
#[test]
fn each_error() {
    for compat in lines() {
        let inside = under(
            dns_constraint(),
            "/CN=leaf",
            alt(vec![dns("www.example.com")]),
            compat,
        );
        assert_eq!(inside, [], "{compat:?}");
        let outside = under(
            dns_constraint(),
            "/CN=leaf",
            alt(vec![dns("other.test")]),
            compat,
        );
        assert_eq!(outside, [(47, 0)], "{compat:?}");
        let excluded =
            constraints(vec![], vec![SubtreeBase::Dns(ia5("bad.example.com"))]);
        let bad = under(
            excluded,
            "/CN=leaf",
            alt(vec![dns("x.bad.example.com")]),
            compat,
        );
        assert_eq!(bad, [(48, 0)], "{compat:?}");
        let minimum = raw(ID_CE_NAME_CONSTRAINTS, MINIMUM_ONE);
        let limited = under(
            minimum,
            "/CN=leaf",
            alt(vec![dns("www.example.com")]),
            compat,
        );
        assert_eq!(limited, [(49, 0)], "{compat:?}");
        let other = raw(ID_CE_NAME_CONSTRAINTS, OTHER_NAME_CONSTRAINT);
        let typed = under(
            other,
            "/CN=leaf",
            vec![raw(ID_CE_SUBJECT_ALT_NAME, OTHER_NAME)],
            compat,
        );
        assert_eq!(typed, [(51, 0)], "{compat:?}");
        let email =
            constraints(vec![SubtreeBase::Email(ia5("example.com"))], vec![]);
        let no_at = under(
            email,
            "/CN=leaf",
            alt(vec![GeneralName::Email(ia5("user.example.com"))]),
            compat,
        );
        assert_eq!(no_at, [(53, 0)], "{compat:?}");
    }
}

/// A target without a `dNSName` has its common name checked up to
/// OpenSSL 4.0, and not in 4.1; with one, never.
#[test]
fn common_name_by_line() {
    for compat in lines() {
        let checked = under(dns_constraint(), "/CN=other.test", vec![], compat);
        let expected: &[(u32, usize)] = match compat {
            Compat::V41 => &[],
            Compat::V30 | Compat::V3 | Compat::V36 | Compat::V4 => &[(47, 0)],
        };
        assert_eq!(checked, expected, "{compat:?}");
        let with_dns = under(
            dns_constraint(),
            "/CN=other.test",
            alt(vec![dns("www.example.com")]),
            compat,
        );
        assert_eq!(with_dns, [], "{compat:?}");
    }
}

/// More names times more subtrees than OpenSSL compares: error 1.
#[test]
fn too_many_comparisons() {
    let subtrees = (0..1000)
        .map(|i| SubtreeBase::Dns(ia5(&format!("n{i}.test"))))
        .collect();
    let names = (0..1100).map(|i| dns(&format!("n{i}.test"))).collect();
    let errors = under(
        constraints(subtrees, vec![]),
        "/CN=leaf",
        alt(names),
        Compat::default(),
    );
    assert_eq!(errors, [(1, 0)]);
}

/// An intermediate's subject is checked against the constraints above it,
/// but not a self-issued one's; a CA's subject is not checked against its
/// own constraints.
#[test]
fn intermediates_and_self_issued() {
    let (rk, ck, mk, lk) = (key(1), key(2), key(4), key(3));
    let root = root(&rk, SPAN.0, SPAN.1);
    let directory =
        constraints(vec![SubtreeBase::Directory(name("/C=XX"))], vec![]);
    let ca = issue_with("/CN=NC", &ck, (&root, &rk), true, vec![directory]);
    let outside = issue_with("/CN=Other", &mk, (&ca, &ck), true, vec![]);
    let leaf = issue_with("/C=XX/CN=leaf", &lk, (&outside, &mk), false, vec![]);
    assert_eq!(errors(&leaf, &[&root], &[&ca, &outside], NOW), [(47, 1)]);
    let self_issued = issue_with("/CN=NC", &mk, (&ca, &ck), true, vec![]);
    let leaf =
        issue_with("/C=XX/CN=leaf", &lk, (&self_issued, &mk), false, vec![]);
    assert_eq!(errors(&leaf, &[&root], &[&ca, &self_issued], NOW), []);
    let leaf = issue_with("/CN=leaf", &lk, (&self_issued, &mk), false, vec![]);
    assert_eq!(
        errors(&leaf, &[&root], &[&ca, &self_issued], NOW),
        [(47, 0)]
    );
}

/// Whether verifying `target` against `trusted` and `untrusted` fails
/// with a baldssl error rather than giving a verdict, for the profile it is
/// applied to.
struct Refuses<'x> {
    target: &'x [u8],
    trusted: &'x [u8],
    untrusted: &'x [&'x [u8]],
}

impl WithProfile for Refuses<'_> {
    type Output = bool;

    fn call<P>(self) -> bool
    where
        P: Profile,
    {
        let trusted = parse(&[self.trusted]);
        let untrusted = parse(self.untrusted);
        let store = TrustStore::new(&trusted, &untrusted).unwrap();
        let target = Certificate::from_der(self.target).unwrap();
        store.verify::<P, _>(&target, NOW, &StopAtFirst).is_err()
    }
}

/// What baldssl refuses rather than judging: an `SmtpUTF8Mailbox` under an
/// `rfc822Name` constraint, and two `nameConstraints` (reported first as
/// error 104 by OpenSSL 4.1, which ends verification there).
#[test]
fn refused() {
    let (rk, ck, lk) = (key(1), key(2), key(3));
    let root = root(&rk, SPAN.0, SPAN.1);
    let email =
        constraints(vec![SubtreeBase::Email(ia5("example.com"))], vec![]);
    let ca = issue_with("/CN=NC", &ck, (&root, &rk), true, vec![email]);
    let mailbox = raw(ID_CE_SUBJECT_ALT_NAME, MAILBOX);
    let leaf = issue_with("/CN=leaf", &lk, (&ca, &ck), false, vec![mailbox]);
    let mut template = CertificateTemplate::self_signed(
        &name("/CN=Twice"),
        &PkeyPublic::from(&rk),
        SerialNumber::from(Integer::from_sign_magnitude(false, &[1])),
        Validity::from_unix_seconds(SPAN.0, SPAN.1),
        SelfSignedAuthorityKeyId::Written,
    );
    let placeholder = ObjectId::from_dotted_opt("2.5.29.99").unwrap();
    template.extensions = template.extensions.override_with(
        &[dns_constraint(), raw(placeholder, MINIMUM_ONE)]
            .into_iter()
            .collect(),
    );
    let mut twice = template.sign(&rk, SignatureAlgorithm::Ed25519).unwrap();
    let (written, renamed) = (
        [0x06, 0x03, 0x55, 0x1d, 0x63],
        [0x06, 0x03, 0x55, 0x1d, 0x1e],
    );
    let at = twice
        .windows(written.len())
        .position(|w| w == written)
        .unwrap();
    twice
        .get_mut(at..at + written.len())
        .unwrap()
        .copy_from_slice(&renamed);
    for compat in lines() {
        let mailbox = Refuses {
            target: &leaf,
            trusted: &root,
            untrusted: &[&ca],
        };
        assert!(compat.run(mailbox).unwrap(), "{compat:?}");
        let duplicate = Refuses {
            target: &twice,
            trusted: &twice,
            untrusted: &[],
        };
        let refused = compat.run(duplicate).unwrap();
        match compat {
            Compat::V41 => {
                assert!(!refused);
                let errors = errors_as(&twice, &[&twice], &[], NOW, compat);
                assert_eq!(errors, [(104, 0)]);
            }
            Compat::V30 | Compat::V3 | Compat::V36 | Compat::V4 => {
                assert!(refused, "{compat:?}");
            }
        }
    }
}
