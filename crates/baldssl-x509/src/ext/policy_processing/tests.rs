//! Known answers from OpenSSL 3.0.22, 3.5.10 and 4.1.1, which print the
//! same text: `openssl x509 -text` of certificates carrying each value
//! (added with `-addext <name>=DER:...`), from the extension's header line
//! through the newline `X509V3_extensions_print` adds, so that the one-line
//! layout and the raw fallback are covered. Every test is a table of test
//! vectors.

use baldssl_core::{der::syntax::ObjectId, text::Text};

use super::*;
use crate::{
    TextLayout,
    ext::{ExtensionIndent, ExtensionLayout},
    oid::{
        ID_CE_INHIBIT_ANY_POLICY, ID_CE_POLICY_CONSTRAINTS,
        ID_CE_POLICY_MAPPINGS,
    },
    profile::AnyProfile,
};

/// The layout of an extension under a certificate, in [`AnyProfile`]'s
/// release line.
const UNDER_CERTIFICATE: ExtensionLayout = ExtensionLayout {
    indent: ExtensionIndent::Certificate,
    text: TextLayout::of::<AnyProfile>(),
};

/// An extension's value and OpenSSL's text for it.
struct ExtensionText {
    /// `extnID`.
    oid: ObjectId,
    /// The contents of `extnValue`, in hexadecimal.
    value: &'static str,
    /// The expected text.
    exp_text: &'static str,
}

/// The texts:
///
/// - Policy Constraints: one field or both, a negative number, one too
///   large for decimal; and no field at all, for which `i2v` returns no
///   value and OpenSSL prints the contents raw;
/// - Policy Mappings: long names and dotted forms, the dotted form cut to
///   79 characters; and no mapping, printed raw;
/// - Inhibit anyPolicy: `i2s_ASN1_INTEGER`, decimal below 128 bits,
///   hexadecimal above.
const EXTENSION_TEXTS: [ExtensionText; 13] = [
    ExtensionText {
        oid: ID_CE_POLICY_CONSTRAINTS,
        value: "3006800100810105",
        exp_text: "            X509v3 Policy Constraints: \n                Require Explicit Policy:0, Inhibit Policy Mapping:5\n",
    },
    ExtensionText {
        oid: ID_CE_POLICY_CONSTRAINTS,
        value: "3003800103",
        exp_text: "            X509v3 Policy Constraints: \n                Require Explicit Policy:3\n",
    },
    ExtensionText {
        oid: ID_CE_POLICY_CONSTRAINTS,
        value: "3003810102",
        exp_text: "            X509v3 Policy Constraints: \n                Inhibit Policy Mapping:2\n",
    },
    ExtensionText {
        oid: ID_CE_POLICY_CONSTRAINTS,
        value: "30038001ff",
        exp_text: "            X509v3 Policy Constraints: \n                Require Explicit Policy:-1\n",
    },
    ExtensionText {
        oid: ID_CE_POLICY_CONSTRAINTS,
        value: "301380110100000000000000000000000000000000",
        exp_text: "            X509v3 Policy Constraints: \n                Require Explicit Policy:0x0100000000000000000000000000000000\n",
    },
    ExtensionText {
        oid: ID_CE_POLICY_CONSTRAINTS,
        value: "3000",
        exp_text: "            X509v3 Policy Constraints: \n                0.\n",
    },
    ExtensionText {
        oid: ID_CE_POLICY_MAPPINGS,
        value: concat!(
            "3020300a0604551d200006022a033012060667810c0102010608",
            "2b06010505070301",
        ),
        exp_text: concat!(
            "            X509v3 Policy Mappings: \n",
            "                X509v3 Any Policy:1.2.3, ",
            "2.23.140.1.2.1:TLS Web Server Authentication\n",
        ),
    },
    ExtensionText {
        oid: ID_CE_POLICY_MAPPINGS,
        value: concat!(
            "3059305706292b06010401baef9a15baef9a15baef9a15baef9a15",
            "baef9a15baef9a15baef9a15baef9a15baef9a15062a2b06010401",
            "baef9a15baef9a15baef9a15baef9a15baef9a15baef9a15baef9a",
            "15baef9a15baef9a1507",
        ),
        exp_text: concat!(
            "            X509v3 Policy Mappings: \n",
            "                1.3.6.1.4.1.123456789.123456789.123456789.123456789.",
            "123456789.123456789.1234567:1.3.6.1.4.1.123456789.123456789.",
            "123456789.123456789.123456789.123456789.1234567\n",
        ),
    },
    ExtensionText {
        oid: ID_CE_POLICY_MAPPINGS,
        value: "3000",
        exp_text: "            X509v3 Policy Mappings: \n                0.\n",
    },
    ExtensionText {
        oid: ID_CE_INHIBIT_ANY_POLICY,
        value: "020100",
        exp_text: "            X509v3 Inhibit Any Policy: \n                0\n",
    },
    ExtensionText {
        oid: ID_CE_INHIBIT_ANY_POLICY,
        value: "020105",
        exp_text: "            X509v3 Inhibit Any Policy: \n                5\n",
    },
    ExtensionText {
        oid: ID_CE_INHIBIT_ANY_POLICY,
        value: "0201fe",
        exp_text: "            X509v3 Inhibit Any Policy: \n                -2\n",
    },
    ExtensionText {
        oid: ID_CE_INHIBIT_ANY_POLICY,
        value: "02110100000000000000000000000000000000",
        exp_text: "            X509v3 Inhibit Any Policy: \n                0x0100000000000000000000000000000000\n",
    },
];

#[test]
fn extension_texts() {
    for vector in &EXTENSION_TEXTS {
        let value = baldssl_test_utils::hex(vector.value);
        let ext = Extension {
            oid: vector.oid.as_oid(),
            critical: false,
            value: &value,
        };
        let text = ext.to_text(UNDER_CERTIFICATE).unwrap();
        assert_eq!(
            String::from_utf8(text).unwrap(),
            vector.exp_text,
            "{}",
            vector.value
        );
    }
}

/// Why a value is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// OpenSSL's template fails, and OpenSSL prints the contents raw with
    /// errors on standard error, which baldssl does not reproduce.
    Unsupported,
    /// Bytes after the value, which OpenSSL ignores, refused as in every
    /// extension baldssl prints.
    Der,
}

/// Values refused, and why: for Policy Constraints a non-minimal or empty
/// number, the fields out of order, a field after them; for Policy
/// Mappings a mapping without its subject policy, with a third policy,
/// with an INTEGER for a policy; for Inhibit anyPolicy a non-minimal or
/// empty number, an ENUMERATED, and bytes after the value.
const REFUSED: [(ObjectId, &str, Refusal); 11] = [
    (
        ID_CE_POLICY_CONSTRAINTS,
        "300480020005",
        Refusal::Unsupported,
    ),
    (ID_CE_POLICY_CONSTRAINTS, "30028000", Refusal::Unsupported),
    (
        ID_CE_POLICY_CONSTRAINTS,
        "3006810105800100",
        Refusal::Unsupported,
    ),
    (
        ID_CE_POLICY_CONSTRAINTS,
        "30058001010500",
        Refusal::Unsupported,
    ),
    (
        ID_CE_POLICY_MAPPINGS,
        "3006300406022a03",
        Refusal::Unsupported,
    ),
    (
        ID_CE_POLICY_MAPPINGS,
        "300e300c06022a0306022a0406022a05",
        Refusal::Unsupported,
    ),
    (
        ID_CE_POLICY_MAPPINGS,
        "3009300706022a03020101",
        Refusal::Unsupported,
    ),
    (ID_CE_INHIBIT_ANY_POLICY, "02020005", Refusal::Unsupported),
    (ID_CE_INHIBIT_ANY_POLICY, "0200", Refusal::Unsupported),
    (ID_CE_INHIBIT_ANY_POLICY, "0a0105", Refusal::Unsupported),
    (ID_CE_INHIBIT_ANY_POLICY, "0201050500", Refusal::Der),
];

#[test]
fn refusals() {
    for (oid, hex, exp_refusal) in &REFUSED {
        let value = baldssl_test_utils::hex(hex);
        let ext = Extension {
            oid: oid.as_oid(),
            critical: false,
            value: &value,
        };
        let got = match ext.to_text(UNDER_CERTIFICATE) {
            Err(Error::Core(baldssl_core::Error::Unsupported(_))) => {
                Some(Refusal::Unsupported)
            }
            Err(Error::Core(baldssl_core::Error::Der(_))) => Some(Refusal::Der),
            Ok(_) | Err(_) => None,
        };
        assert_eq!(got, Some(*exp_refusal), "{hex}");
    }
}
