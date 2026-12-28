//! The object identifiers baldssl's X.509 code compares against, each with
//! its dotted form and the standard that assigns it. Code matches a decoded
//! [`baldssl_core::der::Oid`] against these values (`oid == ID_CE_KEY_USAGE`),
//! never its dotted text.

use baldssl_core::der::syntax::ObjectId;

/// `id-ce-subjectKeyIdentifier`, 2.5.29.14 ([RFC 5280 section 4.2.1.2]).
///
/// [RFC 5280 section 4.2.1.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
pub(crate) const ID_CE_SUBJECT_KEY_IDENTIFIER: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x0e]);
/// `id-ce-keyUsage`, 2.5.29.15 ([RFC 5280 section 4.2.1.3]).
///
/// [RFC 5280 section 4.2.1.3]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
pub(crate) const ID_CE_KEY_USAGE: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x0f]);
/// `id-ce-subjectAltName`, 2.5.29.17 ([RFC 5280 section 4.2.1.6]).
///
/// [RFC 5280 section 4.2.1.6]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
pub(crate) const ID_CE_SUBJECT_ALT_NAME: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x11]);
/// `id-ce-issuerAltName`, 2.5.29.18 ([RFC 5280 section 4.2.1.7]).
///
/// [RFC 5280 section 4.2.1.7]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.7
pub(crate) const ID_CE_ISSUER_ALT_NAME: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x12]);
/// `id-ce-basicConstraints`, 2.5.29.19 ([RFC 5280 section 4.2.1.9]).
///
/// [RFC 5280 section 4.2.1.9]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
pub(crate) const ID_CE_BASIC_CONSTRAINTS: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x13]);
/// `id-ce-nameConstraints`, 2.5.29.30 ([RFC 5280 section 4.2.1.10]).
///
/// [RFC 5280 section 4.2.1.10]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
pub(crate) const ID_CE_NAME_CONSTRAINTS: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x1e]);
/// `id-ce-certificatePolicies`, 2.5.29.32 ([RFC 5280 section 4.2.1.4]).
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
pub(crate) const ID_CE_CERTIFICATE_POLICIES: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x20]);
/// `id-ce-policyMappings`, 2.5.29.33 ([RFC 5280 section 4.2.1.5]).
///
/// [RFC 5280 section 4.2.1.5]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
pub(crate) const ID_CE_POLICY_MAPPINGS: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x21]);
/// `id-ce-authorityKeyIdentifier`, 2.5.29.35 ([RFC 5280 section 4.2.1.1]).
///
/// [RFC 5280 section 4.2.1.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
pub(crate) const ID_CE_AUTHORITY_KEY_IDENTIFIER: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x23]);
/// `id-ce-policyConstraints`, 2.5.29.36 ([RFC 5280 section 4.2.1.11]).
///
/// [RFC 5280 section 4.2.1.11]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
pub(crate) const ID_CE_POLICY_CONSTRAINTS: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x24]);
/// `id-ce-extKeyUsage`, 2.5.29.37 ([RFC 5280 section 4.2.1.12]).
///
/// [RFC 5280 section 4.2.1.12]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
pub(crate) const ID_CE_EXT_KEY_USAGE: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x25]);
/// `id-kp-serverAuth`, 1.3.6.1.5.5.7.3.1 ([RFC 5280 section 4.2.1.12]):
/// TLS server authentication.
///
/// [RFC 5280 section 4.2.1.12]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
pub(crate) const ID_KP_SERVER_AUTH: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
/// `id-kp-clientAuth`, 1.3.6.1.5.5.7.3.2 ([RFC 5280 section 4.2.1.12]):
/// TLS client authentication.
///
/// [RFC 5280 section 4.2.1.12]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
pub(crate) const ID_KP_CLIENT_AUTH: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
/// `id-ce-cRLDistributionPoints`, 2.5.29.31 ([RFC 5280 section 4.2.1.13]).
///
/// [RFC 5280 section 4.2.1.13]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
pub(crate) const ID_CE_CRL_DISTRIBUTION_POINTS: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x1f]);
/// `id-pe-authorityInfoAccess`, 1.3.6.1.5.5.7.1.1
/// ([RFC 5280 section 4.2.2.1]).
///
/// [RFC 5280 section 4.2.2.1]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1
pub(crate) const ID_PE_AUTHORITY_INFO_ACCESS: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]);
/// `id-pe-subjectInfoAccess`, 1.3.6.1.5.5.7.1.11
/// ([RFC 5280 section 4.2.2.2]).
///
/// [RFC 5280 section 4.2.2.2]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
pub(crate) const ID_PE_SUBJECT_INFO_ACCESS: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0b]);
/// `id-pe-tlsfeature`, 1.3.6.1.5.5.7.1.24 ([RFC 7633 section 6]).
///
/// [RFC 7633 section 6]: https://www.rfc-editor.org/rfc/rfc7633#section-6
pub(crate) const ID_PE_TLS_FEATURE: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18]);
/// `nsBaseUrl`, 2.16.840.1.113730.1.2: Netscape Base Url, an IA5String
/// (OpenSSL's `NID_netscape_base_url`, `crypto/objects/objects.txt`).
pub(crate) const NETSCAPE_BASE_URL: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x02,
]);
/// `nsRevocationUrl`, 2.16.840.1.113730.1.3: Netscape Revocation Url, an
/// IA5String (OpenSSL's `NID_netscape_revocation_url`,
/// `crypto/objects/objects.txt`).
pub(crate) const NETSCAPE_REVOCATION_URL: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x03,
]);
/// `nsCaRevocationUrl`, 2.16.840.1.113730.1.4: Netscape CA Revocation Url, an
/// IA5String (OpenSSL's `NID_netscape_ca_revocation_url`,
/// `crypto/objects/objects.txt`).
pub(crate) const NETSCAPE_CA_REVOCATION_URL: ObjectId =
    ObjectId::from_static(&[
        0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x04,
    ]);
/// `nsRenewalUrl`, 2.16.840.1.113730.1.7: Netscape Renewal Url, an IA5String
/// (OpenSSL's `NID_netscape_renewal_url`, `crypto/objects/objects.txt`).
pub(crate) const NETSCAPE_RENEWAL_URL: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x07,
]);
/// `nsCaPolicyUrl`, 2.16.840.1.113730.1.8: Netscape CA Policy Url, an IA5String
/// (OpenSSL's `NID_netscape_ca_policy_url`, `crypto/objects/objects.txt`).
pub(crate) const NETSCAPE_CA_POLICY_URL: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x08,
]);
/// `nsSslServerName`, 2.16.840.1.113730.1.12: Netscape SSL Server Name, an
/// IA5String (OpenSSL's `NID_netscape_ssl_server_name`,
/// `crypto/objects/objects.txt`).
pub(crate) const NETSCAPE_SSL_SERVER_NAME: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x0c,
]);
/// `nsComment`, 2.16.840.1.113730.1.13: Netscape Comment, an IA5String
/// (OpenSSL's `NID_netscape_comment`, `crypto/objects/objects.txt`).
pub(crate) const NETSCAPE_COMMENT: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x0d,
]);
/// `id-on-xmppAddr`, 1.3.6.1.5.5.7.8.5 ([RFC 6120 section 13.7.1.4]): an
/// `otherName` holding a Jabber identifier.
///
/// [RFC 6120 section 13.7.1.4]: https://www.rfc-editor.org/rfc/rfc6120#section-13.7.1.4
pub(crate) const ID_ON_XMPP_ADDR: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x05]);
/// `id-on-dnsSRV`, 1.3.6.1.5.5.7.8.7 ([RFC 4985 section 2]): an
/// `otherName` holding an SRV service name.
///
/// [RFC 4985 section 2]: https://www.rfc-editor.org/rfc/rfc4985#section-2
pub(crate) const ID_ON_DNS_SRV: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x07]);
/// `id-on-naiRealm`, 1.3.6.1.5.5.7.8.8 ([RFC 7585 section 2.2]): an
/// `otherName` holding a Network Access Identifier realm.
///
/// [RFC 7585 section 2.2]: https://www.rfc-editor.org/rfc/rfc7585#section-2.2
pub(crate) const ID_ON_NAI_REALM: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x08]);
/// `id-on-SmtpUTF8Mailbox`, 1.3.6.1.5.5.7.8.9 ([RFC 9598 section 3]): an
/// `otherName` holding an internationalized email address.
///
/// [RFC 9598 section 3]: https://www.rfc-editor.org/rfc/rfc9598#section-3
pub(crate) const ID_ON_SMTP_UTF8_MAILBOX: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09]);
/// Microsoft's User Principal Name, 1.3.6.1.4.1.311.20.2.3 (`msUPN` in
/// OpenSSL's `crypto/objects/objects.txt`): an `otherName` holding a
/// Windows logon name.
pub(crate) const MS_UPN: ObjectId = ObjectId::from_static(&[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
]);
/// `id-qt-cps`, 1.3.6.1.5.5.7.2.1: a policy qualifier giving the URI of a
/// certification practice statement ([RFC 5280 section 4.2.1.4]).
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
pub(crate) const ID_QT_CPS: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01]);
/// `id-qt-unotice`, 1.3.6.1.5.5.7.2.2: a policy qualifier giving a user
/// notice ([RFC 5280 section 4.2.1.4]).
///
/// [RFC 5280 section 4.2.1.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
pub(crate) const ID_QT_UNOTICE: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02]);
/// `ct_precert_scts`, 1.3.6.1.4.1.11129.2.4.2: the Signed Certificate
/// Timestamps a certificate carries ([RFC 6962 section 3.3]).
///
/// [RFC 6962 section 3.3]: https://www.rfc-editor.org/rfc/rfc6962#section-3.3
pub(crate) const ID_CT_PRECERT_SCTS: ObjectId = ObjectId::from_static(&[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02,
]);
/// `ct_precert_poison`, 1.3.6.1.4.1.11129.2.4.3: the critical extension
/// that marks a precertificate ([RFC 6962 section 3.1]).
///
/// [RFC 6962 section 3.1]: https://www.rfc-editor.org/rfc/rfc6962#section-3.1
pub(crate) const ID_CT_PRECERT_POISON: ObjectId = ObjectId::from_static(&[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x03,
]);
/// `ct_cert_scts`, 1.3.6.1.4.1.11129.2.4.5: Signed Certificate Timestamps
/// in an OCSP response ([RFC 6962 section 3.3]), which OpenSSL prints
/// wherever it finds them.
///
/// [RFC 6962 section 3.3]: https://www.rfc-editor.org/rfc/rfc6962#section-3.3
pub(crate) const ID_CT_CERT_SCTS: ObjectId = ObjectId::from_static(&[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05,
]);
/// `ecdsa-with-SHA256`, 1.2.840.10045.4.3.2 ([RFC 5758 section 3.2]).
///
/// [RFC 5758 section 3.2]: https://www.rfc-editor.org/rfc/rfc5758#section-3.2
pub(crate) const ECDSA_WITH_SHA256: ObjectId =
    ObjectId::from_static(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
/// `sha256WithRSAEncryption`, 1.2.840.113549.1.1.11 ([RFC 4055 section 5]).
///
/// [RFC 4055 section 5]: https://www.rfc-editor.org/rfc/rfc4055#section-5
pub(crate) const SHA256_WITH_RSA_ENCRYPTION: ObjectId =
    ObjectId::from_static(&[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ]);
/// `id-ce-inhibitAnyPolicy`, 2.5.29.54 ([RFC 5280 section 4.2.1.14]).
///
/// [RFC 5280 section 4.2.1.14]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14
pub(crate) const ID_CE_INHIBIT_ANY_POLICY: ObjectId =
    ObjectId::from_static(&[0x55, 0x1d, 0x36]);
/// `netscape-cert-type`, 2.16.840.1.113730.1.1 (OpenSSL's
/// `NID_netscape_cert_type`, `crypto/objects/objects.txt`).
pub(crate) const NETSCAPE_CERT_TYPE: ObjectId = ObjectId::from_static(&[
    0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01,
]);
/// `id-pe-ipAddrBlocks`, 1.3.6.1.5.5.7.1.7 ([RFC 3779 section 2.2.1]).
///
/// [RFC 3779 section 2.2.1]: https://www.rfc-editor.org/rfc/rfc3779#section-2.2.1
pub(crate) const ID_PE_IP_ADDR_BLOCKS: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x07]);
/// `id-pe-autonomousSysIds`, 1.3.6.1.5.5.7.1.8 ([RFC 3779 section 3.2.1]).
///
/// [RFC 3779 section 3.2.1]: https://www.rfc-editor.org/rfc/rfc3779#section-3.2.1
pub(crate) const ID_PE_AUTONOMOUS_SYS_IDS: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x08]);
/// `id-pe-proxyCertInfo`, 1.3.6.1.5.5.7.1.14 ([RFC 3820 section 3.8]).
///
/// [RFC 3820 section 3.8]: https://www.rfc-editor.org/rfc/rfc3820#section-3.8
pub(crate) const ID_PE_PROXY_CERT_INFO: ObjectId =
    ObjectId::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e]);

/// `id-RSASSA-PSS`, 1.2.840.113549.1.1.10 ([RFC 8017 appendix C]).
///
/// [RFC 8017 appendix C]: https://www.rfc-editor.org/rfc/rfc8017#appendix-C
pub(crate) const ID_RSASSA_PSS: ObjectId = ObjectId::from_static(&[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
]);
/// `SM2-with-SM3`, 1.2.156.10197.1.501 (GM/T 0006; OpenSSL's
/// `NID_SM2_with_SM3`, `crypto/objects/objects.txt`).
pub(crate) const SM2_WITH_SM3: ObjectId =
    ObjectId::from_static(&[0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x75]);
/// `id-Ed25519`, 1.3.101.112 ([RFC 8410 section 3]).
///
/// [RFC 8410 section 3]: https://www.rfc-editor.org/rfc/rfc8410#section-3
pub(crate) const ID_ED25519: ObjectId =
    ObjectId::from_static(&[0x2b, 0x65, 0x70]);
/// `id-Ed448`, 1.3.101.113 ([RFC 8410 section 3]).
///
/// [RFC 8410 section 3]: https://www.rfc-editor.org/rfc/rfc8410#section-3
pub(crate) const ID_ED448: ObjectId =
    ObjectId::from_static(&[0x2b, 0x65, 0x71]);

/// `id-at-commonName`, 2.5.4.3 ([RFC 5280 appendix A.1]).
///
/// [RFC 5280 appendix A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
pub(crate) const ID_AT_COMMON_NAME: ObjectId =
    ObjectId::from_static(&[0x55, 0x04, 0x03]);
/// `id-at-serialNumber`, 2.5.4.5 ([RFC 5280 appendix A.1]).
///
/// [RFC 5280 appendix A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
pub(crate) const ID_AT_SERIAL_NUMBER: ObjectId =
    ObjectId::from_static(&[0x55, 0x04, 0x05]);
/// `id-at-countryName`, 2.5.4.6 ([RFC 5280 appendix A.1]).
///
/// [RFC 5280 appendix A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
pub(crate) const ID_AT_COUNTRY_NAME: ObjectId =
    ObjectId::from_static(&[0x55, 0x04, 0x06]);
/// `id-at-localityName`, 2.5.4.7 ([RFC 5280 appendix A.1]).
///
/// [RFC 5280 appendix A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
pub(crate) const ID_AT_LOCALITY_NAME: ObjectId =
    ObjectId::from_static(&[0x55, 0x04, 0x07]);
/// `id-at-stateOrProvinceName`, 2.5.4.8 ([RFC 5280 appendix A.1]).
///
/// [RFC 5280 appendix A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
pub(crate) const ID_AT_STATE_OR_PROVINCE_NAME: ObjectId =
    ObjectId::from_static(&[0x55, 0x04, 0x08]);
/// `id-at-organizationName`, 2.5.4.10 ([RFC 5280 appendix A.1]).
///
/// [RFC 5280 appendix A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
pub(crate) const ID_AT_ORGANIZATION_NAME: ObjectId =
    ObjectId::from_static(&[0x55, 0x04, 0x0a]);
/// `id-at-organizationalUnitName`, 2.5.4.11 ([RFC 5280 appendix A.1]).
///
/// [RFC 5280 appendix A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
pub(crate) const ID_AT_ORGANIZATIONAL_UNIT_NAME: ObjectId =
    ObjectId::from_static(&[0x55, 0x04, 0x0b]);
/// `id-domainComponent`, 0.9.2342.19200300.100.1.25 ([RFC 5280 appendix
/// A.1]; the attribute is [RFC 4519 section 2.4]'s `dc`).
///
/// [RFC 5280 appendix A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
/// [RFC 4519 section 2.4]: https://www.rfc-editor.org/rfc/rfc4519#section-2.4
pub(crate) const ID_DOMAIN_COMPONENT: ObjectId = ObjectId::from_static(&[
    0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19,
]);

/// `pkcs-9-at-emailAddress`, 1.2.840.113549.1.9.1 ([RFC 2985 section
/// 5.2.1]).
///
/// [RFC 2985 section 5.2.1]: https://www.rfc-editor.org/rfc/rfc2985#section-5
pub(crate) const EMAIL_ADDRESS: ObjectId = ObjectId::from_static(&[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01,
]);
/// `pkcs-9-at-extensionRequest`, 1.2.840.113549.1.9.14
/// ([RFC 2985 section 5.4.2]).
///
/// [RFC 2985 section 5.4.2]: https://www.rfc-editor.org/rfc/rfc2985#section-5
pub(crate) const EXTENSION_REQUEST: ObjectId = ObjectId::from_static(&[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
]);

#[cfg(test)]
mod tests {
    use super::*;

    /// Each constant's contents are the dotted form its documentation gives.
    #[test]
    fn dotted_forms() {
        for (oid, dotted) in [
            (&ID_CE_SUBJECT_KEY_IDENTIFIER, "2.5.29.14"),
            (&ID_CT_PRECERT_SCTS, "1.3.6.1.4.1.11129.2.4.2"),
            (&ID_PE_TLS_FEATURE, "1.3.6.1.5.5.7.1.24"),
            (&NETSCAPE_BASE_URL, "2.16.840.1.113730.1.2"),
            (&NETSCAPE_REVOCATION_URL, "2.16.840.1.113730.1.3"),
            (&NETSCAPE_CA_REVOCATION_URL, "2.16.840.1.113730.1.4"),
            (&NETSCAPE_RENEWAL_URL, "2.16.840.1.113730.1.7"),
            (&NETSCAPE_CA_POLICY_URL, "2.16.840.1.113730.1.8"),
            (&NETSCAPE_SSL_SERVER_NAME, "2.16.840.1.113730.1.12"),
            (&NETSCAPE_COMMENT, "2.16.840.1.113730.1.13"),
            (&ID_ON_XMPP_ADDR, "1.3.6.1.5.5.7.8.5"),
            (&ID_ON_DNS_SRV, "1.3.6.1.5.5.7.8.7"),
            (&ID_ON_NAI_REALM, "1.3.6.1.5.5.7.8.8"),
            (&ID_ON_SMTP_UTF8_MAILBOX, "1.3.6.1.5.5.7.8.9"),
            (&MS_UPN, "1.3.6.1.4.1.311.20.2.3"),
            (&ID_CT_PRECERT_POISON, "1.3.6.1.4.1.11129.2.4.3"),
            (&ID_CT_CERT_SCTS, "1.3.6.1.4.1.11129.2.4.5"),
            (&ECDSA_WITH_SHA256, "1.2.840.10045.4.3.2"),
            (&SHA256_WITH_RSA_ENCRYPTION, "1.2.840.113549.1.1.11"),
            (&ID_CE_KEY_USAGE, "2.5.29.15"),
            (&ID_CE_SUBJECT_ALT_NAME, "2.5.29.17"),
            (&ID_CE_ISSUER_ALT_NAME, "2.5.29.18"),
            (&ID_CE_BASIC_CONSTRAINTS, "2.5.29.19"),
            (&ID_CE_NAME_CONSTRAINTS, "2.5.29.30"),
            (&ID_CE_CERTIFICATE_POLICIES, "2.5.29.32"),
            (&ID_CE_POLICY_MAPPINGS, "2.5.29.33"),
            (&ID_CE_AUTHORITY_KEY_IDENTIFIER, "2.5.29.35"),
            (&ID_CE_POLICY_CONSTRAINTS, "2.5.29.36"),
            (&ID_CE_EXT_KEY_USAGE, "2.5.29.37"),
            (&ID_KP_SERVER_AUTH, "1.3.6.1.5.5.7.3.1"),
            (&ID_KP_CLIENT_AUTH, "1.3.6.1.5.5.7.3.2"),
            (&ID_CE_INHIBIT_ANY_POLICY, "2.5.29.54"),
            (&ID_CE_CRL_DISTRIBUTION_POINTS, "2.5.29.31"),
            (&ID_PE_AUTHORITY_INFO_ACCESS, "1.3.6.1.5.5.7.1.1"),
            (&ID_PE_SUBJECT_INFO_ACCESS, "1.3.6.1.5.5.7.1.11"),
            (&ID_QT_CPS, "1.3.6.1.5.5.7.2.1"),
            (&ID_QT_UNOTICE, "1.3.6.1.5.5.7.2.2"),
            (&NETSCAPE_CERT_TYPE, "2.16.840.1.113730.1.1"),
            (&ID_PE_IP_ADDR_BLOCKS, "1.3.6.1.5.5.7.1.7"),
            (&ID_PE_AUTONOMOUS_SYS_IDS, "1.3.6.1.5.5.7.1.8"),
            (&ID_PE_PROXY_CERT_INFO, "1.3.6.1.5.5.7.1.14"),
            (&ID_RSASSA_PSS, "1.2.840.113549.1.1.10"),
            (&SM2_WITH_SM3, "1.2.156.10197.1.501"),
            (&ID_ED25519, "1.3.101.112"),
            (&ID_ED448, "1.3.101.113"),
            (&ID_AT_COMMON_NAME, "2.5.4.3"),
            (&ID_AT_SERIAL_NUMBER, "2.5.4.5"),
            (&ID_AT_COUNTRY_NAME, "2.5.4.6"),
            (&ID_AT_LOCALITY_NAME, "2.5.4.7"),
            (&ID_AT_STATE_OR_PROVINCE_NAME, "2.5.4.8"),
            (&ID_AT_ORGANIZATION_NAME, "2.5.4.10"),
            (&ID_AT_ORGANIZATIONAL_UNIT_NAME, "2.5.4.11"),
            (&ID_DOMAIN_COMPONENT, "0.9.2342.19200300.100.1.25"),
            (&EMAIL_ADDRESS, "1.2.840.113549.1.9.1"),
            (&EXTENSION_REQUEST, "1.2.840.113549.1.9.14"),
        ] {
            assert_eq!(oid.to_dotted().unwrap(), dotted);
        }
    }
}
