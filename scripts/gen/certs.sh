#!/usr/bin/env bash
#
# Generates the self-signed test certificates with a given OpenSSL: P-256,
# P-384, P-521, Ed25519 and RSA keys; small, large and negative serials;
# multi-valued RDNs, UTF-8 names; every extension baldssl prints, and one
# extension OpenSSL does not know. Keys are deleted.
#
# Usage:
#   scripts/gen/certs.sh <path/to/openssl> <output-dir>
#

set -euo pipefail

if [[ "$#" -ne 2 ]]; then
    echo "usage: $0 <openssl> <output-dir>" >&2
    exit 2
fi
OPENSSL=$1
OUT=$2
mkdir -p "$OUT"
KEYS=$(mktemp -d "${TMPDIR:-/tmp}/baldssl-keys.XXXXXX")
trap 'rm -rf "$KEYS"' EXIT

# A minimal config so `req` never depends on the system openssl.cnf.
CONF="$KEYS/req.cnf"
printf '[req]\ndistinguished_name = dn\n[dn]\n' >"$CONF"

status=0

gen() {
    # gen <name> <key-args...> -- <req-args...>
    local name=$1
    shift
    local keyargs=()
    while [[ "$1" != "--" ]]; do
        keyargs+=("$1")
        shift
    done
    shift
    if ! "$OPENSSL" req -x509 -config "$CONF" "${keyargs[@]}" -nodes \
        -keyout "$KEYS/$name.key" -out "$OUT/$name.crt" -days 3650 "$@" \
        2>"$KEYS/$name.err"; then
        echo "error generating $name:" >&2
        cat "$KEYS/$name.err" >&2
        status=1
    fi
}

gen-forced() {
    # gen-forced <name> <genpkey-algorithm> -- <x509-args...>: a certificate
    # for a key that cannot sign (X25519, X448), forced into a certificate
    # that a fresh Ed25519 key signs.
    local name=$1
    local alg=$2
    shift 3
    if ! {
        "$OPENSSL" genpkey -algorithm "$alg" -out "$KEYS/$name.key" &&
            "$OPENSSL" pkey -in "$KEYS/$name.key" -pubout \
                -out "$KEYS/$name.pub" &&
            "$OPENSSL" genpkey -algorithm ed25519 \
                -out "$KEYS/$name-signer.key" &&
            "$OPENSSL" x509 -new -key "$KEYS/$name-signer.key" \
                -force_pubkey "$KEYS/$name.pub" -days 3650 \
                -out "$OUT/$name.crt" "$@"
    } 2>"$KEYS/$name.err"; then
        echo "error generating $name:" >&2
        cat "$KEYS/$name.err" >&2
        status=1
    fi
}

P256=(-newkey ec -pkeyopt ec_paramgen_curve:P-256)
SAN="DNS:a.example,DNS:b.example,IP:10.0.0.1,IP:2001:db8::1"
SAN="$SAN,email:x@example.com,URI:https://example.com/,RID:1.2.3.4"
KU="critical,digitalSignature,nonRepudiation,keyEncipherment"
KU="$KU,dataEncipherment,keyAgreement,keyCertSign,cRLSign,encipherOnly"
KU="$KU,decipherOnly"
EKU="serverAuth,clientAuth,codeSigning,emailProtection,timeStamping"
EKU="$EKU,OCSPSigning,1.2.3.4.5"

gen p256-full "${P256[@]}" -- -subj "/C=BE/O=BaDaaS/CN=full.example" \
    -addext "subjectAltName=$SAN" -addext "keyUsage=$KU" \
    -addext "extendedKeyUsage=$EKU" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:2"
gen p256-serial "${P256[@]}" -- -subj "/CN=serial" -set_serial 4660
gen p256-negserial "${P256[@]}" -- -subj "/CN=neg" \
    -set_serial -0x0102030405060708090a
gen p256-bigserial "${P256[@]}" -- -subj "/CN=big" \
    -set_serial 0x7fffffffffffffffff
gen p256-mvrdn "${P256[@]}" -- -multivalue-rdn \
    -subj "/CN=a+OU=b/O=Comma, Inc./DC=example/DC=com"
gen p256-utf8 "${P256[@]}" -- -utf8 \
    -subj "/CN=H$(printf '\303\251')l$(printf '\303\250')ne/O=Caf$(printf '\303\251')"
gen p256-unknown-ext "${P256[@]}" -- -subj "/CN=unknown-ext" \
    -addext "1.2.3.4.5.6=ASN1:UTF8String:hello" \
    -addext "basicConstraints=CA:FALSE"
# The extensions of public web certificates, as OpenSSL writes them from
# its configuration syntax.
AIA_WEB="OCSP;URI:http://ocsp.example.com"
AIA_WEB="$AIA_WEB,caIssuers;URI:http://ca.example.com/ca.crt"
gen p256-web "${P256[@]}" -- -subj "/CN=web.example" \
    -addext "authorityInfoAccess=$AIA_WEB" \
    -addext "crlDistributionPoints=URI:http://crl.example.com/ca.crl" \
    -addext "subjectInfoAccess=caRepository;URI:rsync://r.example.com/" \
    -addext "certificatePolicies=2.23.140.1.2.1" \
    -addext "tlsfeature=status_request"
# CRL distribution points with every field: full names of several kinds (a
# NUL in a name), all nine reasons, a directory name as CRL issuer; a
# multi-valued relative name with no reason set; an issuer alone.
CRLDP=3081f23081aca067a0658618687474703a2f2f63726c2e6578616d706c652f31
CRLDP="${CRLDP}2e63726c86326c6461703a2f2f63726c2e6578616d706c652f636e3d43413f63"
CRLDP="${CRLDP}657274696669636174655265766f636174696f6e4c6973748710000000000000"
CRLDP="${CRLDP}000000000000000000018203610062810307ff80a23ca43a3038310b30090603"
CRLDP="${CRLDP}5504061302424531143012060355040a0c0b4261446161532c2053524c311330"
CRLDP="${CRLDP}1106035504030c0a43524c204973737565723020a01ba119300a06035504030c"
CRLDP="${CRLDP}0363726c300b060355040b0c04556e6974810100301fa21d8616687474703a2f"
CRLDP="${CRLDP}2f6973737565722e6578616d706c652f88032a0304"
gen p256-crldp "${P256[@]}" -- -subj "/CN=crldp" \
    -addext "crlDistributionPoints=DER:$CRLDP"
# Access descriptions with a directory name, an unknown method, and a
# method whose dotted form OpenSSL cuts to 79 characters.
AIA=3081db301f06082b060105050730018613687474703a2f2f6f6373702e657861
AIA="${AIA}6d706c65302406082b060105050730028618687474703a2f2f63612e6578616d"
AIA="${AIA}706c652f63612e637274301706042a030405820f756e6b6e6f776e2e6578616d"
AIA="${AIA}706c65304606082b06010505073002a43a3038310b3009060355040613024245"
AIA="${AIA}31143012060355040a0c0b4261446161532c2053524c3113301106035504030c"
AIA="${AIA}0a43524c20497373756572303106292b06010401baef9a15baef9a16baef9a17"
AIA="${AIA}baef9a18baef9a19baef9a1abaef9a1bbaef9a1cbaef9a1d87040a000001"
gen p256-access "${P256[@]}" -- -subj "/CN=access" \
    -addext "authorityInfoAccess=DER:$AIA"
# Certificate policies with every field, as OpenSSL encodes them from its
# configuration syntax (CPS and user notices, several notice numbers, one
# too large for decimal), then a CPS with a NUL, a BMPString explicit text,
# an unknown qualifier and empty qualifiers.
POLICIES=308201283008060667810c01020130060604551d200030819a060b2b0601040182df13
POLICIES="${POLICIES}01010130818a302306082b060105050702011617687474703a2f2f63"
POLICIES="${POLICIES}70732e6578616d706c652e636f6d2f302406082b0601050507020116"
POLICIES="${POLICIES}18687474703a2f2f637073322e6578616d706c652e636f6d2f303d06"
POLICIES="${POLICIES}082b06010505070202303130201a034f726730190201010201020211"
POLICIES="${POLICIES}00e1b1e5f90f944d6e1c9e66c0000000001a0d4578706c6963697420"
POLICIES="${POLICIES}746578743027060567810c0101301e301c06082b0601050507020230"
POLICIES="${POLICIES}10300e1607494135204f72673003020107304506032a0304303e3016"
POLICIES="${POLICIES}06082b06010505070201160a687474703a2f2f610062301a06082b06"
POLICIES="${POLICIES}010505070202300e30081a014f30030201fd1e020041300806032a03"
POLICIES="${POLICIES}05020101300706032a03063000"
gen p256-policies "${P256[@]}" -- -subj "/CN=policies" \
    -addext "certificatePolicies=DER:$POLICIES"
# Name constraints as OpenSSL encodes them from its configuration syntax
# (DNS, email, IPv4 and IPv6 with masks), then an empty permitted field,
# IP constraints of 5 and 20 octets, bounds, a directory name and a NUL.
NC_CONF="critical,permitted;DNS:.example.com,permitted;email:.example.com"
NC_CONF="$NC_CONF,permitted;IP:10.0.0.0/255.0.0.0"
NC_CONF="$NC_CONF,permitted;IP:2001:db8::/ffff:ffff::"
NC_CONF="$NC_CONF,excluded;DNS:bad.example.com,excluded;IP:0.0.0.0/0.0.0.0"
gen p256-name-constraints "${P256[@]}" -- -subj "/CN=name-constraints" \
    -addext "nameConstraints=$NC_CONF"
NC=304ba000a14730078705010203040530168714000102030405060708090a0b0c0d0e0f101
NC="${NC}1121330098201788001058101073012a410300e310c300a060355040"
NC="${NC}30c034f726730058203610062"
gen p256-name-constraints-edges "${P256[@]}" -- -subj "/CN=nc-edges" \
    -addext "nameConstraints=DER:$NC"
# The policy processing extensions as OpenSSL encodes them from its
# configuration syntax; then a mapping between policies whose dotted forms
# OpenSSL cuts to 79 characters, an empty policy constraints, which OpenSSL
# prints raw, and an inhibitAnyPolicy too large for decimal.
gen p256-policy-processing "${P256[@]}" -- -subj "/CN=policy-processing" \
    -addext "policyMappings=2.23.140.1.2.1:1.2.3,2.5.29.32.0:1.2.4" \
    -addext "policyConstraints=requireExplicitPolicy:0,inhibitPolicyMapping:3" \
    -addext "inhibitAnyPolicy=2"
PM=3059305706292b06010401baef9a15baef9a15baef9a15baef9a15baef9a15baef9a15bae
PM="${PM}f9a15baef9a15baef9a15062a2b06010401baef9a15baef9a15baef9"
PM="${PM}a15baef9a15baef9a15baef9a15baef9a15baef9a15baef9a1507"
gen p256-policy-processing-edges "${P256[@]}" -- -subj "/CN=pp-edges" \
    -addext "policyMappings=DER:$PM" \
    -addext "policyConstraints=DER:3000" \
    -addext "inhibitAnyPolicy=DER:02110100000000000000000000000000000000"
# Signed Certificate Timestamps: one signed with ECDSA, one with RSA and
# extensions; then a day count OpenSSL wraps to 2024, a timestamp after 9999
# (printed without a time) with bytes after its signature, and an SCT of an
# unknown version. And the precertificate poison, not critical as RFC 6962
# requires, since the suite verifies every certificate and a critical poison
# is an unhandled critical extension.
SCTS=0481e400e2007600a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbc
SCTS="${SCTS}bdbebf0000018bcfe5687b000004030047000102030405060708090a0b0c0d0e0f"
SCTS="${SCTS}101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"
SCTS="${SCTS}3132333435363738393a3b3c3d3e3f40414243444546006800a0a1a2a3a4a5a6a7"
SCTS="${SCTS}a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf0000018bcfe5680000"
SCTS="${SCTS}11000102030405060708090a0b0c0d0e0f1004010028101112131415161718191a"
SCTS="${SCTS}1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637"
gen p256-scts "${P256[@]}" -- -subj "/CN=scts" \
    -addext "1.3.6.1.4.1.11129.2.4.2=DER:$SCTS"
SCT_EDGES=048191008f004300a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9ba
SCT_EDGES="${SCT_EDGES}bbbcbdbebf05265d9254d39388000004030014000102030405060708"
SCT_EDGES="${SCT_EDGES}090a0b0c0d0e0f10111213003100a0a1a2a3a4a5a6a7a8a9aaabacad"
SCT_EDGES="${SCT_EDGES}aeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf0000e677d21fdc000000"
SCT_EDGES="${SCT_EDGES}040300014201001501000102030405060708090a0b0c0d0e0f101112"
SCT_EDGES="${SCT_EDGES}13"
gen p256-sct-edges "${P256[@]}" -- -subj "/CN=sct-edges" \
    -addext "1.3.6.1.4.1.11129.2.4.2=DER:$SCT_EDGES"
gen p256-precert "${P256[@]}" -- -subj "/CN=precert" \
    -addext "ct_precert_poison=NULL"
# TLS features OpenSSL names and does not name, a negative one among them.
gen p256-tls-features "${P256[@]}" -- -subj "/CN=tls-features" \
    -addext "1.3.6.1.5.5.7.1.24=DER:300c0201110201060201050201fb"
# Directory names outside ASCII, as the slash-separated form prints them:
# UTF-8 with the separators / and +, a BMPString and a UniversalString in
# one RDN, a T61String under a type OpenSSL does not name; and a CA
# Issuers directory name with a tab.
DIRNAMES=305aa4253023310b300906035504061302424531143012060355040a
DIRNAMES="${DIRNAMES}0c0b436166c3a92fe282ac2b78a41e301c311a300b060355040a1e04"
DIRNAMES="${DIRNAMES}006800e9300b06035504031c0400000079a411300f310d300b06032a"
DIRNAMES="${DIRNAMES}03041404636166e9"
AIA_DIRNAME=301e301c06082b06010505073002a410300e310c300a060355040a
AIA_DIRNAME="${AIA_DIRNAME}0c03c3a909"
gen p256-dirnames "${P256[@]}" -- -subj "/CN=dirnames" \
    -addext "subjectAltName=DER:$DIRNAMES" \
    -addext "authorityInfoAccess=DER:$AIA_DIRNAME"
# Every otherName type OpenSSL names, one it does not with a string and
# one with an INTEGER, a known object without a name of its own; and the
# same kinds in a CRL distribution point, which prints them otherwise.
ON_XMPP="otherName:1.3.6.1.5.5.7.8.5;UTF8:j@example.com"
ON_SRV="otherName:1.3.6.1.5.5.7.8.7;IA5:_imap.example.com"
ON_OTHERS="otherName:1.3.6.1.5.5.7.8.9;UTF8:m@example.com"
ON_OTHERS="$ON_OTHERS,otherName:1.3.6.1.4.1.311.20.2.3;UTF8:u@example.com"
ON_OTHERS="$ON_OTHERS,otherName:1.3.6.1.5.5.7.8.8;UTF8:example.com"
ON_OTHERS="$ON_OTHERS,otherName:1.2.3.4;UTF8:other"
ON_OTHERS="$ON_OTHERS,otherName:2.5.4.3;IA5:cn"
ON_OTHERS="$ON_OTHERS,otherName:1.2.3.5;INTEGER:5"
gen p256-othernames "${P256[@]}" -- -subj "/CN=othernames" \
    -addext "subjectAltName=$ON_XMPP,$ON_SRV,$ON_OTHERS" \
    -addext "crlDistributionPoints=$ON_XMPP,$ON_SRV,otherName:1.2.3.4;UTF8:u"
# Netscape's extensions: certificate types, every URL, a server name and a
# comment; and an empty certificate type, which prints raw.
gen p256-netscape "${P256[@]}" -- -subj "/CN=netscape" \
    -addext "nsCertType=client,server,email,objsign,sslCA,emailCA,objCA" \
    -addext "nsBaseUrl=https://netscape.example.com/" \
    -addext "nsRevocationUrl=revoke?" -addext "nsCaRevocationUrl=carevoke?" \
    -addext "nsRenewalUrl=renew?" -addext "nsCaPolicyUrl=policy.html" \
    -addext "nsSslServerName=*.netscape.example" \
    -addext "nsComment=Generated by OpenSSL, for tests"
gen p256-netscape-empty "${P256[@]}" -- -subj "/CN=netscape-empty" \
    -addext "2.16.840.1.113730.1.1=DER:030100"
# The keys of RFC 8410's other curves: Ed448, and X25519 and X448, which
# cannot sign their own certificate.
gen ed448 -newkey ed448 -- -subj "/CN=ed448"
gen-forced x25519 x25519 -- -subj "/CN=x25519"
gen-forced x448 x448 -- -subj "/CN=x448"
# A key on secp256k1, a curve NIST does not name.
gen secp256k1 -newkey ec -pkeyopt ec_paramgen_curve:secp256k1 -- \
    -subj "/CN=secp256k1"
gen p384 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -- -subj "/CN=p384" \
    -addext "subjectAltName=DNS:p384.example" -sha384
gen p521 -newkey ec -pkeyopt ec_paramgen_curve:P-521 -- -subj "/CN=p521" \
    -sha512
gen ed25519 -newkey ed25519 -- -subj "/CN=ed25519"
gen rsa2048 -newkey rsa:2048 -- -subj "/CN=rsa2048" \
    -addext "extendedKeyUsage=serverAuth"
# Signed with RSASSA-PSS: SHA-256 with a 32-byte salt, and SHA-512 with the
# salt as long as the digest.
gen rsa2048-pss-sha256 -newkey rsa:2048 -- -subj "/CN=rsa-pss-sha256" \
    -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32
gen rsa2048-pss-sha512 -newkey rsa:2048 -- -subj "/CN=rsa-pss-sha512" \
    -sha512 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest
# RSA-PSS keys: without restrictions, and restricted to SHA-256, MGF1 with
# SHA-384 and a 48-byte salt.
gen rsa-pss-key -newkey rsa-pss -pkeyopt rsa_keygen_bits:2048 -- \
    -subj "/CN=rsa-pss-key"
gen rsa-pss-key-restricted -newkey rsa-pss -pkeyopt rsa_keygen_bits:2048 \
    -pkeyopt rsa_pss_keygen_md:sha256 -pkeyopt rsa_pss_keygen_mgf1_md:sha384 \
    -pkeyopt rsa_pss_keygen_saltlen:48 -- -subj "/CN=rsa-pss-key-restricted"
gen rsa3072 -newkey rsa:3072 -- -subj "/CN=rsa3072" -sha384

exit "$status"
