#!/usr/bin/env bash
#
# Differential tests of `dgst` (and its shortcuts `md5` to `sha512-256`)
# against a real OpenSSL:
#
# - every digest, on an empty file, "abc", and 100000 random bytes, in each
#   output form (-hex, -c, -r, -binary), from files and standard input,
#   with HMAC under keys shorter and longer than the hash block;
# - for every key of tests/fixtures/keys/keypairs.txt and every digest,
#   signatures in both directions: baldssl signs and OpenSSL verifies, and
#   OpenSSL signs and baldssl verifies, with -verify and -prverify, on the
#   message and on a changed one. ECDSA signatures differ (OpenSSL draws
#   its nonces at random, baldssl follows RFC 6979), so they are checked by
#   verification; Ed25519 signatures are compared byte for byte;
# - the errors: malformed signatures, keys that do not load, misused
#   options, and the -signature cases OpenSSL mishandles;
# - RSA keys: RSASSA-PKCS1-v1_5 signatures, deterministic, compared byte
#   for byte under every digest; RSASSA-PSS signatures OpenSSL makes,
#   verified with the -sigopt parameters (padding, salt length, MGF1
#   digest) and the ways OpenSSL reads or refuses them, which differ
#   between release lines; a key too short for the digest.
#
# baldssl and OpenSSL must give the same exit code, the same standard
# output, and the same first two lines of standard error that are not
# OpenSSL's error stack. OpenSSL 3.0 cannot sign with Ed25519 in dgst;
# baldssl's 3.0 profile refuses it the same way.
#
# Usage:
#   scripts/dgst-interop.sh <path/to/openssl> <path/to/baldssl>
#
set -euo pipefail

if [[ "$#" -ne 2 ]]; then
    echo "usage: $0 <openssl> <baldssl>" >&2
    exit 2
fi
absolute() {
    if [[ "$1" == */* ]]; then
        echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
    else
        echo "$1"
    fi
}
OPENSSL=$(absolute "$1")
BALDSSL=$(absolute "$2")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/baldssl-dgst.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=scripts/interop-profile.sh
source "$ROOT/scripts/interop-profile.sh"
pass=0
fail=0
cd "$WORK"

# The report on standard error: its first two lines, without OpenSSL's
# error stack.
report() { grep -v ':error:' "$1" | head -2 || true; }

# same <stdin file> <arguments...>: the same exit code, output and report.
same() {
    local input=$1 ro=0 rb=0
    shift
    "$OPENSSL" "$@" <"$input" >o.out 2>o.err || ro=$?
    "$BALDSSL" "$@" <"$input" >b.out 2>b.err || rb=$?
    if [[ "$ro" -eq "$rb" ]] && cmp -s o.out b.out &&
        [[ "$(report o.err)" == "$(report b.err)" ]]; then
        interop_pass "[$*]"
    else
        echo "FAIL [$*]: exit $ro/$rb; $(report o.err | tr '\n' '|') vs" \
            "$(report b.err | tr '\n' '|')"
        fail=$((fail + 1))
    fi
}

# check <description> <command...>: the command succeeds.
check() {
    local what=$1
    shift
    if "$@" >/dev/null 2>&1; then
        interop_pass "$what"
    else
        echo "FAIL $what"
        fail=$((fail + 1))
    fi
}

# refuse <description> <command...>: the command fails.
refuse() {
    local what=$1
    shift
    if "$@" >/dev/null 2>&1; then
        echo "FAIL $what (accepted)"
        fail=$((fail + 1))
    else
        interop_pass "$what (refused)"
    fi
}

unhex() { perl -e 'print pack("H*", shift)' "$1"; }

: >empty.txt
printf 'abc' >abc.txt
head -c 100000 /dev/urandom >random.bin
printf 'abc!' >other.txt

# 1. Digests and MACs.
long_key=$(printf 'k%.0s' $(seq 1 200))
for d in md5 sha1 sha224 sha256 sha384 sha512 sha512-224 sha512-256; do
    for f in empty.txt abc.txt random.bin; do
        same "$f" dgst "-$d" "$f"
        same "$f" dgst "-$d" -c "$f"
        same "$f" dgst "-$d" -r "$f"
        same "$f" dgst "-$d" -binary "$f"
        same "$f" dgst "-$d"
        same "$f" "$d" "$f"
        same "$f" dgst "-$d" -hmac secret "$f"
        same "$f" dgst "-$d" -hmac "$long_key" -r "$f"
        same "$f" dgst "-$d" -hmac secret
    done
    same abc.txt dgst "-$d" abc.txt empty.txt random.bin
done
same abc.txt dgst abc.txt
same abc.txt dgst -hmac secret abc.txt
# The key is the argument's bytes, not text: a byte that is not UTF-8 is
# kept as it is, not replaced.
same abc.txt dgst -hmac "$(printf 'k\377e')" abc.txt
same abc.txt dgst abc.txt missing.txt abc.txt
same abc.txt dgst abc.txt -sha1
same abc.txt dgst -- abc.txt
same abc.txt dgst -sha256 -out out.txt abc.txt
cp out.txt o-out.txt
"$BALDSSL" dgst -sha256 -out out.txt abc.txt
check "dgst -out" cmp out.txt o-out.txt

# 2. Signatures, with every fixture key.
n=0
while read -r curve _ _ pkcs8; do
    n=$((n + 1))
    unhex "$pkcs8" >key.der
    "$OPENSSL" pkey -inform DER -in key.der -out key.pem
    "$OPENSSL" pkey -in key.pem -pubout -out pub.pem
    if [[ "$curve" == ED25519 ]]; then
        digests=("")
    else
        digests=(-md5 -sha1 -sha224 -sha256 -sha384 -sha512 -sha512-224 \
            -sha512-256 "")
    fi
    for d in "${digests[@]}"; do
        dd=()
        [[ -n "$d" ]] && dd=("$d")
        label="key $n $curve ${d:-default}"
        if [[ "$curve" == ED25519 && "$OPENSSL_VERSION" == 3.0.* ]]; then
            same abc.txt dgst -sign key.pem abc.txt
            same abc.txt dgst -verify pub.pem -signature key.der abc.txt
            continue
        fi
        "$BALDSSL" dgst ${dd[@]+"${dd[@]}"} -sign key.pem -out b.sig abc.txt
        check "$label: OpenSSL verifies baldssl's signature" \
            "$OPENSSL" dgst ${dd[@]+"${dd[@]}"} -verify pub.pem \
            -signature b.sig abc.txt
        "$OPENSSL" dgst ${dd[@]+"${dd[@]}"} -sign key.pem -out o.sig abc.txt
        same abc.txt dgst ${dd[@]+"${dd[@]}"} -verify pub.pem \
            -signature o.sig abc.txt
        same abc.txt dgst ${dd[@]+"${dd[@]}"} -prverify key.pem \
            -signature o.sig abc.txt
        same abc.txt dgst ${dd[@]+"${dd[@]}"} -verify pub.pem \
            -signature o.sig other.txt
        same abc.txt dgst ${dd[@]+"${dd[@]}"} -verify pub.pem \
            -signature b.sig other.txt
        if [[ "$curve" == ED25519 ]]; then
            check "$label: the signature is OpenSSL's" cmp b.sig o.sig
            same abc.txt dgst -sign key.pem -hex abc.txt
            same abc.txt dgst -sign key.pem -hex -c
            same abc.txt dgst -sign key.pem -sha256 abc.txt
        else
            "$BALDSSL" dgst ${dd[@]+"${dd[@]}"} -sign key.pem -hex abc.txt \
                >b.hex
            check "$label: -hex label" \
                grep -qE '^EC-(MD5|SHA[0-9/-]*)\(abc.txt\)= ' b.hex
        fi
    done
    same abc.txt dgst -sign key.pem -verify pub.pem abc.txt
    same abc.txt dgst -sign key.pem abc.txt abc.txt
    same abc.txt dgst -verify key.pem -signature b.sig abc.txt
    same abc.txt dgst -sign key.pem -signature b.sig abc.txt
    same abc.txt dgst -sign pub.pem abc.txt
    same abc.txt dgst -keyform DER -sign key.der -verify pub.pem \
        -signature b.sig abc.txt
done < <(grep -v '^#' "$ROOT/tests/fixtures/keys/keypairs.txt")
refuse "key file count" test "$n" -eq 0

# 3. Malformed signatures and other errors, on a P-256 key.
unhex "$(grep -v '^#' "$ROOT/tests/fixtures/keys/keypairs.txt" |
    awk '$1 == "P-256" {print $4; exit}')" >ec.der
"$OPENSSL" pkey -inform DER -in ec.der -out ec.pem
"$OPENSSL" pkey -in ec.pem -pubout -out ecpub.pem
"$OPENSSL" dgst -sign ec.pem -out good.sig abc.txt
head -c 10 /dev/urandom >junk.sig
head -c 20 good.sig >trunc.sig
{ cat good.sig; printf '\0'; } >trail.sig
: >empty.sig
perl -e 'local $/; my $d = <STDIN>; print "\x30\x81", substr($d, 1)' \
    <good.sig >ber.sig
unhex 3006020100020101 >zero.sig
unhex 30060201ff020101 >neg.sig
for s in junk trunc trail ber zero neg empty missing; do
    same abc.txt dgst -verify ecpub.pem -signature "$s.sig" abc.txt
done
same abc.txt dgst -verify ecpub.pem abc.txt
same abc.txt dgst -verify abc.txt -signature good.sig abc.txt
same abc.txt dgst -verify missing.pem -signature good.sig abc.txt
same abc.txt dgst -sign abc.txt abc.txt
same abc.txt dgst -sign missing.pem abc.txt
same abc.txt dgst -keyform XYZ -sign ec.pem abc.txt
same abc.txt dgst -hmac k -sign ec.pem abc.txt
same abc.txt dgst -hmac k -signature good.sig abc.txt
same abc.txt dgst -hmac k -signature missing.sig abc.txt
same abc.txt dgst -sha256 -xoflen 3 abc.txt
same abc.txt sha256 -sign ec.pem abc.txt abc.txt

# 4. RSA keys.
"$OPENSSL" genpkey -algorithm RSA -out rsa.pem 2>/dev/null
"$OPENSSL" pkey -in rsa.pem -pubout -out rsapub.pem
"$OPENSSL" pkey -in rsa.pem -outform DER -out rsa.der
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:512 \
    -out rsa512.pem 2>/dev/null
for d in -md5 -sha1 -sha224 -sha256 -sha384 -sha512 -sha512-224 \
    -sha512-256 ""; do
    dd=()
    [[ -n "$d" ]] && dd=("$d")
    "$OPENSSL" dgst ${dd[@]+"${dd[@]}"} -sign rsa.pem -out o.sig abc.txt
    "$BALDSSL" dgst ${dd[@]+"${dd[@]}"} -sign rsa.pem -out b.sig abc.txt
    check "RSA ${d:-default}: the signature is OpenSSL's" cmp b.sig o.sig
    same abc.txt dgst ${dd[@]+"${dd[@]}"} -sign rsa.pem -hex abc.txt
    same abc.txt dgst ${dd[@]+"${dd[@]}"} -sign rsa.pem -hex
    same abc.txt dgst ${dd[@]+"${dd[@]}"} -verify rsapub.pem \
        -signature o.sig abc.txt
    same abc.txt dgst ${dd[@]+"${dd[@]}"} -prverify rsa.pem \
        -signature o.sig abc.txt
    same abc.txt dgst ${dd[@]+"${dd[@]}"} -verify rsapub.pem \
        -signature o.sig other.txt
done
"$OPENSSL" dgst -sha256 -sign rsa.pem -out pkcs1.sig abc.txt
head -c 100 pkcs1.sig >rsashort.sig
same abc.txt dgst -sha384 -verify rsapub.pem -signature pkcs1.sig abc.txt
same abc.txt dgst -verify rsapub.pem -signature rsashort.sig abc.txt
same abc.txt dgst -verify rsa.pem -signature pkcs1.sig abc.txt
same abc.txt dgst -keyform DER -prverify rsa.der -signature pkcs1.sig \
    abc.txt
same abc.txt dgst -sign rsa.pem -signature pkcs1.sig abc.txt
same abc.txt dgst -sha512 -sign rsa512.pem abc.txt
same abc.txt dgst -sha256 -sign rsa512.pem -hex abc.txt
# PSS signatures, under the parameters OpenSSL signs with.
pss=(-sigopt rsa_padding_mode:pss)
"$OPENSSL" dgst -sha256 -sign rsa.pem "${pss[@]}" -out pss-auto.sig abc.txt
"$OPENSSL" dgst -sha256 -sign rsa.pem "${pss[@]}" \
    -sigopt rsa_pss_saltlen:digest -out pss-digest.sig abc.txt
"$OPENSSL" dgst -sha256 -sign rsa.pem "${pss[@]}" \
    -sigopt rsa_pss_saltlen:max -out pss-max.sig abc.txt
"$OPENSSL" dgst -sha256 -sign rsa.pem "${pss[@]}" \
    -sigopt rsa_pss_saltlen:0 -out pss-0.sig abc.txt
"$OPENSSL" dgst -sha384 -sign rsa.pem "${pss[@]}" \
    -sigopt rsa_mgf1_md:sha1 -out pss-mgf1.sig abc.txt
for so in "" "rsa_padding_mode:pss" \
    "rsa_padding_mode:pss rsa_pss_saltlen:32" \
    "rsa_padding_mode:pss rsa_pss_saltlen:20" \
    "rsa_padding_mode:pss rsa_pss_saltlen:0" \
    "rsa_padding_mode:pss rsa_pss_saltlen:max" \
    "rsa_padding_mode:pss rsa_pss_saltlen:auto-digestmax" \
    "rsa_padding_mode:pss rsa_pss_saltlen:-1" \
    "rsa_padding_mode:pss rsa_pss_saltlen:-3" \
    "rsa_padding_mode:pss rsa_pss_saltlen:-5" \
    "rsa_padding_mode:pss rsa_pss_saltlen:32abc" \
    "rsa_padding_mode:pss rsa_pss_saltlen:abc" \
    "rsa_padding_mode:pss rsa_pss_saltlen:+32" \
    "rsa_padding_mode:pss rsa_pss_saltlen:4294967328" \
    "rsa_padding_mode:pss rsa_pss_saltlen:2147483648" \
    "rsa_padding_mode:pss saltlen:32" \
    "rsa_padding_mode:pss rsa_mgf1_md:sha1" \
    "rsa_padding_mode:pss rsa_mgf1_md:SHA-256" \
    "rsa_padding_mode:pss rsa_mgf1_md:2.16.840.1.101.3.4.2.1" \
    "rsa_padding_mode:pss mgf1-digest:sha1" \
    "rsa_padding_mode:pss rsa_mgf1_md:foo" \
    "rsa_padding_mode:pss rsa_padding_mode:pkcs1" \
    "rsa_padding_mode:pss rsa_padding_mode:oaep" \
    "rsa_padding_mode:pss rsa_padding_mode:PSS" \
    "RSA_PADDING_MODE:pss" "pad-mode:pss" "PAD-MODE:pss" \
    "rsa_padding_mode:" "rsa_padding_mode:pss:x" "rsa_padding_mode:none" \
    "rsa_pss_saltlen:20" "rsa_mgf1_md:sha1" foo:1 nocolon :pss; do
    # OpenSSL 4.0 reads a salt length with atoi, 4.1 with ossl_strtoint
    # (rsa_set_ctx_params, providers/implementations/signature/rsa_sig.c),
    # and baldssl's openssl-4 profile, which the two share, reads as 4.1:
    # on 4.0, only the texts both read alike are compared.
    if [[ "$OPENSSL_VERSION" == 4.0.* ]]; then
        case "$so" in
            *saltlen:32abc* | *saltlen:abc* | *saltlen:4294967328*) continue ;;
        esac
    fi
    sigopts=()
    for x in $so; do
        sigopts+=(-sigopt "$x")
    done
    for sig in pkcs1 pss-auto pss-digest pss-max pss-0 pss-mgf1; do
        for d in -sha256 -sha384; do
            same abc.txt dgst "$d" -verify rsapub.pem \
                ${sigopts[@]+"${sigopts[@]}"} -signature "$sig.sig" abc.txt
        done
    done
done
# -sigopt without a key, with a MAC key, with an EC key, and before the
# signature is read.
same abc.txt dgst -sigopt foo:1 abc.txt
same abc.txt dgst -hmac k -sigopt rsa_padding_mode:pss abc.txt
same abc.txt dgst -sign ec.pem -sigopt rsa_padding_mode:pss abc.txt
same abc.txt dgst -verify rsapub.pem -sigopt foo:1 -signature missing.sig \
    abc.txt
same abc.txt dgst -verify rsapub.pem -sigopt foo:1 abc.txt
same abc.txt dgst -sign rsa.pem -sigopt rsa_pss_saltlen:auto abc.txt

interop_summary dgst-interop "$pass" "$fail"
