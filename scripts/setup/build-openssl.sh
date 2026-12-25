#!/usr/bin/env bash
# Builds an OpenSSL release from its source tarball into PREFIX, with its
# default openssl.cnf (which `req` reads), as CI, `make openssl` and the
# virtual machines of `make test-vm` all build it.
#
# Usage: build-openssl.sh VERSION PREFIX
#
# VERSION must be listed in scripts/setup/openssl-releases, whose SHA-256
# the tarball is checked against before anything is built. A PREFIX that
# already holds that release's binary is left as it is.
set -euo pipefail

version="${1:?usage: build-openssl.sh VERSION PREFIX}"
prefix="${2:?usage: build-openssl.sh VERSION PREFIX}"
releases="$(cd "$(dirname "$0")" && pwd)/openssl-releases"

sha256="$(awk -v v="$version" '!/^#/ && $1 == v { print $2 }' "$releases")"
if [ -z "$sha256" ]; then
    echo "build-openssl.sh: OpenSSL $version is not in $releases" >&2
    exit 1
fi

if [ -x "$prefix/bin/openssl" ]; then
    built="$("$prefix/bin/openssl" version)"
else
    built=""
fi
if [[ "$built" == "OpenSSL $version "* ]]; then
    "$prefix/bin/openssl" version
    exit 0
fi

# The SHA-256 of a file, by whichever tool the system has: sha256sum on
# Linux, shasum on macOS, sha256 on the BSDs.
digest() {
    if command -v sha256sum >/dev/null; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        sha256 -q "$1"
    fi
}

# The number of processors, for make -j.
jobs() {
    getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu
}

# Configure wants an absolute prefix, and the build runs in another
# directory: resolve a relative one first.
mkdir -p "$prefix"
prefix="$(cd "$prefix" && pwd)"

work="$(mktemp -d)"
trap 'rm -r "$work"' EXIT
cd "$work"
tarball="openssl-$version.tar.gz"
curl -sSfLO \
    "https://github.com/openssl/openssl/releases/download/openssl-$version/$tarball"
actual="$(digest "$tarball")"
if [ "$actual" != "$sha256" ]; then
    echo "build-openssl.sh: $tarball has SHA-256 $actual, not $sha256" >&2
    exit 1
fi
tar xzf "$tarball"
cd "openssl-$version"
# The rpath lets several versions coexist without LD_LIBRARY_PATH: each
# binary loads its own libcrypto.
./Configure --prefix="$prefix" --openssldir="$prefix/ssl" \
    --libdir=lib no-tests "-Wl,-rpath,$prefix/lib"
make -j"$(jobs)"
# install_ssldirs adds the default openssl.cnf, which `req` reads.
make install_sw install_ssldirs
"$prefix/bin/openssl" version
