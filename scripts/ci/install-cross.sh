#!/usr/bin/env bash
# Installs what a cross target needs on an Ubuntu runner: its C toolchain
# and libraries, and for a target run under emulation, QEMU, with cargo's
# linker and QEMU's library prefix exported to the later steps of the job
# (through GITHUB_ENV). Run by the cross jobs (make ci-install-cross).
#
# Usage: install-cross.sh <target> <packages> [<linker> <sysroot> <qemu>]
#   target    the Rust target, e.g. armv7-unknown-linux-gnueabihf
#   packages  the apt packages, space-separated, each pinned to an exact
#             version of the runner's Ubuntu release
#   linker    the target's C linker, e.g. arm-linux-gnueabihf-gcc
#   sysroot   the target's libraries, e.g. /usr/arm-linux-gnueabihf, where
#             QEMU finds the dynamic loader and libc
#   qemu      the pinned version of qemu-user and qemu-user-binfmt
# Without a linker, the target runs natively (32-bit x86) and only the
# packages are installed.
set -euo pipefail

if [ "$#" -ne 2 ] && [ "$#" -ne 5 ]; then
    echo "usage: $0 <target> <packages> [<linker> <sysroot> <qemu>]" >&2
    exit 2
fi
target=$1
read -r -a packages <<<"$2"

sudo apt-get update
sudo apt-get install -y --no-install-recommends "${packages[@]}"
if [ "$#" -eq 2 ]; then
    exit 0
fi
linker=$3
sysroot=$4
qemu=$5
# qemu-user-binfmt registers QEMU with binfmt_misc (qemu-user-static is gone
# from recent Ubuntu releases).
sudo apt-get install -y --no-install-recommends \
    "qemu-user=$qemu" "qemu-user-binfmt=$qemu"
variable=$(echo "$target" | tr 'a-z-' 'A-Z_')
echo "CARGO_TARGET_${variable}_LINKER=$linker" >>"$GITHUB_ENV"
# binfmt_misc runs foreign binaries through QEMU, including the baldssl
# binary the golden tests spawn; QEMU_LD_PREFIX points it at the target's
# dynamic loader and libc.
echo "QEMU_LD_PREFIX=$sysroot" >>"$GITHUB_ENV"
