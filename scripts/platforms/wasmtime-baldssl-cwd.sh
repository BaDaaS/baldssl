#!/usr/bin/env bash
#
# Runs the WebAssembly (WASI) build of baldssl as wasmtime-baldssl.sh does,
# with the working directory preopened in place of /, so that relative paths
# resolve as for a native process: what the interop harness gives, each case
# in a directory of its own (make interop-wasi).
#
# Usage:
#   scripts/platforms/wasmtime-baldssl-cwd.sh x509 -in cert.crt -noout -text
#

set -euo pipefail

WASMTIME_DIR=. exec "$(dirname "$0")/wasmtime-baldssl.sh" "$@"
