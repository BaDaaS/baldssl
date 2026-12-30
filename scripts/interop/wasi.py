"""What differs when baldssl runs as its WASI build (wasm32-wasip1) under
wasmtime, because of the runtime rather than of baldssl: the skips of the
cases it cannot pass there, each with its reason. `make interop-wasi` runs
the harness that way (`--platform wasi`).
"""

from __future__ import annotations

from .cases import Skip, skip_for
from .lines import Line
from .tools import Platform

# WASI preview 1's path_open, which creates files.
PATH_OPEN = (
    "https://github.com/WebAssembly/WASI/blob/v0.2.0/legacy/preview1/docs.md"
    "#path_open"
)

NO_FILE_MODES = skip_for(
    Platform.WASI,
    reason="a WASI program cannot set a file's permission bits: WASI "
    f"preview 1's path_open takes none ({PATH_OPEN}), and no other preview 1 "
    "function sets them, so a private key has the runtime's default mode",
)
UTF8_ARGUMENTS = skip_for(
    Platform.WASI,
    reason='wasmtime refuses an argument that is not UTF-8 ("failed to '
    'convert ... to utf-8"), so the WASI build cannot be given one',
)


def utf8_skips(args: tuple[str, ...]) -> tuple[Skip, ...]:
    """`UTF8_ARGUMENTS` when one of `args` holds a byte that is not UTF-8
    (a surrogate escape, which UTF-8 cannot encode), and nothing
    otherwise."""
    for arg in args:
        try:
            arg.encode("utf-8")
        except UnicodeEncodeError:
            return (UTF8_ARGUMENTS,)
    return ()


NO_DEV_NULL = skip_for(
    Platform.WASI,
    reason='under wasmtime the WASI build cannot open /dev/null ("No such '
    'file or directory")',
)
ONESHOT_ON_UNIX = Skip(
    frozenset({Line.V4_1}),
    "OpenSSL 4.1 maps a named file into memory to sign it in one piece, and "
    "leaves a read of standard input over 16 MiB unreported, on Unix only "
    "(do_fp_oneshot_sign, apps/dgst.c); the WASI build is not Unix and "
    "reads both as OpenSSL does elsewhere, which a Unix OpenSSL does not",
    frozenset({Platform.WASI}),
)
