# proofs

Lean 4 project that will hold the formal verification of baldssl.

Status: the first functions are translated and compiled, and nothing is proved
yet.

- `kernel.txt` lists the entry points of the verification kernel: the functions
  translated to Lean, with everything they call.
- `make extract` runs Charon, then Aeneas, on those entry points and writes
  `Baldssl/Extracted/<Crate>.lean`. The files are committed and never edited by
  hand.
- `make check-extract` fails when the committed files are not what the current
  Rust extracts to. Run it before pushing a change to a crate of the kernel.
- `make lean` compiles the Lean project, the extracted files included.

`make extract` and `make check-extract` need `charon` and `aeneas` on the PATH,
or `make extract CHARON=... AENEAS=...`. CI does not have them yet: it builds
the Lean project, and does not check that the files are up to date.

A function joins `kernel.txt` once Aeneas translates it without an error. What
Aeneas refuses is in the issues labelled `verification: formal`.

- Lean: `lean-toolchain` (must equal Aeneas' `backends/lean/lean-toolchain` at
  the pinned `rev` in `lakefile.toml`).
- The pins go together, and an update moves all of them in one change:

  | What                  | Pin                         | Where it is written                      |
  | --------------------- | --------------------------- | ---------------------------------------- |
  | Aeneas                | `f06cd91e` (2026-12-27)     | `lakefile.toml`, `rev`                   |
  | Charon                | `bea3fcc2`, version 0.1.343 | Aeneas' `charon-pin` at that `rev`       |
  | Rust, to build Charon | `nightly-2026-11-25`        | Charon's `rust-toolchain` at that commit |
  | Lean                  | `v4.38.0-rc2`               | `lean-toolchain`                         |
  | Mathlib               | `v4.38.0-rc2`               | Aeneas' `backends/lean/lakefile.lean`    |

  Charon's own latest commit is not the one to use: Aeneas builds only against
  the commit its `charon-pin` names.

- Build: `make lean` (runs `lake exe cache get && lake build`; the Mathlib cache
  avoids compiling Mathlib).
