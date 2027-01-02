# proofs

Lean 4 project that will hold the formal verification of baldssl.

Status: compile-only skeleton. CI builds it against the pinned Aeneas Lean
library to keep the toolchain working; there is no extracted code and there are
no theorems yet.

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
