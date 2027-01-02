/-
Root of the baldssl Lean 4 development.

The definitions Aeneas extracts from the Rust are under `Baldssl.Extracted`,
one file per crate, written by `make extract` from the entry points of
`kernel.txt` and never edited by hand. Specifications and proofs go next to
them. There are no theorems yet.
-/
import Aeneas
import Baldssl.Extracted.BaldsslCore
