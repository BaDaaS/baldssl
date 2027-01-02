# scripts

The repository's scripts, by what they are for. Most run through a Makefile
target (`make help` lists them); a generator says how to run it in its
documentation.

| Directory            | What it holds                                                                                                                                                                                            |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `interop/`           | The differential tests against a real OpenSSL, one suite per command (`make interop`; `python3 -m scripts.interop --help`).                                                                              |
| `checks/`            | The repository's rules that no compiler or linter checks (where clauses, `use` at the top, `_opt` suffixes, nested functions, URLs, the practices), and that two OpenSSL releases write the same PKCS#8. |
| `ci/`                | What decides which CI jobs a change needs (`changes.py`) and the platforms they run on (`platform_matrix.py`).                                                                                           |
| `platform_versions/` | The weekly monitor of the platform versions CI tests: newer releases and releases gone upstream, against `website/src/platforms.json` (`make platform-versions`).                                        |
| `setup/`             | What a build or a test run needs first: the fixtures (`fetch-fixtures.sh`) and the OpenSSL binaries of this machine (`find-openssl.sh`).                                                                 |
| `gen/`               | The generators of test data and of committed tables, from a real OpenSSL or its headers.                                                                                                                 |
| `website/`           | The generators of the website's data and icons.                                                                                                                                                          |
| `platforms/`         | Running baldssl on other platforms than this machine's: the WASI build under wasmtime, and the os-rng tests on Android and old glibc.                                                                    |
| `proofs/`            | The translation of the verification kernel (`proofs/kernel.txt`) to Lean with Charon and Aeneas (`make extract`, `make check-extract`).                                                                  |
| `tests/`             | The tests of the Python scripts, in the same directories as what they test.                                                                                                                              |

The checks of the Rust sources (`where_clauses.py`, `use_at_top.py`,
`opt_suffix.py`, `drop_wipes.py`, `error_impls.py`) read their syntax tree,
which tree-sitter builds (`checks/rust_source.py`), and run through `uv run`,
which installs it. They hold what neither the compiler nor clippy can: a rule
either has moves there (`trait Wipe: Drop`, `clippy::inline_trait_bounds`), and
the script keeps the rest. Rust that rustc accepts and the grammar does not know
is named in `GRAMMAR_GAPS`.

A new script goes in the directory of its purpose. A Python file is named in
snake_case and a shell script in kebab-case; a script that finds the repository
from its own path goes up two levels
(`Path(__file__).resolve().parent.parent.parent`, `"$(dirname "$0")/../.."`).
The rules for the Python are in `AGENTS.md`.
