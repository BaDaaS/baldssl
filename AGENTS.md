# AGENTS.md

Rules for agents (and people) changing baldssl. The README's "Engineering
practices" says what the project does; this file says how to work in it.

## Before you start

- Read the open review comments on the pull request you are continuing,
  including comments on individual commits, and address them first.
- Work happens in small stacked pull requests: one primitive or one command
  each, `make ci` passing before the next. CI runs a pull request once its base
  is `main`, on its first push then: a stacked one runs when it is rebased onto
  `main` after the one below it merges. Every pull request closes an issue
  (`Closes #N`) and updates the website (`website/src/*.json`) when it changes
  what baldssl does.
- A new command goes on the website in the same pull request that adds it: its
  entry in `website/src/commands.json` (status and note), and every Common task
  it makes possible in `website/src/examples.json`, which CI executes. The same
  holds for a new option, algorithm or input form of a command that is already
  there.
- When a pull request below in the stack merges, rebase the next one onto
  `main`: drop the commits already merged (they come back with other hashes),
  retarget its base, remove its "Stacked on" line, and run `make interop`
  against the release lines its changes touch.
- Decide the crate of a new item before writing it, and say which: the lowest
  crate whose dependencies already give every type the item needs
  (`baldssl-core`, then `baldssl-math`, `baldssl-crypto`, `baldssl-pkey`,
  `baldssl-x509`, `baldssl-cli`, which holds what the commands share, and one
  crate per command, `baldssl-cmd-<name>`; `baldssl-os` beside them). An item
  placed higher than it must be is out of reach of the crates below, which then
  copy it. A value is interpreted only in the crate that defines its type; a
  crate that carries a key or a DER element calls that crate's decoder and
  checks. A new dependency between baldssl's crates, or an item no crate's scope
  covers, is the maintainers' decision.
- `baldssl-math` holds generic mathematical structures and their laws (numerals,
  natural numbers and residues, fields, groups, curves and their models,
  polynomial rings and the modules over them), never a scheme, a hash or a
  source of randomness: a structure a new scheme needs (a polynomial ring) goes
  there, and the scheme into `baldssl-crypto`. What a standard fixes is a
  parameter of the generic code, never a constant in it: a degree, a modulus, a
  root of unity, a rank or a width is a type or const parameter, and the math's
  tests run on several parameter sets, toy ones included. The standards'
  instances (ML-KEM's and ML-DSA's rings) are chosen in `baldssl-crypto`, by
  implementing the math's traits, and tested there against the standards' known
  answers; the curves of `baldssl-math::instances` are the exception. The
  library crates are layered in the order above, each depending only on those
  before it (`make check-layers`). The seal of the math's traits is shared by
  the library crates, which implement it for their own types where they
  implement those traits, and by no other crate (`make check-seal`).
- Search before defining a constant, a type, a function or an algorithm: by the
  name you would give it, by the literal value, by the standard and section, and
  by the name OpenSSL's source uses. A near copy is a copy (the same fields, an
  error variant for a failure another variant reports, a function one argument
  away). When an existing item cannot be used, change it at its definition
  (widen its visibility, generalise it, move it to a lower crate), never copy
  it; on finding two copies, add no third and tell the maintainers.

## Issues

- Every issue gets at least one category label when it is opened, a label
  `<category>: <sub-category>` (`crypto: signature`, `command: x509`,
  `infra: ci`), and as many as the work touches: they are how work is
  prioritised and how agents are assigned to it. The categories are the
  repository's labels (`gh label list`). Work that fits no sub-category gets a
  new one, in its category's colour and with a description, rather than no
  label. A meta-issue also carries `kind: meta`, and an issue about an OpenSSL
  bug baldssl reproduces `compat: openssl-bug`.
- Dependencies are GitHub's blocking edges, not only text: an issue that needs
  another first is "blocked by" it, and a meta-issue is blocked by every issue
  it gathers. A dependency named in an issue's text has its edge too.

## Code

- No new dependency, ever, without the maintainers' approval.
  `make check-no-deps` enforces it for build and run time.
- `unsafe` only in `baldssl-os`'s `os_rng` (`make check-unsafe`).
- Trait bounds go in `where` clauses (`clippy::inline_trait_bounds` on
  functions, `make check-where-clauses` on every item), and `use` declarations
  at the top of their module, never inside a function. A type is imported and
  named by its short name, never a full path such as
  `baldssl_core::der::syntax::RawTlv` in a signature or an expression; where two
  names collide, import the parent module or rename one with `as`.
- At a call site, a conversion names its target type (`BigUint::from(word)`, not
  `word.into()`): what `into()` produces changes, without a compile error, when
  the type of the parameter receiving it does. A parameter may still take
  `impl Into<T>`.
- Pass values, not computations: an argument of a function, or a field of a
  struct expression, is a variable, a constant, a closure, a field access, a
  reference to one of these, or a constructor applied to them. Bind anything
  else with `let` first, under a name that says what it means. Never move an
  expression out of `&&`, `||`, a branch or a closure, which would change
  whether it runs.
- Intermediate values are scoped: the `let` bindings that only build one value
  live in a block whose result is that value, so that they end with it and
  nothing after it can use them. This holds wherever intermediate values are
  built, not only for the arguments of a call. An argument whose meaning the
  call does not show (a bare `None`, `true` or `0`) is such a value: bind it to
  a name that says what it is, in that block.
- Model structures as traits that compose: a trait has the traits it needs as
  supertraits (a projective model is a constant-time group). A plain `impl`
  holds only what is specific to one type.
- An operation on a value is a method of the value, or of a trait it implements,
  not a free function that takes it (`request.to_text(compat)`, not
  `print_request_text(&request, compat)`). An action a third party performs on a
  value (signing it, issuing it) is a trait of that party.
- Behaviour several types share is a trait (`Encodable`, `Pem`, `Text`); what
  follows from it is an extension trait with a blanket impl (`WritePem` for
  every `Pem`), not a copy per type.
- A value has one form per representation: the impl of that representation's
  trait (`Text`, `Encodable`), with what varies (a release line, an indentation,
  a printer's style) in the trait's layout, never a second function. A free
  function named for the trait's operation that takes the value's parts (a
  `_text` taking the bytes and an indentation) is that impl in disguise: decode
  the value into its type and implement the trait. A composite's form is its
  parts' forms put together, so every part that has a form is a type with its
  impl, and the composite calls them.
- A helper that is about no one type (how C's `%.*s` writes a string) lives in
  its crate's `utils` module (`baldssl_core::utils`), not in the file that first
  needed it, and is never copied into another.
- Use the standard library's vocabulary where it fits: a conversion is `From` or
  `TryFrom` (`Algorithm: TryFrom<&RawTlv>`), a name parses with `FromStr`, a
  text form is `Display`, a sink is `io::Write`. Where it does not fit, the
  documentation says why (`Text` gives bytes and fails with a reason, which
  `Display` cannot).
- A machine word converts into a type with `From<uW>`, for every unsigned width
  the type holds (`From<u8>` to `From<u128>` for `BigUint`): the inclusion of
  [0, 2^W), injective and monotone. Back is `TryFrom<&T> for uW`, whose error
  says the value does not fit (`WordOverflow`): the retraction, `Ok` exactly on
  the image. Never a `from_u64` or a `to_u128_opt` method. `Into` and `TryInto`
  follow, so a parameter takes `impl Into<BigUint>`. Tests check the round trip,
  the boundary at 2^W, and that the inclusions commute with the widenings of the
  words (`u8` into `u64` into `T` is `u8` into `T`).
- Every representation of a value is a trait, one per notation and per
  direction, so that a parameter is bounded by exactly the representation it
  uses (`where N: FromHex`): canonical bytes are `Encodable` and `Decodable`;
  numerals are `numeral::{ToHex, FromHex, ToDecimal, FromDecimal}`; lenient and
  fixed-length bytes are `numeral::BigEndianBytes`. A representation is an
  encoding, not a computation, so it is never in an arithmetic trait. Each
  states its laws, as `numeral` does: the writer is a section, whose output is
  canonical; the reader a retraction, which may be lenient; `to . from`
  canonicalises. A new type implements the representations it has, not new
  methods with the same meaning.
- A type that may hold a secret (`BigUint`, an RSA private exponent) implements
  no `Display`, `LowerHex` or other `fmt` trait for its value, against the
  vocabulary rule above: its text forms are the explicit `ToHex` and
  `ToDecimal`, so that printing it is a call a reviewer sees, never a `{}`.
- Take and return the type a value has, never its raw bytes when a type exists:
  a DER element is a `RawTlv` or a `Tlv`, not a `&[u8]` or a `Vec<u8>`.
- Encodings and text forms do no I/O (see Effects). Reading and writing files
  lives in `baldssl-os`, generic over `io::Write`; who may read a file is
  decided where it is opened (`create_owner_only`). A module holds one concern:
  no file handling in a command's key generation, no printing in a parser.
- Every item, public or private, has a `///` comment
  (`clippy::missing_docs_in_private_items`, outside tests). A field of a struct
  says what it holds: its meaning, its unit or length and byte order, its range
  or invariant, and the standard's name for it where there is one (`t`, the
  bytes compressed so far, in RFC 7693 section 3.2); an option a command parses
  names the option that sets it and what its absence means.
- Every magic number and magic string has a named `const` (or an enum
  discriminant) whose documentation says what it is and where it comes from: the
  standard and its section, or the OpenSSL source file. Code uses the name,
  never the literal (`HANDLED_CRITICAL`, `civil::DAYS_PER_ERA`,
  `VERIFY_FAILED`).
- Identifiers compare as values, never as text: match an `Oid` against
  `ObjectId` constants (`e.oid == ID_CE_KEY_USAGE`), and convert with `From`.
  Dotted text is for messages and tests only.
- Codes and categories are enums, not integers: what OpenSSL returns as `0`,
  `1`, `3` or `4` (`X509_check_ca`) is a `CaKind`, and an enum mirroring
  OpenSSL's numbers carries them as discriminants (`#[repr(u32)]`).
- A value with named parts that crosses a function boundary is a struct, not a
  tuple (`Reported { error, depth }`, not `(VerifyError, usize)`).
- No `Result<Result<..>>`. An early exit that is not a failure of the function
  (verification ends here) shares one type with the errors, with a `From` impl,
  so that `?` serves both; the public result is an enum of the outcomes
  (`Verification::Verified` or `Verification::Failed`).
- A structure is decoded once, into its type, and reused. A second decoder of
  the same structure exists only with the reason in its documentation (the
  `-text` printer accepts the malformed values OpenSSL prints, which the typed
  decoding refuses).
- A command records what it writes in `Outputs` and never writes itself (see
  Effects); a failure that has output carries it
  (`Error::Reported { code, output }`).
- A difference between OpenSSL release lines is an item of
  `baldssl_x509::Profile` named for what differs (`Profile::NOT_YET_VALID`,
  `Profile::CERTIFICATE_TIMES`), whose documentation cites the OpenSSL source
  that differs; its default is what the lines share, and each line's type
  overrides it where it differs. Code that depends on the line is generic over
  `P: Profile`. A difference of OpenSSL's applications (`apps/`: messages,
  option parsing, what a command writes) is an item of `baldssl-cli`'s
  `line::Apps` in the same way (`Apps::LOAD_MESSAGE`). Callers ask the item;
  they never compare lines (`compat != Compat::V4`), which silently puts a new
  line on one side. `Compat` is the line as a value, for `Compat::run` and for
  tests that pick a known answer by line.
- A library crate (`baldssl-core`, `-crypto`, `-pkey`, `-x509`) implements what
  OpenSSL's `libcrypto` does. What OpenSSL's applications do, in `apps/` (option
  names, file formats such as `-CAserial`'s, the defaults of `apps/openssl.cnf`,
  which errors a command goes on after), is `baldssl-cli`'s or the command's,
  built on library functions that take typed values (`baldssl_cli::subj` reads
  `-subj` into attributes the library types). `make check-library-apps` fails
  when a library source cites `apps/`.
- Before an OpenSSL release joins CI, diff the sources baldssl reproduces
  (`apps/*.c`, the message tables such as `crypto/x509/x509_txt.c`) against the
  release line it would share a profile with; any difference that reaches
  baldssl's output gets its own profile.
- An OpenSSL release joins the tests by one line of
  `scripts/setup/openssl-releases` (its version and the SHA-256 of its source
  tarball, from OpenSSL's release page) and its jobs in CI's workflow, which
  `make check-openssl-releases` keeps in step. Run
  `make interop-release VERSION=...` against it before pushing a change that
  touches its line: CI builds exactly what that target builds.
- Command-line arguments that are data (keys, passphrases, values) are bytes,
  taken with `as_encoded_bytes()`, as OpenSSL takes them. `to_string_lossy()` is
  for messages only: it replaces what is not UTF-8.
- A fallback value (`unwrap_or(0)`, `map_or(0, ..)`, `unwrap_or_default()`) says
  in a comment why it cannot give a wrong result, or the code returns an error
  instead.
- Reject what the code does not support: an input an operation cannot handle
  gives an error that names it, never `Ok(())`, `None`, an empty collection or a
  `filter_map` that drops it, which the caller cannot tell from "nothing to do".
  Where OpenSSL ignores the input, baldssl ignores it too, and the code cites
  the OpenSSL source that does.
- No `bool` parameter or field selects behaviour: an enum names each case. Where
  OpenSSL's flags are sticky (no later option clears them), the enum's order
  models that and the value is the maximum given, with a test of the option
  orders.
- One source per list: a list of names (commands, digests, extensions) is
  written once, and everything else derives from it (`Algorithm::ALL`).
- Every variant of an outcome enum (what checking, verifying or processing
  gives) is reached by a test.
- Parse, don't validate: a value of a type is proof that it is valid. A
  validated type keeps its fields private and has one fallible constructor at
  the boundary (`TryFrom`, `FromStr`, or a `const fn` that asserts at compile
  time, as `ObjectId::from_static` does); what takes the type is then total. A
  function that receives a value in one type and uses it in another converts it
  once, where it enters, and uses the converted value from there on; when
  several callers convert the same argument, the parameter takes the converted
  type instead.
- A `match` on an enum of baldssl's lists its variants, so that adding one is a
  compile error wherever it needs a decision (`clippy::wildcard_enum_match_arm`
  denies `_ =>`); a variant is never singled out with `==` or `!=` where a
  `match` would ask for every case.
- No `as` converts integers (`clippy::as_conversions` denies it): use `From` or
  `TryFrom`, or, in `const` code and for branch-free truncations on secret data,
  the documented conversions of `baldssl_core::num`, the one place `as`
  converts. Reading an enum's discriminant is the exception, in one documented
  method of that enum with its `allow`. Arithmetic that can overflow is
  `checked_*` or `saturating_*`, with the reason saying which.
- A run-time choice among a closed set of types is an enum with one eliminator,
  the only place the run-time name becomes a type (`Algorithm::with`); every
  operation goes through it rather than repeating the `match`.
- Secret material (private keys, seeds, MAC keys, passphrases) lives in a type
  that is not `Copy`, shows nothing of its contents in `Debug` or `Display`, is
  wiped when dropped, and compares in constant time (`SecretBytes`). A type
  wiped when dropped implements `Wipe`, which requires `Drop` and says what it
  overwrites, and its `Drop` is `self.wipe();` and nothing else
  (`make check-drop-wipes`), so a different drop stands out.
- A secret is a value of a type implementing `Wipe`, and a function that takes
  one says so in its signature, with a `Wipe` type or bound for that argument; a
  public value need not implement it. Scalar multiplication takes the scalar as
  a `Wipe` value and the point as a plain one.
- A parser returns a view that borrows its input (`Tlv<'a>`, `Certificate<'a>`);
  what builds a value owns it (`RawTlv`, `ObjectId`). A view becomes an owned
  value through `From`, never through its text or a re-encoding.
- A trait whose laws baldssl relies on to verify, sign or encode is sealed, so
  that no implementation outside the crate can break them. The exception is
  `Randomness`: its law (bytes uniform and independent of what an adversary
  sees) cannot be checked by a type, the operating system's generator lives in
  `baldssl-os`, and choosing a source is the caller's responsibility, as it is
  for the closures the key generation takes.
- An outcome enum and a function returning `Result` are `#[must_use]`, and a
  `let _ =` on a `Result` says in a comment why the result does not matter.
- Push a precondition into a type so the operation is total
  (`RawTlv::from_tag_and_contents` is total, as every tag and contents form one
  TLV); an operation that stays partial says so by its `_opt` suffix, and its
  documentation states its exact domain.
- A claim that a result is the best, the only or the first (the issuer chain
  building prefers) comes with a witness: the code returns it, or a test shows
  that no other candidate does better.
- Constant-time code takes `Choice`, never `bool`, and never branches or indexes
  on secret data. Name the property: `_ct` for constant time, `_vartime` for
  variable time.
- A structure's operations are split by timing into two traits named for it:
  constant time in `<Structure>Ct` (or in the `core::ops` operators, as `Group`
  has them), variable time in `<Structure>Vartime` (`GroupVartime`,
  `FieldVartime`, `ResidueVartime`, `NaturalVartime`, `ModulusVartime`, and
  declassification, `ChoiceVartime` and `CtOptionVartime`). A `_vartime` method
  is never inherent: through the trait, variable time is an import a reviewer
  sees, and a bound says which timing a function needs. Every constant-time
  structure trait has the marker `ct::ConstantTime` as a supertrait (`Group`,
  `Field`, `ResidueCt`, and the primitives `CtEq` and `CtSelect`), and every
  variable-time one has `ct::Vartime`, so that `T: ConstantTime` is the bound
  for code that handles secrets and the implementors of `Vartime` are the whole
  variable-time surface. A type may be both (a residue).
- The constants of a structure's signature are traits of their own, so that a
  function asks for the constant alone (`where N: Zero`): `algebra::neutral`'s
  `Zero` (with its constant-time predicate `is_zero`) and `One`, the neutral
  elements of the additive and multiplicative monoids. A semiring implements
  both (`BigUint`, every `Field`), an additive group `Zero` alone (`Group`,
  `GroupVartime`, `AffineModel`: the point `O`), never an inherent `zero()`,
  `one()` or `identity()`. A `const` form (`Field::ZERO`) is allowed for `const`
  code, with the law `zero() == ZERO` tested.
- A library's error says what went wrong in its domain, typed: an enum of its
  cases (`baldssl_x509::ConfigError`, `ExtensionError`), never a usage message,
  an exit code or a path. Exit codes, usage errors and what a command has
  reported are `baldssl_cli::error::Error`'s, a missing file and an input or
  output failure `baldssl_os::error::Error`'s, and `baldssl-cli` converts every
  library's error with `From`, choosing how it is reported.
- A function or method that can fail returns a `Result` with the reason under
  its plain name (`decode`, `from_secret`); one that returns an `Option` instead
  carries the `_opt` suffix (`decode_opt`, `from_dotted_opt`).
- Export only what a caller needs; everything else is `pub(crate)` or private.
- No `unwrap`, `expect`, `panic!` or slice indexing in library code; return an
  error.
- An `allow` silences one lint and says why: one attribute per lint, each with
  its own `reason = "..."`, specific to that lint at that place.

## Effects

Every effect is typed, as a Haskell function names its effects in its
constraints: what a function may do to the world is in its signature, and the
compiler checks it.

- An effect is a trait of the world (`baldssl_cli::world`): `ReadInput` reads
  files, standard input and the kind of a path, `Clock` tells the time, and
  `DrawRandomness` gives the source of randomness. A function that performs an
  effect takes the world, or the part of it it uses, and is bounded by exactly
  the effects it performs (`where W: ReadInput`); one that performs none takes
  no world. A new effect is a new trait of the world, with its laws stated and
  tested, an implementation for `Os` and one for `Fixture`.
- What a command writes (standard output, standard error, files, random output)
  is not an effect it performs: it records it in `Outputs`, a list of `Effect`
  values, and only the binary's `finish` performs them, in order.
- The library crates (`baldssl-core`, `baldssl-math`, `baldssl-crypto`,
  `baldssl-pkey`, `baldssl-x509`) perform no effect: everything they compute is
  a function of their arguments, so that they can be exported as they are, to C
  or elsewhere. What they would read is a parameter of their type (a `RawTlv`, a
  `Certificate`), the time is a value, and randomness is a `Randomness`
  (`baldssl_crypto::randomness`) given by the caller. No library function draws
  for itself.
- A function reads the world once for each thing it decides, and passes what it
  read on as a value: a command reads the clock in its `run` and gives the time
  to the functions that date; a decoder takes the bytes, not the path. Split
  reading from decoding (`read_key` is `decode_key` of what `ReadInput` read).
- `baldssl-os` is the operating system, and the only crate that calls it: files,
  the standard streams, the clock and the cryptographic generator, with all of
  baldssl's `unsafe` (`make check-unsafe`). The world's `Os` only routes each
  effect to it, and no library crate depends on it, directly or through another
  crate (`make check-layers`). A new effect's implementation for the operating
  system goes into `baldssl-os`, never into the crate that uses it.
- Besides `baldssl-os`, the operating system is reached only by the world's
  `Os`, the writer of the outputs (`Outputs::apply`, `finish`), and the
  binaries' entry points, which read the arguments. `clippy.toml` refuses its
  entry points everywhere else (`disallowed-methods`, `disallowed-macros`,
  `disallowed-types`, including the type `OsRandomness`), and each of those
  places carries an `allow` that says why. A refused call is not worked around:
  the effect goes through the world.
- Nothing draws randomness behind the code's back: no `HashMap` or `HashSet`
  with the default hasher, whose seed is drawn from the operating system and
  whose order changes from run to run; use `BTreeMap` and `BTreeSet`.
- A test runs a command or a function in a `Fixture`: its files and standard
  input given, its clock stopped, its randomness seeded (`SeededRandomness`; a
  test names each source it draws from, `SeededRandomness::numbered(n)`, and no
  helper hides a counter). It writes no temporary file and depends on neither
  the time nor the machine. A test that checks `Os` itself says so with its
  `allow`.
- With a seeded source and a stopped clock, a command is a function of its
  arguments and its world: test that the same world gives the same outputs, byte
  for byte, and that another seed or time gives other ones.
- A command is a type implementing `Command` (`NAME`, `ABOUT`, `run` over a
  `World`, which has every effect), in a crate of its own, `crates/cmd/<name>`,
  package `baldssl-cmd-<name>`: a library the `baldssl` binary dispatches to,
  and a binary, `baldssl-<name>`, that is `run_main::<C>()`. The crate forwards
  the release-line features and is listed in the Makefile's `COMMAND_CRATES`.
  What several commands share is in `baldssl-cli`, never in one command's crate
  for another to import.

## Python

The scripts under `scripts/`, in one directory per purpose
(`scripts/README.md`): the interop harness against OpenSSL (`scripts/interop`),
the repository's checks, CI's helpers, and the generators of test data.

- The standard library only, with one exception: the checks that read Rust
  (`scripts/checks/rust_source.py` and the checks importing it) parse it with
  tree-sitter and its Rust grammar (`tree-sitter`, `tree-sitter-rust`), never
  with regular expressions, and run through `uv run`. ruff and mypy in strict
  mode pass, with the tools and those two packages pinned in `uv.lock`;
  `make check-py` runs them, the tests and `make check-nested-functions`.
- No function, lambda or class is defined inside a function
  (`make check-nested-functions`). A behaviour configured by values is a class
  whose constructor takes them and whose methods do the work (`SameFile(name)`,
  `DropLines(pattern)`); a pure helper is a function at the top of its module
  (`tlv`, `arcs`). A decorator or a default value is outside the body, so
  pytest's `ids=lambda ...` is fine.
- Several implementations of one interface share an abstract base class
  (`Check`, `Normalization`, `Compared`), and each implementation marks its
  methods `@override`, which also lets ruff accept a parameter that one
  implementation does not use.
- An operation on a value is a method of its class (`Mismatch.diff`,
  `Observation.exit_text`, `SuiteSetup.openssl`), not a free function taking it,
  and one way of doing a thing is written once (`SuiteSetup.run`, not a helper
  per suite).
- In the interop harness, a value with named parts is a frozen `dataclass`, not
  a tuple or a dict (`Observation`, `Mismatch`), and a choice among cases is an
  `enum.Enum`, not a string or a `bool` (`Side`, `Outcome`, `Line`).
- What varies by OpenSSL release line is a value of the line, as the Rust's
  `Profile` is (`ByLine`, `skip_on`). A version becomes a line in one place
  (`Line.of`), and nothing else compares versions.
- A program is run from a list of arguments, never through a shell.
- A script that checks something has tests of its rule in `scripts/tests`, and a
  refactor of a generator is checked by comparing its output before and after.
- A check of the interop harness is a relation between OpenSSL's observation and
  baldssl's, and a normalization is idempotent; their laws are stated in
  `scripts/interop/checks.py` and tested in `scripts/tests`.

## Documentation

- Documentation states what the code does now. No plans, no "for now", no
  "will".
- A doc comment makes sense to a reader who knows nothing of the change that
  produced it: what the item means (its contract, invariants, units, the domain
  of a partial operation), not its history or the work that motivated it.
- Never mention an issue or a pull request in code or comments; describe the
  design on its own terms.
- Every standard, paper or formula cited links its source, down to the section
  (`make check-urls`).
- Every encoding says its byte order (big-endian or little-endian) and its
  length.
- Say what every acronym stands for where a document first uses it (PEM,
  Privacy-Enhanced Mail; DER, Distinguished Encoding Rules), and once per crate
  in its top-level documentation, with a link to the defining standard.
- ASCII only.

## Tests

- State each structure's laws in its documentation and test each as a property
  (`algebra::laws`), for every implementation.
- Known answers come from the standards or from OpenSSL, never from baldssl's
  own output.
- A test is written in order: setup, the computation bound to a variable, and
  the check of that variable against the expected values, each named with an
  `exp_` prefix (`exp_der`, `exp_code`). Teardown appears only for state `Drop`
  does not clean up.
- Generate every value the assertion does not depend on with a proptest
  strategy, and put any constraint on it in the strategy. A fixed value appears
  only when the test is about it (a boundary, a known answer from a standard or
  OpenSSL, the input of a past failure), under a name that says why.
- A strategy or test value several modules or crates need is written once: plain
  data in `baldssl_test_utils::strategies`, a baldssl type's in the crate that
  defines it, exported to other crates' tests behind a feature as
  `baldssl-core`'s `laws` exports its laws. It is never copied into each test
  module.
- Expected values sit in one table of test vectors: a `const` of the inputs and
  their `exp_` outputs (and, for a refusal, its reason), which the test loops
  over. A shared test helper is written once in `baldssl_test_utils`
  (hexadecimal is `baldssl_test_utils::hex`), never copied into a test module.
- A test calls the trait it tests (`value.to_text(layout)`,
  `T::try_from(bytes)`) where a reader sees it, not through a helper named for
  the operation.
- `ProptestConfig::with_cases` lowers the number of cases only where each case
  is expensive (generating a key, signing, verifying a chain): it overrides
  `PROPTEST_CASES`, so the test cannot be run longer without an edit.
- A counterexample proptest finds becomes a named unit test with the failing
  input.
- These test rules apply to the tests you add or change; unrelated tests are not
  rewritten to match.
- Decoders are canonical: test that whatever decodes re-encodes to the same
  bytes, and test each rejection rule.
- An operation that combines values (a merge, an override, a maximum) names its
  algebra in its documentation and tests its laws as properties: associativity,
  idempotence, the identity, and commutativity when it holds
  (`Extensions::override_with` is a band, a role taken at its maximum a
  join-semilattice).
- Two representations of one thing commute with their operations: a conversion
  between them (a view and an owned value, a run-time name and its type) is
  tested on the square, converting then operating against operating then
  converting (a `Tlv` view and the `RawTlv` made from it encode the same bytes).
- A run-time dispatch over a closed set is tested equal to the typed path for
  every member (`Algorithm::digest` against the hash type each `Algorithm`
  names).
- Every decoder says which map it is: the inverse of its encoder on the
  encoder's image, with the canonicity law; or a lenient reader that accepts
  more than its encoder writes, with the reason (the `-text` printer prints the
  malformed values OpenSSL prints) and a test of where the two differ.
- Output must match OpenSSL byte for byte. Run `make interop` against a real
  OpenSSL (`OPENSSL=/path/to/openssl`): macOS's `/usr/bin/openssl` is LibreSSL,
  which differs.

## Bugs in OpenSSL

- When OpenSSL does something its documentation, its own code's evident intent
  or the standard it implements says it should not (a bug, not a choice), warn
  the maintainers at once, and open an issue for it: what OpenSSL does, a
  reproducer with the releases it was run against, the source that causes it,
  and what baldssl does about it.
- Until the maintainers decide otherwise, baldssl reproduces the bug, as the
  byte-for-byte rule asks, and its code says where and why.

## Before pushing

- `make ci` and `make check-urls` pass.
- Every commit builds and passes clippy on its own. A review fix goes into the
  commit that introduced the code (`git commit --fixup` and
  `git rebase --autosquash`), and a commit message that names something renamed
  or removed is reworded.
- A mechanical change (a rename, a move, a type conversion across call sites) is
  a commit of its own that changes no behaviour, and each behaviour change is a
  separate commit whose message states the old and the new behaviour.
- Say which tests and checks were run. "Tests pass" or "CI passes" rests on the
  run that phrase names, never on a narrower one.
- When a review flags a pattern, fix the class, not the instance: search the
  pull request, and the stack above it, for every other occurrence before
  pushing.
- Commit messages: a title under 80 characters and a wrapped body; no co-author
  or tool attribution lines.

## Comments

- Every comment an agent posts (on a pull request, a review, an issue, or a
  reply in a thread) MUST disclose that it was written by AI: it ends with a
  line naming the model and the tool, such as
  `Generated by Claude (Opus 5.5) with Claude Code.` This applies to comments,
  not to commit messages, which carry no attribution (see above).
