"""The differential tests of baldssl against OpenSSL (`make interop`).

Every case runs one command line with an OpenSSL and with baldssl built for
its release line, each in a directory of its own holding the same inputs,
and checks what the two did: exit status, standard output and error, and the
files they wrote. A suite holds the cases of one command or concern.

- `lines`: the release lines, and the line of a version.
- `tools`: the two binaries, checked to belong together.
- `observe`: running one binary and recording what it did.
- `arguments`: arguments the setup knows (`Value`) or that differ by
  release line (`ByLine`).
- `checks`: the relations two observations must satisfy, and the
  normalizations they compare under.
- `cases`: cases and suites, as data.
- `runner`: running cases, each in its own directories.
- `reporters`: text for people, TAP for programs.
- `suites`: the list of suites.

Run it with `python3 -m scripts.interop --help`.

## The model

What a run does is a function of its inputs (arguments, standard input,
files), observed as an `Observation`. A check is a relation between the
OpenSSL observation and the baldssl one, and a case holds when every one of
its checks does: the checks of a case are a conjunction, so adding a check
to a case can only make it stricter, and `AnyOf` is their union, for what
holds in either of two ways. Most checks compare a part of the two
observations under a normalization, an idempotent map (`checks` states the
laws, and `scripts/tests/test_interop_checks.py` tests them).

## Extending

- A command: a module `scripts/interop/<command>.py` with a function
  returning its cases and a `SUITE = Suite("<command>", cases)`, listed in
  `suites.SUITES`. `make interop-<command>` then runs it alone, and
  `make interop-list` lists its cases.
- Inputs only OpenSSL can make (certificates it generates): the suite's
  `setup`, run once before its cases and never by `--list`, writes them in
  the suite's directory, and a case names one as `Shared("<path>")`. An
  argument only the setup can know (a date OpenSSL wrote) is a
  `Value("<name>", offset, form)`, which the setup records with
  `SuiteSetup.record`, resolved when the case runs.
- Arguments that differ by release line: `ByLine(default, {line: words})`,
  which expands to the line's words when the case runs, as baldssl's
  `Profile` holds what the lines share and what each overrides. Checks that
  run OpenSSL take them too.
- What one program must do alone (OpenSSL refusing what baldssl must refuse
  too): `Succeeds(side)`, `Fails(side)`, `Prints(side, pattern)`.
- A case that does not apply on a release line: `skips=(skip_on(line,
  reason=...),)`. The reason is printed with every skip, by `--list` too.
- A comparison: `SameStdout`, `SameStderr` and `SameFile` take a
  normalization for each side; a new part to compare is a subclass of
  `Compared` with its `part`. A new kind of check is a subclass of `Check`:
  its constructor takes what configures it and gives the check its name,
  and its `holds` method, of the context and the two observations, gives
  None when it holds, else a `Mismatch` saying what differs. It runs
  OpenSSL with `Context.openssl_in`.
- A normalization: a subclass of `Normalization` whose `__call__` maps
  bytes to bytes, idempotently. `DropLines(pattern)` deletes lines;
  `Compose` chains normalizations.
- A suite's setup runs a program with `SuiteSetup.run` or
  `SuiteSetup.openssl`, which raise `SetupError` when it fails.
- A report format: a class with the three methods of `reporters.Reporter`,
  chosen by `--format`.
"""
