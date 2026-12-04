"""The differential tests of baldssl against OpenSSL (`make interop`).

Every case runs one command line with an OpenSSL and with baldssl built for
its release line, each in a directory of its own holding the same inputs,
and checks what the two did: exit status, standard output and error, and the
files they wrote. A suite holds the cases of one command or concern.

- `lines`: the release lines, and the line of a version.
- `tools`: the two binaries, checked to belong together.
- `observe`: running one binary and recording what it did.
- `checks`: the relations two observations must satisfy, and the
  normalizations they compare under.
- `cases`: cases and suites, as data.
- `runner`: running cases, each in its own directories.
- `reporters`: text for people, TAP for programs.

## The model

What a run does is a function of its inputs (arguments, standard input,
files), observed as an `Observation`. A check is a relation between the
OpenSSL observation and the baldssl one, and a case holds when every one of
its checks does: the checks of a case are a conjunction, so adding a check
to a case can only make it stricter. Most checks compare a part of the two
observations under a normalization, an idempotent map (`checks` states the
laws, and `scripts/tests/test_interop_checks.py` tests them).
"""
