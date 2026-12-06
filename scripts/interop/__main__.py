"""The command line of the interop harness.

Usage:
  python3 -m scripts.interop --openssl PATH --baldssl PATH [SUITE ...]
      [-k TEXT] [-v] [-j N] [--timeout S] [--keep]
      [--format text|tap|github]
  python3 -m scripts.interop --list [SUITE ...] [-k TEXT]
  python3 -m scripts.interop --feature --openssl PATH [--baldssl PATH]
      prints the Cargo feature that builds baldssl for the OpenSSL's
      line; with --baldssl, fails unless it was built with it

Exits 0 when every case selected passes or is skipped, 1 when one fails, and
2 when the harness cannot run (a binary that is not what it must be, a
missing input, a selection that matches no case).
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

from .cases import Named, collect
from .lines import Line
from .reporters import Github, Reporter, Tap, Text
from .runner import Outcome, run_all
from .suites import SUITES
from .tools import Platform, SetupError, Tool, probe, reference

# How long one run of a binary may take before it counts as hung. The
# slowest cases generate keys with debug builds.
DEFAULT_TIMEOUT_S = 120.0


def parse(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="python3 -m scripts.interop",
        description="Compare baldssl with OpenSSL, case by case.",
    )
    p.add_argument(
        "suites",
        nargs="*",
        metavar="SUITE",
        help="the suites to run (default: every suite): "
        + ", ".join(s.name for s in SUITES),
    )
    p.add_argument("--openssl", metavar="PATH", help="the OpenSSL binary")
    p.add_argument(
        "--baldssl",
        metavar="PATH",
        help="baldssl, built for the release line of the OpenSSL",
    )
    p.add_argument(
        "-k",
        dest="patterns",
        action="append",
        default=[],
        metavar="TEXT",
        help="only the cases whose name contains TEXT (repeatable: any)",
    )
    p.add_argument(
        "-v", "--verbose", action="store_true", help="report every case"
    )
    p.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=os.cpu_count() or 1,
        help="cases run at a time (default: the number of CPUs)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_S,
        metavar="S",
        help=f"seconds one run may take (default {DEFAULT_TIMEOUT_S:g})",
    )
    p.add_argument(
        "--keep",
        action="store_true",
        help="keep the work directory, to rerun a failure by hand",
    )
    p.add_argument(
        "--format",
        choices=("text", "tap", "github"),
        default="text",
        help="text for people (default), a TAP document, or text with "
        "GitHub Actions annotations of the failures",
    )
    p.add_argument(
        "--platform",
        choices=[p.value for p in Platform],
        default=Platform.NATIVE.value,
        help="what runs baldssl: a native binary (default), or the WASI "
        "build under a runtime (--baldssl scripts/wasmtime-baldssl.sh)",
    )
    p.add_argument(
        "--feature",
        action="store_true",
        help="print the Cargo feature of the OpenSSL's release line",
    )
    p.add_argument(
        "--list",
        action="store_true",
        help="list the cases and their skips, without running them",
    )
    args = p.parse_args(argv)
    if args.feature and args.openssl is None:
        p.error("--feature needs --openssl")
    if (
        not args.list
        and not args.feature
        and (args.openssl is None or args.baldssl is None)
    ):
        p.error(
            "--openssl and --baldssl are required, except with --list and "
            "--feature"
        )
    if args.jobs < 1:
        p.error("--jobs is at least 1")
    return args


def select(suites: list[str], patterns: list[str]) -> list[Named]:
    known = {s.name: s for s in SUITES}
    unknown = [s for s in suites if s not in known]
    if unknown:
        raise SetupError(
            f"no suite {', '.join(unknown)}; the suites are " + ", ".join(known)
        )
    chosen = [known[s] for s in suites] if suites else list(SUITES)
    cases = [
        n
        for n in collect(chosen)
        if not patterns or any(p in n.id for p in patterns)
    ]
    if not cases:
        raise SetupError("no case matches the selection")
    return cases


def listing(cases: list[Named]) -> None:
    for n in cases:
        print(n.id)
        for line in Line:
            reason = n.case.skip_reason(line)
            if reason is not None:
                print(f"    skipped on {line.label}: {reason}")
        for platform in Platform:
            if platform is Platform.NATIVE:
                continue
            for s in n.case.skips:
                if platform in s.platforms:
                    print(f"    skipped for {platform.value}: {s.reason}")
    print(f"{len(cases)} cases")


def check_inputs(cases: list[Named]) -> None:
    missing = sorted(
        {
            str(p)
            for n in cases
            for p in n.case.files.values()
            if isinstance(p, Path) and not p.is_file()
        }
    )
    if missing:
        raise SetupError(
            "missing inputs (make fixtures fetches the fixtures):\n  "
            + "\n  ".join(missing)
        )


def feature(openssl: str, baldssl: str | None) -> int:
    """Prints the Cargo feature of `openssl`'s line; with `baldssl`, fails
    unless it was built with it."""
    try:
        tool = Tool.at("openssl", openssl)
        if baldssl is None:
            _, line = reference(tool)
        else:
            line = probe(tool, Tool.at("baldssl", baldssl)).line
    except SetupError as e:
        print(f"interop: {e}", file=sys.stderr)
        return 2
    print(line.feature)
    return 0


def main(argv: list[str]) -> int:
    args = parse(argv)
    if args.feature:
        return feature(args.openssl, args.baldssl)
    try:
        cases = select(args.suites, args.patterns)
        if args.list:
            listing(cases)
            return 0
        check_inputs(cases)
        pair = probe(
            Tool.at("openssl", args.openssl),
            Tool.at("baldssl", args.baldssl),
            Platform(args.platform),
        )
    except SetupError as e:
        print(f"interop: {e}", file=sys.stderr)
        return 2
    reporters: dict[str, Reporter] = {
        "text": Text(sys.stdout, verbose=args.verbose),
        "tap": Tap(sys.stdout),
        "github": Github(sys.stdout, verbose=args.verbose),
    }
    reporter = reporters[args.format]
    reporter.start(pair, len(cases))
    work = Path(tempfile.mkdtemp(prefix="baldssl-interop."))
    try:
        results = run_all(
            pair, SUITES, cases, work, args.jobs, args.timeout, reporter.result
        )
    except SetupError as e:
        print(f"interop: {e}", file=sys.stderr)
        return 2
    finally:
        if args.keep:
            print(f"# work directory kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    reporter.end(pair, results)
    failed = any(r.outcome is Outcome.FAIL for r in results)
    if failed and not args.keep:
        print(
            "# To rerun a failure by hand in its directory: "
            "-k <case name> --keep (make interop INTEROP_ARGS=...)"
        )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
