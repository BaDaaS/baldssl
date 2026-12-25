"""The command line of the platform versions monitor.

Usage:
  python3 -m scripts.platform_versions [--sdkmanager PATH]
      [--publish OWNER/NAME]

Prints what changed upstream. With --publish, also opens or updates the
monitor's issue in that repository (GH_TOKEN must allow writing issues);
with nothing new, it touches no issue. `sdkmanager` defaults to the one of
the SDK under ANDROID_HOME.

Exits 0 when the report was made, 1 when an upstream could not be fetched
or parsed or the manifest could not be read: a failure is never reported
as nothing new.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .errors import MonitorError
from .fetch import Http
from .findings import compare
from .issues import Gh, publish
from .listings import Upstream
from .manifest import Manifest
from .report import Report
from .upstream.android import SDKMANAGER, SdkManager
from .upstream.rust import TOOLCHAIN, pinned_toolchain
from .upstream.vmactions import WORKFLOW

# The variable that names the Android SDK's directory.
ANDROID_HOME = "ANDROID_HOME"


def parser() -> argparse.ArgumentParser:
    """The command line's options."""
    options = argparse.ArgumentParser(
        prog="python3 -m scripts.platform_versions",
        description="Report upstream platform versions newer than, or "
        "missing from, website/src/platforms.json.",
    )
    options.add_argument(
        "--sdkmanager",
        type=Path,
        help="the Android SDK's sdkmanager (default: under ANDROID_HOME)",
    )
    options.add_argument(
        "--publish",
        metavar="OWNER/NAME",
        help="open or update the monitor's issue in this repository",
    )
    return options


def sdkmanager(given_opt: Path | None) -> Path:
    """The `sdkmanager` to run: the one given, else the one under
    ANDROID_HOME. Raises `MonitorError` with neither."""
    if given_opt is not None:
        return given_opt
    home = os.environ.get(ANDROID_HOME)
    if not home:
        raise MonitorError(f"no --sdkmanager and no {ANDROID_HOME}")
    return Path(home) / SDKMANAGER


def run(arguments: argparse.Namespace) -> str:
    """Reads the manifest and every upstream, publishes when asked, and
    returns what to print."""
    manifest = Manifest.load()
    upstream = Upstream(
        fetcher=Http(),
        workflow=WORKFLOW.read_text(encoding="utf-8"),
        sdk=SdkManager(sdkmanager(arguments.sdkmanager)),
        toolchain=pinned_toolchain(TOOLCHAIN.read_text(encoding="utf-8")),
    )
    report = Report(compare(manifest, upstream.listings(manifest)))
    out = report.summary()
    if arguments.publish is not None:
        publication = publish(report, Gh(arguments.publish))
        out += f"Issue: {publication.value}.\n"
    return out


def main(argv: list[str]) -> int:
    """Runs the monitor; the exit code."""
    arguments = parser().parse_args(argv)
    try:
        out = run(arguments)
    except (MonitorError, OSError) as error:
        print(f"platform versions: {error}", file=sys.stderr)
        return 1
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
