#!/usr/bin/env python3
"""Generate website/src/commands.json: every command OpenSSL provides, with
its description and baldssl's support status.

The command lists come from `openssl list -1 -commands` (and the digest and
cipher shortcut commands) of two OpenSSL binaries, the descriptions from the
NAME section of their manual pages. The `status` and `note` fields are owned
by humans: regenerating preserves them, and new commands start as
"not-started".

Status values:
  supported    implemented and byte-for-byte compatible
  partial      implemented for a subset of the options (see note)
  planned      next on the roadmap
  not-started  nothing yet

Usage: scripts/website/commands.py <openssl-3.5> <openssl-4.1> <out.json>
"""

import gzip
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

STATUSES = ("supported", "partial", "planned", "not-started")

# Commands without a manual page of their own, described from openssl(1).
FALLBACK = {"help": "Display information about a command's options"}

# Cipher commands `openssl help` lists that `openssl list -cipher-commands`
# leaves out, as they name no cipher: `base64` is `enc -base64`
# (apps/progs.pl writes it among the cipher commands).
HELP_ONLY_CIPHERS = ("base64",)

# Digest commands `openssl help` lists that `openssl list -digest-commands`
# leaves out, as no provider loaded by default fetches them: the legacy
# provider's `md4` and `mdc2` (apps/progs.pl writes them among the digest
# commands).
HELP_ONLY_DIGESTS = ("md4", "mdc2")


def run(openssl: str, *args: str) -> list[str]:
    # The binary is one named on the command line.
    out = subprocess.run(  # noqa: S603
        [openssl, *args], capture_output=True, text=True, check=True
    ).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]


def man_dir(openssl: str) -> Path:
    return Path(openssl).resolve().parent.parent / "share" / "man" / "man1"


def description(openssl: str, name: str) -> str | None:
    """The text after ' - ' in the NAME section of openssl-<name>(1)."""
    for stem in (f"openssl-{name}", name):
        for ext in (".1ssl.gz", ".1ssl", ".1.gz", ".1"):
            path = man_dir(openssl) / (stem + ext)
            if not path.exists():
                continue
            if path.suffix == ".gz":
                with gzip.open(path, "rt", encoding="utf-8") as fh:
                    text = fh.read()
            else:
                text = path.read_text(encoding="utf-8")
            m = re.search(r'^\.SH "?NAME"?\s*\n(.*?)\n\.', text, re.S | re.M)
            if not m:
                continue
            line = " ".join(m.group(1).split()).replace("\\-", "-")
            line = re.sub(r"\\f[BIRP]", "", line)
            if " - " in line:
                return line.split(" - ", 1)[1].strip()
    return None


# The kinds of command, in the order the list gives them, as `openssl help`
# does: standard commands, then digests, then ciphers.
KIND_ORDER = {"standard": 0, "digest": 1, "cipher": 2}


def help_only(binary: str, names: tuple[str, ...]) -> list[str]:
    """The commands of `names` that `binary`'s help lists, on standard
    error."""
    # The binary is one named on the command line.
    listing = subprocess.run(  # noqa: S603
        [binary, "help"], capture_output=True, text=True, check=True
    ).stderr
    words = set(listing.split())
    return [name for name in names if name in words]


def listed_order(key: tuple[str, str]) -> tuple[int, str]:
    """Where the command `(kind, name)` goes in the list: by kind, then by
    name."""
    return KIND_ORDER[key[0]], key[1]


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    old_bin, new_bin, out_path = sys.argv[1:]
    versions = {}
    for label, binary in (("3.5", old_bin), ("4.1", new_bin)):
        version = run(binary, "version")[0].split()[1]
        if not version.startswith(label):
            print(f"{binary} is {version}, expected {label}", file=sys.stderr)
            return 1
        versions[label] = binary

    previous = {}
    if Path(out_path).exists():
        with Path(out_path).open(encoding="utf-8") as fh:
            for entry in json.load(fh)["commands"]:
                previous[(entry["kind"], entry["name"])] = entry

    entries: dict[tuple[str, str], dict[str, Any]] = {}
    for label, binary in versions.items():
        for kind, flag in (
            ("standard", "-commands"),
            ("digest", "-digest-commands"),
            ("cipher", "-cipher-commands"),
        ):
            names = run(binary, "list", "-1", flag)
            if kind == "cipher":
                names += help_only(binary, HELP_ONLY_CIPHERS)
            elif kind == "digest":
                names += help_only(binary, HELP_ONLY_DIGESTS)
            for name in names:
                e = entries.setdefault(
                    (kind, name),
                    {
                        "name": name,
                        "kind": kind,
                        "openssl": [],
                        "description": None,
                    },
                )
                e["openssl"].append(label)
                if kind == "standard":
                    e["description"] = (
                        description(binary, name) or e["description"]
                    )
                elif kind == "digest":
                    e["description"] = f"Shortcut for `dgst -{name}`"
                else:
                    e["description"] = f"Shortcut for `enc -{name}`"

    commands = []
    for key in sorted(entries, key=listed_order):
        e = entries[key]
        prev = previous.get(key, {})
        status = prev.get("status", "not-started")
        if status not in STATUSES:
            raise SystemExit(f"{e['name']}: unknown status {status!r}")
        e["description"] = (
            e["description"] or FALLBACK.get(e["name"]) or "(no manual page)"
        )
        e["status"] = status
        e["note"] = prev.get("note", "")
        commands.append(e)

    with Path(out_path).open("w", encoding="utf-8") as fh:
        fh.write('{\n  "openssl": ["3.5", "4.1"],\n  "commands": [\n')
        # One object per line: diff-friendly, and parsed line by line by
        # crates/baldssl-bin/tests/commands.rs.
        fh.write(
            ",\n".join(
                "    " + json.dumps(c, ensure_ascii=True) for c in commands
            )
        )
        fh.write("\n  ]\n}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
