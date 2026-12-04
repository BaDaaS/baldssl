#!/usr/bin/env python3
"""A fake OpenSSL reading back a file: it succeeds when the file its last
argument names holds `good`, and otherwise writes `refused` on standard
error and fails."""

import sys
from pathlib import Path


def main(args: list[str]) -> int:
    if Path(args[-1]).read_bytes() == b"good":
        return 0
    print("refused", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
