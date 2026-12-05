#!/usr/bin/env python3
"""A fake `openssl pkey -text` reading standard input: it prints its input
followed by ` text`, unless the input already ends with ` text`, which it
prints unchanged. Its fixed points are exactly the inputs ending with
` text`."""

import sys

TEXT = b" text"


def main() -> int:
    data = sys.stdin.buffer.read()
    sys.stdout.buffer.write(data if data.endswith(TEXT) else data + TEXT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
