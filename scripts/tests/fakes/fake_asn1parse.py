#!/usr/bin/env python3
"""A fake `openssl asn1parse -in FILE`: the file holds a shape and a value,
and it prints the shape with the value as a hex dump, as `asn1parse` prints
a primitive it does not decode. It refuses a file starting with `bad`,
writing `unreadable` on standard error."""

import sys
from pathlib import Path


def main(args: list[str]) -> int:
    data = Path(args[-1]).read_bytes()
    if data.startswith(b"bad"):
        print("unreadable", file=sys.stderr)
        return 1
    shape, value = data.split()
    print(f"{shape.decode()} [HEX DUMP]:{value.decode()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
