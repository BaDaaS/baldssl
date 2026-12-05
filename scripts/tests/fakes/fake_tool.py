#!/usr/bin/env python3
"""A fake OpenSSL or baldssl for the interop harness's tests.

It is copied under the name of the binary it stands for, next to a file of
the same name with `.json` appended, which sets how it behaves:

- `version` (required): what `<fake> version` prints.
- `mode` (default 0o600): the permission bits `out.txt` is created with.
- `failure` (default 1): the exit status when an argument is `fail`.
- `stderr` (default empty): text written to standard error first.
- `extra_arg` (default none): an argument appended to the ones it prints.

Besides `version`, it prints its arguments, writes `out.txt` (with the
contents of `in.txt` when there is one), sleeps 30 s when an argument is
`hang`, and fails when one is `fail`.
"""

import json
import os
import sys
import time
from pathlib import Path

# How long `hang` sleeps: longer than any timeout the tests give.
HANG_S = 30


def main(args: list[str]) -> int:
    me = Path(__file__)
    config = json.loads(me.with_name(me.name + ".json").read_text())
    if args == ["version"]:
        print(config["version"])
        return 0
    sys.stderr.write(config.get("stderr", ""))
    if "hang" in args:
        time.sleep(HANG_S)
    source = Path("in.txt")
    data = source.read_bytes() if source.exists() else b""
    fd = os.open("out.txt", os.O_WRONLY | os.O_CREAT, config.get("mode", 0o600))
    os.write(fd, data)
    os.close(fd)
    extra = config.get("extra_arg")
    print(" ".join(args if extra is None else [*args, extra]))
    return int(config.get("failure", 1)) if "fail" in args else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
