"""The weekly monitor of the platform versions CI tests.

`website/src/platforms.json` lists every platform version CI tests, and the
website reads it too. This package compares it with what each upstream
offers now, and lists what is newer and what is no longer available, for a
reviewed change to the file: it never edits the file itself.

| Platform         | Where its versions appear                           |
| ---------------- | --------------------------------------------------- |
| Debian, Ubuntu   | the official `buildpack-deps` images (`upstream.docker`) |
| macOS, Windows   | GitHub's runner images (`upstream.runner_images`)    |
| the BSDs         | each pinned `vmactions` action (`upstream.vmactions`) |
| Android          | `sdkmanager --list` (`upstream.android`)            |
| musl             | the Rust toolchains (`upstream.rust`)               |

What CI tests now comes from `platforms.json` alone (`manifest`): the
families, the distributions, the BSDs and the API levels compared are those
the file lists. The comparison (`findings`) is a pure function of the
manifest and the upstream listings (`listings`); fetching (`fetch`) and
publishing the issue (`issues`) are at its edges. An upstream that cannot be
fetched or parsed raises `UpstreamError`, so a failure is never reported as
nothing new.

Run it with `make platform-versions`.
"""
