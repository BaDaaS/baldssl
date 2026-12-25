"""`website/src/platforms.json`, decoded into types: the platform versions CI
tests now, and the only source of them.

The file is decoded once (`Manifest.load`); a field missing or of the wrong
type raises `ManifestError` there, so the comparisons take entries that
are valid by construction. The families, the distributions, the BSDs and
the Android API levels the monitor compares are those the file lists: an
entry added to it is monitored without a change here.
"""

from __future__ import annotations

import enum
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

from .errors import ManifestError, MonitorError
from .labels import Family, RunnerLabel
from .version import Version

E = TypeVar("E", bound=enum.Enum)

# The file, from the repository's root.
DEFAULT_PATH = (
    Path(__file__).resolve().parent.parent.parent / "website/src/platforms.json"
)

# The image of every glibc entry: `buildpack-deps:<codename>`.
BUILDPACK_DEPS = "buildpack-deps:"

# A glibc entry's name: `<Distribution> <version> (<codename>)`.
GLIBC_NAME = re.compile(r"(Debian|Ubuntu) (\d+(?:\.\d+)*) \(([a-z]+)\)")


class PlatformId(enum.Enum):
    """The `id` of a platform in the file."""

    GLIBC = "glibc"
    MUSL = "musl"
    ANDROID = "android"
    MACOS = "macos"
    WINDOWS = "windows"
    BSD = "bsd"


class Expect(enum.Enum):
    """What CI expects of a version: the tests pass, or linking fails
    (a version below the minimum, kept to show the minimum is real)."""

    PASS = "pass"  # noqa: S105 - an outcome, not a password
    LINK_FAIL = "link-fail"


class Distro(enum.Enum):
    """A distribution of the glibc entries."""

    DEBIAN = "Debian"
    UBUNTU = "Ubuntu"


class AndroidMode(enum.Enum):
    """How CI tests an Android entry: it runs the tests in an emulator, or
    checks that linking fails."""

    RUN = "run"
    LINK_FAIL = "link-fail"


class Bsd(enum.Enum):
    """A BSD, by the name of its `vmactions/<name>-vm` action."""

    FREEBSD = "freebsd"
    NETBSD = "netbsd"
    OPENBSD = "openbsd"
    DRAGONFLY = "dragonflybsd"


class Fields:
    """A JSON object's fields, read with their types. Every read of a field
    missing or of another type raises `ManifestError`, naming `context`."""

    def __init__(self, value: object, context: str) -> None:
        if not isinstance(value, dict):
            raise ManifestError(f"{context}: not an object")
        self.fields: Mapping[str, object] = value
        self.context = context

    def text(self, key: str) -> str:
        """The string at `key`."""
        value = self.fields.get(key)
        if not isinstance(value, str):
            raise ManifestError(f"{self.context}: no string {key!r}")
        return value

    def integer(self, key: str) -> int:
        """The integer at `key` (a boolean is not one)."""
        value = self.fields.get(key)
        if not isinstance(value, int) or isinstance(value, bool):
            raise ManifestError(f"{self.context}: no integer {key!r}")
        return value

    def integer_opt(self, key: str) -> int | None:
        """The integer at `key`, `None` when the field is absent."""
        if key not in self.fields:
            return None
        return self.integer(key)

    def choice(self, key: str, kind: type[E]) -> E:
        """The member of `kind` whose value is the string at `key`."""
        text = self.text(key)
        try:
            return kind(text)
        except ValueError:
            raise ManifestError(
                f"{self.context}: {key} {text!r} is not one of "
                f"{sorted(str(member.value) for member in kind)}"
            ) from None

    def objects(self, key: str) -> list[Fields]:
        """The objects of the list at `key`."""
        value = self.fields.get(key)
        if not isinstance(value, list):
            raise ManifestError(f"{self.context}: no list {key!r}")
        return [
            Fields(item, f"{self.context}.{key}[{index}]")
            for index, item in enumerate(value)
        ]

    def version(self, key: str) -> Version:
        """The version the string at `key` writes."""
        try:
            return Version.parse(self.text(key))
        except MonitorError as error:
            raise ManifestError(f"{self.context}: {error}") from None

    def label(self, key: str, family: Family) -> RunnerLabel:
        """The runner label at `key`, which must be of `family`."""
        label = RunnerLabel.parse(self.text(key))
        if label.family is not family:
            raise ManifestError(
                f"{self.context}: {label} is not a {family.value} runner"
            )
        return label


@dataclass(frozen=True)
class GlibcEntry:
    """A distribution CI tests in its `buildpack-deps` image."""

    name: str
    distro: Distro
    version: Version
    # The image's tag, the distribution's codename.
    tag: str
    expect: Expect

    @classmethod
    def decode(cls, fields: Fields) -> GlibcEntry:
        """The entry `fields` holds."""
        name = fields.text("name")
        found = GLIBC_NAME.fullmatch(name)
        if found is None:
            raise ManifestError(
                f"{fields.context}: name {name!r} is not "
                "'<Debian|Ubuntu> <version> (<codename>)'"
            )
        distro, version, codename = found.groups()
        image = fields.text("image")
        tag = image.removeprefix(BUILDPACK_DEPS)
        if tag == image or tag != codename:
            raise ManifestError(
                f"{fields.context}: image {image!r} is not "
                f"{BUILDPACK_DEPS}{codename}"
            )
        return cls(
            name,
            Distro(distro),
            Version.parse(version),
            tag,
            fields.choice("expect", Expect),
        )


@dataclass(frozen=True)
class MuslEntry:
    """A musl target CI builds and tests on a runner."""

    name: str
    # The Rust target triple.
    target: str
    runner: RunnerLabel

    @classmethod
    def decode(cls, fields: Fields) -> MuslEntry:
        """The entry `fields` holds."""
        return cls(
            fields.text("name"),
            fields.text("target"),
            fields.label("runner", Family.UBUNTU),
        )


@dataclass(frozen=True)
class AndroidEntry:
    """An Android API level CI builds for, and the emulator's API level it
    runs on (`None` for an entry that only checks that linking fails)."""

    name: str
    mode: AndroidMode
    api: int
    run_api_opt: int | None

    @classmethod
    def decode(cls, fields: Fields) -> AndroidEntry:
        """The entry `fields` holds: a run has an emulator's API level, a
        link failure none."""
        mode = fields.choice("mode", AndroidMode)
        run_api_opt = fields.integer_opt("run_api")
        match mode:
            case AndroidMode.RUN if run_api_opt is None:
                raise ManifestError(f"{fields.context}: a run has a run_api")
            case AndroidMode.LINK_FAIL if run_api_opt is not None:
                raise ManifestError(
                    f"{fields.context}: a link failure runs nothing"
                )
            case AndroidMode.RUN | AndroidMode.LINK_FAIL:
                pass
        return cls(
            fields.text("name"), mode, fields.integer("api"), run_api_opt
        )


@dataclass(frozen=True)
class RunnerEntry:
    """A GitHub runner image CI tests on."""

    name: str
    runner: RunnerLabel

    @classmethod
    def decode(cls, fields: Fields, family: Family) -> RunnerEntry:
        """The entry `fields` holds, on a runner of `family`."""
        return cls(fields.text("name"), fields.label("runner", family))


@dataclass(frozen=True)
class BsdEntry:
    """A BSD release CI boots with its `vmactions` action."""

    name: str
    os: Bsd
    release: Version

    @classmethod
    def decode(cls, fields: Fields) -> BsdEntry:
        """The entry `fields` holds."""
        return cls(
            fields.text("name"),
            fields.choice("os", Bsd),
            fields.version("release"),
        )


@dataclass(frozen=True)
class Platforms:
    """The file's platforms: each id's versions, not yet decoded."""

    versions: Mapping[PlatformId, list[Fields]]

    @classmethod
    def decode(cls, value: object) -> Platforms:
        """The platforms of the decoded JSON `value`. A platform listed
        twice, or of an unknown id, raises `ManifestError`."""
        versions: dict[PlatformId, list[Fields]] = {}
        for platform in Fields(value, "platforms.json").objects("platforms"):
            pid = platform.choice("id", PlatformId)
            if pid in versions:
                raise ManifestError(f"platform {pid.value!r} listed twice")
            versions[pid] = platform.objects("versions")
        return cls(versions)

    def __getitem__(self, pid: PlatformId) -> list[Fields]:
        """The versions of `pid`, none when the file does not list it."""
        return self.versions.get(pid, [])


@dataclass(frozen=True)
class Manifest:
    """Every platform version CI tests, by family."""

    glibc: tuple[GlibcEntry, ...]
    musl: tuple[MuslEntry, ...]
    android: tuple[AndroidEntry, ...]
    macos: tuple[RunnerEntry, ...]
    windows: tuple[RunnerEntry, ...]
    bsd: tuple[BsdEntry, ...]

    @classmethod
    def decode(cls, value: object) -> Manifest:
        """The manifest the decoded JSON `value` holds."""
        platforms = Platforms.decode(value)
        return cls(
            tuple(GlibcEntry.decode(f) for f in platforms[PlatformId.GLIBC]),
            tuple(MuslEntry.decode(f) for f in platforms[PlatformId.MUSL]),
            tuple(
                AndroidEntry.decode(f) for f in platforms[PlatformId.ANDROID]
            ),
            tuple(
                RunnerEntry.decode(f, Family.MACOS)
                for f in platforms[PlatformId.MACOS]
            ),
            tuple(
                RunnerEntry.decode(f, Family.WINDOWS)
                for f in platforms[PlatformId.WINDOWS]
            ),
            tuple(BsdEntry.decode(f) for f in platforms[PlatformId.BSD]),
        )

    @classmethod
    def load(cls, path: Path = DEFAULT_PATH) -> Manifest:
        """The manifest in the file at `path`."""
        try:
            value: object = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ManifestError(f"{path}: {error}") from None
        return cls.decode(value)

    def runners(self) -> tuple[RunnerEntry, ...]:
        """The macOS and Windows entries."""
        return self.macos + self.windows

    def bsds(self) -> list[Bsd]:
        """The BSDs the manifest tests, in the order of `Bsd`."""
        tested = {entry.os for entry in self.bsd}
        return [os for os in Bsd if os in tested]

    def run_apis(self) -> frozenset[int]:
        """The emulators' API levels CI runs the tests on."""
        return frozenset(
            entry.run_api_opt
            for entry in self.android
            if entry.run_api_opt is not None
        )
