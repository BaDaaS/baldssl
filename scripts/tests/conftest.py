"""What the tests share: the scripts under test, loaded by path (several
have hyphens in their names, so they are not importable as modules); the
interop harness, a package imported as `interop`; and the fake OpenSSL
and baldssl programs of `fakes/`, configured per test."""

import importlib.util
import json
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent
# The interop harness (scripts/interop) is imported as `interop`.
sys.path.insert(0, str(SCRIPTS))
# The checks that read Rust import `rust_source` from their directory, as
# they do when run.
sys.path.insert(0, str(SCRIPTS / "checks"))

from interop.tools import Pair, Tool, probe  # noqa: E402 - needs the path above


def load(name: str) -> ModuleType:
    """The script `scripts/<name>.py` as a module."""
    spec = importlib.util.spec_from_file_location(
        name.replace("/", "_"), SCRIPTS / f"{name}.py"
    )
    if spec is None or spec.loader is None:
        raise ImportError(name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# The fake programs (scripts/tests/fakes), which stand for OpenSSL and
# baldssl.
FAKES = Path(__file__).resolve().parent / "fakes"
# What the fake OpenSSL and a fake baldssl built for its line print for
# `version`.
OPENSSL_VERSION = "OpenSSL 3.5.9 29 Sep 2026"


def baldssl_version(feature: str = "openssl-3-5") -> str:
    """What a baldssl built with `feature` prints for `version`."""
    return f"baldssl 0.1.0 (feature {feature})"


def fake_program(
    directory: Path, name: str, fake: str = "fake_tool", /, **config: object
) -> Path:
    """The fake `scripts/tests/fakes/<fake>.py`, copied as the executable
    `directory/name` with `config` as its `.json` (see each fake for what it
    reads)."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    shutil.copyfile(FAKES / f"{fake}.py", path)
    path.chmod(0o755)
    path.with_name(name + ".json").write_text(json.dumps(config))
    return path


def fake_pair(directory: Path, **baldssl: object) -> Pair:
    """A fake OpenSSL 3.5.9 and a fake baldssl built for its line, in
    `directory`; `baldssl` sets how the baldssl differs (`fakes/fake_tool.py`
    lists the settings), and without it the two behave alike."""
    openssl = fake_program(directory, "openssl", version=OPENSSL_VERSION)
    b = fake_program(
        directory, "baldssl", **{"version": baldssl_version(), **baldssl}
    )
    return probe(Tool.at("openssl", str(openssl)), Tool.at("baldssl", str(b)))


@pytest.fixture
def pair(tmp_path: Path) -> Pair:
    """A fake OpenSSL 3.5.9 and a fake baldssl built for its line, which
    behave alike."""
    return fake_pair(tmp_path / "bin")
