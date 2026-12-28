"""The libraries never reach the operating system or the command line."""

from typing import Any

from conftest import load

check_layers = load("checks/layers")


def package(name: str, *deps: str, kind: str | None = None) -> dict[str, Any]:
    return {
        "name": name,
        "dependencies": [{"name": d, "kind": kind} for d in deps],
    }


def test_a_library_on_another_library_is_fine() -> None:
    metadata = {
        "packages": [
            package("baldssl-core"),
            package("baldssl-math", "baldssl-core"),
            package("baldssl-crypto", "baldssl-math", "baldssl-core"),
            package("baldssl-os", "baldssl-crypto"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == []


def test_reaching_the_os_through_another_crate_is_caught() -> None:
    metadata = {
        "packages": [
            package("baldssl-core"),
            package("baldssl-os", "baldssl-core"),
            package("helper", "baldssl-os"),
            package("baldssl-pkey", "helper"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == [
        "baldssl-pkey depends on baldssl-os"
    ]


def test_command_crates_and_the_cli_are_edges() -> None:
    metadata = {
        "packages": [
            package("baldssl-cli"),
            package("baldssl-cmd-x509", "baldssl-cli"),
            package("baldssl-x509", "baldssl-cmd-x509"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == [
        "baldssl-x509 depends on baldssl-cli",
        "baldssl-x509 depends on baldssl-cmd-x509",
    ]


def test_a_library_on_a_later_layer_is_caught() -> None:
    metadata = {
        "packages": [
            package("baldssl-core"),
            package("baldssl-crypto", "baldssl-core"),
            package("baldssl-math", "baldssl-crypto"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == [
        "baldssl-math depends on baldssl-crypto"
    ]


def test_a_cycle_between_libraries_is_caught() -> None:
    metadata = {
        "packages": [
            package("baldssl-math", "baldssl-crypto"),
            package("baldssl-crypto", "baldssl-math"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == [
        "baldssl-crypto depends on baldssl-crypto",
        "baldssl-math depends on baldssl-crypto",
        "baldssl-math depends on baldssl-math",
    ]


def test_dev_dependencies_do_not_count() -> None:
    metadata = {
        "packages": [
            package("baldssl-os"),
            package("baldssl-crypto", "baldssl-os", kind="dev"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == []


def test_reachable_follows_cycles_without_looping() -> None:
    graph = {"a": {"b"}, "b": {"a", "c"}, "c": set()}
    assert check_layers.reachable(graph, "a") == {"a", "b", "c"}


def test_the_facade_on_the_libraries_and_the_os_is_fine() -> None:
    metadata = {
        "packages": [
            package("baldssl-core"),
            package("baldssl-os", "baldssl-core"),
            package("baldssl-x509", "baldssl-core"),
            package("baldssl", "baldssl-x509", "baldssl-os"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == []


def test_the_facade_on_the_command_line_is_caught() -> None:
    metadata = {
        "packages": [
            package("baldssl-cli"),
            package("baldssl-cmd-x509", "baldssl-cli"),
            package("baldssl", "baldssl-cmd-x509"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == [
        "baldssl depends on baldssl-cli",
        "baldssl depends on baldssl-cmd-x509",
    ]


def test_a_library_on_the_facade_is_caught() -> None:
    metadata = {
        "packages": [
            package("baldssl"),
            package("baldssl-x509", "baldssl"),
        ]
    }
    graph = check_layers.dependencies(metadata)
    assert check_layers.violations(graph) == ["baldssl-x509 depends on baldssl"]
