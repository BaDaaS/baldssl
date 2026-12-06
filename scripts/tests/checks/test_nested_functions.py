"""Functions, lambdas and classes at the top level, never inside a function."""

from pathlib import Path

from conftest import load

nested_functions = load("checks/nested_functions")


def lines(tmp_path: Path, source: str) -> list[int]:
    path = tmp_path / "module.py"
    path.write_text(source, encoding="utf-8")
    return [int(e.split(":")[1]) for e in nested_functions.check(str(path))]


def test_top_level_definitions_and_methods_are_fine(tmp_path: Path) -> None:
    source = """KEY = lambda x: x


def f(x):
    return sorted(x, key=KEY)


class C:
    def m(self):
        return 1

    class Inner:
        def n(self):
            return 2
"""
    assert lines(tmp_path, source) == []


def test_reports_a_function_inside_a_function(tmp_path: Path) -> None:
    source = """def f():
    def g():
        return 1
    return g
"""
    assert lines(tmp_path, source) == [2]


def test_reports_a_function_inside_a_method(tmp_path: Path) -> None:
    source = """class C:
    def m(self):
        async def g():
            return 1
        return g
"""
    assert lines(tmp_path, source) == [3]


def test_reports_a_lambda_inside_a_function(tmp_path: Path) -> None:
    source = """def f(xs):
    return sorted(xs, key=lambda x: -x)
"""
    assert lines(tmp_path, source) == [2]


def test_reports_a_class_inside_a_function_but_not_its_methods(
    tmp_path: Path,
) -> None:
    source = """def f():
    class C:
        def m(self):
            return 1
    return C
"""
    assert lines(tmp_path, source) == [2]


def test_reports_each_level_of_a_nesting(tmp_path: Path) -> None:
    source = """def f():
    def g():
        return lambda: 1
    return g
"""
    assert lines(tmp_path, source) == [2, 3]


def test_decorators_and_defaults_are_outside_the_body(tmp_path: Path) -> None:
    source = """import pytest


@pytest.mark.parametrize("x", [1], ids=lambda x: str(x))
def test(x, key=lambda y: y):
    return key(x)
"""
    assert lines(tmp_path, source) == []
