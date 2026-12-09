"""The interpreter a bare `uv run` or a cluster job uses is the one the repository is checked against.

`uv` and the cluster runner both read `.python-version`; with none, the runner took the floor
of `requires-python`, and a job that regenerates the derived files died at once on the
generator's own refusal to run under anything but CPython 3.13. The pin must agree with the
interpreter the type check and the linter are configured for, and must be one the package
declares it supports.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _pyproject() -> dict:
    return tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def _pin() -> str:
    return (REPO / ".python-version").read_text(encoding="utf-8").strip()


def _minor(version: str) -> tuple[int, int]:
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.\d+)?", version)
    assert match, f"not a CPython version: {version!r}"
    return int(match.group(1)), int(match.group(2))


def test_the_pin_is_one_version_line() -> None:
    text = (REPO / ".python-version").read_text(encoding="utf-8")
    assert text.count("\n") == 1 and _minor(text.strip())


def test_the_pin_is_the_interpreter_the_checks_are_configured_for() -> None:
    config = _pyproject()
    major, minor = _minor(_pin())
    assert _minor(config["tool"]["mypy"]["python_version"]) == (major, minor)
    assert config["tool"]["ruff"]["target-version"] == f"py{major}{minor}"


def test_the_pin_satisfies_requires_python() -> None:
    floor = re.fullmatch(r">=\s*(\d+\.\d+)(?:\.\d+)?", _pyproject()["project"]["requires-python"])
    assert floor, "requires-python is no longer a plain floor; teach this test the new form"
    assert _minor(_pin()) >= _minor(floor.group(1))


def test_a_malformed_version_is_not_read_as_one() -> None:
    try:
        _minor("three")
    except AssertionError:
        return
    raise AssertionError("a malformed version was read as a version")
