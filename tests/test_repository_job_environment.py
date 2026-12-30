"""The `repository` job of parts.yml installs only the dependency group `dev`.

That job runs `uv run --frozen --only-group dev python -m pytest`. Every test under tests/ must
find the modules it imports in that group, and uv.lock, which --frozen reads without checking it
against pyproject.toml, must carry the same group. The group once lacked PyYAML, which
tests/test_corpus_registration.py imports inside a function; 169 tests failed in the merge queue
with "PyYAML is not installed to read it" while every job that installs the `dev` extra passed.
scripts/workflow-python-env-gate.py does not judge imports inside functions, so this file reads
every import of tests/*.py itself.

What is read, all of it structured: every import node anywhere in tests/*.py (module level, inside
a function, inside a try), every `importorskip`, `import_module` and `__import__` call whose
module name is a literal (a name computed at run time cannot be read and is not judged);
[dependency-groups] dev of pyproject.toml; and the dev list of the root package in uv.lock.

The verdict for one top-level import name:
  * stdlib (sys.stdlib_module_names) or first party (an entry of packaging/, the directory the
    tests put on sys.path, or another file of tests/): not judged;
  * in OPTIONAL_IMPORTS: exempt, because the module is meant to be absent, and the reason is written there;
  * third party with no row in IMPORT_TO_DIST: refused as unclassified, never passed;
  * third party whose distribution the group does not supply: refused by name.
A distribution name is compared as a PEP 503 normalised name, and a requirement is read by the
PEP 508 parser, never split on `=`. An empty scan is refused as broken, and an unreadable input
fails naming the file.
"""

from __future__ import annotations

import ast
import json
import sys
import tomllib
from collections.abc import Iterable
from pathlib import Path

import pytest
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parents[1]

# Top-level import name -> the distribution that supplies it. A third-party import that is not a
# key here is refused; the rows are the real census of tests/*.py.
IMPORT_TO_DIST = {
    "hypothesis": "hypothesis",
    "jsonschema": "jsonschema",
    "packaging": "packaging",
    "pytest": "pytest",
    "yaml": "pyyaml",
}

# Top-level import name -> why a test may run without it. The real census has no such import: a
# test that skips or fails closed when a module is absent still runs in this job, because the group
# supplies the module, and that is the property under guard. A row needs a reason.
OPTIONAL_IMPORTS: dict[str, str] = {}

DYNAMIC_IMPORTERS = {"importorskip", "import_module", "__import__"}


class Refusal(Exception):
    """An input cannot be judged; the message names it. Never a pass."""


def read_toml(root: Path, relative: str) -> dict:
    try:
        return tomllib.loads((root / relative).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise Refusal(f"{relative}: cannot be read as TOML: {error}") from error


def group_requirements(pyproject: dict, group: str = "dev") -> dict[str, Requirement]:
    """The requirements of one dependency group by normalised name; an empty group is refused."""
    entries = pyproject.get("dependency-groups", {}).get(group)
    if not entries:
        raise Refusal(
            f"pyproject.toml: [dependency-groups] {group} is missing or empty: the scan read nothing"
        )
    found: dict[str, Requirement] = {}
    for entry in entries:
        if not isinstance(entry, str):
            raise Refusal(
                f"pyproject.toml: [dependency-groups] {group} holds {entry!r}, not a requirement string"
            )
        try:
            requirement = Requirement(entry)
        except InvalidRequirement as error:
            raise Refusal(
                f"pyproject.toml: [dependency-groups] {group}: {entry!r} is not a PEP 508 requirement"
            ) from error
        name = canonicalize_name(requirement.name)
        if name in found and found[name].specifier != requirement.specifier:
            raise Refusal(
                f"pyproject.toml: [dependency-groups] {group} pins {name} twice, "
                f"{found[name]} and {requirement}: a conflicting second pin"
            )
        found.setdefault(name, requirement)
    return found


def supplied_names(group: dict[str, Requirement]) -> set[str]:
    """The names a job installs: a requirement whose marker is false here installs nothing."""
    return {name for name, req in group.items() if req.marker is None or req.marker.evaluate()}


def lock_group(lock: dict, project: str, group: str = "dev") -> tuple[set[str], dict[str, SpecifierSet], dict[str, str]]:
    """From uv.lock: the root package's group names, its group specifiers, every locked version."""
    packages = lock.get("package", [])
    root = [
        p for p in packages
        if canonicalize_name(p.get("name", "")) == canonicalize_name(project)
        and "virtual" in p.get("source", {})
    ]
    if len(root) != 1:
        raise Refusal(f"uv.lock: {len(root)} root packages named {project}, expected 1")
    names = {
        canonicalize_name(d["name"]) for d in root[0].get("dev-dependencies", {}).get(group, [])
    }
    required = {
        canonicalize_name(d["name"]): SpecifierSet(d.get("specifier", ""))
        for d in root[0].get("metadata", {}).get("requires-dev", {}).get(group, [])
    }
    if not names or not required:
        raise Refusal(f"uv.lock: the {group} list of {project} is empty: the scan read nothing")
    versions = {canonicalize_name(p["name"]): p.get("version", "") for p in packages}
    return names, required, versions


def check_lock_agrees(pyproject: dict, lock: dict, group: str = "dev") -> list[str]:
    requirements = group_requirements(pyproject, group)
    names, required, versions = lock_group(lock, pyproject["project"]["name"], group)
    problems = []
    for name in sorted(set(requirements) - names):
        problems.append(f"{name}: the pyproject.toml {group} group names it, uv.lock's {group} list lacks it")
    for name in sorted(names - set(requirements)):
        problems.append(f"{name}: uv.lock's {group} list names it, the pyproject.toml {group} group lacks it")
    for name in sorted(set(requirements) & names):
        if name not in versions:
            problems.append(f"{name}: uv.lock has no package entry for it")
        if name in required and required[name] != requirements[name].specifier:
            problems.append(
                f"{name}: the group says {requirements[name].specifier}, uv.lock says {required[name]}"
            )
        try:
            locked = Version(versions.get(name, ""))
        except InvalidVersion:
            continue
        if not requirements[name].specifier.contains(locked, prereleases=True):
            problems.append(f"{name}: uv.lock holds {locked}, the group says {requirements[name].specifier}")
    return problems


def exact_pin(requirement: Requirement) -> Version | None:
    specs = list(requirement.specifier)
    if len(specs) != 1 or specs[0].operator not in ("==", "===") or "*" in specs[0].version:
        return None
    try:
        return Version(specs[0].version)
    except InvalidVersion:
        return None


def check_extra_agrees(pyproject: dict, group: str = "dev") -> list[str]:
    """A distribution in the group and in the `dev` extra resolves to one version."""
    entries = pyproject.get("project", {}).get("optional-dependencies", {}).get("dev")
    if not entries:
        raise Refusal("pyproject.toml: the dev extra is missing or empty: the scan read nothing")
    requirements = group_requirements(pyproject, group)
    problems = []
    for entry in entries:
        extra = Requirement(entry)
        name = canonicalize_name(extra.name)
        if name not in requirements:
            continue
        pin = exact_pin(requirements[name])
        if pin is None:
            problems.append(f"{name}: the group names it as {requirements[name]}, not an exact pin")
        elif not extra.specifier.contains(pin, prereleases=True):
            problems.append(f"{name}: the group pins {pin}, the dev extra asks {extra.specifier}")
    return problems


def module_names(tree: ast.AST) -> set[str]:
    """Top-level names of every import in a syntax tree, literal dynamic imports included."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and node.args:
            func = node.func
            called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            if called not in DYNAMIC_IMPORTERS:
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                found.add(first.value.split(".")[0])
            elif isinstance(first, ast.JoinedStr) and first.values:
                head = first.values[0]
                # f"pkg.{name}": the text before the first dot is the whole top-level name.
                if isinstance(head, ast.Constant) and isinstance(head.value, str) and "." in head.value:
                    found.add(head.value.split(".")[0])
    return found


def scan_tests(root: Path) -> dict[str, set[str]]:
    """Top-level import name -> the test files that import it."""
    files = sorted((root / "tests").glob("*.py"))
    if not files:
        raise Refusal("tests/: no test file found: the scan read nothing")
    found: dict[str, set[str]] = {}
    for path in files:
        relative = path.relative_to(root).as_posix()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
        except (OSError, UnicodeDecodeError) as error:
            raise Refusal(f"{relative}: cannot be read as UTF-8: {error}") from error
        except (SyntaxError, ValueError) as error:
            raise Refusal(f"{relative}: is not valid Python: {error}") from error
        for name in module_names(tree):
            found.setdefault(name, set()).add(relative)
    if not found:
        raise Refusal("tests/: no import found in any test file: the scan read nothing")
    return found


def first_party_names(root: Path) -> set[str]:
    """What the tests can import from the checkout: the entries of packaging/ (which they put on
    sys.path) and the other files of tests/. A directory named packaging at the root is NOT
    first party: `from packaging.version import Version` is the third-party library."""
    names = {path.stem for path in (root / "tests").glob("*.py")}
    directory = root / "packaging"
    if directory.is_dir():
        names.update(p.stem for p in directory.iterdir() if p.is_dir() or p.suffix == ".py")
    return names


def classify(name: str, first_party: set[str]) -> str:
    if name in sys.stdlib_module_names:
        return "stdlib"
    return "first-party" if name in first_party else "third-party"


def check_imports(
    imports: dict[str, set[str]],
    first_party: set[str],
    supplied: set[str],
    table: dict[str, str] = IMPORT_TO_DIST,
    optional: dict[str, str] = OPTIONAL_IMPORTS,
) -> list[str]:
    problems = []
    for name in sorted(imports):
        if classify(name, first_party) != "third-party":
            continue
        where = ", ".join(sorted(imports[name]))
        if name in optional:
            if not optional[name].strip():
                problems.append(f"import {name!r} ({where}) is exempt with no reason")
            continue
        if name not in table:
            problems.append(f"unclassified import {name!r} ({where}): add a row to IMPORT_TO_DIST")
        elif canonicalize_name(table[name]) not in supplied:
            problems.append(
                f"import {name!r} ({where}) needs {table[name]}, which the dev group does not supply"
            )
    for name in sorted(set(optional) - set(imports)):
        problems.append(f"exempt import {name!r} is imported by no test: delete its row")
    return problems


def environment_problems(
    root: Path,
    table: dict[str, str] = IMPORT_TO_DIST,
    optional: dict[str, str] = OPTIONAL_IMPORTS,
) -> list[str]:
    pyproject = read_toml(root, "pyproject.toml")
    lock = read_toml(root, "uv.lock")
    supplied = supplied_names(group_requirements(pyproject))
    imports = scan_tests(root)
    return [
        *check_imports(imports, first_party_names(root), supplied, table, optional),
        *check_lock_agrees(pyproject, lock),
        *check_extra_agrees(pyproject),
    ]


# ---------------------------------------------------------------- synthetic trees


def _quoted(items: Iterable[str]) -> str:
    return "[" + ", ".join(json.dumps(item) for item in items) + "]"


def lock_text(group: Iterable[str], extra_names: Iterable[str] = (), drop: Iterable[str] = ()) -> str:
    """A minimal uv.lock for a project named demo whose dev group is `group`."""
    requirements = [Requirement(entry) for entry in group]
    dropped = {canonicalize_name(n) for n in drop}
    kept = [r for r in requirements if canonicalize_name(r.name) not in dropped]
    names = [canonicalize_name(r.name) for r in kept] + [canonicalize_name(n) for n in extra_names]
    lines = ['version = 1', '', '[[package]]', 'name = "demo"', 'version = "0"',
             'source = { virtual = "." }', '', '[package.dev-dependencies]', 'dev = [']
    lines += [f'    {{ name = "{n}" }},' for n in names]
    lines += [']', '', '[package.metadata.requires-dev]', 'dev = [']
    for requirement in kept:
        lines.append(
            f'    {{ name = "{canonicalize_name(requirement.name)}", specifier = "{requirement.specifier}" }},'
        )
    lines += [']', '']
    for requirement in requirements:
        pin = exact_pin(requirement)
        lines += ['[[package]]', f'name = "{canonicalize_name(requirement.name)}"',
                  f'version = "{pin or "1.0"}"', '']
    return "\n".join(lines)


def write_tree(
    root: Path,
    tests: dict[str, str],
    group: Iterable[str] = ("pyyaml==6.0.3",),
    extra: Iterable[str] = ("pyyaml>=6",),
    lock: str | None = None,
    packaging: Iterable[str] = ("run_vectors.py",),
) -> Path:
    group = list(group)
    (root / "tests").mkdir(parents=True, exist_ok=True)
    for name, text in tests.items():
        (root / "tests" / name).write_text(text, encoding="utf-8")
    (root / "packaging").mkdir(exist_ok=True)
    for entry in packaging:
        target = root / "packaging" / entry
        if entry.endswith(".py"):
            target.write_text("", encoding="utf-8")
        else:
            target.mkdir(exist_ok=True)
    (root / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0"\n\n[project.optional-dependencies]\n'
        f"dev = {_quoted(extra)}\n\n[dependency-groups]\ndev = {_quoted(group)}\n",
        encoding="utf-8",
    )
    (root / "uv.lock").write_text(lock if lock is not None else lock_text(group), encoding="utf-8")
    return root


YAML_IN_A_FUNCTION = "def read():\n    import yaml\n    return yaml\n"


# ---------------------------------------------------------------- the tests


@pytest.mark.parametrize(
    ("group", "satisfied"),
    [
        (["typing-extensions==4.0"], True),
        (["Typing_Extensions==4.0"], True),
        (["TYPING.EXTENSIONS==4.0"], True),
        (["typing__-.extensions==4.0"], True),
        (["types-typing-extensions==4.0"], False),
        (["typing-extension==4.0"], False),
        (["typingextensions==4.0"], False),
        (["typing-extensions2==4.0"], False),
    ],
)
def test_a_distribution_name_is_compared_normalised_and_types_stubs_do_not_count(
    tmp_path: Path, group: list[str], satisfied: bool
) -> None:
    write_tree(tmp_path, {"test_a.py": "import typing_extensions\n"}, group=group, extra=group)
    table = {"typing_extensions": "Typing_Extensions"}
    found = check_imports(
        scan_tests(tmp_path), first_party_names(tmp_path),
        supplied_names(group_requirements(read_toml(tmp_path, "pyproject.toml"))), table, {},
    )
    assert (found == []) is satisfied
    if not satisfied:
        assert "typing_extensions" in found[0]


def test_types_pyyaml_never_satisfies_an_import_of_yaml(tmp_path: Path) -> None:
    write_tree(tmp_path, {"test_a.py": YAML_IN_A_FUNCTION}, group=["types-PyYAML==6.0.12"], extra=["pyyaml>=6"])
    problems = environment_problems(tmp_path)
    assert any("'yaml'" in p and "pyyaml" in p for p in problems), problems


@pytest.mark.parametrize(
    ("entry", "supplied"),
    [
        ("pyyaml == 6.0.3", True),
        ("PyYAML==6.0.3", True),
        ("pyyaml[extras]==6.0.3", True),
        ("pyyaml==6.0.3 ; python_version >= '3.11'", True),
        ('pyyaml ==6.0.3;python_full_version>"3.0"', True),
        ("pyyaml==6.0.3 ; python_version < '3'", False),
        ("pyyaml==6.0.3 ; sys_platform == 'no-such-platform'", False),
    ],
)
def test_a_group_requirement_with_spaces_extras_or_a_marker_is_read_by_the_pep_508_parser(
    tmp_path: Path, entry: str, supplied: bool
) -> None:
    write_tree(tmp_path, {"test_a.py": YAML_IN_A_FUNCTION}, group=[entry], extra=["pyyaml>=6"])
    group = group_requirements(read_toml(tmp_path, "pyproject.toml"))
    assert list(group) == ["pyyaml"]
    assert (supplied_names(group) == {"pyyaml"}) is supplied
    problems = check_imports(scan_tests(tmp_path), first_party_names(tmp_path), supplied_names(group))
    assert (problems == []) is supplied
    # A split on "=" would read "pyyaml " or "pyyaml[extras]" and judge the group wrong.
    assert group["pyyaml"].name.lower() == "pyyaml"


@pytest.mark.parametrize(
    "bad", ['["not a requirement!!"]', '["pyyaml==1.0 and more"]', '[{ include-group = "other" }]']
)
def test_a_group_entry_that_is_not_a_requirement_is_refused(tmp_path: Path, bad: str) -> None:
    write_tree(tmp_path, {"test_a.py": YAML_IN_A_FUNCTION})
    text = (tmp_path / "pyproject.toml").read_text(encoding="utf-8")
    changed = text.replace('dev = ["pyyaml==6.0.3"]', f"dev = {bad}")
    assert changed != text
    (tmp_path / "pyproject.toml").write_text(changed, encoding="utf-8")
    with pytest.raises(Refusal, match=r"pyproject\.toml: \[dependency-groups\] dev"):
        group_requirements(read_toml(tmp_path, "pyproject.toml"))


def test_group_order_and_repeated_imports_do_not_change_the_verdict(tmp_path: Path) -> None:
    entries = ["jsonschema==4.26.0", "pyyaml==6.0.3", "pytest==9.2.0"]
    extra = ["pyyaml>=6", "pytest>=8", "jsonschema>=4"]
    tests = {
        "test_a.py": "import yaml\nimport pytest\nimport jsonschema\n" + YAML_IN_A_FUNCTION * 3,
        "test_b.py": "import yaml\nimport yaml\nfrom yaml import safe_load\n",
    }
    verdicts = []
    for order in (entries, entries[::-1], entries + entries, [entries[1], *entries]):
        root = tmp_path / str(len(verdicts))
        root.mkdir()
        write_tree(root, tests, group=order, extra=extra, lock=lock_text(entries))
        verdicts.append(environment_problems(root))
    assert verdicts == [[], [], [], []]
    # The group without its one pyyaml entry is refused in every order, repeated or not.
    without = [entries[0], entries[2]]
    for position, order in enumerate((without, without[::-1], [*without, *without])):
        root = tmp_path / f"refused{position}"
        root.mkdir()
        write_tree(root, tests, group=order, extra=extra, lock=lock_text(order))
        assert any("needs pyyaml" in p for p in environment_problems(root))
    # A repeated name with a different pin is a conflict, never a quiet first-wins.
    conflict = tmp_path / "conflict"
    conflict.mkdir()
    write_tree(conflict, tests, group=["pyyaml==6.0.3", "pyyaml==5.4.1"], extra=extra)
    with pytest.raises(Refusal, match="pyyaml twice"):
        environment_problems(conflict)


@pytest.mark.parametrize("empty", ["no-test-files", "no-import", "empty-group", "no-group", "empty-lock-list", "empty-extra"])
def test_an_empty_scan_is_refused_as_broken(tmp_path: Path, empty: str) -> None:
    tests = {"test_a.py": "x = 1\n"} if empty == "no-import" else {"test_a.py": YAML_IN_A_FUNCTION}
    group = [] if empty == "empty-group" else ["pyyaml==6.0.3"]
    extra = [] if empty == "empty-extra" else ["pyyaml>=6"]
    lock = None
    if empty == "empty-lock-list":
        lock = lock_text(["pyyaml==6.0.3"], drop=["pyyaml"])
    write_tree(tmp_path, {} if empty == "no-test-files" else tests, group=group, extra=extra, lock=lock)
    if empty == "no-group":
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "demo"\nversion = "0"\n[project.optional-dependencies]\ndev = ["pyyaml>=6"]\n',
            encoding="utf-8",
        )
    with pytest.raises(Refusal, match="read nothing"):
        environment_problems(tmp_path)


def test_the_lock_and_the_pyproject_group_must_name_the_same_distributions(tmp_path: Path) -> None:
    group = ["jsonschema==4.26.0", "pyyaml==6.0.3"]
    tests = {"test_a.py": "import yaml\nimport jsonschema\n"}
    extra = ["pyyaml>=6", "jsonschema>=4"]
    write_tree(tmp_path / "ok", tests, group=group, extra=extra)
    assert environment_problems(tmp_path / "ok") == []
    # The pyproject group gained PyYAML and uv.lock was not regenerated: uv run --frozen would not notice.
    write_tree(tmp_path / "stale", tests, group=group, extra=extra, lock=lock_text(group, drop=["pyyaml"]))
    problems = environment_problems(tmp_path / "stale")
    assert any("pyyaml" in p and "lock" in p and "lacks it" in p for p in problems), problems
    # The lock names a distribution the group no longer does.
    write_tree(tmp_path / "extra", tests, group=group, extra=extra, lock=lock_text(group, extra_names=["ruff"]))
    assert any("ruff" in p and "group lacks it" in p for p in environment_problems(tmp_path / "extra"))
    # The pin moved in pyproject.toml and the lock still says the old one.
    old = lock_text(["jsonschema==4.26.0", "pyyaml==6.0.2"])
    write_tree(tmp_path / "pin", tests, group=group, extra=extra, lock=old)
    assert any("pyyaml" in p and "6.0.2" in p for p in environment_problems(tmp_path / "pin"))
    # The root package is the one that carries the group: a lock without it is refused.
    other = lock_text(group).replace('source = { virtual = "." }', 'source = { registry = "x" }')
    write_tree(tmp_path / "noroot", tests, group=group, extra=extra, lock=other)
    with pytest.raises(Refusal, match=r"uv\.lock: 0 root packages"):
        environment_problems(tmp_path / "noroot")


def test_an_unreadable_input_fails_naming_the_file(tmp_path: Path) -> None:
    def broken(name: str, make) -> None:
        root = tmp_path / name
        root.mkdir()
        write_tree(root, {"test_a.py": YAML_IN_A_FUNCTION})
        make(root)

    cases = {
        "pyproject.toml": [
            ("pyproject-missing", lambda r: (r / "pyproject.toml").unlink()),
            ("pyproject-notoml", lambda r: (r / "pyproject.toml").write_text("= nope", encoding="utf-8")),
            ("pyproject-binary", lambda r: (r / "pyproject.toml").write_bytes(b"\xff\xfe\x00")),
        ],
        "uv.lock": [
            ("lock-missing", lambda r: (r / "uv.lock").unlink()),
            ("lock-notoml", lambda r: (r / "uv.lock").write_text("[[", encoding="utf-8")),
        ],
        r"tests/test_a\.py": [
            ("test-binary", lambda r: (r / "tests" / "test_a.py").write_bytes(b"\xff\xfe import yaml")),
            ("test-notpython", lambda r: (r / "tests" / "test_a.py").write_text("def (:\n", encoding="utf-8")),
            ("test-nullbyte", lambda r: (r / "tests" / "test_a.py").write_bytes(b"import yaml\x00\n")),
        ],
    }
    for expected, makers in cases.items():
        for name, make in makers:
            broken(name, make)
            with pytest.raises(Refusal, match=expected):
                environment_problems(tmp_path / name)


def test_every_third_party_import_of_tests_is_in_the_dev_group() -> None:
    imports = scan_tests(ROOT)
    first_party = first_party_names(ROOT)
    third_party = {n for n in imports if classify(n, first_party) == "third-party"}
    # The census is real, not vacuous: the import that broke the queue is read, the library that
    # shares its name with the repository's packaging/ directory is third party, and the rail is not.
    assert "yaml" in third_party
    assert "packaging" in third_party
    assert {"run_vectors", "agent_evidence_vectors"} <= first_party
    assert third_party <= set(IMPORT_TO_DIST) | set(OPTIONAL_IMPORTS), sorted(third_party)
    assert environment_problems(ROOT) == []


def test_the_dev_group_pins_pyyaml_at_the_locked_version() -> None:
    pyproject = read_toml(ROOT, "pyproject.toml")
    group = group_requirements(pyproject)
    assert "pyyaml" in group, "the repository job installs only the dev group, and tests import yaml"
    pin = exact_pin(group["pyyaml"])
    assert pin is not None, f"the group names pyyaml as {group['pyyaml']}, not an exact pin"
    lock = read_toml(ROOT, "uv.lock")
    _, required, versions = lock_group(lock, pyproject["project"]["name"])
    assert Version(versions["pyyaml"]) == pin, "uv.lock holds another pyyaml than the group pins"
    assert required["pyyaml"] == group["pyyaml"].specifier
    # The one cause, replayed on the real files: the same group without PyYAML is refused naming yaml.
    entries = [e for e in pyproject["dependency-groups"]["dev"] if canonicalize_name(Requirement(e).name) != "pyyaml"]
    assert len(entries) == len(pyproject["dependency-groups"]["dev"]) - 1
    without = {**pyproject, "dependency-groups": {"dev": entries}}
    problems = check_imports(
        scan_tests(ROOT), first_party_names(ROOT), supplied_names(group_requirements(without))
    )
    assert any("'yaml'" in p and "pyyaml" in p for p in problems), problems
    assert any("pyyaml" in p for p in check_lock_agrees(without, lock)), "the stale lock goes unseen"


def test_a_third_party_import_with_no_table_row_is_refused_by_name(tmp_path: Path) -> None:
    sources = {
        "module level": "import numpy\n",
        "from import": "from numpy.linalg import norm\n",
        "in a function": "def f():\n    import numpy\n",
        "in a try": "try:\n    import numpy\nexcept ImportError:\n    numpy = None\n",
        "importorskip": 'import pytest\n\ndef test_a():\n    pytest.importorskip("numpy.linalg")\n',
        "import_module": 'import importlib\nimportlib.import_module("numpy")\n',
        "dunder import": '__import__("numpy")\n',
        "prefixed f-string": 'import importlib\nname = "x"\nimportlib.import_module(f"numpy.{name}")\n',
    }
    for label, source in sources.items():
        root = tmp_path / label.replace(" ", "-")
        root.mkdir()
        # numpy is in the group: the refusal is for the missing table row, not for the group.
        write_tree(root, {"test_a.py": source}, group=["numpy==2.1.0", "pytest==9.2.0"], extra=["numpy>=2.1"])
        problems = environment_problems(root)
        assert any("unclassified import 'numpy'" in p and "tests/test_a.py" in p for p in problems), (label, problems)


def test_an_import_computed_at_run_time_or_relative_is_not_judged(tmp_path: Path) -> None:
    source = "import importlib\nfrom . import sibling\nname = 'x'\nimportlib.import_module(name)\nimportlib.import_module(f'{name}.y')\n"
    write_tree(tmp_path, {"test_a.py": source})
    assert environment_problems(tmp_path) == []


def test_a_directory_named_packaging_does_not_make_the_library_first_party(tmp_path: Path) -> None:
    source = "from packaging.version import Version\nimport run_vectors\nimport agent_evidence_vectors.x\n"
    write_tree(
        tmp_path, {"test_a.py": source}, group=["pyyaml==6.0.3"], extra=["pyyaml>=6"],
        packaging=("run_vectors.py", "agent_evidence_vectors"),
    )
    assert classify("packaging", first_party_names(tmp_path)) == "third-party"
    assert classify("run_vectors", first_party_names(tmp_path)) == "first-party"
    problems = environment_problems(tmp_path)
    assert len(problems) == 1 and "'packaging'" in problems[0], problems
    # An entry of a directory the tests do not put on sys.path is not first party either.
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "helper.py").write_text("", encoding="utf-8")
    (tmp_path / "tests" / "test_b.py").write_text("import helper\n", encoding="utf-8")
    assert any("unclassified import 'helper'" in p for p in environment_problems(tmp_path))


def test_an_import_absent_on_purpose_needs_a_named_reason(tmp_path: Path) -> None:
    source = 'import pytest\n\ndef test_a():\n    yaml = pytest.importorskip("yaml")\n'
    group = ["pytest==9.2.0"]
    write_tree(tmp_path, {"test_a.py": source}, group=group, extra=["pytest>=8"])
    table = {"pytest": "pytest", "yaml": "pyyaml"}
    # A skip that fires when the module is absent hides the defect: the import counts as required.
    assert any("needs pyyaml" in p for p in environment_problems(tmp_path, table, {}))
    # Exempt by name, with a reason: passes.
    reasons = {"yaml": "the test runs under the extra only and says so"}
    assert environment_problems(tmp_path, table, reasons) == []
    # Exempt with no reason, or for an import no test makes any more: refused.
    assert any("exempt with no reason" in p for p in environment_problems(tmp_path, table, {"yaml": " "}))
    stale = {**reasons, "cbor2": "gone"}
    assert any("'cbor2' is imported by no test" in p for p in environment_problems(tmp_path, table, stale))
    # The real list holds no exemption without a reason.
    assert all(reason.strip() for reason in OPTIONAL_IMPORTS.values())


@pytest.mark.parametrize(
    ("group_pin", "extra_spec", "problem"),
    [
        ("pyyaml==6.0.3", "pyyaml>=6", None),
        ("pyyaml==6.0.3", "pyyaml==6.0.3", None),
        ("pyyaml==6.0.3", "pyyaml>=6,<7", None),
        ("pyyaml==6.0.2", "pyyaml>=6.0.3", "pins 6.0.2"),
        ("pyyaml==5.4.1", "pyyaml>=6", "pins 5.4.1"),
        ("pyyaml>=6", "pyyaml>=6", "not an exact pin"),
        ("pyyaml==6.*", "pyyaml>=6", "not an exact pin"),
    ],
)
def test_the_group_pin_satisfies_the_extra_specifier(
    tmp_path: Path, group_pin: str, extra_spec: str, problem: str | None
) -> None:
    write_tree(tmp_path, {"test_a.py": YAML_IN_A_FUNCTION}, group=[group_pin], extra=[extra_spec])
    problems = check_extra_agrees(read_toml(tmp_path, "pyproject.toml"))
    if problem is None:
        assert problems == []
    else:
        assert len(problems) == 1 and "pyyaml" in problems[0] and problem in problems[0], problems
