"""The owner-checks corpus regenerates, every guard of its reader is forced by a member,
and input the reader cannot read gets no decision."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import check_vectors as reader  # noqa: E402
import gen_vectors as generator  # noqa: E402

SOURCE = ROOT / "check_vectors.py"


def _mutant(name: str, old: str, new: str) -> ModuleType:
    source = SOURCE.read_text(encoding="utf-8")
    assert source.count(old) == 1, f"{name}: the original text must occur once"
    spec = importlib.util.spec_from_loader(f"owner_checks_mutant_{abs(hash(name))}", loader=None)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(SOURCE)
    sys.modules[spec.name] = module
    exec(compile(source.replace(old, new), str(SOURCE), "exec"), module.__dict__)  # noqa: S102
    return module


# One mutant per guard: each is a reader a permissive implementation might write.
MUTANTS = [
    ("last read counts as verification",
     'counting = [c for c in checks if c["first"] <= at < c["expires"]]',
     'counting = [c for c in checks if min(c["first"], c["lastRead"]) <= at < c["expires"]]'),
    ("a check counts at its expiry",
     'counting = [c for c in checks if c["first"] <= at < c["expires"]]',
     'counting = [c for c in checks if c["first"] <= at <= c["expires"]]'),
    ("a check counts before it was verified",
     'counting = [c for c in checks if c["first"] <= at < c["expires"]]',
     'counting = [c for c in checks if at < c["expires"]]'),
    ("principals compared before the window",
     '    counting = [c for c in checks if c["first"] <= at < c["expires"]]\n',
     '    if checks[0]["principal"] != pinned:\n        return "mismatch"\n'
     '    counting = [c for c in checks if c["first"] <= at < c["expires"]]\n'),
    ("github binds on the login",
     '    return (_domain(account.get("host"), f"{what}.host"),\n'
     '            _account_id(account.get("id"), f"{what}.id"))',
     '    return account.get("login")'),
    ("github ignores the host",
     '    return (_domain(account.get("host"), f"{what}.host"),\n'
     '            _account_id(account.get("id"), f"{what}.id"))',
     '    return _account_id(account.get("id"), f"{what}.id")'),
    ("email lowercased whole", 'return f"{local}@{_domain(domain.lower(), what)}"',
     'return f"{local.lower()}@{_domain(domain.lower(), what)}"'),
    ("email domain compared as written", 'return f"{local}@{_domain(domain.lower(), what)}"',
     'return text'),
    ("block subject ignored",
     '    if _subject(block.get("subject"), "block subject") != subject:',
     '    if False:'),
    ("pin not required", '    if digest is None:\n        return "owner_block_not_pinned"',
     '    if digest is None and False:\n        return "owner_block_not_pinned"'),
    ("pin not compared", '    if held is None or _sha(held) != digest:', '    if held is None:'),
    ("absent read as contradicted", '    if not checks:\n        return "absent"',
     '    if not checks:\n        return "mismatch"'),
    ("could-not-check before refutation", '    if "mismatch" in kinds.values():',
     '    if "mismatch" in kinds.values() and all(v != "expired" for v in kinds.values()):'),
]

ID_MUTANTS = [
    ("a boolean id accepted", "if type(value) is not int or not 0 < value < MAX_ID:",
     "if not isinstance(value, int) or not 0 < value < MAX_ID:", True),
    ("an id of 2^53 accepted", "if type(value) is not int or not 0 < value < MAX_ID:",
     "if type(value) is not int or not 0 < value <= MAX_ID:", 2**53),
    ("a fractional id accepted", "if type(value) is not int or not 0 < value < MAX_ID:",
     "if not isinstance(value, (int, float)) or not 0 < value < MAX_ID:", 48213907.0),
]


def _write(tmp_path: Path, case: dict, block: dict | None) -> Path:  # type: ignore[type-arg]
    directory = tmp_path / "case"
    directory.mkdir()
    if block is not None:
        held = generator._json(block)
        (directory / "owner-block.json").write_bytes(held)
        case = {**case, "ownerBlockSha256": generator._sha(held)}
    (directory / "case.json").write_text(json.dumps(case), encoding="utf-8")
    return directory / "case.json"


def _required(value: object) -> dict:  # type: ignore[type-arg]
    """A case whose assessment states ``value`` as its required list."""
    case = _case()
    case["assessment"]["required"] = value
    return case


def _case(required: list[str] | None = None,
          **assessment: object) -> dict:  # type: ignore[type-arg]
    required = required or ["github"]
    return {"assessment": {"at": generator.AT, "subject": generator.SUBJECT,
                           "required": required,
                           "expected": {k: generator.EXPECTED[k] for k in required},
                           **assessment}, "ownerBlock": "owner-block.json"}


class TestOwnerChecksCorpus:
    def test_regeneration_is_byte_identical(self, tmp_path: Path) -> None:
        generator.generate(tmp_path)
        committed = {p.relative_to(ROOT): p.read_bytes()
                     for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
                     if p.is_file()}
        regenerated = {p.relative_to(tmp_path): p.read_bytes()
                       for p in tmp_path.rglob("*") if p.is_file()}
        assert regenerated == committed

    def test_reference_reader_agrees_with_every_case(self) -> None:
        answered, errors = reader.check()
        assert errors == []
        assert answered == len(generator.cases())

    def test_digest_recomputes(self) -> None:
        manifest = json.loads((ROOT / "MANIFEST.json").read_text("utf-8"))
        assert generator.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]

    def test_every_decision_and_reason_is_present(self) -> None:
        entries = json.loads((ROOT / "MANIFEST.json").read_text("utf-8"))["vectors"]
        assert {e["expected"]["decision"] for e in entries} == set(reader.EXIT_FOR)
        reasons = {e["expected"]["reason"] for e in entries}
        assert {*reader.REASON_FOR.values(), "owner_block_not_pinned", "owner_block_unavailable",
                "owner_block_subject_mismatch", "owner_principal_mismatch",
                "owner_checks_in_force"} == reasons

    def test_external_contract_round_trips(self, tmp_path: Path) -> None:
        answered, errors = reader.check(f"{sys.executable} {SOURCE}")
        assert errors == []
        assert answered == len(generator.cases())

    @pytest.mark.parametrize("member,code", [("all-in-force", 0), ("domain-mismatch", 1),
                                             ("required-check-absent", 2)])
    def test_cli_exit_status_names_the_decision(self, member: str, code: int) -> None:
        assert reader.main([str(ROOT / "cases" / member / "case.json"), "--json"]) == code

    def test_exit_codes_are_the_vocabulary_verification_decision_codes(self) -> None:
        """One exit code per verdict across every reader: supported, contradicted and
        not_established exit as the published term's accepted, rejected and indeterminate
        do, and input with no decision exits as indeterminate does."""
        path = ROOT.parents[1] / "packages" / "vocabulary" / "registry.py"
        spec = importlib.util.spec_from_file_location("owner_checks_vocabulary", path)
        assert spec and spec.loader
        vocabulary = importlib.util.module_from_spec(spec)
        # registry.py declares dataclasses, which look their module up in sys.modules.
        sys.modules[spec.name] = vocabulary
        spec.loader.exec_module(vocabulary)
        assert reader.EXIT_FOR == {
            reader.SUPPORTED: vocabulary.exit_status("accepted"),
            reader.CONTRADICTED: vocabulary.exit_status("rejected"),
            reader.NOT_ESTABLISHED: vocabulary.exit_status("indeterminate"),
        }
        assert reader.EXIT_INVALID == vocabulary.exit_status("indeterminate")
        manifest = json.loads((ROOT / "MANIFEST.json").read_text("utf-8"))
        assert manifest["verifierContract"] == (
            "verifier case.json --json; exit 0 supported, 1 contradicted, "
            "2 not_established, 2 invalid input with no decision")

    def test_login_drift_is_reported(self, capsys: pytest.CaptureFixture[str]) -> None:
        reader.main([str(ROOT / "cases" / "github-login-renamed" / "case.json"), "--json"])
        answer = json.loads(capsys.readouterr().out)
        assert answer["githubLoginDrift"] == {"pinned": "owner-handle", "stated": "renamed-handle"}

    def test_a_verifier_that_rejects_everything_fails(self, tmp_path: Path) -> None:
        script = tmp_path / "no.py"
        script.write_text('import json, sys\nprint(json.dumps({"decision": "contradicted", '
                          '"reason": "owner_principal_mismatch"}))\nsys.exit(1)\n',
                          encoding="ascii")
        _, errors = reader.check(f"{sys.executable} {script}")
        assert errors

    @pytest.mark.parametrize("name,old,new", MUTANTS, ids=[m[0] for m in MUTANTS])
    def test_every_guard_is_forced_by_a_member(self, name: str, old: str, new: str) -> None:
        mutant = _mutant(name, old, new)
        _, errors = reader.check(reader=mutant.judge)
        assert errors, f"the mutant '{name}' agrees with every member"

    @pytest.mark.parametrize("name,old,new,value", ID_MUTANTS, ids=[m[0] for m in ID_MUTANTS])
    def test_account_id_hygiene_is_forced(self, name: str, old: str, new: str,
                                          value: object) -> None:
        with pytest.raises(reader.InvalidCase):
            reader._account_id(value, "id")
        _mutant(name, old, new)._account_id(value, "id")

    @pytest.mark.parametrize("label,case,block", [
        ("two github principals", _case(), generator.block(
            [generator.check("github", generator.GITHUB),
             generator.check("github", {**generator.GITHUB, "id": 7})])),
        ("unknown kind", _case(), generator.block([generator.check("phone", "+15550100")])),
        ("id boolean", _case(), generator.block(
            [generator.check("github", {**generator.GITHUB, "id": True})])),
        ("id negative", _case(), generator.block(
            [generator.check("github", {**generator.GITHUB, "id": -1})])),
        ("host uppercase", _case(), generator.block(
            [generator.check("github", {**generator.GITHUB, "host": "GitHub.com"})])),
        ("domain uppercase", _case(["domain"]), generator.block(
            [generator.check("domain", "Owner.example.org")])),
        ("required unsorted", _case(["github", "domain"]), generator.block(generator.IN_FORCE)),
        ("required repeated", _case(["github", "github"]), generator.block(generator.IN_FORCE)),
        ("time with a space", _case(at="2026-09-15 12:00:00Z"),
         generator.block(generator.IN_FORCE)),
        ("time naive", _case(), generator.block(
            [generator.check("github", generator.GITHUB, first="2026-03-01T00:00:00")])),
        ("email without local part", _case(["email"]), generator.block(
            [generator.check("email", "@owner.example.org")])),
        # str.lower maps KELVIN SIGN to k, and Go's lowercasing maps DOTTED CAPITAL I to i:
        # a non-ASCII domain is refused before either reader lowercases it.
        ("email domain with kelvin sign", _case(["email"]), generator.block(
            [generator.check("email", "Owner.Name@\u212aey.example.org")])),
        ("email domain with dotted capital i", _case(["email"]), generator.block(
            [generator.check("email", "Owner.Name@\u0130wner.example.org")])),
        ("required holds a list", _required([["github"]]),
         generator.block(generator.IN_FORCE)),
        ("required holds an object", _required([{}]),
         generator.block(generator.IN_FORCE)),
        ("required mixes a kind and a number", _required(["github", 1]),
         generator.block(generator.IN_FORCE)),
    ])
    def test_unreadable_input_exits_two(self, tmp_path: Path, label: str,
                                        case: dict, block: dict,  # type: ignore[type-arg]
                                        capsys: pytest.CaptureFixture[str]) -> None:
        path = _write(tmp_path, case, block)
        assert reader.main([str(path), "--json"]) == reader.EXIT_INVALID
        assert capsys.readouterr().out == ""

    @pytest.mark.parametrize("note,readable", [
        ("1e999", False), ("1" + "0" * 4300, False), ("1e-999", True), ("1" + "0" * 4299, True)])
    def test_unread_numbers_parse_as_both_readers_parse_them(
            self, tmp_path: Path, note: str, readable: bool) -> None:
        """A member the reader never reads still has to parse: the Go reader refuses an
        overflowing float and an integer longer than CPython converts, as this one does."""
        held = generator._json(generator.block(generator.IN_FORCE)).replace(
            b'"checks": [', f'"note": {note}, "checks": ['.encode(), 1)
        directory = tmp_path / "case"
        directory.mkdir()
        (directory / "owner-block.json").write_bytes(held)
        case = {**_case(), "ownerBlockSha256": generator._sha(held)}
        (directory / "case.json").write_text(json.dumps(case), encoding="utf-8")
        code = reader.main([str(directory / "case.json"), "--json"])
        assert code == (0 if readable else reader.EXIT_INVALID)

    def test_block_named_outside_the_case_is_invalid(self, tmp_path: Path) -> None:
        path = _write(tmp_path, {**_case(), "ownerBlock": "../x.json",
                                 "ownerBlockSha256": "0" * 64}, None)
        assert reader.main([str(path)]) == reader.EXIT_INVALID
