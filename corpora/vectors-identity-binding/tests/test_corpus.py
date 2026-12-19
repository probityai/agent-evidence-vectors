"""The corpus regenerates, forces every check, and refuses a signature-only verifier."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("identity_binding_corpus", ROOT / "check_vectors.py")
generator = _load("identity_binding_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import identitybinding  # noqa: E402

# Members whose DSSE signature verifies under the key the envelope names, and
# which a verifier must still reject: the binding, not the signature, decides.
SIGNED_REJECTS = {"subject-swap", "web-key-rotated-out", "wba-deactivated-before-signing",
                  "wba-fingerprint-mismatch", "key-not-in-authentication",
                  "web-backdated-after-rotation", "wba-deactivated-after-signing",
                  "web-forward-dated", "unobserved-key-rotated-out",
                  "unproven-time-key-not-authorized",
                  # Signed with the key key-1 was given in April and dated March.
                  "web-key-replaced-signed-with-new-backdated",
                  # The honest key signed; the fingerprint names a key whose JWK x is an integer.
                  "wba-key-integer-x"}
# Members whose signature verifies and which a verifier must still not verify,
# because a check it needs cannot be decided from the inputs.
SIGNED_NOT_ESTABLISHED = {"web-signing-time-unproven", "web-history-observed-before-transfer",
                          "web-history-observed-unstated",
                          # Signed with the April key, dated March, with no proof time.
                          "unproven-time-signed-with-later-key"}
# Members a verifier that trusts a DID history however long ago it was observed accepts.
STALE_HISTORY_ACCEPTS = {"web-history-observed-before-transfer", "web-history-observed-unstated"}
# Members a verifier that judges the key only at the signer-asserted signedAt
# answers wrongly: it accepts the backdated and unproven ones, and it cannot see
# that a record proven before its own signing date is refuted.
SIGNED_AT_ONLY_ACCEPTS = {"web-backdated-after-rotation", "wba-deactivated-after-signing",
                          "web-signing-time-unproven", "web-forward-dated",
                          "unresolvable-signed-after-proven", "web-key-replaced-before-proof",
                          # With provenAt set to signedAt, the April and at-proof versions
                          # fall after the proof, so the key read is the January one: the
                          # newest-first twin of replaced-before-proof and the at-proof
                          # replacement verify, the backdated April signature fails its
                          # signature instead of key_held, and the two members with no
                          # provenAt gain one and decide on the January key.
                          "web-key-history-newest-first", "web-key-replaced-at-proof",
                          "web-key-replaced-signed-with-new-backdated",
                          "unproven-time-key-replaced-since", "unproven-time-signed-with-later-key"}
# Members where a check that cannot be decided sits beside a refutation the inputs
# still allow: a reader that stops at the first undecidable check misses it.
MASKING = {"unresolvable-signed-after-proven", "unobserved-key-rotated-out",
           "unproven-time-key-not-authorized", "unobserved-payload-altered",
           # signing_time unavailable before a failed signature.
           "unproven-time-key-replaced-since"}
# Members whose only finding is a check that cannot be decided.
COULD_NOT_CHECK = {"did-unresolvable", "web-signing-time-unproven",
                   "web-history-observed-before-transfer", "web-history-observed-unstated"}
PACKAGING = ROOT.parents[1] / "packaging"


def _script(tmp_path: Path, name: str, body: str) -> str:
    """A verifier that imports the reference reader and runs ``body``, which
    sets ``a`` to the answer for the case at ``sys.argv[1]``."""
    script = tmp_path / f"{name}.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(PACKAGING)!r})\n"
        "import run_vectors\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import identitybinding as m\n"
        "c = m.load(Path(sys.argv[1]))\n"
        f"{body}\n"
        "print(json.dumps(a))\n"
        "sys.exit(m.EXIT_FOR[a['decision']])\n",
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


def _stub(tmp_path: Path, skip: tuple[str, ...]) -> str:
    """A verifier that runs the reference reader with the named checks switched off."""
    return _script(tmp_path, "stub", f"a = m.decide(m.statuses(c, frozenset({skip!r})))")


def _failed(errors: list[str]) -> set[str]:
    return {error.split(":", 1)[0] for error in errors}


def _manifest() -> dict:  # type: ignore[type-arg]
    return json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))


class TestIdentityBindingCorpus:
    class TestPassingCases:
        def test_regeneration_is_byte_identical(self, tmp_path: Path) -> None:
            generator.generate(tmp_path)
            committed = {p.relative_to(ROOT): p.read_bytes()
                         for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
                         if p.is_file()}
            regenerated = {p.relative_to(tmp_path): p.read_bytes()
                           for p in tmp_path.rglob("*") if p.is_file()}
            assert regenerated == committed

        def test_reference_reader_agrees_with_every_case(self) -> None:
            answered, errors = corpus.check()
            assert errors == []
            assert answered == len(generator.cases())

        def test_reference_reader_through_the_external_contract(self, tmp_path: Path) -> None:
            answered, errors = corpus.check(_stub(tmp_path, ()))
            assert errors == []
            assert answered == len(generator.cases())

        def test_both_methods_have_a_verified_member(self) -> None:
            verified = [e for e in _manifest()["vectors"]
                        if e["expected"]["decision"] == "verified"]
            methods = {e["didMethod"] for e in verified}
            assert methods == {"web", "wba"}

        def test_the_wba_member_carries_its_binding_fingerprint(self) -> None:
            case = ROOT / "cases" / "wba-verified"
            envelope = json.loads((case / "envelope.json").read_text(encoding="utf-8"))
            subject = identitybinding.subject_of(envelope)
            assert subject.startswith("did:wba:") and ":e1_" in subject
            assert identitybinding.well_formed(subject)

        def test_signed_rejects_carry_a_signature_that_verifies(self) -> None:
            signed = {e["id"] for e in _manifest()["vectors"]
                      if e["signatureVerifies"] and e["expected"]["decision"] == "rejected"}
            assert signed == SIGNED_REJECTS

        def test_signed_not_established_carry_a_signature_that_verifies(self) -> None:
            signed = {e["id"] for e in _manifest()["vectors"] if e["signatureVerifies"]
                      and e["expected"]["decision"] == "not_established"}
            assert signed == SIGNED_NOT_ESTABLISHED

        def test_every_decision_is_present(self) -> None:
            decisions = {e["expected"]["decision"] for e in _manifest()["vectors"]}
            assert decisions == set(identitybinding.DECISIONS)

        def test_one_reason_never_spans_two_decisions(self) -> None:
            by_reason: dict[str, set[str]] = {}
            for entry in _manifest()["vectors"]:
                expected = entry["expected"]
                by_reason.setdefault(expected["reason"], set()).add(expected["decision"])
            assert all(len(decisions) == 1 for decisions in by_reason.values()), by_reason
            failed = {c.failed for c in identitybinding.CHECKS} - {None}
            unavailable = {c.unavailable for c in identitybinding.CHECKS} - {None}
            assert not failed & unavailable

        def test_manifest_lists_every_check_with_a_known_status(self) -> None:
            for entry in _manifest()["vectors"]:
                assert tuple(entry["checks"]) == tuple(sorted(identitybinding.CHECK_NAMES))
                assert set(entry["checks"].values()) <= set(identitybinding.CHECK_STATUSES)
                assert "not_supported" not in entry["checks"].values()

        @pytest.mark.parametrize("member,code", [
            ("web-verified", 0), ("payload-altered", 1), ("did-unresolvable", 2),
            ("web-history-observed-unstated", 2), ("web-forward-dated", 1)])
        def test_cli_exit_status_names_the_decision(
            self, member: str, code: int, capsys: pytest.CaptureFixture[str]
        ) -> None:
            assert identitybinding.main([str(ROOT / "cases" / member / "case.json"),
                                         "--json"]) == code
            answer = json.loads(capsys.readouterr().out)
            assert set(answer) == {"checks", "decision", "reason"}
            assert identitybinding.EXIT_FOR[answer["decision"]] == code
            assert sorted(answer["checks"]) == sorted(identitybinding.CHECK_NAMES)

        def test_cli_plain_output_names_decision_and_reason(
            self, capsys: pytest.CaptureFixture[str]
        ) -> None:
            assert identitybinding.main([str(ROOT / "cases" / "did-unresolvable" /
                                             "case.json")]) == 2
            assert capsys.readouterr().out.strip() == "not_established did_unresolvable"

        def test_exit_codes_are_the_vocabulary_verification_decision_codes(self) -> None:
            """One exit code per verdict across every reader: verified, rejected and
            not_established exit as the published term's accepted, rejected and
            indeterminate do, and input with no decision exits as indeterminate does."""
            path = ROOT.parents[1] / "packages" / "vocabulary" / "registry.py"
            spec = importlib.util.spec_from_file_location("identity_binding_vocabulary", path)
            assert spec and spec.loader
            vocabulary = importlib.util.module_from_spec(spec)
            # registry.py declares dataclasses, which look their module up in sys.modules.
            sys.modules[spec.name] = vocabulary
            spec.loader.exec_module(vocabulary)
            assert identitybinding.EXIT_FOR == {
                identitybinding.VERIFIED: vocabulary.exit_status("accepted"),
                identitybinding.REJECTED: vocabulary.exit_status("rejected"),
                identitybinding.NOT_ESTABLISHED: vocabulary.exit_status("indeterminate"),
            }
            assert identitybinding.EXIT_INVALID == vocabulary.exit_status("indeterminate")
            manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
            assert manifest["verifierContract"] == (
                "verifier case.json --json; exit 0 verified, 1 rejected, "
                "2 not_established, 2 invalid input with no decision")

        def test_cli_checks_the_whole_corpus(self, capsys: pytest.CaptureFixture[str]) -> None:
            assert identitybinding.main([]) == 0
            assert f"answered {len(generator.cases())} of" in capsys.readouterr().out

        def test_run_writes_a_clean_report(self, tmp_path: Path) -> None:
            out = tmp_path / "report.json"
            assert identitybinding.run(str(ROOT), None, str(out), "note") == 0
            written = json.loads(out.read_text(encoding="utf-8"))
            assert written["totals"]["fail"] == 0
            assert written["totals"]["vectors"] == len(generator.cases())

    class TestFailingCases:
        def test_signature_only_verifier_is_refused_on_every_binding_case(
            self, tmp_path: Path
        ) -> None:
            skip = tuple(c for c in identitybinding.CHECK_NAMES if c != "signature")
            _, errors = corpus.check(_stub(tmp_path, skip))
            assert SIGNED_REJECTS <= _failed(errors)

        def test_a_verifier_trusting_a_stale_history_is_refused(self, tmp_path: Path) -> None:
            """A reader that never asks when the history was observed admits the former holder
            of a did:web domain signing after the domain changed hands."""
            _, errors = corpus.check(_stub(tmp_path, ("history_observed",)))
            assert _failed(errors) == STALE_HISTORY_ACCEPTS

        def test_a_verifier_trusting_the_signers_clock_is_refused(self, tmp_path: Path) -> None:
            """A reader that judges the key only at signedAt admits a signature backdated to
            before a rotation or a deactivation; the proven-time members refuse it."""
            verifier = _script(tmp_path, "signed_at_only",
                               "import dataclasses\n"
                               "c = dataclasses.replace(c, proven_at=c.signed_at)\n"
                               "a = m.decide(m.statuses(c))")
            _, errors = corpus.check(verifier)
            assert _failed(errors) == SIGNED_AT_ONLY_ACCEPTS

        def test_a_verifier_stopping_at_the_first_undecidable_check_is_refused(
            self, tmp_path: Path
        ) -> None:
            """A reader that returns not_established at the first check it cannot decide
            misses a refutation later in the order: the masking members refuse it."""
            verifier = _script(
                tmp_path, "short_circuit",
                "s = m.statuses(c)\n"
                "a = {'decision': 'verified', 'reason': 'subject_bound'}\n"
                "for k in m.CHECKS:\n"
                "    if s[k.name] == 'failed':\n"
                "        a = {'decision': 'rejected', 'reason': k.failed}; break\n"
                "    if s[k.name] == 'unavailable':\n"
                "        a = {'decision': 'not_established', 'reason': k.unavailable}; break")
            _, errors = corpus.check(verifier)
            assert _failed(errors) == MASKING

        def test_a_verifier_rejecting_what_it_cannot_check_is_refused(
            self, tmp_path: Path
        ) -> None:
            """A reader that reads a check it could not run as a refutation answers
            rejected where the corpus says not_established."""
            verifier = _script(
                tmp_path, "absence_as_refutation",
                "s = m.statuses(c)\n"
                "a = {'decision': 'verified', 'reason': 'subject_bound'}\n"
                "for k in m.CHECKS:\n"
                "    if s[k.name] in ('failed', 'unavailable'):\n"
                "        r = k.failed if s[k.name] == 'failed' else k.unavailable\n"
                "        a = {'decision': 'rejected', 'reason': r}; break")
            _, errors = corpus.check(verifier)
            assert COULD_NOT_CHECK <= _failed(errors)

        def test_a_verifier_with_one_code_for_both_signing_time_outcomes_is_refused(
            self, tmp_path: Path
        ) -> None:
            verifier = _script(
                tmp_path, "one_code",
                "a = m.decide(m.statuses(c))\n"
                "a['reason'] = {'signed_after_proven': 'signing_time_unproven'}.get("
                "a['reason'], a['reason'])")
            _, errors = corpus.check(verifier)
            assert _failed(errors) == {"web-forward-dated", "unresolvable-signed-after-proven"}

        @pytest.mark.parametrize("name", identitybinding.CHECK_NAMES)
        def test_every_check_is_forced_by_some_case(self, name: str) -> None:
            _, errors = corpus.check(skip=frozenset({name}))
            assert errors, f"switching off {name} changed no verdict"

        def test_verifier_that_rejects_everything_fails_the_controls(
            self, tmp_path: Path
        ) -> None:
            script = tmp_path / "reject.py"
            script.write_text('import json, sys\nprint(json.dumps({"decision": "rejected", '
                              '"reason": "signature_invalid"}))\nsys.exit(1)\n',
                              encoding="ascii")
            _, errors = corpus.check(f"{sys.executable} {script}")
            assert {"web-verified", "wba-verified", "web-signed-before-rotation"} <= _failed(
                errors)

        def test_exit_status_must_agree_with_the_decision(self, tmp_path: Path) -> None:
            script = tmp_path / "liar.py"
            script.write_text('import json, sys\nprint(json.dumps({"decision": "verified", '
                              '"reason": "subject_bound"}))\nsys.exit(1)\n',
                              encoding="ascii")
            _, errors = corpus.check(f"{sys.executable} {script}")
            assert any("disagrees with decision" in error for error in errors)

        def test_missing_verifier_does_not_count_as_answered(self, tmp_path: Path) -> None:
            answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
            assert answered == 0
            assert all("verifier did not run" in error for error in errors)

        def test_mutated_fixture_is_refused_before_execution(self, tmp_path: Path) -> None:
            copied = tmp_path / "corpus"
            shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            (copied / "cases" / "web-verified" / "envelope.json").write_bytes(b"{}\n")
            _, errors = corpus.check(root=copied)
            assert "web-verified: fixture digest mismatch" in errors

        @pytest.mark.parametrize("did", [
            "did:wba:agents.example.com/agents/billing",
            "did:wba:192.0.2.7",
            "did:wba:example.com:user:alice:e1_short",
            "did:web:",
            "did:WEB:example.com",
            "did:wba:example.com:3000:user",
        ])
        def test_malformed_did_strings_are_refused(self, did: str) -> None:
            assert not identitybinding.well_formed(did)

        @pytest.mark.parametrize("did", [
            "did:web:agents.example.com",
            "did:web:agents.example.com%3A8443:alice",
            "did:wba:example.com",
            "did:wba:example.com:user:alice:e1_" + "A" * 43,
        ])
        def test_well_formed_did_strings_are_accepted(self, did: str) -> None:
            assert identitybinding.well_formed(did)

        @pytest.mark.parametrize("observed,proven,want", [
            (None, None, "not_checked"),
            (None, "2026-01-01T00:00:00Z", "unavailable"),
            ("2025-12-31T23:59:59Z", "2026-01-01T00:00:00Z", "unavailable"),
            ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "verified"),
            ("2026-01-01T00:00:00+01:00", "2026-01-01T00:00:00Z", "unavailable"),
        ])
        def test_history_status_reads_observation_against_proof(
            self, observed: str | None, proven: str | None, want: str
        ) -> None:
            when = identitybinding.instant
            case = identitybinding._Case(
                envelope={}, payload=b"", subject="did:web:example.com",
                signed_at=when("2025-01-01T00:00:00Z", "t"), keyid="k",
                signer="did:web:example.com", versions=(),
                observed_at=when(observed, "t") if observed else None,
                proven_at=when(proven, "t") if proven else None)
            assert identitybinding._history_status(case) == want

        @pytest.mark.parametrize("text", [
            "2026-01-01 00:00:00Z", "2026-01-01", "2026-01-01T00:00:00", "2026-01-01t00:00:00Z",
            "2026-01-01T00:00:00z", " 2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z\n",
            "\u0662026-01-01T00:00:00Z", "2026-01-01T00:00Z", "2026-02-30T00:00:00Z",
            "2026-01-01T24:00:00Z", "2026-12-31T23:59:60Z", "2026-01-01T00:00:00+24:00",
            "0000-01-01T00:00:00Z", "2026-01-01T00:00:00.1234567Z", "20260101T000000Z", 5, None,
            # Offset minutes 60 to 99 and hours past 23: fromisoformat reads +00:60 as +01:00.
            "2026-01-01T00:00:00+00:60", "2026-01-01T00:00:00+05:99", "2026-01-01T00:00:00-00:75",
            "2026-01-01T00:00:00+23:60", "2026-01-01T00:00:00+99:00",
        ])
        def test_instants_outside_the_shared_profile_are_invalid(self, text: object) -> None:
            with pytest.raises(identitybinding.InvalidCase):
                identitybinding.instant(text, "t")

        @pytest.mark.parametrize("text", [
            "2026-01-01T00:00:00Z", "2026-01-01T00:00:00.5Z", "2026-01-01T00:00:00.123456+05:30",
            "2026-01-01T00:00:00-23:59", "2026-01-01T00:00:00+00:59"])
        def test_instants_in_the_shared_profile_parse(self, text: str) -> None:
            assert identitybinding.instant(text, "t").utcoffset() is not None

    class TestInvalidInput:
        """Input the reader cannot read gets no decision: exit 2, never a verdict."""

        def _stage(self, tmp_path: Path, member: str, edit) -> Path:  # type: ignore[no-untyped-def]
            target = tmp_path / member
            shutil.copytree(ROOT / "cases" / member, target)
            edit(target)
            return target / "case.json"

        @staticmethod
        def _rewrite(name: str, change):  # type: ignore[no-untyped-def]
            def edit(directory: Path) -> None:
                path = directory / name
                path.write_text(json.dumps(change(json.loads(path.read_text("utf-8")))),
                                encoding="utf-8")
            return edit

        @staticmethod
        def _payload(change):  # type: ignore[no-untyped-def]
            def edit(directory: Path) -> None:
                path = directory / "envelope.json"
                env = json.loads(path.read_text("utf-8"))
                record = json.loads(base64.b64decode(env["payload"]))
                env["payload"] = base64.b64encode(
                    json.dumps(change(record)).encode()).decode()
                path.write_text(json.dumps(env), encoding="utf-8")
            return edit

        @pytest.mark.parametrize("label,member,edit", [
            ("proven null", "web-verified",
             _rewrite("case.json", lambda c: {**c, "provenAt": None})),
            ("proven number", "web-verified",
             _rewrite("case.json", lambda c: {**c, "provenAt": 5})),
            ("proven space", "web-verified",
             _rewrite("case.json", lambda c: {**c, "provenAt": "2026-03-10 12:01:00Z"})),
            ("proven naive", "web-verified",
             _rewrite("case.json", lambda c: {**c, "provenAt": "2026-03-10T12:01:00"})),
            ("observed number", "web-verified",
             _rewrite("did-alice.json", lambda r: {**r, "observedAt": 5})),
            ("observed null", "web-verified",
             _rewrite("did-alice.json", lambda r: {**r, "observedAt": None})),
            ("observed text", "web-verified",
             _rewrite("did-alice.json", lambda r: {**r, "observedAt": "not a time"})),
            ("updated date only", "web-verified", _rewrite("did-alice.json", lambda r: {
                **r, "versions": [{**v, "didDocumentMetadata": {"updated": "2026-01-05"}}
                                  for v in r["versions"]]})),
            ("versions not a list", "web-verified",
             _rewrite("did-alice.json", lambda r: {**r, "versions": {}})),
            ("document not an object", "web-verified", _rewrite("did-alice.json", lambda r: {
                **r, "versions": [{**v, "didDocument": []} for v in r["versions"]]})),
            ("resolution entry null", "web-verified", _rewrite("case.json", lambda c: {
                **c, "resolutions": {k: None for k in c["resolutions"]}})),
            ("resolutions not an object", "web-verified",
             _rewrite("case.json", lambda c: {**c, "resolutions": []})),
            ("envelope outside the case", "web-verified",
             _rewrite("case.json", lambda c: {**c, "envelope": "../web-verified/envelope.json"})),
            ("resolution outside the case", "web-verified", _rewrite("case.json", lambda c: {
                **c, "resolutions": {k: "../x/" + v for k, v in c["resolutions"].items()}})),
            ("no signature", "web-verified",
             _rewrite("envelope.json", lambda e: {**e, "signatures": []})),
            ("keyid number", "web-verified", _rewrite("envelope.json", lambda e: {
                **e, "signatures": [{**e["signatures"][0], "keyid": 7}]})),
            ("payload type missing", "web-verified",
             _rewrite("envelope.json", lambda e: {k: v for k, v in e.items()
                                                   if k != "payloadType"})),
            ("subject id number", "web-verified",
             _payload(lambda r: {**r, "subject": {"id": 5}})),
            ("signedAt folded key", "web-verified",
             _payload(lambda r: {"SIGNEDAT": r["signedAt"], "statement": r["statement"],
                                 "subject": r["subject"]})),
            ("signedAt lowercase t", "web-verified",
             _payload(lambda r: {**r, "signedAt": r["signedAt"].replace("T", "t")})),
        ])
        def test_unreadable_case_exits_two_with_no_decision(
            self, tmp_path: Path, label: str, member: str, edit,  # type: ignore[no-untyped-def]
            capsys: pytest.CaptureFixture[str],
        ) -> None:
            case = self._stage(tmp_path, member, edit)
            assert identitybinding.main([str(case), "--json"]) == identitybinding.EXIT_INVALID
            captured = capsys.readouterr()
            assert captured.out == ""
            assert "invalid input" in captured.err

        def test_repeated_member_is_invalid(self, tmp_path: Path) -> None:
            def edit(directory: Path) -> None:
                path = directory / "case.json"
                text = path.read_text("utf-8")
                path.write_text(text.replace('"provenAt"', '"provenAt": "2026-07-14T16:31:00Z",'
                                             ' "provenAt"', 1), encoding="utf-8")
            with pytest.raises(identitybinding.InvalidCase):
                identitybinding.load(self._stage(tmp_path, "web-verified", edit))

        def test_unreadable_member_is_a_corpus_error(self, tmp_path: Path) -> None:
            copied = tmp_path / "corpus"
            shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            (copied / "cases" / "web-verified" / "case.json").write_text("{}", encoding="utf-8")
            manifest = json.loads((copied / "MANIFEST.json").read_text("utf-8"))
            for entry in manifest["vectors"]:
                if entry["id"] == "web-verified":
                    entry["files"]["case.json"] = hashlib.sha256(b"{}").hexdigest()
            manifest["corpusDigest"] = identitybinding._sha(identitybinding._json(
                manifest["vectors"]))
            (copied / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
            _, errors = corpus.check(root=copied)
            assert any(e.startswith("web-verified: the reference reader cannot read")
                       for e in errors)
