#!/usr/bin/env python3
"""A commit message line ends where git ends it: at a newline, and nowhere else.

The commit-msg hook used to cut a message with `str.splitlines`, which also
ends a line at VT, FF, a lone CR, FS, GS, RS, NEL (U+0085), U+2028 and U+2029,
and drops the character it cut at. Git keeps each of them inside the line. So
`fix: one<U+2028>two (#5)` passed the ASCII rule, a 101-character subject that
held one passed the length rule as two short lines, and a part after one that
began with `#` was dropped as a comment before the jargon rules read it. That
held for the hook, for `--check-title` and for the `--check-range` lint the
merge group runs, in every copy of the hook in this repository.

Each case below names the rule it is about and asserts that rule's own error,
not only that the message was refused: the hook now refuses every such
character by name, so a case that asserted only a refusal could not tell a
working length rule from a broken one.

The hooks under test default to the three copies this repository carries.
`COMMIT_MSG_HOOKS` (paths joined with the path separator) points the suite at
other copies, which is how it is shown to fail on the code before the fix and
on each mutant of the fix.

Usage: python3 scripts/commit-msg-line-break-test.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_HOOKS = (
    ROOT / ".githooks" / "commit-msg",
    ROOT / "packages" / "vocabulary" / ".githooks" / "commit-msg",
    ROOT / "packages" / "admission" / ".githooks" / "commit-msg",
)

#: Every character `str.splitlines` ends a line at besides "\n", with the name
#: the hook must give it. Written out here, not read from the hook, so a hook
#: that lost one cannot also lose its test.
SEPARATORS = {
    "\x0b": "U+000B (LINE TABULATION)",
    "\x0c": "U+000C (FORM FEED)",
    "\r": "U+000D (CARRIAGE RETURN)",
    "\x1c": "U+001C (FILE SEPARATOR)",
    "\x1d": "U+001D (GROUP SEPARATOR)",
    "\x1e": "U+001E (RECORD SEPARATOR)",
    "\x85": "U+0085 (NEXT LINE)",
    " ": "U+2028 (LINE SEPARATOR)",
    " ": "U+2029 (PARAGRAPH SEPARATOR)",
}
NON_ASCII_SEPARATORS = ("\x85", " ", " ")
GIT_SCISSORS = "# ------------------------ >8 ------------------------"
ENV = {
    **os.environ,
    "LC_ALL": "C",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
}


def hook_paths() -> list[Path]:
    named = os.environ.get("COMMIT_MSG_HOOKS")
    if named:
        return [Path(p) for p in named.split(os.pathsep) if p]
    return list(DEFAULT_HOOKS)


def load(path: Path) -> ModuleType:
    loader = SourceFileLoader(f"commit_msg_{abs(hash(str(path)))}", str(path))
    spec = spec_from_loader(loader.name, loader)
    assert spec is not None
    module = module_from_spec(spec)
    loader.exec_module(module)
    return module


HOOKS = [(path, load(path)) for path in hook_paths()]
TITLE_HOOKS = [(path, hook) for path, hook in HOOKS if hasattr(hook, "lint_pr_title")]


def bare_copy(path: Path, into: Path) -> Path:
    """The hook alone, with no sidecar beside it (no baseline, no extra rules)."""
    target = into / "commit-msg"
    shutil.copyfile(path, target)
    return target


def has(errors: list[str], needle: str) -> bool:
    return any(needle in error for error in errors)


class EveryRuleReadsTheWholeLine(unittest.TestCase):
    """In process, one subtest per hook copy and separator."""

    def each(self) -> list[tuple[str, str, ModuleType]]:
        return [(sep, name, hook) for _, hook in HOOKS for sep, name in SEPARATORS.items()]

    def test_control_rule_names_the_character(self) -> None:
        for sep, name, hook in self.each():
            with self.subTest(hook=hook.__name__, character=name):
                errors = hook.lint(f"fix: one{sep}two (#5)")
                self.assertTrue(has(errors, f"control or separator character {name}"), errors)

    def test_ascii_rule_sees_a_non_ascii_separator(self) -> None:
        for _, hook in HOOKS:
            for sep in NON_ASCII_SEPARATORS:
                with self.subTest(hook=hook.__name__, character=SEPARATORS[sep]):
                    errors = hook.lint(f"fix: one{sep}two (#5)")
                    point = f"(U+{ord(sep):04X})"
                    self.assertTrue(
                        has(errors, "line 1: non-ASCII character")
                        and has(errors, point),
                        errors,
                    )

    def test_subject_length_counts_the_whole_line(self) -> None:
        for sep, name, hook in self.each():
            with self.subTest(hook=hook.__name__, character=name):
                subject = "fix: " + "a" * 40 + sep + "b" * 55
                errors = hook.lint(subject)
                self.assertTrue(has(errors, "subject line is 101 chars; max is 72"), errors)

    def test_jargon_after_a_separator_is_not_a_comment(self) -> None:
        for sep, name, hook in self.each():
            with self.subTest(hook=hook.__name__, character=name):
                errors = hook.lint(f"fix: tidy the runner{sep}# close CR-9 and HA-M5")
                self.assertTrue(has(errors, "forbidden audit identifier: 'CR-9'"), errors)

    def test_body_line_is_one_line(self) -> None:
        for sep, name, hook in self.each():
            with self.subTest(hook=hook.__name__, character=name):
                message = "fix: tidy the runner\n\n" + "c" * 40 + sep + "# close CR-9\nlast line"
                errors = hook.lint(message)
                self.assertTrue(has(errors, f"line 3: control or separator character {name}"),
                                errors)
                self.assertTrue(has(errors, "forbidden audit identifier: 'CR-9'"), errors)

    def test_a_last_line_of_one_separator_is_not_blank(self) -> None:
        # Not a lone CR: before the final newline it is a CRLF ending, which git's
        # cleanup strips, so that line is blank. A CR inside a line is the body case.
        for sep, name, hook in self.each():
            if sep == "\r":
                continue
            with self.subTest(hook=hook.__name__, character=name):
                errors = hook.lint(f"fix: tidy the runner\n\n{sep}\n")
                self.assertTrue(has(errors, f"line 3: control or separator character {name}"),
                                errors)

    def test_only_gits_scissors_line_ends_the_read(self) -> None:
        for sep, name, hook in self.each():
            with self.subTest(hook=hook.__name__, character=name):
                message = f"fix: tidy the runner\n{sep}{GIT_SCISSORS}\nclose CR-9\n"
                errors = hook.lint(message)
                self.assertTrue(has(errors, "forbidden audit identifier: 'CR-9'"), errors)

    def test_a_stored_message_is_read_verbatim(self) -> None:
        stored = "fix: tidy the runner\n\n# close CR-9"
        for _, hook in HOOKS:
            with self.subTest(hook=hook.__name__):
                self.assertTrue(
                    has(hook.lint(stored, verbatim=True), "forbidden audit identifier: 'CR-9'")
                )
                self.assertEqual(hook.lint(stored), [], "the hook reads before git's cleanup")


class PlainMessagesStayAccepted(unittest.TestCase):
    """What the hook accepted before and must accept after."""

    def test_crlf_line_endings(self) -> None:
        for _, hook in HOOKS:
            with self.subTest(hook=hook.__name__):
                message = "fix: tidy the runner\r\n\r\nWith a body line.\r\n"
                self.assertEqual(hook.lint(message), [])
                self.assertEqual(hook.lint(message, verbatim=True), [])

    def test_a_tab_in_the_body(self) -> None:
        for _, hook in HOOKS:
            with self.subTest(hook=hook.__name__):
                self.assertEqual(hook.lint("fix: tidy the runner\n\n\tindented output\n"), [])

    def test_gits_own_scissors_line_still_ends_the_read(self) -> None:
        for _, hook in HOOKS:
            with self.subTest(hook=hook.__name__):
                message = f"fix: tidy the runner\n{GIT_SCISSORS}\ndiff --git a/x b/x\n+CR-9\n"
                self.assertEqual(hook.lint(message), [])

    def test_trailing_blank_lines(self) -> None:
        for _, hook in HOOKS:
            with self.subTest(hook=hook.__name__):
                self.assertEqual(hook.lint("fix: tidy the runner\n\n \t\n\n"), [])


class SidecarsAreCutTheSameWay(unittest.TestCase):
    def test_a_permit_hidden_after_a_form_feed_is_refused(self) -> None:
        line = "# note\x0c" + "acmeorg".encode("ascii").hex() + "\t/widget-repo\\b\n"
        for _, hook in HOOKS:
            with self.subTest(hook=hook.__name__):
                with self.assertRaises(ValueError) as caught:
                    hook.parse_permitted_paths(line, "<fixture>")
                self.assertIn("U+000C (FORM FEED)", str(caught.exception))

    def test_an_extra_rule_with_a_separator_is_refused(self) -> None:
        for _, hook in HOOKS:
            with self.subTest(hook=hook.__name__):
                with self.assertRaises(ValueError) as caught:
                    hook.parse_extra_patterns("(?i)widget \tproduct name\n", "<fixture>")
                self.assertIn("U+2028 (LINE SEPARATOR)", str(caught.exception))

    def test_a_tab_separated_sidecar_still_parses(self) -> None:
        for _, hook in HOOKS:
            with self.subTest(hook=hook.__name__):
                parsed = hook.parse_extra_patterns("# c\r\n(?i)widget\tproduct name\r\n", "<f>")
                self.assertEqual([label for _, label in parsed], ["product name"])


class TitleCheck(unittest.TestCase):
    def test_title_with_a_separator_is_refused_by_name(self) -> None:
        for _, hook in TITLE_HOOKS:
            for sep, name in SEPARATORS.items():
                with self.subTest(hook=hook.__name__, character=name):
                    errors = hook.lint_pr_title(f"fix: one{sep}two", 5)
                    self.assertTrue(has(errors, f"control or separator character {name}"), errors)

    def test_title_ends_are_judged_before_they_are_stripped(self) -> None:
        for _, hook in TITLE_HOOKS:
            for sep, name in SEPARATORS.items():
                with self.subTest(hook=hook.__name__, character=name):
                    errors = hook.lint_pr_title(f"fix: tidy the runner{sep}", 5)
                    self.assertTrue(has(errors, f"{name} at its start or end"), errors)
            with self.subTest(hook=hook.__name__, character="U+00A0"):
                errors = hook.lint_pr_title(" fix: tidy the runner", 5)
                self.assertTrue(has(errors, "U+00A0 at its start or end"), errors)

    def test_title_is_read_verbatim(self) -> None:
        for _, hook in TITLE_HOOKS:
            with self.subTest(hook=hook.__name__):
                errors = hook.lint_pr_title("# close CR-9", 5)
                self.assertTrue(has(errors, "forbidden audit identifier: 'CR-9'"), errors)

    def test_ascii_spaces_at_the_ends_stay_accepted(self) -> None:
        for _, hook in TITLE_HOOKS:
            with self.subTest(hook=hook.__name__):
                self.assertEqual(hook.lint_pr_title("  fix: tidy the runner \t", 5), [])

    def test_cli(self) -> None:
        for path, _ in TITLE_HOOKS:
            for sep, name in SEPARATORS.items():
                with self.subTest(hook=str(path), character=name):
                    done = subprocess.run(
                        [sys.executable, str(path), "--check-title", f"fix: one{sep}two", "5"],
                        capture_output=True, text=True, env=ENV, check=False,
                    )
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertIn(name, done.stderr)


class HookAndRangeCommandLines(unittest.TestCase):
    """The two modes git and CI call, end to end."""

    def test_message_file(self) -> None:
        for path, _ in HOOKS:
            for sep, name in SEPARATORS.items():
                with self.subTest(hook=str(path), character=name), \
                        tempfile.TemporaryDirectory() as raw:
                    message = Path(raw) / "COMMIT_EDITMSG"
                    message.write_bytes(("fix: " + "a" * 40 + sep + "b" * 55 + "\n").encode())
                    done = subprocess.run(
                        [sys.executable, str(bare_copy(path, Path(raw))), str(message)],
                        capture_output=True, text=True, env=ENV, check=False,
                    )
                    self.assertEqual(done.returncode, 1, done.stderr)
                    self.assertIn("subject line is 101 chars", done.stderr)
                    self.assertIn(name, done.stderr)

    def test_range(self) -> None:
        messages = {
            **{name: f"fix: one{sep}two (#5)\n" for sep, name in SEPARATORS.items()},
            "a stored line that begins with #": "fix: tidy the runner\n\n# close CR-9\n",
        }
        for path, _ in HOOKS:
            for what, text in messages.items():
                with self.subTest(hook=str(path), message=what), \
                        tempfile.TemporaryDirectory() as raw:
                    done = self.range_lint(path, Path(raw), text)
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertIn("checked 1 commit message(s)", done.stdout)
                    expected = what if what in SEPARATORS.values() else "'CR-9'"
                    self.assertIn(expected, done.stderr)

    def test_range_accepts_a_plain_message(self) -> None:
        for path, _ in HOOKS:
            with self.subTest(hook=str(path)), tempfile.TemporaryDirectory() as raw:
                done = self.range_lint(path, Path(raw), "fix: tidy the runner\n\n\tbody\n")
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    @staticmethod
    def range_lint(path: Path, raw: Path, text: str) -> subprocess.CompletedProcess[str]:
        repo = raw / "repo"
        repo.mkdir()

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=repo, env=ENV, check=True, capture_output=True)

        git("init", "-q")
        git("config", "user.email", "t@invalid")
        git("config", "user.name", "T")
        git("config", "commit.gpgsign", "false")
        git("commit", "-q", "--allow-empty", "-m", "feat: base")
        message = raw / "message"
        message.write_bytes(text.encode())
        git("commit", "-q", "--allow-empty", "--cleanup=verbatim", "-F", str(message))
        return subprocess.run(
            [sys.executable, str(bare_copy(path, raw)), "--check-range", "HEAD~1..HEAD"],
            cwd=repo, capture_output=True, text=True, env=ENV, check=False,
        )


if __name__ == "__main__":
    unittest.main()
