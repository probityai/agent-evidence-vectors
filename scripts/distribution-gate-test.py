#!/usr/bin/env python3
"""Mutation tests for ``distribution-gate.py``.

The control uses a committed, tagged copy of the gate's real inputs. Each
mutation must change that copy, exit nonzero, and identify the broken claim.
The cases cover recipe location and bytes, release pins, module paths, and
both directions of corpus-table and run-form membership.

Usage: ``python3 scripts/distribution-gate-test.py``.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE_REL = Path("scripts") / "distribution-gate.py"
RECIPE_REL = Path("docs/reference/release-verification.md")
PAGE_REL = Path("DISTRIBUTION.md")
CITATION_REL = Path("CITATION.cff")
GOMOD_REL = Path("go.mod")
FORM_REL = Path(".github") / "ISSUE_TEMPLATE" / "independent-run.yml"
INSTALL_LINE = re.compile(r"^go install (\S+)@(v\S+)\s*$", re.MULTILINE)
OTHER_OWNER = "github.com/not-this-owner/agent-evidence-vectors"
TAG_CHECK = r"^(python3 scripts/verify-release-tag\.py v\S+)$"


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def _module_of(root: Path) -> str:
    found = re.findall(r"^module\s+(\S+)\s*$", (root / GOMOD_REL).read_text(), re.MULTILINE)
    assert len(found) == 1, f"the staged go.mod carries {len(found)} module lines"
    return str(found[0])


def _install_of(root: Path) -> tuple[str, str]:
    found = INSTALL_LINE.search((root / PAGE_REL).read_text(encoding="utf-8"))
    assert found is not None, "the staged page carries no `go install ...@vX` line"
    return found.group(1), found.group(2)


def _repair_install_path(root: Path) -> None:
    """Point the staged page's install command at the staged module path.

    Asserted as a POST-condition rather than as a diff, so this keeps holding
    once the tree itself names the current path and the repair becomes a no-op.
    """
    module = _module_of(root)
    package, tag = _install_of(root)
    suffix = package.rsplit("/cmd/", 1)[-1] if "/cmd/" in package else ""
    wanted = f"{module}/cmd/{suffix}" if suffix else module
    page = root / PAGE_REL
    page.write_text(
        page.read_text(encoding="utf-8").replace(
            f"go install {package}@{tag}", f"go install {wanted}@{tag}", 1
        ),
        encoding="utf-8",
    )
    fixed, _ = _install_of(root)
    if fixed != module and not fixed.startswith(f"{module}/"):
        raise AssertionError(
            f"the staged page still installs from {fixed!r}, which is not under {module!r}"
        )


def _stage_command_package(root: Path) -> None:
    """A Go file at the directory the install line names, which the gate reads
    at the pinned tag: the package has to exist there for `go install` to work."""
    module = _module_of(root)
    package, _ = _install_of(root)
    if package.startswith(f"{module}/"):
        directory = root / package[len(module) + 1 :]
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "main.go").write_text("package main\n\nfunc main() {}\n", encoding="utf-8")


def _staged_copy(tmp: Path) -> Path:
    """A committed, tagged git repository holding everything the gate reads."""
    root = tmp / "tree"
    (root / "scripts").mkdir(parents=True)
    (root / FORM_REL.parent).mkdir(parents=True)
    shutil.copy2(REPO_ROOT / GATE_REL, root / GATE_REL)
    helper = Path("scripts") / "_release_source.py"
    shutil.copy2(REPO_ROOT / helper, root / helper)
    for rel in (
        RECIPE_REL,
        PAGE_REL,
        CITATION_REL,
        FORM_REL,
        GOMOD_REL,
        Path("README.md"),
        Path("docs/guides/runner.md"),
    ):
        (root / rel.parent).mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, root / rel)
    for manifest in sorted(
        [
            *REPO_ROOT.glob("vectors*/MANIFEST.json"),
            *REPO_ROOT.glob("corpora/vectors*/MANIFEST.json"),
        ]
    ):
        target = root / manifest.relative_to(REPO_ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(manifest, target)
    _repair_install_path(root)
    _stage_command_package(root)
    _git(root, "init", "--quiet")
    _git(root, "config", "user.email", "gate@example.invalid")
    _git(root, "config", "user.name", "gate")
    # Pinned locally rather than inherited. A developer with `tag.gpgsign true`
    # in their global config turns the lightweight tag below into a signed
    # annotated one, which git then refuses for want of a message -- so the
    # fixture would fail on their machine and pass in CI, for a reason that has
    # nothing to do with what is under test.
    _git(root, "config", "tag.gpgSign", "false")
    _git(root, "config", "commit.gpgSign", "false")
    _git(root, "add", "-A")
    _git(root, "commit", "--quiet", "-m", "staged")
    # The tag the page pins has to exist and has to carry this go.mod, because
    # that pair is exactly what the gate reads: the module path a consumer is
    # told to fetch, at the version they are told to pin it to.
    _git(root, "tag", "-a", _install_of(root)[1], "-m", "published fixture")
    selected = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        text=True,
    ).strip()
    tag_object = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "refs/tags/" + _install_of(root)[1]],
        text=True,
    ).strip()
    citation = root / CITATION_REL
    text = citation.read_text(encoding="utf-8")
    text = re.sub(r"^  commit: \S+$", "  commit: " + selected, text, flags=re.MULTILINE)
    text = re.sub(
        r"(^      value: https://api.github.com/repos/probityai/agent-evidence-vectors/git/tags/)\S+",
        lambda match: match.group(1) + tag_object,
        text,
        flags=re.MULTILINE,
    )
    citation.write_text(text, encoding="utf-8")
    for rel in (PAGE_REL, Path("README.md"), Path("docs/guides/runner.md")):
        path = root / rel
        # Exercise the supported source route even when the public pages use
        # registry pins. The independent registry control below restores those
        # commands; changing presentation must not remove source-pin refusals.
        text = re.sub(
            r"uvx agent-evidence-vectors==\S+",
            "uvx --from git+https://github.com/probityai/agent-evidence-vectors@"
            + selected
            + " agent-evidence-vectors",
            path.read_text(encoding="utf-8"),
        )
        text = re.sub(
            r"(uvx --from git\+https://github.com/probityai/agent-evidence-vectors@)\S+",
            rf"\g<1>{selected}",
            text,
        )
        path.write_text(text, encoding="utf-8")
        if rel == Path("README.md"):
            # The README names no version (the gate's UNPINNED_OK_PAGES), so it
            # has no registry command to convert and no source route to mutate.
            continue
        # A post-condition, not a hope: a page that carries neither route would
        # leave every source-route case below without a target, and the report
        # would blame the cases or the gate instead of the staging.
        source = (
            "uvx --from git+https://github.com/probityai/agent-evidence-vectors@"
            f"{selected} agent-evidence-vectors"
        )
        if not re.search(rf"^{re.escape(source)}(?:\s|$)", text, re.MULTILINE):
            raise AssertionError(
                f"the staged {rel} carries no `uvx` command pinned to the staged commit, "
                "so the source-route cases would have nothing to mutate"
            )
    # The live page may pin the tag check to the real release's commit and tag
    # object, which the staged tag does not hold. Every staged copy carries the
    # bare command; the pin cases and the pinned control add pins of their own.
    # A page that carries no tag check at all gets one, as the install pages get
    # a source command, so the cases test the gate whatever the page shows.
    page = root / PAGE_REL
    text = re.sub(
        r"(python3 scripts/verify-release-tag\.py v\S+)"
        r"(?:[ \t]*\\\n[ \t]*--expected-(?:commit|tag-object)[ \t]+\S+)+",
        r"\g<1>",
        page.read_text(encoding="utf-8"),
    )
    if not re.search(TAG_CHECK, text, re.MULTILINE):
        tag = _install_of(root)[1]
        text += f"\n```bash\npython3 scripts/verify-release-tag.py {tag}\n```\n"
    page.write_text(text, encoding="utf-8")
    if not re.search(TAG_CHECK, text, re.MULTILINE):
        raise AssertionError(
            f"the staged {PAGE_REL} carries no bare `verify-release-tag.py` command, "
            "so the tag-check cases would have nothing to mutate"
        )
    return root


def _run_gate(root: Path, *extra: str) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(root / GATE_REL), "--root", str(root), *extra],
        capture_output=True,
        text=True,
        cwd=str(root),
    )
    return proc.returncode, proc.stdout + proc.stderr


def _edit(root: Path, rel: Path, change: Callable[[str], str]) -> None:
    path = root / rel
    before = path.read_text(encoding="utf-8")
    after = change(before)
    if _digest(before) == _digest(after):
        raise AssertionError(f"the mutation of {rel} changed nothing, so the case tests nothing")
    path.write_text(after, encoding="utf-8")


def _sub(
    pattern: str,
    replacement: str | Callable[[re.Match[str]], str],
    text: str,
    flags: int = 0,
    count: int = 1,
) -> str:
    """Replace the first match (every match when ``count`` is 0), and refuse when there is none.

    ``_edit`` only sees whether the whole file changed. A mutation that
    rewrites a command AND appends a line still changes the file when the
    rewrite finds nothing, and the gate then rightly passes a tree that holds
    no defect. The report blamed the gate for what was a missing target.
    """
    after, done = re.subn(pattern, replacement, text, count=count, flags=flags)
    if done == 0:
        raise AssertionError(f"the pattern {pattern!r} matched nothing, so the case tests nothing")
    return after


def case_recipe_drift(root: Path) -> str:
    """One command changed in the reference page and not in the copy."""
    _edit(
        root,
        PAGE_REL,
        lambda text: text.replace(
            "python3 scripts/release-digests.py --check",
            "python3 scripts/release-digests.py --verify",
            1,
        ),
    )
    return "the verification recipe differs"


def released_version(root: Path) -> str:
    """The version CITATION.cff declares, read rather than hardcoded.

    Two cases below used to name the version of the day as a literal, and a
    release turned both of them into no-ops: the mutation replaced a string the
    page no longer contained, the page came back unchanged, and a case that
    changes nothing asserts nothing. It was caught by the harness refusing a
    mutation that edited no bytes, which is the only reason it was not a pair of
    green cases testing nothing for a whole release cycle.
    """
    text = (root / CITATION_REL).read_text(encoding="utf-8")
    found = re.findall(r"^  version:\s*(\S+)\s*$", text, re.MULTILINE)
    if len(found) != 1:
        raise SystemExit(
            f"test setup: {CITATION_REL} carries {len(found)} version lines; "
            "the cases below mutate relative to exactly one."
        )
    return str(found[0]).strip("'\"")


def publication_mutation(pattern: str, replacement: str, phrase: str) -> Callable[[Path], str]:
    def mutate(root: Path) -> str:
        _edit(root, CITATION_REL, lambda text: _sub(pattern, replacement, text, flags=re.MULTILINE))
        return phrase

    return mutate


def candidate_install_pin(rel: str, route: str) -> Callable[[Path], str]:
    def mutate(root: Path) -> str:
        version = "99.0.0"  # a candidate no tag names
        patterns = {
            "Go install": (r"(go install \S+@)v\S+", "v" + version),
            "Python install": (
                r"(uvx --from )\S+",
                "git+https://github.com/probityai/agent-evidence-vectors@candidate",
            ),
            "GitHub Action": (r"(uses: probityai/agent-evidence-vectors@)v\S+", "v" + version),
        }
        pattern, pin = patterns[route]
        _edit(
            root,
            Path(rel),
            lambda text: _sub(pattern, lambda match: match.group(1) + pin, text, count=0),
        )
        return (
            "differs from release" if route != "Python install" else "differs from release source"
        )

    return mutate


def unannotated_publication(root: Path) -> str:
    name = _install_of(root)[1]
    _git(root, "tag", "-d", name)
    _git(root, "tag", name)
    return "is not an annotated tag object"


def undated_omission(root: Path) -> str:
    """Drop the preferred citation and the top-level date, leaving an undated source."""
    # The release stage removes the top-level date from the live source file,
    # so the fixture supplies its own dated line; the case then removes it.
    # A published citation already carries the date; _edit refuses a no-op, so
    # supply the line only when the staged source lacks it.
    if not re.search(r"^date-released:", (root / CITATION_REL).read_text(), re.MULTILINE):
        _edit(
            root,
            CITATION_REL,
            lambda text: _sub(
                r"^(type: software\n)", r"\1date-released: 2000-01-01\n", text, flags=re.MULTILINE
            ),
        )
    publication_mutation(r"^date-released:.*\n", "", "")(root)
    return publication_mutation(r"^preferred-citation:[\s\S]*$", "", "has no published citation")(
        root
    )


def candidate_tag_control() -> list[str]:
    """A newer release tag is publication, so a citation still naming the old one lags."""
    with tempfile.TemporaryDirectory() as raw:
        root = _staged_copy(Path(raw))
        _git(root, "tag", "-a", "v99.0.0", "-m", "newer release")
        _git(root, "commit", "--quiet", "--allow-empty", "-m", "after the release")
        code, output = _run_gate(root)
        if code == 0 or "newest release tag is v99.0.0" not in output:
            return [f"a newer tag did not make the citation lag:\n{output}"]
        # The tag is cut before its release is published; the queue must pass meanwhile.
        code, output = _run_gate(root, "--lag", "defer")
        note = (
            "note: CITATION.cff: the newest release tag is v99.0.0 and the published pins name "
        )
        if code != 0 or note not in output or "(deferred to scripts/pins-lag.py)" not in output:
            return [f"--lag defer did not report the newer tag and pass:\n{output}"]
        # A second newer tag is a lag no approval wait explains: it is not deferred.
        _git(root, "tag", "-a", "v99.1.0", "-m", "a second release")
        code, output = _run_gate(root, "--lag", "defer")
        if code == 0 or "not deferred: the citation names" not in output:
            return [f"--lag defer deferred a citation two releases behind:\n{output}"]
        _git(root, "tag", "-d", "v99.1.0")
        # Deferring the lag defers nothing else: a page that disagrees with the citation fails.
        _edit(
            root,
            Path("DISTRIBUTION.md"),
            lambda text: _sub(
                r"agent-evidence-vectors==\d+\.\d+\.\d+",
                "agent-evidence-vectors==0.0.1",
                text,
                count=0,
            ),
        )
        code, output = _run_gate(root, "--lag", "defer")
        if code == 0:
            return [f"--lag defer passed a page that names another release:\n{output}"]
        return []


def case_tag_behind(root: Path) -> str:
    """The citation file moves to the next release and the prose does not."""
    current = released_version(root)
    _edit(
        root,
        CITATION_REL,
        lambda text: text.replace(f"  version: {current}", "  version: 99.0.0", 1),
    )
    return "the released version is"


def case_untabled_corpus(root: Path) -> str:
    """A corpus lands and the inbound page never mentions it."""
    directory = root / "vectors-untabled"
    directory.mkdir()
    (directory / "MANIFEST.json").write_text(
        json.dumps({"suite": "untabled-conformance", "counts": {"accept": 1, "reject": 1}}),
        encoding="utf-8",
    )
    _git(root, "add", "-A")
    _git(root, "commit", "--quiet", "-m", "a corpus with no row")
    return "does not table it"


def case_unoffered_corpus(root: Path) -> str:
    """A corpus a reporter cannot name on the form we point them at."""
    _edit(
        root,
        FORM_REL,
        lambda text: text.replace('        - "corpora/vectors-aci/"\n', "", 1),
    )
    return "does not offer it"


def case_phantom_option(root: Path) -> str:
    """An option outliving the corpus it offers."""
    _edit(
        root,
        FORM_REL,
        lambda text: text.replace(
            '        - "corpora/vectors-aci/"\n',
            '        - "corpora/vectors-aci/"\n        - "vectors-withdrawn/"\n',
            1,
        ),
    )
    return "offers `vectors-withdrawn/`"


def case_stale_tag_in_prose(root: Path) -> str:
    """A stale tag outside the named claim sites must still fail."""
    _edit(
        root,
        PAGE_REL,
        lambda text: text + "\nThe released tag is `v0.9.0`.\n",
    )
    return "the backticked version token `v0.9.0`"


def case_phantom_row(root: Path) -> str:
    """A row outlives the corpus it advertises."""
    _edit(
        root,
        PAGE_REL,
        lambda text: text.replace(
            "| `corpora/vectors-aci/` |",
            "| `vectors-withdrawn/` | `withdrawn-conformance` | nothing that ships |\n"
            "| `corpora/vectors-aci/` |",
            1,
        ),
    )
    return "no such corpus is tracked"


def case_suite_renamed(root: Path) -> str:
    """A corpus renames its suite and the table keeps the old name."""
    manifest = root / "corpora" / "vectors-aci" / "MANIFEST.json"
    loaded = json.loads(manifest.read_text(encoding="utf-8"))
    loaded["suite"] = "aci-renamed"
    _edit(
        root,
        Path("corpora/vectors-aci") / "MANIFEST.json",
        lambda _: json.dumps(loaded, indent=2),
    )
    return "tables it as"


def case_install_path_not_ours(root: Path) -> str:
    """The page installs from a module path this repository does not publish."""
    package, tag = _install_of(root)
    _edit(
        root,
        PAGE_REL,
        lambda text: text.replace(
            f"go install {package}@{tag}",
            f"go install {OTHER_OWNER}/cmd/aee-verify@{tag}",
            1,
        ),
    )
    return "does not publish"


def case_tag_predates_the_module_path(root: Path) -> str:
    """The pinned tag was cut before the module path moved.

    Built the way it really arrives: the tag stays where it is, on a commit
    whose `go.mod` declares the old path, while the working tree moves on. Every
    proxy endpoint but `.mod` answers 200 for both spellings in that state,
    which is why it shipped.
    """
    module = _module_of(root)
    _, tag = _install_of(root)
    gomod = root / GOMOD_REL
    current = gomod.read_text(encoding="utf-8")
    gomod.write_text(current.replace(module, OTHER_OWNER, 1), encoding="utf-8")
    _git(root, "commit", "--quiet", "-a", "-m", "the module path before it moved")
    _git(root, "tag", "-f", tag)
    gomod.write_text(current, encoding="utf-8")
    _git(root, "commit", "--quiet", "-a", "-m", "move the module path")
    return "declares the module as"


def case_command_renamed_after_the_tag(root: Path) -> str:
    """The command directory moved after the pinned tag was cut.

    The module path is unchanged, so the go.mod check passes; the package the
    page names is not in the tag, so `go install` fails. A renamed command is in
    exactly this state until the tag that carries the new directory exists.
    """
    module = _module_of(root)
    package, tag = _install_of(root)
    directory = package[len(module) + 1 :]
    moved = directory.rsplit("/", 1)[0] + "/renamed-command"
    _git(root, "mv", directory, moved)
    _git(root, "commit", "--quiet", "-m", "the command before the page caught up")
    _git(root, "tag", "-f", tag)
    _git(root, "mv", moved, directory)
    _git(root, "commit", "--quiet", "-m", "the page's directory, after the tag")
    return "does not contain package"


def case_pinned_tag_absent(root: Path) -> str:
    """A tag the clone does not hold must read as a check that did not run."""
    _git(root, "tag", "-d", _install_of(root)[1])
    return "was NOT checked"


def case_two_module_lines(root: Path) -> str:
    """Two spellings of what this repository publishes is not a longer answer."""
    _edit(
        root,
        GOMOD_REL,
        lambda text: text + f"\nmodule {OTHER_OWNER}\n",
    )
    return "top-level `module` lines"


def case_heading_renamed(root: Path) -> str:
    """The recipe stops being findable by its own name."""
    _edit(
        root,
        RECIPE_REL,
        lambda text: text.replace(
            "## Verify a release without trusting us",
            "## Checking a release",
            1,
        ),
    )
    return "has no heading"


def case_recipe_missing(root: Path) -> str:
    """A heading without a recipe cannot pass by finding another section."""
    _edit(
        root,
        RECIPE_REL,
        lambda text: _sub(r"(?ms)^```[^\n]*\n.*?^```[ \t]*$", "", text),
    )
    return "no fenced block under it"


def case_recipe_moved(root: Path) -> str:
    """The recipe is present but belongs to a different section."""
    _edit(
        root,
        RECIPE_REL,
        lambda text: text.replace("```bash", "## A different section\n\n```bash", 1),
    )
    return "no fenced block under it"


def case_recipe_unclosed(root: Path) -> str:
    """An opening fence without its closing line is incomplete."""
    _edit(
        root,
        RECIPE_REL,
        lambda text: _sub(r"(?m)^```[ \t]*$", "", text),
    )
    return "is never closed"


def case_heading_duplicated(root: Path) -> str:
    """Two recipe sections would leave the checked copy ambiguous."""
    _edit(
        root,
        RECIPE_REL,
        lambda text: text + "\n## Verify a release without trusting us\n",
    )
    return "expected one"


def case_recipe_file_missing(root: Path) -> str:
    """A deleted reference page must be reported rather than skipped."""
    path = root / RECIPE_REL
    if not path.is_file():
        raise AssertionError("the staged reference page does not exist")
    path.unlink()
    return f"{RECIPE_REL} does not exist"


def case_recipe_pin_stale(root: Path) -> str:
    """Matching copies of an old recipe still name the wrong release."""
    _, tag = _install_of(root)
    for rel in (RECIPE_REL, PAGE_REL):
        _edit(
            root,
            rel,
            lambda text: text.replace(f"git checkout {tag}", "git checkout v99.0.0"),
        )
    return "the recipe's `git checkout` names v99.0.0"


def stale_consumer_pin(rel: str, route: str) -> Callable[[Path], str]:
    """Mutate an actual install command while other entry points stay correct."""

    def mutate(root: Path) -> str:
        patterns = {
            "Go install": r"(go install \S+@)v[^\s]+",
            "Python install": r"(uvx --from \S+ agent-evidence-vectors)",
            "GitHub Action": r"(- uses: probityai/agent-evidence-vectors@)v[^\s]+",
        }
        if route == "Python install":
            _edit(
                root,
                Path(rel),
                lambda text: _sub(patterns[route], "uvx agent-evidence-vectors==99.0.0", text),
            )
            return f"{rel}: {route} pin"
        prefix = "v"
        _edit(
            root,
            Path(rel),
            lambda text: _sub(patterns[route], rf"\g<1>{prefix}99.0.0", text),
        )
        return f"{rel}: {route} pin"

    return mutate


def missing_python_command(root: Path) -> str:
    _edit(
        root,
        PAGE_REL,
        # Every command goes: the page carries one per route (the reference
        # rail and an external verifier), and removing only the first leaves a
        # pinned command behind, so the tree still holds no defect.
        lambda text: _sub(r"^uvx --from [^\n]+\n", "", text, flags=re.MULTILINE, count=0),
    )
    return "DISTRIBUTION.md has no pinned Python install command"


def readme_without_command(pattern: str, phrase: str) -> Callable[[Path], str]:
    """The README must still name the command, with or without a version."""

    def mutate(root: Path) -> str:
        _edit(
            root,
            Path("README.md"),
            lambda text: _sub(pattern, "", text, flags=re.MULTILINE, count=0),
        )
        return phrase

    return mutate


def readme_with_line(line: str, phrase: str) -> Callable[[Path], str]:
    """A command the README adds must be current, or one the gate recognises."""

    def mutate(root: Path) -> str:
        _edit(root, Path("README.md"), lambda text: text + "\n" + line + "\n")
        return phrase

    return mutate


def missing_runner_page(root: Path) -> str:
    (root / "docs/guides/runner.md").unlink()
    return "docs/guides/runner.md does not exist"


def wrong_source_pin(pin: str) -> Callable[[Path], str]:
    """A present source command can still fetch the wrong owner, ref or bytes."""

    def mutate(root: Path) -> str:
        _edit(
            root,
            PAGE_REL,
            lambda text: _sub(
                r"(uvx --from )\S+( agent-evidence-vectors)", rf"\g<1>{pin}\g<2>", text
            ),
        )
        return "DISTRIBUTION.md: Python install pin"

    return mutate


def conflicting_source_pins(root: Path) -> str:
    _edit(
        root,
        PAGE_REL,
        lambda text: (
            text + "\nuvx --from git+https://github.com/probityai/agent-evidence-vectors@main "
            "agent-evidence-vectors --self-test\n"
        ),
    )
    return "DISTRIBUTION.md: Python install pin"


def wrong_source_entry_point(root: Path) -> str:
    version = _install_of(root)[1][1:]
    _edit(
        root,
        PAGE_REL,
        lambda text: (
            _sub(r"(uvx --from \S+ )agent-evidence-vectors", r"\g<1>wrong-entry-point", text)
            + f"\nuvx agent-evidence-vectors=={version} --self-test\n"
        ),
    )
    return "DISTRIBUTION.md: unrecognized Python install command"


def stale_tag_check_command(root: Path) -> str:
    """The page tells a reader to confirm a tag the release does not carry."""
    _edit(
        root,
        PAGE_REL,
        lambda text: _sub(r"(python3 scripts/verify-release-tag\.py )v\S+", r"\g<1>v99.0.0", text),
    )
    return "the `verify-release-tag.py v99.0.0` command names v99.0.0"


def tag_check_pin(flag: str) -> Callable[[Path], str]:
    """A tag check pinned to bytes the named tag does not hold, as a copied-forward pin is."""

    def mutate(root: Path) -> str:
        _edit(
            root,
            PAGE_REL,
            lambda text: _sub(
                TAG_CHECK, rf"\g<1> \\\n  {flag} {'0' * 40}", text, flags=re.MULTILINE
            ),
        )
        return f"{flag} {'0' * 40}` names bytes"

    return mutate


CASES: tuple[tuple[str, Callable[[Path], str]], ...] = (
    ("an unannotated publication reference", unannotated_publication),
    (
        "a duplicated source version",
        publication_mutation(
            r"^version: (\S+)$", r"version: \g<1>\nversion: \g<1>", "one unambiguous source version"
        ),
    ),
    (
        "a false published source commit",
        publication_mutation(
            r"^  commit: \S+$", "  commit: " + "0" * 40, "published commit differs"
        ),
    ),
    (
        "a false published tag object",
        publication_mutation(
            r"(^      value: https://api.github.com/[^\n]+/git/tags/)\S+",
            r"\g<1>" + "0" * 40,
            "published annotated tag object differs",
        ),
    ),
    (
        "a preferred publication omitted",
        undated_omission,
    ),
    (
        "a preferred publication duplicated",
        publication_mutation(
            r"^preferred-citation:",
            "preferred-citation:\n  version: 0.17.4\npreferred-citation:",
            "repeats `preferred-citation:`",
        ),
    ),
    *(
        (f"candidate advertised as the published {route}", candidate_install_pin(rel, route))
        for rel, route in (
            ("DISTRIBUTION.md", "Go install"),
            ("DISTRIBUTION.md", "Python install"),
            ("docs/guides/runner.md", "GitHub Action"),
        )
    ),
    (
        "a source command fetching another owner",
        wrong_source_pin("git+https://github.com/other-owner/agent-evidence-vectors@" + "0" * 40),
    ),
    (
        "a source command following a branch",
        wrong_source_pin("git+https://github.com/probityai/agent-evidence-vectors@main"),
    ),
    (
        "a source command naming different immutable bytes",
        wrong_source_pin("git+https://github.com/probityai/agent-evidence-vectors@" + "0" * 40),
    ),
    ("a valid source pin beside a conflicting pin", conflicting_source_pins),
    ("a wrong source executable beside a valid registry pin", wrong_source_entry_point),
    *(
        (f"{rel} retains a stale {route} pin", stale_consumer_pin(rel, route))
        for rel in ("DISTRIBUTION.md", "docs/guides/runner.md")
        for route in ("Go install", "Python install")
    ),
    (
        "runner retains a stale Action pin",
        stale_consumer_pin("docs/guides/runner.md", "GitHub Action"),
    ),
    ("the distribution page's Python command disappears", missing_python_command),
    (
        "README Python command disappears",
        readme_without_command(r"^uvx[^\n]*\n", "README.md has no Python install command"),
    ),
    (
        "README Go command disappears",
        readme_without_command(r"^go install [^\n]*\n", "README.md has no Go install command"),
    ),
    (
        "README names a stale Go tag",
        readme_with_line(
            "go install github.com/probityai/agent-evidence-vectors/cmd/aee-verify@v99.0.0",
            "README.md: Go install pin v99.0.0 differs from release",
        ),
    ),
    (
        "README names a stale registry pin",
        readme_with_line(
            "uvx agent-evidence-vectors==99.0.0", "README.md: Python install pin 99.0.0 differs"
        ),
    ),
    (
        "README runs a wrong executable",
        readme_with_line(
            "uvx wrong-entry-point", "README.md: unrecognized Python install command"
        ),
    ),
    ("runner guide disappears", missing_runner_page),
    ("a command fixed in one copy of the recipe and not the other", case_recipe_drift),
    ("the citation file released ahead of the prose", case_tag_behind),
    ("a version token in prose left behind by a release", case_stale_tag_in_prose),
    ("a tracked corpus with no row on the inbound page", case_untabled_corpus),
    ("a tracked corpus the run form does not offer", case_unoffered_corpus),
    ("a run-form option for a corpus that is not tracked", case_phantom_option),
    ("a row for a corpus that is not tracked", case_phantom_row),
    (
        "a corpus whose suite name the table still spells the old way",
        case_suite_renamed,
    ),
    (
        "an install command for a module path this repository does not publish",
        case_install_path_not_ours,
    ),
    (
        "a pinned tag cut before the module path moved",
        case_tag_predates_the_module_path,
    ),
    (
        "a command directory renamed after the pinned tag",
        case_command_renamed_after_the_tag,
    ),
    ("a pinned tag this clone does not hold", case_pinned_tag_absent),
    ("a go.mod declaring the module path twice", case_two_module_lines),
    ("the recipe's heading renamed out from under the gate", case_heading_renamed),
    ("the reference recipe removed", case_recipe_missing),
    ("the recipe moved into another section", case_recipe_moved),
    ("the reference recipe's closing fence removed", case_recipe_unclosed),
    ("the recipe heading duplicated", case_heading_duplicated),
    ("the recipe reference page deleted", case_recipe_file_missing),
    ("both recipe copies retain a stale release pin", case_recipe_pin_stale),
    ("the tag check names a tag the release does not carry", stale_tag_check_command),
    ("the tag check pins a commit the tag does not hold", tag_check_pin("--expected-commit")),
    (
        "the tag check pins a tag object the tag does not hold",
        tag_check_pin("--expected-tag-object"),
    ),
)


def registry_control_failures() -> list[str]:
    """A current registry pin remains valid metadata without asserting availability."""
    with tempfile.TemporaryDirectory() as raw:
        registry = _staged_copy(Path(raw))
        version = _install_of(registry)[1][1:]
        for rel in (PAGE_REL, Path("docs/guides/runner.md")):
            path = registry / rel
            text, count = re.subn(
                r"uvx --from \S+ agent-evidence-vectors",
                "uvx agent-evidence-vectors==" + version,
                path.read_text(encoding="utf-8"),
            )
            if count == 0:
                return [
                    f"the registry-pin control converted nothing in {rel}, "
                    "so it would pass on the source route and test no registry pin"
                ]
            path.write_text(text, encoding="utf-8")
        code, output = _run_gate(registry)
        if code != 0:
            return [f"the current registry-pin control failed:\n{output}"]
    return []


def tag_pin_control_failures() -> list[str]:
    """A tag check pinned to the bytes the tag holds passes, continuation lines and all."""
    with tempfile.TemporaryDirectory() as raw:
        root = _staged_copy(Path(raw))
        tag = _install_of(root)[1]
        held = {
            flag: subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", ref], text=True
            ).strip()
            for flag, ref in (
                ("--expected-commit", f"refs/tags/{tag}^{{commit}}"),
                ("--expected-tag-object", f"refs/tags/{tag}"),
            )
        }
        pins = "".join(f" \\\n  {flag} {sha}" for flag, sha in held.items())
        literal = pins.replace("\\", "\\\\")
        _edit(
            root,
            PAGE_REL,
            lambda text: _sub(TAG_CHECK, rf"\g<1>{literal}", text, flags=re.MULTILINE),
        )
        code, output = _run_gate(root)
        if code != 0:
            return [f"the pinned tag-check control failed:\n{output}"]
    return []


def harness_failures() -> list[str]:
    """The no-match refusal is itself under test, so deleting it turns this red."""
    try:
        _sub(r"uvx --from \S+", "", "uvx agent-evidence-vectors==99.0.0")
    except AssertionError:
        return []
    return ["the harness accepted a substitution that matched nothing"]


def main() -> int:
    if found := harness_failures():
        print(f"distribution-gate-test: FAILED\n  - {found[0]}")
        return 1
    try:
        failures = (
            registry_control_failures() + tag_pin_control_failures() + candidate_tag_control()
        )
    except AssertionError as exc:
        print(f"distribution-gate-test: FAILED\n  - staging: {exc}")
        return 1

    with tempfile.TemporaryDirectory() as raw:
        control = _staged_copy(Path(raw))
        code, output = _run_gate(control)
        if code != 0:
            failures.append(
                "the control failed: the unmutated tree does not pass, so every refusal below "
                f"would be meaningless.\n{output}"
            )

    for label, mutate in CASES:
        with tempfile.TemporaryDirectory() as raw:
            root = _staged_copy(Path(raw))
            try:
                expected = mutate(root)
            except AssertionError as exc:
                failures.append(f"{label}: {exc}")
                continue
            code, output = _run_gate(root)
            if code == 0:
                failures.append(f"{label}: the gate passed a tree it must refuse.\n{output}")
            elif expected not in output:
                failures.append(
                    f"{label}: the gate refused but said nothing about it. Expected the refusal "
                    f"to contain {expected!r}.\n{output}"
                )

    if failures:
        print("distribution-gate-test: FAILED")
        for line in failures:
            print(f"  - {line}")
        return 1
    print(f"OK: the control passes and all {len(CASES)} mutations are refused by name.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
