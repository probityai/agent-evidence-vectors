"""The published release, read from git tags: the one source for every pin.

A release is published when its tag exists, so the newest `vX.Y.Z` tag is the
published version. The preferred citation in CITATION.cff and the install pins
on the inbound pages follow it. They cannot move in the release commit itself:
the citation names the tagged commit and the annotated tag object, neither of
which exists until the tag is cut, and RELEASING.md forbids advancing published
install instructions before publication. So the follow-up commit that names the
new tag is the one that moves them, and `lagging()` is how a descendant of the
tag is refused while they still name an older release.

The tag exists before the release is published: `publish` waits for an approval,
and RELEASING.md steps 8 to 11 keep the pins on the previous release until then.
A gate that refused every descendant of the tag for that whole stretch dropped
every pull request in the merge queue on 4 December 2026 (about 08:16 to 16:39,
the unrelated dependency bumps included). So the checks that every pull request
and merge group must pass run with `--lag defer`: they judge the pins against
the release the citation names, and `scripts/pins-lag.py` refuses the lag once
the release is published and the grace has run out.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")

# How long a newer tag may wait for its release before `--lag defer` stops deferring. The
# grace pins-lag.py allows after publication is 24 hours, and the approval `publish` waits
# for can sit over a weekend (4 December 2026: tagged 01:43, published 14:56 the same day).
# Seven days covers both with room. The bound is the backstop pins-lag.py cannot be: if the
# releases API stays unread (an HTTP 403 on 4 December, run 47375963735), pins-lag exits 2 on
# every run and never fails, and without this bound the deferral would never end.
DEFER_BOUND = timedelta(days=7)

PUBLISHED, UNPUBLISHED, UNREAD = "published", "unpublished", "unread"


def _git(root: Path, *args: str) -> str | None:
    done = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
    )
    return done.stdout.strip() if done.returncode == 0 else None


def release_tags(root: Path) -> list[tuple[tuple[int, int, int], str, int]]:
    """Every annotated `vX.Y.Z` tag as (version key, `X.Y.Z`, tagger time), oldest first.

    A lightweight tag is not a release: a release is cut as an annotated tag, and the
    citation names the tag object. Tags that are not ancestors of HEAD count too: twelve
    of the sixty-two release tags on 4 December 2026 (v0.36.1 among them) were cut on a
    commit main does not contain, and each is still a published release the pins follow.
    """
    listed = _git(
        root,
        "for-each-ref",
        "--format=%(objecttype) %(refname:strip=2) %(taggerdate:unix)",
        "refs/tags/v*",
    )
    found = []
    for line in (listed or "").splitlines():
        kind, name, when = (line.split(" ") + ["", "", ""])[:3]
        if kind == "tag" and (m := TAG.match(name)) and when.isdigit():
            key = (int(m[1]), int(m[2]), int(m[3]))
            found.append((key, name[1:], int(when)))
    return sorted(found)


def newest_tag(root: Path) -> str | None:
    """The newest release tag as `X.Y.Z`, or None when the checkout has no tags."""
    found = release_tags(root)
    return found[-1][1] if found else None


def _key(version: str) -> tuple[int, int, int] | None:
    m = TAG.match(f"v{version}")
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def tags_newer_than(root: Path, version: str) -> list[str]:
    """Every release tag newer than `version`, newest first."""
    floor = _key(version)
    if floor is None:
        return []
    return [name for key, name, _ in reversed(release_tags(root)) if key > floor]


def previous_tag(root: Path, version: str) -> str | None:
    """The release tag just below `version`, or None when there is none."""
    ceiling = _key(version)
    lower = [name for key, name, _ in release_tags(root) if ceiling and key < ceiling]
    return lower[-1] if lower else None


def tag_age(root: Path, version: str, now: datetime | None = None) -> timedelta | None:
    """How long ago `v<version>` was tagged, or None when it is not a release tag here."""
    for _, name, when in release_tags(root):
        if name == version:
            return (now or datetime.now(UTC)) - datetime.fromtimestamp(when, UTC)
    return None


def defer_refusal(root: Path, cited: str, now: datetime | None = None) -> str | None:
    """Why `--lag defer` may not defer this lag, or None when it may.

    Only the one wait RELEASING.md describes is deferred: the newest tag is the next
    release after the one the citation names, and it was cut within DEFER_BOUND. A citation
    two releases behind, a stray higher tag, or a tag older than the bound is a lag no
    approval wait explains, and it fails as it would without the deferral.
    """
    newer = tags_newer_than(root, cited)
    if not newer:
        return None
    newest = newer[0]
    if len(newer) > 1 or previous_tag(root, newest) != cited:
        return f"the citation names v{cited}, which is not the release before v{newest}"
    age = tag_age(root, newest, now)
    if age is None or age > DEFER_BOUND:
        return f"v{newest} was tagged {age} ago, longer than the {DEFER_BOUND} a release may wait"
    return None


def fetch_release(
    repo: str, tag: str, run: Callable[..., Any] = subprocess.run
) -> tuple[str, str]:
    """Ask the releases API for `tag`: published (with its time), unpublished or unread.

    Unpublished is only an HTTP 404 or a draft; every other answer that is not a release
    with a string `published_at` is unread, so nothing malformed reads as a pass.
    """
    try:
        done = run(
            ["gh", "api", f"repos/{repo}/releases/tags/{tag}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return UNREAD, f"gh did not run: {exc}"
    if done.returncode != 0:
        if "HTTP 404" in done.stderr:
            return UNPUBLISHED, ""
        return UNREAD, (done.stderr or done.stdout).strip() or f"gh exited {done.returncode}"
    try:
        body = json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        return UNREAD, f"the answer was not JSON: {exc}"
    if not isinstance(body, dict):
        return UNREAD, "the answer was not a release object"
    if body.get("draft") is True:
        return UNPUBLISHED, ""
    when = body.get("published_at")
    if not isinstance(when, str):
        return UNREAD, "the release has no published_at"
    return PUBLISHED, when


def tag_facts(root: Path, version: str) -> dict[str, str] | None:
    """Commit, annotated tag object and commit date of `v<version>`, or None."""
    ref = f"refs/tags/v{version}"
    commit = _git(root, "rev-parse", "--verify", f"{ref}^{{commit}}")
    tag_object = _git(root, "rev-parse", "--verify", ref)
    date = _git(root, "log", "-1", "--format=%cs", f"{ref}^{{commit}}")
    if not (commit and tag_object and date):
        return None
    return {"commit": commit, "object": tag_object, "date": date}


def head_is_tag_commit(root: Path, version: str) -> bool:
    """True on the tagged commit itself, where the citation cannot yet name it."""
    facts = tag_facts(root, version)
    return facts is not None and facts["commit"] == _git(root, "rev-parse", "HEAD")


def cited_version(citation: str) -> str | None:
    """The version CITATION.cff's `preferred-citation` names, or None when it has none."""
    block = re.search(r"(?m)^preferred-citation:\n((?:[ \t]+[^\n]*\n|\n)*)", citation)
    found = re.findall(r"(?m)^  version:\s*(\S+)\s*$", block.group(1)) if block else []
    return found[0].strip("'\"") if len(found) == 1 else None


def lagging(root: Path, cited: str) -> str | None:
    """A refusal when `cited` is not the newest tag, off the tagged commit itself."""
    newest = newest_tag(root)
    if newest is None or newest == cited or head_is_tag_commit(root, newest):
        return None
    return (
        f"the newest release tag is v{newest} and the published pins name {cited}; "
        "run python3 scripts/sync-install-pins.py and commit the result"
    )
