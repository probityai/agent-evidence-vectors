#!/usr/bin/env python3
"""Refuse a published release whose citation and pins have not moved within the grace.

A release tag exists before its release is published: `publish` waits for an approval
(RELEASING.md step 10), and the pins stay on the previous release until it is done
(steps 8 to 11). The checks every pull request and merge group must pass therefore run
with `--lag defer` (scripts/distribution-gate.py, scripts/sync-install-pins.py) and a
newer tag never blocks the queue. This is the check that does not defer. It asks GitHub
whether the newest tag has a published release and, when it has had one for longer than
the grace, requires CITATION.cff and every pin to name it, so a release nobody followed
up is found by this run and not left to be remembered.

    python3 scripts/pins-lag.py --repo OWNER/REPO [--grace-hours 24] [--root DIR]

Exit status: 0 the pins follow the newest tag, or its release is unpublished or inside
the grace; 1 the release has been published for longer than the grace and the pins lag;
2 the release could not be read, so nothing was judged. A failed read is never taken for
an unpublished release: only an HTTP 404 from the releases API says there is none.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _release_source  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CITATION = "CITATION.cff"
PUBLISHED, UNPUBLISHED, UNREAD = "published", "unpublished", "unread"

# (repo, tag) -> (state, published_at or an error text)
Fetch = Callable[[str, str], tuple[str, str]]


def fetch_release(repo: str, tag: str) -> tuple[str, str]:
    """Ask the releases API for `tag`: published (with its time), unpublished (404) or unread."""
    done = subprocess.run(
        ["gh", "api", f"repos/{repo}/releases/tags/{tag}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        if "HTTP 404" in done.stderr:
            return UNPUBLISHED, ""
        return UNREAD, (done.stderr or done.stdout).strip() or f"gh exited {done.returncode}"
    try:
        body = json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        return UNREAD, f"the answer was not JSON: {exc}"
    when = body.get("published_at")
    if body.get("draft") or not isinstance(when, str):
        return UNPUBLISHED, ""
    return PUBLISHED, when


def judge(
    root: Path, repo: str, grace: timedelta, fetch: Fetch = fetch_release, now: datetime | None = None
) -> tuple[int, str]:
    """The exit status and the one line that says why."""
    newest = _release_source.newest_tag(root)
    if newest is None:
        return 2, "no vX.Y.Z tag in this checkout; fetch the tags; nothing was judged"
    cited = _release_source.cited_version((root / CITATION).read_text())
    if cited is None:
        return 2, f"{CITATION} names no published release; nothing was judged"
    if _release_source.lagging(root, cited) is None:
        return 0, f"the citation and the pins follow v{newest}"
    state, detail = fetch(repo, f"v{newest}")
    if state == UNREAD:
        return 2, f"could not read the release of v{newest}: {detail}; nothing was judged"
    if state == UNPUBLISHED:
        return 0, f"v{newest} has no published release yet; the pins may stay on v{cited}"
    age = (now or datetime.now(timezone.utc)) - datetime.fromisoformat(detail.replace("Z", "+00:00"))
    if age <= grace:
        return 0, f"v{newest} was published {age} ago, inside the {grace} grace; pins are on v{cited}"
    return 1, (
        f"v{newest} was published {age} ago, past the {grace} grace, and {CITATION} and the pins "
        f"still name v{cited}; run python3 scripts/sync-install-pins.py and commit the result"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--repo", required=True, help="OWNER/REPO whose releases are read")
    parser.add_argument("--grace-hours", type=float, default=24.0)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    code, line = judge(args.root, args.repo, timedelta(hours=args.grace_hours))
    print(("pins-lag: " if code == 0 else "pins-lag: FAILED: ") + line)
    return code


if __name__ == "__main__":
    sys.exit(main())
