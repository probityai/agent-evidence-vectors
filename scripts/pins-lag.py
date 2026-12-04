#!/usr/bin/env python3
"""Refuse a citation and pins that do not follow the release PyPI published.

The one judge of release lag. A release is published when PyPI has a file for it;
a git tag alone is not a release, because a tag is cut before its release is approved
and a failed publication attempt keeps its tag (RELEASING.md). The rule, in
scripts/_release_source.py `judge`:

- CITATION.cff's preferred citation names X.Y.Z, and that version is published.
- On a release commit (an annotated vX.Y.Z tag on HEAD) the citation names the newest
  release published before HEAD's own tag. No grace applies there.
- Elsewhere the citation names the newest published release, or the one before it for
  less than 24 hours after the newer one's first upload to PyPI.

It runs in ci__python on every pull request batch, merge group and push, and every six
hours from the pins-lag workflow. It reads https://pypi.org/simple/agent-evidence-vectors/
without a token.

    python3 scripts/pins-lag.py [--root DIR]

Exit status: 0 the citation follows the published release; 1 it does not, or the
citation names no X.Y.Z release; 2 PyPI or the cited tag could not be read, so nothing
was judged. A failed read is never taken for an answer.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _release_source  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    code, line = _release_source.judge(args.root)
    print(("pins-lag: " if code == 0 else "pins-lag: FAILED: ") + line)
    return code


if __name__ == "__main__":
    sys.exit(main())
