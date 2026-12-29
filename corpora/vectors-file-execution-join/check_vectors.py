"""Run the file execution join reference reader from a source checkout."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))

from agent_evidence_vectors.filejoin import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
