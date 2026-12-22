"""Member names compared as Go's encoding/json compares them: simple case folding, from Go's table.

encoding/json gives a struct field the last member whose name equals it under Unicode simple
case folding (strings.EqualFold): "Case" is case, the long s U+017F is s and the Kelvin sign
U+212A is k, while the sharp s is never "ss". A reader that refuses a name repeated under that
folding must fold exactly as Go does, or a member file is one name twice to one reader and two
names to the other. Python's own ``str.casefold()`` and ``str.lower()`` follow the interpreter's
Unicode database (UCD 14.0.0 on 3.11, 15.1.0 on 3.13, 16.0.0 on 3.14, where U+0264 and U+A7CB
fold together and Go 1.26's Unicode 15.0.0 keeps them apart), and ``casefold()`` expands the
sharp s. So the fold comes from :mod:`agent_evidence_vectors.simplefold_go`, a table Go writes
from unicode.SimpleFold and pins byte for byte (corpusreaders/simplefold_test.go), and every
interpreter folds as the Go reader does.
"""

from __future__ import annotations

from .simplefold_go import LEAST, UNICODE_VERSION

__all__ = ["UNICODE_VERSION", "simple_fold"]


def simple_fold(name: str) -> str:
    """The name with each code point replaced by the least code point of its Go simple fold
    orbit: two names are one under strings.EqualFold exactly when this maps them to one
    string."""
    return name.translate(LEAST)
