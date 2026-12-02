"""The packaged copies of the decoding module follow the repository copy.

`packages/vocabulary` and `packages/admission` are standalone projects, so each
carries its own `scripts/_decoding.py`. A fix made to the repository copy alone
leaves the packaged scans on the old walk; on 2 Dec 2026 that let a recursion
crash and a quadratic pattern fixed in the repository copy fail the batch's
merge-group run through the packaged identity scan. These tests hold the copies
to the repository copy: the vocabulary copy is the same file, and the admission
copy is the same file without the lines it declares it does not carry.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Rule material that only the repository copy exempts: the admission package
# does not carry these spans, so its copy leaves their lines out.
ADMISSION_OMITS = (
    '    "5c6250726f62697479204149",',
    '    "5c6250726f6269747920566572696679",',
    '    "5c6270726f626974792d766572696679",',
    '    "70726f626974792d736f757263652d636f766572616765",',
)


def _lines(relative: str) -> list[str]:
    return (ROOT / relative).read_text(encoding="utf-8").splitlines()


def test_the_vocabulary_copy_is_the_repository_copy() -> None:
    assert _lines("packages/vocabulary/scripts/_decoding.py") == _lines("scripts/_decoding.py")


def test_the_admission_copy_is_the_repository_copy_less_its_declared_lines() -> None:
    root = _lines("scripts/_decoding.py")
    assert all(line in root for line in ADMISSION_OMITS), (
        "a declared omission is not in the repository copy"
    )
    expected = [line for line in root if line not in ADMISSION_OMITS]
    assert _lines("packages/admission/scripts/_decoding.py") == expected

