"""The Python half of the parse, value and verdict census of this repository.

Run from the repository root; it prints one line per reading, in the forms ``cmd/census``
prints for the Go half (the Go lines carry a ``GO`` prefix):

    PARSE <path> OK|ERR            every *.json under corpora/ and corpusreaders/testdata/,
                                   read by strictjson.loads from its bytes
    PYVALUE <path> <sha256>        the first 16 bytes of the sha256 of strictjson.canonical
                                   of the value, for a file PARSE admits
    READER <module> <member> <verdict>   every member of every corpus a packaged reader
                                   with ``verify(case_path)`` judges, its answer as compact JSON
    PAYLOAD <set>/<name> <decision>/<reason>   every verification-fee payload
    NETWORK <served> <column> <identifier|None>   corpusreaders/testdata/network-spellings.json

A line is a reading, never a judgement: census_diff.py compares two censuses, and
census_join.py the two languages within one. The verifier payload set is checked against its
SHA256SUMS first, so a census never reads bytes other than the committed ones.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packaging"))

from agent_evidence_vectors import caip2, strictjson, verificationfee  # noqa: E402

#: The verification-fee payload sets, by the name each line carries; cmd/census reads the same.
PAYLOAD_DIRS = (
    ("committed", ROOT / "corpusreaders" / "testdata" / "verification-fee-payloads"),
    ("verifier", ROOT / "scripts" / "census" / "verifier-payloads"),
)
_VERIFY = re.compile(r"^def verify\(\s*case_path\b", re.MULTILINE)


def _word(text: str) -> str:
    return re.sub(r"[ \t\r\n]", "_", text)


def json_files() -> list[Path]:
    """Every *.json under corpora/ and corpusreaders/testdata/, sorted by its path."""
    out = [
        path
        for top in (ROOT / "corpora", ROOT / "corpusreaders" / "testdata")
        for path in top.rglob("*.json")
        if path.is_file()
    ]
    return sorted(out, key=lambda p: p.relative_to(ROOT).as_posix())


def parse_lines() -> Iterator[str]:
    for path in json_files():
        rel = path.relative_to(ROOT).as_posix()
        try:
            value = strictjson.loads(path.read_bytes())
        except strictjson.NotStrictJson:
            yield f"PARSE {rel} ERR"
            continue
        digest = hashlib.sha256(strictjson.canonical(value).encode("ascii")).hexdigest()[:32]
        yield f"PARSE {rel} OK"
        yield f"PYVALUE {rel} {digest}"


def reader_modules() -> list[str]:
    """Every packaged reader module with a ``verify(case_path ...)``, ``ROOT`` and ``SUITE``."""
    package = ROOT / "packaging" / "agent_evidence_vectors"
    names = []
    for path in sorted(package.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        if (
            _VERIFY.search(source)
            and re.search(r"^ROOT\b", source, re.MULTILINE)
            and re.search(r"^SUITE\b", source, re.MULTILINE)
        ):
            names.append(path.stem)
    return names


def _answer(value: Any) -> str:
    if isinstance(value, dict) and set(value) == {"decision", "reason"}:
        return f"{value['decision']}/{value['reason']}"
    text = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str)
    return _word(text)


def reader_lines() -> Iterator[str]:
    for name in reader_modules():
        module = importlib.import_module(f"agent_evidence_vectors.{name}")
        root = Path(module.ROOT)
        try:
            entries = strictjson.load_path(root / "MANIFEST.json")["vectors"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            yield f"READER {name} - MANIFEST:{type(exc).__name__}"
            continue
        for entry in entries:
            member = entry["id"]
            case = root / entry.get("path", f"cases/{member}")
            if case.is_dir():
                case = case / "case.json"
            try:
                verdict = _answer(module.verify(case))
            except Exception as exc:  # noqa: BLE001 -- a crash is a reading the census records
                verdict = f"EXC:{type(exc).__name__}"
            yield f"READER {name} {_word(member)} {verdict}"


def verify_payload_sums() -> None:
    directory = PAYLOAD_DIRS[1][1]
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"census: {name} differs from its SHA256SUMS line")


def payload_lines() -> Iterator[str]:
    verify_payload_sums()
    for label, directory in PAYLOAD_DIRS:
        for path in sorted(directory.glob("*.json")):
            answer = verificationfee.verify(path)
            yield f"PAYLOAD {label}/{path.stem} {answer['decision']}/{answer['reason']}"


def network_lines() -> Iterator[str]:
    table = strictjson.load_path(ROOT / "corpusreaders" / "testdata" / "network-spellings.json")
    served = list(table["nonString"]) + [row["served"] for row in table["cases"]]
    for value in served:
        key = strictjson.canonical(value)
        for column, read in (("x402", caip2.network_id), ("evm", caip2.evm_network)):
            found = read(value)
            yield f"NETWORK {key} {column} {_word(found) if found else 'None'}"


def main() -> int:
    out = sys.stdout
    out.write(f"PYTHON {sys.version.split()[0]}\n")
    for lines in (parse_lines(), reader_lines(), payload_lines(), network_lines()):
        for line in lines:
            out.write(line + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
