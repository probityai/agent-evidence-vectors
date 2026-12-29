"""How GitHub Actions expands a job's matrix, and what an expression in a workflow can become.

One implementation for the two gates that read matrices,
scripts/workflow-concurrency-gate.py (which counts the macOS legs of a run) and
scripts/workflow-steps-gate.py (which mirrors each leg locally). They used to carry
one copy each, and the copies disagreed on the include merge.

The expansion follows the workflow syntax reference ("Expanding or adding matrix
configurations", and "Running variations of jobs in a workflow"):

- The original combinations are the cross product of the axes, minus every
  combination an `exclude` entry matches as a partial match. Every include is
  processed after every exclude.
- An include merges into every original combination whose axis values it matches.
  Its other keys are set by assignment, so a value an earlier include added is
  overwritten (the documented `color: pink` example). An original axis value is
  never overwritten.
- An include that matches no original combination becomes a combination of its own,
  and later includes never merge into such an added row.

`expression_values` reads an expression body and returns every value it can take,
with `UNKNOWN` standing for a value the text does not fix (another job's output, an
input, a function result). It over-approximates: a comparison is both true and
false, so every branch a run can take is in the answer, and an answer without
`UNKNOWN` holds every value the run can see.
"""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import Mapping
from typing import Any


def scalar(value: Any) -> str:
    """A YAML scalar as an expression reads it: booleans are `true`/`false`."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _entries_ok(entries: Any) -> bool:
    """A literal include or exclude: a list of mappings whose values are scalars."""
    return isinstance(entries, list) and all(
        isinstance(e, dict) and all(not isinstance(v, (dict, list)) for v in e.values())
        for e in entries
    )


def expand(matrix: Mapping[str, Any]) -> tuple[list[dict[str, str]], str]:
    """The combinations of a matrix whose axes, include and exclude are all literal.

    Returns (combinations, "") or ([], the reason the matrix is not literal). A literal
    matrix may expand to no combination at all; that is an empty list and no reason.
    """
    axes = {str(k): v for k, v in matrix.items() if k not in ("include", "exclude")}
    if any(
        not isinstance(v, list) or any(isinstance(x, (dict, list)) for x in v)
        for v in axes.values()
    ):
        return [], "matrix axes must be lists of scalar values"
    for key in ("include", "exclude"):
        if not _entries_ok(matrix.get(key, []) or []):
            return [], f"matrix {key} must be a list of scalar-valued objects"
    original: list[dict[str, str]] = (
        [
            {k: scalar(v) for k, v in zip(axes, values, strict=True)}
            for values in itertools.product(*axes.values())
        ]
        if axes
        else []
    )
    for entry in matrix.get("exclude") or []:
        drop = {str(k): scalar(v) for k, v in entry.items()}
        original = [c for c in original if not all(c.get(k) == v for k, v in drop.items())]
    added: list[dict[str, str]] = []
    for entry in matrix.get("include") or []:
        row = {str(k): scalar(v) for k, v in entry.items()}
        matched = False
        for combo in original:
            if all(combo.get(k) == v for k, v in row.items() if k in axes):
                combo.update({k: v for k, v in row.items() if k not in axes})
                matched = True
        if not matched:
            added.append(row)
    return original + added, ""


class _Unknown:
    """A value the expression text does not fix."""

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN: Any = _Unknown()

_TOKEN = re.compile(
    r"\s*(?:(?P<string>'(?:[^']|'')*')|(?P<number>-?\d+(?:\.\d+)?(?![\w.]))"
    r"|(?P<op>\|\||&&|==|!=|<=|>=|<|>|!|\(|\)|\[|\]|,|\.)"
    r"|(?P<name>[A-Za-z_][A-Za-z0-9_-]*|\*))"
)


def _tokens(body: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    position = 0
    body = body.rstrip()
    while position < len(body):
        match = _TOKEN.match(body, position)
        if match is None or match.end() == position:
            raise ValueError(f"cannot read the expression at {body[position:]!r}")
        kind = match.lastgroup or ""
        found.append((kind, match.group(kind)))
        position = match.end()
    return found


def _truthy(value: Any) -> bool:
    return value not in (False, None, "", 0) and value == value  # NaN is falsy


class _Values:
    """Recursive descent over the Actions expression grammar, returning value sets."""

    def __init__(self, body: str, known: Mapping[str, Any]) -> None:
        self.tokens = _tokens(body)
        self.at = 0
        self.known = known

    def peek(self) -> tuple[str, str]:
        return self.tokens[self.at] if self.at < len(self.tokens) else ("end", "")

    def take(self, text: str) -> None:
        if self.peek()[1] != text:
            raise ValueError(f"expected {text!r}, found {self.peek()[1]!r}")
        self.at += 1

    def run(self) -> list[Any]:
        values = self.disjunction()
        if self.peek()[0] != "end":
            raise ValueError(f"unexpected {self.peek()[1]!r}")
        return values

    def disjunction(self) -> list[Any]:
        values = self.conjunction()
        while self.peek()[1] == "||":
            self.at += 1
            right = self.conjunction()
            kept = [v for v in values if v is UNKNOWN or _truthy(v)]
            if any(v is UNKNOWN or not _truthy(v) for v in values):
                kept += right
            values = _distinct(kept)
        return values

    def conjunction(self) -> list[Any]:
        values = self.comparison()
        while self.peek()[1] == "&&":
            self.at += 1
            right = self.comparison()
            kept = [v for v in values if v is UNKNOWN or not _truthy(v)]
            if any(v is UNKNOWN or _truthy(v) for v in values):
                kept += right
            values = _distinct(kept)
        return values

    def comparison(self) -> list[Any]:
        values = self.unary()
        while self.peek()[1] in ("==", "!=", "<", ">", "<=", ">="):
            self.at += 1
            self.unary()
            values = [True, False]
        return values

    def unary(self) -> list[Any]:
        if self.peek()[1] == "!":
            self.at += 1
            inner = self.unary()
            return _distinct(
                [x for v in inner for x in ((True, False) if v is UNKNOWN else (not _truthy(v),))]
            )
        return self.postfix()

    def postfix(self) -> list[Any]:
        values, path = self.primary()
        while self.peek()[1] in (".", "["):
            if self.peek()[1] == ".":
                self.at += 1
                kind, name = self.peek()
                if kind != "name":
                    raise ValueError(f"expected a property name, found {name!r}")
                self.at += 1
                path = f"{path}.{name}" if path else ""
            else:
                self.at += 1
                self.disjunction()
                self.take("]")
                path = ""
            values = [self.known[path]] if path in self.known else [UNKNOWN]
        return values

    def primary(self) -> tuple[list[Any], str]:
        kind, text = self.peek()
        self.at += 1
        if kind == "string":
            return [text[1:-1].replace("''", "'")], ""
        if kind == "number":
            return [float(text) if "." in text else int(text)], ""
        if text == "(":
            values = self.disjunction()
            self.take(")")
            return values, ""
        if kind != "name":
            raise ValueError(f"unexpected {text!r}")
        if text in ("true", "false"):
            return [text == "true"], ""
        if text == "null":
            return [None], ""
        if self.peek()[1] == "(":
            return self.call(text), ""
        return ([self.known[text]] if text in self.known else [UNKNOWN]), text

    def call(self, name: str) -> list[Any]:
        self.take("(")
        arguments: list[list[Any]] = []
        if self.peek()[1] != ")":
            arguments.append(self.disjunction())
            while self.peek()[1] == ",":
                self.at += 1
                arguments.append(self.disjunction())
        self.take(")")
        if name.lower() != "fromjson" or len(arguments) != 1:
            return [UNKNOWN]
        parsed: list[Any] = []
        for value in arguments[0]:
            if not isinstance(value, str):
                parsed.append(UNKNOWN)
                continue
            try:
                parsed.append(json.loads(value))
            except ValueError:
                parsed.append(UNKNOWN)
        return parsed


def _distinct(values: list[Any]) -> list[Any]:
    seen: list[Any] = []
    for value in values:
        if not any(value is s or (value is not UNKNOWN and s is not UNKNOWN and value == s and
                                  type(value) is type(s)) for s in seen):  # fmt: skip
            seen.append(value)
    return seen


def expression_values(body: str, known: Mapping[str, Any] | None = None) -> list[Any]:
    """Every value the expression body can take; `UNKNOWN` for one the text does not fix.

    `known` maps a reference (`matrix.os`) to its value. Text the grammar cannot read
    gives `[UNKNOWN]`, never a guess.
    """
    try:
        return _Values(body, known or {}).run()
    except (ValueError, IndexError):
        return [UNKNOWN]


EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)


def text_values(text: str, known: Mapping[str, Any] | None = None) -> list[Any]:
    """Every string a workflow value with `${{ }}` in it can become, or `UNKNOWN`.

    A value that is exactly one expression keeps the expression's value (a list stays
    a list); a value with text around an expression is that text with each value
    rendered in.
    """
    whole = EXPRESSION.fullmatch(text.strip())
    if whole is not None:
        return expression_values(whole.group(1), known)
    pieces: list[list[Any]] = []
    cursor = 0
    for match in EXPRESSION.finditer(text):
        pieces.append([text[cursor : match.start()]])
        pieces.append(expression_values(match.group(1), known))
        cursor = match.end()
    pieces.append([text[cursor:]])
    found: list[Any] = []
    for parts in itertools.product(*pieces):
        if any(p is UNKNOWN or isinstance(p, (dict, list)) for p in parts):
            found.append(UNKNOWN)
        else:
            found.append("".join("" if p is None else scalar(p) for p in parts))
    return _distinct(found)


def matrix_variants(matrix: Any) -> tuple[list[dict[str, Any]], str]:
    """Every literal matrix a job's matrix can become, or the reason it cannot be known.

    A key (or the whole matrix) written as an expression takes each value the
    expression can have; one choice per expression gives one variant. A value the text
    does not fix, or one of the wrong shape, makes the matrix unknown.
    """
    if matrix is None:
        return [{}], ""
    if isinstance(matrix, str):
        wholes = text_values(matrix)
        if any(not isinstance(w, dict) for w in wholes):
            return [], f"its matrix is the expression {matrix!r}, whose value is not fixed"
        found: list[dict[str, Any]] = []
        for whole in wholes:
            variants, reason = matrix_variants(whole)
            if reason:
                return [], reason
            found.extend(variants)
        return found, ""
    if not isinstance(matrix, dict):
        return [], f"its matrix is {matrix!r}, which is not a mapping"
    choices: list[list[tuple[str, Any]]] = []
    for key, value in matrix.items():
        if isinstance(value, str) and "${{" in value:
            branches = text_values(value)
            if any(not isinstance(b, list) for b in branches):
                return [], (
                    f"matrix {key} is the expression {value!r}, which can take a value that "
                    "is not a literal list"
                )
            choices.append([(key, branch) for branch in branches])
        else:
            choices.append([(key, value)])
    return [dict(picked) for picked in itertools.product(*choices)], ""
