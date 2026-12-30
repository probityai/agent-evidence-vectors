#!/usr/bin/env python3
"""Publish the repository's guides, reference pages and tracked corpus data.

Usage:
    python3 docs/site/build.py --out _site
"""

from __future__ import annotations

import argparse
import html
import json
import posixpath
import re
import subprocess
import sys
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit, urlunsplit
from xml.etree.ElementTree import Element, SubElement, tostring

import markdown
from markdown.extensions import Extension
from markdown.treeprocessors import Treeprocessor

SUMMARY = "Build the static site the Pages workflow publishes."
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
REPO_URL = "https://github.com/probityai/agent-evidence-vectors"
# The identifiers records carry. They stay as they were published; the host forwards them.
SITE_URL = "https://probityai.github.io/agent-evidence-vectors"
# Where the pages are served, and the address the sitemap gives search engines.
SERVED_URL = "https://probityai.org/agent-evidence-vectors"
DOC_SECTIONS = ("guides", "reference", "research")
MANIFEST_NAME = "MANIFEST.json"
CODES_GO = REPO_ROOT / "aee" / "codes.go"
CITATION = REPO_ROOT / "CITATION.cff"
STYLE = (Path(__file__).resolve().parent / "style.css").read_text(encoding="utf-8")

# The same shape scripts/code-contract-gate.py reads, so a constant this page
# would miss is a constant that gate would miss too.
CONST_RE = re.compile(r'^Code[A-Za-z0-9]+\s+Code\s*=\s*"([a-z0-9-]+)"')


def corpus_dirs() -> list[Path]:
    """Find corpus manifests in the two layouts supported by the registry.

    Returns
    -------
    list of pathlib.Path
        Absolute directories sorted by corpus name. Both :func:`index_body`
        and :func:`page_sources` use this list so a nested corpus also
        contributes to the index's sitemap date.

    Raises
    ------
    SystemExit
        If neither layout contains a manifest.
    """
    roots = (REPO_ROOT, REPO_ROOT / "corpora")
    manifests = (path for root in roots for path in root.glob(f"*/{MANIFEST_NAME}"))
    found = sorted((path.parent for path in manifests), key=lambda directory: directory.name)
    if not found:
        raise SystemExit(f"FAIL: no {MANIFEST_NAME} found under {REPO_ROOT}")
    return found


def read_manifest(directory: Path) -> dict[str, object]:
    with (directory / MANIFEST_NAME).open(encoding="utf-8") as handle:
        loaded = json.load(handle)
    if not isinstance(loaded, dict) or not isinstance(loaded.get("vectors"), list):
        raise SystemExit(f"FAIL: {directory.name}/{MANIFEST_NAME} carries no vectors list")
    return loaded


def source_version() -> str:
    """Return the checkout version, which can precede publication.

    The top-level version identifies the source. The indented version in
    ``preferred-citation`` identifies the published release to cite.
    """
    for line in CITATION.read_text(encoding="utf-8").splitlines():
        if line.startswith("version:"):
            return "v" + line.split(":", 1)[1].strip()
    raise SystemExit("FAIL: CITATION.cff carries no version line")


def source_label(tag: str) -> str:
    """Label the version from :func:`source_version` without asserting publication."""
    return f"Source version <code>{html.escape(tag)}</code>."


def failure_codes() -> list[tuple[str, list[str]]]:
    """The code constants of aee/codes.go, grouped under the comment that
    introduces each const block: the comment lines directly above ``const (``
    joined, cut at the end of their first sentence."""
    groups: list[tuple[str, list[str]]] = []
    comment: list[str] = []
    in_block = False
    for raw in CODES_GO.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if in_block:
            if line == ")":
                in_block = False
            else:
                const = CONST_RE.match(line)
                if const:
                    groups[-1][1].append(const.group(1))
            continue
        if line.startswith("//"):
            comment.append(line[2:].strip())
        elif line.startswith("const ("):
            in_block = True
            groups.append((first_sentence(" ".join(comment)) or "Codes", []))
            comment = []
        else:
            comment = []
    if not any(codes for _, codes in groups):
        raise SystemExit("FAIL: aee/codes.go yielded no code constants")
    return groups


def first_sentence(text: str) -> str:
    """Up to the first period that ends a sentence; ``0.7`` is not one."""
    match = re.search(r"\.(?:\s|$)", text)
    return (text[: match.start()] if match else text).strip()


def published_routes() -> dict[Path, Path]:
    """Map tracked Markdown sources to their published HTML routes.

    Returns
    -------
    dict of pathlib.Path to pathlib.Path
        Repository-relative source paths and site-relative output paths.
        New pages in ``DOC_SECTIONS`` join the site without another route list.
        Predicate aliases are added separately by :func:`predicate_pages`.
    """
    routes = {
        Path("README.md"): Path("start.html"),
        Path("RUNS.md"): Path("runs.html"),
        Path("DISTRIBUTION.md"): Path("distribution.html"),
        Path("spec/predicates/REGISTRY.md"): Path("predicate/index.html"),
        Path("spec/predicates/observed-effect.md"): Path("predicate/v1/observed-effect.html"),
    }
    for section in DOC_SECTIONS:
        for source in sorted((REPO_ROOT / "docs" / section).rglob("*.md")):
            relative = source.relative_to(REPO_ROOT)
            routes[relative] = relative.relative_to("docs").with_suffix(".html")
    return routes


def relative_route(target: Path, current: Path) -> str:
    """Locate a published page from another page's output directory.

    Parameters
    ----------
    target, current : pathlib.Path
        Site-relative output paths, including their HTML filenames.

    Returns
    -------
    str
        A POSIX URL path that works at either predicate alias depth.
    """
    return posixpath.relpath(target.as_posix(), current.parent.as_posix())


def repository_target(value: str, source: Path) -> Path:
    """Resolve a link against its Markdown source and keep it inside the repo.

    Parameters
    ----------
    value : str
        The URL path, without a query or fragment. Percent escapes are decoded
        before checking parent traversal and symlink destinations.
    source : pathlib.Path
        The Markdown file containing the link.

    Returns
    -------
    pathlib.Path
        The resolved repository-relative target.

    Raises
    ------
    ValueError
        If the link escapes ``REPO_ROOT`` or its target does not exist.
    """
    decoded = unquote(value)
    parent = REPO_ROOT if decoded.startswith("/") else source.parent
    target = (parent / decoded.lstrip("/")).resolve()
    root = REPO_ROOT.resolve()
    if not target.is_relative_to(root):
        raise ValueError(f"Markdown link escapes repository: {value!r}")
    relative = target.relative_to(root)
    if not target.exists():
        raise ValueError(f"Markdown link target is missing: {relative.as_posix()!r}")
    return relative


def repository_url(target: Path) -> str:
    """Return the GitHub file or directory URL for an unpublished repo asset.

    Parameters
    ----------
    target : pathlib.Path
        A validated repository-relative path from :func:`repository_target`.

    Returns
    -------
    str
        The current repository URL, with spaces and URL punctuation escaped.

    Raises
    ------
    ValueError
        If a guide, reference or research Markdown target has no site route.
    """
    if target.suffix == ".md" and target.parts[:2] in {
        ("docs", section) for section in DOC_SECTIONS
    }:
        raise ValueError(f"Published document has no route: {target.as_posix()!r}")
    kind = "tree" if (REPO_ROOT / target).is_dir() else "blob"
    return f"{REPO_URL}/{kind}/main/{quote(target.as_posix(), safe='/')}"


def resolve_link(value: str, source: Path, output: Path, routes: Mapping[Path, Path]) -> str:
    """Rewrite a Markdown link while retaining its query and fragment.

    Parameters
    ----------
    value : str
        The parsed Markdown link destination.
    source : pathlib.Path
        The source Markdown file, used for relative path resolution.
    output : pathlib.Path
        The site-relative HTML page receiving the rendered link.
    routes : mapping of pathlib.Path to pathlib.Path
        Published source-to-output routes from :func:`published_routes`.

    Returns
    -------
    str
        A relative site route, a GitHub fallback, or the unchanged external or
        fragment-only URL. Code examples are not processed as links.

    Raises
    ------
    ValueError
        If the source-relative target escapes the repo or a published document
        is absent from ``routes``.
    """
    parts = urlsplit(value)
    if parts.scheme or parts.netloc or not parts.path:
        return value
    target = repository_target(parts.path, source)
    destination = routes.get(target)
    resolved = (
        quote(relative_route(destination, output), safe="/")
        if destination is not None
        else repository_url(target)
    )
    return urlunsplit(("", "", resolved, parts.query, parts.fragment))


class SourceLinks(Treeprocessor):
    """Resolve parsed links without rewriting code blocks or raw HTML anchors."""

    def __init__(
        self, md: markdown.Markdown, source: Path, output: Path, routes: Mapping[Path, Path]
    ) -> None:
        super().__init__(md)
        self.source = source
        self.output = output
        self.routes = routes

    def run(self, root: Element) -> Element:
        """Rewrite anchor destinations after Markdown has parsed inline text.

        Parameters
        ----------
        root : xml.etree.ElementTree.Element
            The parsed Markdown tree.

        Returns
        -------
        xml.etree.ElementTree.Element
            The tree with site-aware links and unchanged heading identifiers.
        """
        for anchor in root.iter("a"):
            href = anchor.get("href")
            if href is not None:
                anchor.set("href", resolve_link(href, self.source, self.output, self.routes))
        for image in root.iter("img"):
            value = image.get("src")
            if value is not None:
                resolved = resolve_link(value, self.source, self.output, self.routes)
                image.set(
                    "src", resolved.replace(f"{REPO_URL}/blob/main/", f"{REPO_URL}/raw/main/")
                )
        return root


class SourceLinkExtension(Extension):
    """Attach source and output routes to the Markdown renderer."""

    def __init__(self, source: Path, output: Path, routes: Mapping[Path, Path]) -> None:
        super().__init__()
        self.source = source
        self.output = output
        self.routes = routes

    def extendMarkdown(self, md: markdown.Markdown) -> None:
        """Register :class:`SourceLinks` after inline links and headings exist.

        Parameters
        ----------
        md : markdown.Markdown
            The renderer building one published page.
        """
        processor = SourceLinks(md, self.source, self.output, self.routes)
        md.treeprocessors.register(processor, "repository-links", 1)


def render_markdown(
    path: Path, output: Path | None = None, routes: Mapping[Path, Path] | None = None
) -> str:
    """Render a source page with heading IDs and source-relative links.

    Parameters
    ----------
    path : pathlib.Path
        The Markdown source file.
    output : pathlib.Path, optional
        The site's output route. By default, use the route registered for the
        source, or ``index.html`` when rendering an unpublished document.
    routes : mapping of pathlib.Path to pathlib.Path, optional
        The publication map. Defaults to :func:`published_routes`.

    Returns
    -------
    str
        HTML containing the source's text, heading IDs and resolved links.
    """
    selected = published_routes() if routes is None else routes
    relative = path.resolve().relative_to(REPO_ROOT.resolve())
    destination = output if output is not None else selected.get(relative, Path("index.html"))
    extension = SourceLinkExtension(path.resolve(), destination, selected)
    return markdown.markdown(
        path.read_text(encoding="utf-8"),
        extensions=["tables", "fenced_code", "toc", extension],
    )


def page(title: str, body: str, tag: str, output: Path = Path("index.html")) -> str:
    nav = " | ".join(
        f'<a href="{html.escape(href)}">{label}</a>'
        for href, label in (
            (relative_route(Path("start.html"), output), "Start"),
            (relative_route(Path("index.html"), output), "Corpora"),
            (relative_route(Path("runs.html"), output), "Runs"),
            (relative_route(Path("distribution.html"), output), "Releases"),
            (relative_route(Path("codes.html"), output), "Codes"),
            (REPO_URL, "Repository"),
        )
    )
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{html.escape(title)}</title>\n<style>\n{STYLE}</style>\n</head>\n<body>\n"
        '<header><p class="site">agent-evidence-vectors '
        f'<span class="tag">{html.escape(tag)}</span></p>'
        f"<nav>{nav}</nav></header>\n<main>\n{body}\n</main>\n"
        "<footer><p>Built from tracked repository files.</p></footer>\n</body>\n</html>\n"
    )


def index_body(tag: str) -> str:
    rows = []
    for directory in corpus_dirs():
        relative = directory.relative_to(REPO_ROOT)
        target = html.escape(repository_url(relative))
        manifest = read_manifest(directory)
        vectors = manifest["vectors"]
        assert isinstance(vectors, list)
        suite = html.escape(str(manifest.get("suite", "")))
        digest = html.escape(str(manifest.get("corpusDigest", "")))
        counts = manifest.get("counts")
        split = (
            ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
            if isinstance(counts, dict)
            else ""
        )
        rows.append(
            f'<tr><td><a href="{target}">'
            f"<code>{html.escape(relative.as_posix())}/</code></a></td>"
            f'<td><code>{suite}</code></td><td class="num">{len(vectors)}</td>'
            f'<td>{html.escape(split)}</td><td><code class="digest">{digest}</code></td></tr>'
        )
    return (
        "<h1>Conformance corpora</h1>\n"
        "<p>Each row uses a <code>MANIFEST.json</code> in the checkout used to build this page. "
        "The vector count is the length of the manifest’s vector list. "
        "The split shows its <code>counts</code> by outcome. "
        "The digest comes from <code>corpusDigest</code>. The "
        f'<a href="{REPO_URL}/blob/main/release/CORPUS-DIGESTS.txt">digest list on main</a> '
        "can lag behind a change to a manifest.</p>\n"
        f"<p>{source_label(tag)} For a checkout run, cite the full commit and corpus digest. "
        "For a published release, use <code>preferred-citation</code> in "
        f'<a href="{REPO_URL}/blob/main/CITATION.cff"><code>CITATION.cff</code></a>. '
        "To verify a release, select the "
        '<a href="distribution.html">matching release tag</a> and '
        '<a href="reference/release-verification.html">check its digests and signature</a>.</p>\n'
        "<table><thead><tr><th>Directory</th><th>Suite</th><th>Vectors</th><th>Split</th>"
        "<th>corpusDigest</th></tr></thead><tbody>\n" + "\n".join(rows) + "\n</tbody></table>\n"
        '<p>See <a href="runs.html">Independent runs</a> for reports from other implementers '
        'and <a href="codes.html">Failure codes</a> for codes from the reference verifier.</p>\n'
    )


def codes_body() -> str:
    sections = []
    for heading, codes in failure_codes():
        items = "\n".join(f"<li><code>{html.escape(c)}</code></li>" for c in codes)
        sections.append(f'<h2>{html.escape(heading)}</h2>\n<ul class="codes">\n{items}\n</ul>')
    return (
        "<h1>Failure codes</h1>\n"
        f'<p>Every code constant in <a href="{REPO_URL}/blob/main/aee/codes.go">'
        "<code>aee/codes.go</code></a>, grouped under the heading its const block sits under, "
        "read at build time. The codes are this "
        "suite's closed set, compared as a set by the harness; message text carries nothing. "
        "<code>scripts/code-contract-gate.py</code> holds the corpus and both first-party rails "
        "to this set.</p>\n" + "\n".join(sections)
    )


PREDICATE_REGISTRY = REPO_ROOT / "spec" / "predicates" / "REGISTRY.md"

# Every type URI under this host's /predicate/ prefix, read from the tracked
# registry rather than typed here: a URI present in a signed payload and absent
# from the registry is meant to fail review, and a second list in this file would
# be the place that silently disagreed.
PREDICATE_PATH_RE = re.compile(r"^### `predicate/(v\d+)/([a-z0-9-]+)`$", re.MULTILINE)

PREDICATE_HOST = "https://probityai.github.io/agent-evidence-vectors/predicate/"

# Every predicate page names the record format its types are carried in.
AUDIT_RECORD_CITE = (
    '<p class="record-format">Record format: <a href="https://datatracker.ietf.org/doc/'
    'draft-gilda-audit-agent-audit-record/03/">draft-gilda-audit-agent-audit-record-03</a>, '
    "Section 4 (an in-toto Statement carried in a DSSE envelope).</p>\n"
)


def predicate_uris() -> list[tuple[str, str]]:
    """The (version, name) pair of every registered type URI, in registry order."""
    found = PREDICATE_PATH_RE.findall(PREDICATE_REGISTRY.read_text(encoding="utf-8"))
    if not found:
        raise SystemExit(f"FAIL: {PREDICATE_REGISTRY} registers no predicate type URI")
    return [(version, name) for version, name in found]


# A "Defined here" entry names its normative document on a `- Document:` line.
DEFINED_SECTION_RE = re.compile(r"^## Defined here$(.*?)^## ", re.MULTILINE | re.DOTALL)
DOCUMENT_RE = re.compile(
    r"^### `predicate/(v\d+)/([a-z0-9-]+)`$\s*^- Document: `([^`]+)`$", re.MULTILINE
)


def defined_documents() -> dict[tuple[str, str], Path]:
    """The normative document of every type URI the registry says is defined here.

    Read from the registry for the same reason the URI list is: the page a type
    URI serves is decided in one tracked file. An entry under "Defined here"
    that names no document, or names one that is not tracked, fails the build
    rather than falling back to the registration page, because serving the
    registry where a definition was promised is the 404 in a quieter form.
    """
    text = PREDICATE_REGISTRY.read_text(encoding="utf-8")
    section = DEFINED_SECTION_RE.search(text)
    if section is None:
        raise SystemExit(f"FAIL: {PREDICATE_REGISTRY} has no 'Defined here' section")
    names = PREDICATE_PATH_RE.findall(section.group(1))
    docs = {(v, n): REPO_ROOT / rel for v, n, rel in DOCUMENT_RE.findall(section.group(1))}
    for key in names:
        if key not in docs or not docs[key].is_file():
            raise SystemExit(
                f"FAIL: predicate/{key[0]}/{key[1]} is defined here and names no document"
            )
    return docs


def document_title(path: Path) -> str:
    """The document's own first heading, without the registry's prefix."""
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# "):
            heading = line[2:].strip()
            if heading.startswith("Predicate type: "):
                return heading.removeprefix("Predicate type: ") + " predicate"
            return heading
    raise SystemExit(f"FAIL: {path} has no first-level heading")


def predicate_pages(tag: str, routes: Mapping[Path, Path] | None = None) -> dict[Path, str]:
    """One page per registered type URI, plus the registry at the prefix itself.

    A type URI has no file extension, and the two ways a static host can resolve
    one are a sibling `<name>.html` and a child `<name>/index.html`. Both serve
    the same source document with navigation relative to their own directory.

    The page a type URI serves is its normative document where this repository
    has one, and the registry entry where it does not. The registry says which is
    which, and it says so on the page, so nobody reads a registration as a field
    definition.
    """
    selected = published_routes() if routes is None else routes
    prefix = Path("predicate/index.html")
    registry = render_markdown(PREDICATE_REGISTRY, prefix, selected)
    uris = predicate_uris()
    defined = defined_documents()
    pages: dict[Path, str] = {prefix: page("Predicate types", registry, tag, prefix)}
    for version in sorted({v for v, _ in uris}):
        listing = Path("predicate") / version / "index.html"
        items = "\n".join(
            f'<li><a href="{name}"><code>{PREDICATE_HOST}{version}/{name}</code></a></li>'
            for v, name in uris
            if v == version
        )
        body = (
            f"<h1>Predicate types, {version}</h1>\n<p>Every type URI under "
            f"<code>{PREDICATE_HOST}{version}/</code>, read from "
            f'<a href="{relative_route(prefix, listing)}">the registry</a>.</p>\n'
            f"<ul>\n{items}\n</ul>\n{AUDIT_RECORD_CITE}"
        )
        pages[listing] = page(f"Predicate types, {version}", body, tag, listing)
    for version, name in uris:
        document = defined.get((version, name))
        if document is not None:
            source = document
            title = document_title(document)
        else:
            source = PREDICATE_REGISTRY
            title = f"{name} ({version}), registered"
        for relative in (
            Path("predicate") / version / f"{name}.html",
            Path("predicate") / version / name / "index.html",
        ):
            body = render_markdown(source, relative, selected) + AUDIT_RECORD_CITE
            pages[relative] = page(title, body, tag, relative)
    return pages


def markdown_pages(tag: str, routes: Mapping[Path, Path]) -> dict[Path, str]:
    """Render every published Markdown source except predicate aliases.

    Parameters
    ----------
    tag : str
        The checkout version displayed in the site header.
    routes : mapping of pathlib.Path to pathlib.Path
        The source-to-output map from :func:`published_routes`.

    Returns
    -------
    dict of pathlib.Path to str
        Complete pages for the start, runs, distribution and companion routes.
    """
    pages = {}
    for relative, output in routes.items():
        if relative.parts[:2] == ("spec", "predicates"):
            continue
        source = REPO_ROOT / relative
        heading = re.search(r"^# (.+)$", source.read_text(encoding="utf-8"), re.MULTILINE)
        title = heading.group(1) if heading is not None else source.stem
        body = render_markdown(source, output, routes)
        pages[output] = page(title, body, tag, output)
    return pages


def canonical_route(path: Path) -> str | None:
    """Choose one discovery URL for each published document.

    Parameters
    ----------
    path : pathlib.Path
        A site-relative HTML output path.

    Returns
    -------
    str or None
        An HTML route, the predicate prefix, or the registered extensionless
        predicate or contract URI. A directory alias returns ``None``.
    """
    if path.parts[0] in ("contract", "evaluator", "schema"):
        if path.name != "index.html":
            return path.with_suffix("").as_posix()
        return f"{path.parts[0]}/" if len(path.parts) == 2 else None
    if path.parts[0] != "predicate":
        return path.as_posix()
    if path.name != "index.html":
        return path.with_suffix("").as_posix()
    if len(path.parts) == 2:
        return "predicate/"
    if len(path.parts) == 3:
        return f"predicate/{path.parts[1]}/"
    return None


CONTRACT_HOST = f"{SITE_URL}/contract/"


def manifest_contract_ids() -> list[tuple[str, str, Path]]:
    """Every contract identifier the corpus manifests declare under this host.

    Returns
    -------
    list of tuple
        ``(contractId, path under contract/, corpus directory)`` for each manifest whose
        ``contractId`` sits under ``CONTRACT_HOST``, sorted by identifier. Identifiers on
        other hosts are not this site's to serve and are skipped.
    """
    found = []
    for manifest in sorted((REPO_ROOT / "corpora").glob(f"*/{MANIFEST_NAME}")):
        with manifest.open(encoding="utf-8") as handle:
            loaded = json.load(handle)
        contract_id = loaded.get("contractId") if isinstance(loaded, dict) else None
        if isinstance(contract_id, str) and contract_id.startswith(CONTRACT_HOST):
            found.append((contract_id, contract_id.removeprefix(CONTRACT_HOST), manifest.parent))
    return sorted(found)


# Contracts whose identifier the corpus README states and no manifest carries. A manifest's
# bytes are covered by the corpus digest, so adding a `contractId` there would change a
# released digest; the identifier is entered here instead and the page renders the README.
README_CONTRACTS = {"agent-audit-record/v1": "corpora/vectors-agent-audit-record"}


def contract_ids() -> list[tuple[str, str, Path]]:
    """Every contract identifier this host must serve.

    The corpus manifests name most of them (``manifest_contract_ids``); ``README_CONTRACTS`` adds the
    ones a README states. Sorted by identifier.
    """
    found = manifest_contract_ids()
    for name, directory in README_CONTRACTS.items():
        # A tree without the corpus (a test fixture) has nothing to serve; in the real tree the
        # identifier gate refuses a contract identifier that is named and has no page.
        if (REPO_ROOT / directory).is_dir():
            found.append((f"{CONTRACT_HOST}{name}", name, REPO_ROOT / directory))
    return sorted(found)


def contract_source(directory: Path) -> Path:
    """The document a contract page renders: the corpus's input contract, else its README."""
    for name in ("INPUT-CONTRACT.md", "README.md"):
        if (directory / name).is_file():
            return directory / name
    raise SystemExit(f"FAIL: {directory.name} carries neither INPUT-CONTRACT.md nor README.md")


def contract_routes(name: str) -> tuple[Path, Path]:
    """The two files that serve ``contract/<name>``: a sibling ``.html`` and a directory index."""
    base = Path("contract") / name
    return base.with_suffix(".html"), base / "index.html"


def contract_pages(tag: str, routes: Mapping[Path, Path] | None = None) -> dict[Path, str]:
    """One page per contract identifier under this host, each served at its exact URL.

    The sibling ``<name>.html`` answers the extensionless identifier directly and the
    ``<name>/index.html`` answers the trailing-slash form, as the predicate pages do.
    """
    selected = published_routes() if routes is None else routes
    pages: dict[Path, str] = {}
    for contract_id, name, directory in contract_ids():
        source = contract_source(directory)
        corpus = directory.relative_to(REPO_ROOT)
        for relative in contract_routes(name):
            head = (
                f"<h1>Contract <code>{html.escape(name)}</code></h1>\n"
                f"<p>Contract identifier: <code>{html.escape(contract_id)}</code></p>\n"
                f'<p>Corpus: <a href="{html.escape(repository_url(corpus))}">'
                f"<code>{html.escape(corpus.as_posix())}</code></a>. "
                f"{source_label(tag)}</p>\n<hr>\n"
            )
            body = head + render_markdown(source, relative, selected)
            pages[relative] = page(f"Contract {name}", body, tag, relative)
    return pages


SCHEMA_HOST = f"{SITE_URL}/schema/"


def schema_documents() -> list[tuple[str, str, Path]]:
    """Every JSON Schema whose ``$id`` sits under this host's ``schema/`` prefix.

    Returns
    -------
    list of tuple
        ``($id, path under schema/, schema file)``, sorted by identifier. ``spec/schemas/`` is the one
        place schemas are published from, so a schema added there with an ``$id`` under this host gets
        its page with no other change.
    """
    found = []
    for source in sorted((REPO_ROOT / "spec" / "schemas").glob("*.schema.json")):
        with source.open(encoding="utf-8") as handle:
            loaded = json.load(handle)
        schema_id = loaded.get("$id") if isinstance(loaded, dict) else None
        if isinstance(schema_id, str) and schema_id.startswith(SCHEMA_HOST):
            found.append((schema_id, schema_id.removeprefix(SCHEMA_HOST), source))
    return sorted(found)


def schema_routes(name: str) -> tuple[Path, Path]:
    """The two files that serve ``schema/<name>``: a sibling ``.html`` and a directory index."""
    base = Path("schema") / name
    # Not with_suffix: a version such as v0.5 would lose its ".5".
    return Path(f"{base.as_posix()}.html"), base / "index.html"


def schema_pages(tag: str) -> dict[Path, str]:
    """One page per schema identifier, each showing the schema it names, served at its exact URL."""
    pages: dict[Path, str] = {}
    for schema_id, name, source in schema_documents():
        loaded = json.loads(source.read_text(encoding="utf-8"))
        title = loaded.get("title", name)
        description = loaded.get("description", "")
        shown = json.dumps(loaded, indent=2, ensure_ascii=False)
        for relative in schema_routes(name):
            body = (
                f"<h1>Schema <code>{html.escape(name)}</code></h1>\n"
                f"<p>Schema identifier: <code>{html.escape(schema_id)}</code></p>\n"
                f"<p>{html.escape(title)}. {html.escape(description)}</p>\n"
                f'<p>Source: <a href="{html.escape(repository_url(source.relative_to(REPO_ROOT)))}">'
                f"<code>{html.escape(source.relative_to(REPO_ROOT).as_posix())}</code></a>. "
                f"{source_label(tag)} The identifier never changes "
                "meaning; a change is published under a new identifier.</p>\n<hr>\n"
                f"<pre><code>{html.escape(shown)}</code></pre>\n"
            )
            pages[relative] = page(f"Schema {name}", body, tag, relative)
    return pages


def listing_page(tag: str, family: str, heading: str, entries: list[tuple[str, str]]) -> dict[Path, str]:
    """The index page of one identifier family, at ``<family>/`` and ``<family>/index.html``."""
    relative = Path(family) / "index.html"
    items = "\n".join(
        f'<li><a href="{html.escape(name)}"><code>{html.escape(identifier)}</code></a></li>'
        for identifier, name in entries
    )
    body = (
        f"<h1>{html.escape(heading)}</h1>\n<p>Every identifier this site serves under "
        f"<code>{SITE_URL}/{family}/</code>.</p>\n<ul>\n{items}\n</ul>\n"
    )
    return {relative: page(heading, body, tag, relative)}


def family_listings(tag: str) -> dict[Path, str]:
    """Index pages for the contract, schema and evaluator identifier families."""
    pages: dict[Path, str] = {}
    pages.update(
        listing_page(tag, "contract", "Contract identifiers", [(i, f"{n}") for i, n, _ in contract_ids()])
    )
    pages.update(
        listing_page(tag, "schema", "Schema identifiers", [(i, f"{n}") for i, n, _ in schema_documents()])
    )
    pages.update(
        listing_page(
            tag,
            "evaluator",
            "Evaluator identifiers",
            [(f"{SITE_URL}/evaluator/{s.parent.name}/{s.stem}", f"{s.parent.name}/{s.stem}") for s, _, _ in evaluator_documents()],
        )
    )
    return pages


def evaluator_documents() -> list[tuple[Path, Path, Path]]:
    """Every evaluator document as (source, sibling route, directory route).

    ``spec/evaluators/<name>/<version>.md`` is served at ``evaluator/<name>/<version>``: the
    sibling ``<version>.html`` answers the extensionless identifier and ``<version>/index.html``
    the trailing-slash form, as the predicate and contract pages do.
    """
    found = []
    for source in sorted((REPO_ROOT / "spec" / "evaluators").glob("*/v*.md")):
        base = Path("evaluator") / source.parent.name / source.stem
        found.append((source, base.with_suffix(".html"), base / "index.html"))
    return found


def evaluator_pages(tag: str, routes: Mapping[Path, Path] | None = None) -> dict[Path, str]:
    """One page per published evaluator identifier, served at its exact URL."""
    selected = published_routes() if routes is None else routes
    pages: dict[Path, str] = {}
    for source, sibling, directory in evaluator_documents():
        name = f"{source.parent.name}/{source.stem}"
        for relative in (sibling, directory):
            body = render_markdown(source, relative, selected)
            pages[relative] = page(f"Evaluator {name}", body, tag, relative)
    return pages


def page_sources(routes: Mapping[Path, Path]) -> dict[Path, tuple[Path, ...]]:
    """The tracked files each published page is rendered from, keyed by output route.

    A page's modification date is the date of the newest commit that touched one of
    these files. Shared chrome (the header tag, the stylesheet) is left out on
    purpose: a release would otherwise move every page to one date, which is
    the uniform stamp a sitemap date exists to avoid.
    """
    sources: dict[Path, tuple[Path, ...]] = {
        Path("index.html"): (*(d / MANIFEST_NAME for d in corpus_dirs()), CITATION),
        Path("codes.html"): (CODES_GO,),
    }
    for source, output in routes.items():
        sources[output] = (REPO_ROOT / source,)
    registry = (PREDICATE_REGISTRY,)
    defined = defined_documents()
    sources[Path("predicate/index.html")] = registry
    uris = predicate_uris()
    for version in sorted({v for v, _ in uris}):
        sources[Path("predicate") / version / "index.html"] = registry
    for version, name in uris:
        document = defined.get((version, name))
        origin = (document,) if document is not None else registry
        sources[Path("predicate") / version / f"{name}.html"] = origin
        sources[Path("predicate") / version / name / "index.html"] = origin
    for _, name, directory in contract_ids():
        for relative in contract_routes(name):
            sources[relative] = (directory / MANIFEST_NAME, contract_source(directory))
    for source, sibling, directory in evaluator_documents():
        sources[sibling] = (source,)
        sources[directory] = (source,)
    for _, name, source in schema_documents():
        for relative in schema_routes(name):
            sources[relative] = (source,)
    sources[Path("contract/index.html")] = tuple(d / MANIFEST_NAME for _, _, d in contract_ids())
    sources[Path("schema/index.html")] = tuple(s for _, _, s in schema_documents())
    sources[Path("evaluator/index.html")] = tuple(s for s, _, _ in evaluator_documents())
    return sources


def git_dates(sources: Mapping[Path, tuple[Path, ...]]) -> dict[Path, str]:
    """UTC date (YYYY-MM-DD) of the newest commit touching each page's sources.

    Returns an empty mapping, and says so on stderr, when the checkout is shallow or is not a
    git work tree: a shallow clone walks a truncated history and would answer with the tip's
    date for every page, a plausible-looking stamp that is wrong. A page with no commit of its
    own gets no date.
    """

    def git(*args: str) -> str | None:
        done = subprocess.run(
            ["git", "-C", str(REPO_ROOT), *args], capture_output=True, text=True, check=False
        )
        return done.stdout.strip() if done.returncode == 0 else None

    if git("rev-parse", "--is-shallow-repository") != "false":
        print("note: history is shallow or absent; the sitemap carries no lastmod", file=sys.stderr)
        return {}
    dates: dict[Path, str] = {}
    for route, files in sources.items():
        relative = [str(f.relative_to(REPO_ROOT)) for f in files]
        stamp = git("log", "-1", "--format=%cI", "--", *relative)
        if stamp:
            when = datetime.fromisoformat(stamp).astimezone(UTC)
            dates[route] = when.strftime("%Y-%m-%d")
    return dates


def sitemap(paths: Iterable[Path], dates: Mapping[Path, str] | None = None) -> bytes:
    """Build a deterministic sitemap without duplicate predicate aliases.

    Parameters
    ----------
    paths : iterable of pathlib.Path
        All HTML output routes produced by the site build.
    dates : mapping of pathlib.Path to str, optional
        Output route to the UTC date of the newest commit that touched its sources (see
        :func:`git_dates`). A route without a date carries no ``lastmod``; there is no
        build clock and no fallback date.

    Returns
    -------
    bytes
        UTF-8 XML containing sorted canonical URLs.
    """
    dated = dates or {}
    chosen: dict[str, str | None] = {}
    for path in paths:
        route = canonical_route(path)
        if route is None:
            continue
        stamp = dated.get(path)
        chosen[route] = max(filter(None, (chosen.get(route), stamp)), default=None)
    root = Element("urlset", xmlns="http://www.sitemaps.org/schemas/sitemap/0.9")
    for route in sorted(chosen):
        entry = SubElement(root, "url")
        SubElement(entry, "loc").text = f"{SERVED_URL}/{quote(route, safe='/')}"
        if chosen[route]:
            SubElement(entry, "lastmod").text = chosen[route]
    return bytes(tostring(root, encoding="utf-8", xml_declaration=True))


def write_discovery(
    out: Path, paths: Iterable[Path], dates: Mapping[Path, str] | None = None
) -> None:
    """Serve the reviewed agent guide unchanged and list canonical pages.

    Parameters
    ----------
    out : pathlib.Path
        The site output directory.
    paths : iterable of pathlib.Path
        Published HTML routes passed to :func:`sitemap`.
    dates : mapping of pathlib.Path to str, optional
        Page dates passed to :func:`sitemap`.

    Raises
    ------
    ValueError
        If the tracked ``llms.txt`` contains non-ASCII text.
    """
    guide = (REPO_ROOT / "llms.txt").read_bytes()
    try:
        guide.decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError("llms.txt must contain ASCII text") from error
    (out / "llms.txt").write_bytes(guide)
    (out / "sitemap.xml").write_bytes(sitemap(paths, dates))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=SUMMARY)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument(
        "--require-lastmod",
        action="store_true",
        help="fail unless every sitemap URL carries a lastmod (needs full git history)",
    )
    args = parser.parse_args(argv)
    tag = source_version()
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    routes = published_routes()
    pages = {
        Path("index.html"): page("agent-evidence-vectors", index_body(tag), tag),
        Path("codes.html"): page("Failure codes", codes_body(), tag),
    }
    pages.update(markdown_pages(tag, routes))
    pages.update(predicate_pages(tag, routes))
    pages.update(contract_pages(tag, routes))
    pages.update(evaluator_pages(tag, routes))
    pages.update(schema_pages(tag))
    pages.update(family_listings(tag))
    for relative, rendered in pages.items():
        target = out / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")
    dates = git_dates(page_sources(routes))
    write_discovery(out, pages, dates)
    if args.require_lastmod:
        bare = sorted(str(r) for r in pages if canonical_route(r) and r not in dates)
        if bare:
            print(f"FAIL: {len(bare)} pages have no lastmod, first: {bare[0]}", file=sys.stderr)
            return 1
    (out / ".nojekyll").write_text("", encoding="utf-8")
    print(f"wrote {len(pages)} pages to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
