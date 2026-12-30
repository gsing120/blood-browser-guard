"""Local stdlib HTML extractors for one-render multi-output (zero extra network)."""

from __future__ import annotations

from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit


def _collapse_ws(text: str) -> str:
    return " ".join(text.split())


class _LinkParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_host = (urlsplit(base_url).hostname or "").lower()
        self.links: list[dict[str, Any]] = []
        self._in_a = False
        self._cur_href: str | None = None
        self._cur_rel: str = ""
        self._cur_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            href = attr_map.get("href", "").strip()
            if href:
                self._in_a = True
                self._cur_href = href
                self._cur_rel = attr_map.get("rel", "").strip()
                self._cur_text = []

    def handle_data(self, data: str) -> None:
        if self._in_a:
            self._cur_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_a:
            resolved = urljoin(self.base_url, self._cur_href or "")
            host = (urlsplit(resolved).hostname or "").lower()
            internal = bool(self.base_host and host == self.base_host)
            self.links.append(
                {
                    "url": resolved,
                    "text": _collapse_ws("".join(self._cur_text)),
                    "rel": self._cur_rel,
                    "internal": internal,
                }
            )
            self._in_a = False
            self._cur_href = None
            self._cur_rel = ""
            self._cur_text = []


class _MetadataParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: list[str] = []
        self._in_title = False
        self.language: str = ""
        self.description: str = ""
        self.canonical: str = ""
        self.author: str = ""
        self.robots: str = ""
        self.open_graph: dict[str, str] = {}
        self.twitter: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "html" and not self.language:
            self.language = attr_map.get("lang", "").strip()
        elif t == "title":
            self._in_title = True
        elif t == "link":
            rels = {r.strip().lower() for r in attr_map.get("rel", "").split()}
            href = attr_map.get("href", "").strip()
            if "canonical" in rels and href and not self.canonical:
                self.canonical = urljoin(self.base_url, href)
        elif t == "meta":
            name = attr_map.get("name", "").strip().lower()
            prop = attr_map.get("property", "").strip().lower()
            content = attr_map.get("content", "").strip()
            if not content:
                return
            if name == "description" and not self.description:
                self.description = content
            elif name == "author" and not self.author:
                self.author = content
            elif name == "robots" and not self.robots:
                self.robots = content
            if prop.startswith("og:"):
                self.open_graph[prop[3:]] = content
            elif name.startswith("og:"):
                self.open_graph[name[3:]] = content
            if name.startswith("twitter:"):
                self.twitter[name[8:]] = content
            elif prop.startswith("twitter:"):
                self.twitter[prop[8:]] = content

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False


class _TableParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[str]]] = []
        self._table_stack: list[list[list[str]]] = []
        self._row_stack: list[list[str]] = []
        self._in_cell = False
        self._cell_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "table":
            self._table_stack.append([])
        elif t == "tr" and self._table_stack:
            self._row_stack.append([])
        elif t in ("td", "th") and self._row_stack:
            self._in_cell = True
            self._cell_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            self._cell_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("td", "th") and self._in_cell:
            if self._row_stack:
                self._row_stack[-1].append(_collapse_ws("".join(self._cell_parts)))
            self._in_cell = False
            self._cell_parts = []
        elif t == "tr" and self._row_stack:
            row = self._row_stack.pop()
            if row and self._table_stack:
                self._table_stack[-1].append(row)
        elif t == "table" and self._table_stack:
            tbl = self._table_stack.pop()
            if tbl:
                self.tables.append(tbl)


class _HeadingParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.headings: list[dict[str, Any]] = []
        self._level: int | None = None
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if len(t) == 2 and t[0] == "h" and t[1] in "123456":
            self._level = int(t[1])
            self._parts = []

    def handle_data(self, data: str) -> None:
        if self._level is not None:
            self._parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._level is not None and t == f"h{self._level}":
            text = _collapse_ws("".join(self._parts))
            if text:
                self.headings.append({"level": self._level, "text": text})
            self._level = None
            self._parts = []


def extract_links(html: str, base_url: str = "") -> list[dict[str, Any]]:
    parser = _LinkParser(base_url)
    parser.feed(html or "")
    parser.close()
    return parser.links


def extract_metadata(html: str, base_url: str = "") -> dict[str, Any]:
    parser = _MetadataParser(base_url)
    parser.feed(html or "")
    parser.close()
    return {
        "title": _collapse_ws("".join(parser.title_parts)),
        "description": parser.description,
        "canonical": parser.canonical,
        "language": parser.language,
        "author": parser.author,
        "robots": parser.robots,
        "open_graph": parser.open_graph,
        "twitter": parser.twitter,
    }


def extract_tables(html: str) -> list[list[list[str]]]:
    parser = _TableParser()
    parser.feed(html or "")
    parser.close()
    return parser.tables


def extract_headings(html: str) -> list[dict[str, Any]]:
    parser = _HeadingParser()
    parser.feed(html or "")
    parser.close()
    return parser.headings


def derive_outputs(html: str, base_url: str, requested: tuple[str, ...] | list[str]) -> dict[str, Any]:
    """Derive requested local outputs (`links`, `metadata`, `tables`, `headings`) from HTML."""
    derived: dict[str, Any] = {}
    req_set = {x.strip().lower() for x in requested}
    if "links" in req_set:
        derived["links"] = extract_links(html, base_url)
    if "metadata" in req_set:
        derived["metadata"] = extract_metadata(html, base_url)
    if "tables" in req_set:
        derived["tables"] = extract_tables(html)
    if "headings" in req_set:
        derived["headings"] = extract_headings(html)
    return derived
