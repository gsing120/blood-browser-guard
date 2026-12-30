"""Built-in extraction presets and their default validation schemas."""

from __future__ import annotations

from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit


class _NavLinkParser(HTMLParser):
    """Extract links located inside <nav> or role='navigation' containers."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_host = (urlsplit(base_url).hostname or "").lower()
        self._nav_depth = 0
        self._in_a = False
        self._href = ""
        self._parts: list[str] = []
        self.nav_links: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t == "nav" or amap.get("role", "").lower() == "navigation":
            self._nav_depth += 1
        elif t == "a" and self._nav_depth > 0:
            href = amap.get("href", "").strip()
            if href:
                self._in_a = True
                self._href = href
                self._parts = []

    def handle_data(self, data: str) -> None:
        if self._in_a:
            self._parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "a" and self._in_a:
            resolved = urljoin(self.base_url, self._href)
            host = (urlsplit(resolved).hostname or "").lower()
            text = " ".join("".join(self._parts).split())
            self.nav_links.append(
                {
                    "url": resolved,
                    "text": text,
                    "internal": bool(self.base_host and host == self.base_host),
                }
            )
            self._in_a = False
            self._href = ""
            self._parts = []
        elif t == "nav" and self._nav_depth > 0:
            self._nav_depth -= 1


PRESETS: dict[str, dict[str, Any]] = {
    "article": {
        "description": "Page title, metadata summary, headings, markdown body, and word count.",
        "schema": {
            "required": ["title", "markdown", "headings", "word_count"],
            "non_empty": ["title", "markdown"],
            "types": {"title": "string", "markdown": "string", "headings": "list", "word_count": "int"},
        },
    },
    "links": {
        "description": "Normalized list of resolved links with internal/external counts.",
        "schema": {
            "required": ["url", "count", "internal_count", "external_count", "links"],
            "types": {"url": "string", "count": "int", "internal_count": "int", "external_count": "int", "links": "list"},
        },
    },
    "metadata": {
        "description": "Document title, description, canonical URL, language, Open Graph, and Twitter cards.",
        "schema": {
            "required": ["title", "open_graph", "twitter"],
            "non_empty": ["title"],
            "types": {"title": "string", "open_graph": "dict", "twitter": "dict"},
        },
    },
    "tables": {
        "description": "Parsed HTML tables with separated header row, data rows, and row counts.",
        "schema": {
            "required": ["url", "count", "tables"],
            "types": {"url": "string", "count": "int", "tables": "list"},
        },
    },
    "docs-nav": {
        "description": "Documentation page title, section headings, and navigation links (<nav> or internal links).",
        "schema": {
            "required": ["title", "headings", "nav_links", "section_count"],
            "non_empty": ["title"],
            "types": {"title": "string", "headings": "list", "nav_links": "list", "section_count": "int"},
        },
    },
}


def run_preset(
    preset_name: str,
    *,
    url: str,
    html: str,
    markdown: str,
    text: str,
    links: list[dict[str, Any]],
    metadata: dict[str, Any],
    tables: list[list[list[str]]],
    headings: list[dict[str, Any]],
    title: str = "",
) -> dict[str, Any]:
    """Build preset payload from one-render blood-browser-guard outputs."""
    name = preset_name.strip().lower()
    if name not in PRESETS:
        raise ValueError(f"Unknown preset {preset_name!r}. Valid presets: {', '.join(PRESETS)}")

    resolved_title = (metadata.get("title") or title or "").strip()

    if name == "article":
        words = len((text or markdown).split())
        return {
            "url": url,
            "title": resolved_title,
            "description": metadata.get("description", ""),
            "canonical": metadata.get("canonical", ""),
            "language": metadata.get("language", ""),
            "headings": headings,
            "markdown": markdown,
            "word_count": words,
        }

    if name == "links":
        internal = sum(1 for item in links if item.get("internal"))
        external = len(links) - internal
        return {
            "url": url,
            "count": len(links),
            "internal_count": internal,
            "external_count": external,
            "links": links,
        }

    if name == "metadata":
        out = dict(metadata)
        if not out.get("title") and resolved_title:
            out["title"] = resolved_title
        return out

    if name == "tables":
        structured: list[dict[str, Any]] = []
        for idx, tbl in enumerate(tables):
            headers = tbl[0] if tbl else []
            rows = tbl[1:] if len(tbl) > 1 else []
            structured.append(
                {
                    "index": idx,
                    "headers": headers,
                    "rows": rows,
                    "row_count": len(rows),
                }
            )
        return {
            "url": url,
            "count": len(structured),
            "tables": structured,
        }

    # docs-nav
    parser = _NavLinkParser(url)
    parser.feed(html or "")
    parser.close()
    nav_links = parser.nav_links
    if not nav_links:
        nav_links = [
            {"url": item["url"], "text": item["text"], "internal": True}
            for item in links
            if item.get("internal")
        ]
    return {
        "url": url,
        "title": resolved_title,
        "headings": headings,
        "section_count": len(headings),
        "nav_links": nav_links,
        "nav_link_count": len(nav_links),
    }
