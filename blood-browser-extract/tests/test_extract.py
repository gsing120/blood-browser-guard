"""Unit tests for blood-browser-extract (door into blood-browser-guard)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT / "blood-browser-guard") not in sys.path:
    sys.path.insert(0, str(_ROOT / "blood-browser-guard"))

from blood_browser_guard.config import resolve_binary
from blood_browser_guard.pool import RenderRequest, RenderResult
from blood_browser_guard.runner import fetch_urls

from blood_browser_extract.cli import main
from blood_browser_extract.engine import MAX_CLI_HTML_BYTES, extract_from_url, run_local_spec
from blood_browser_extract.validator import validate_data

SAMPLE_HTML = """<!doctype html>
<html lang="en">
<head>
  <title>Docs Reference</title>
  <meta name="description" content="Sample documentation page.">
  <link rel="canonical" href="https://docs.example.org/ref/">
  <meta property="og:title" content="Docs Reference OG">
</head>
<body>
  <nav>
    <a href="/intro">Intro</a>
    <a href="/api">API</a>
  </nav>
  <main>
    <h1>Docs Reference</h1>
    <h2>Quickstart</h2>
    <p>Hello docs world.</p>
    <a href="https://external.example/more">External Link</a>
    <table>
      <tr><th>Name</th><th>Default</th></tr>
      <tr><td>timeout</td><td>10000</td></tr>
      <tr><td>retries</td><td>2</td></tr>
    </table>
  </main>
</body>
</html>
"""


def _make_cached_mock_fetch(call_counter: dict[str, int]):
    def _mock_render(req: RenderRequest) -> RenderResult:
        call_counter["renders"] += 1
        return RenderResult(
            ok=True,
            url=req.url,
            status=200,
            title="Docs Reference",
            data={
                "markdown": "# Docs Reference\n\n## Quickstart\n\nHello docs world.\n",
                "html": SAMPLE_HTML,
                "text": "Docs Reference Quickstart Hello docs world.",
            },
            backend="mock",
        )

    def _fetch(urls, **kwargs):
        return fetch_urls(urls, render_fn=_mock_render, **kwargs)

    return _fetch


class TestBloodBrowserExtract(unittest.TestCase):
    def test_all_builtin_presets_and_one_render_cache_reuse(self) -> None:
        counter = {"renders": 0}
        fetcher = _make_cached_mock_fetch(counter)
        with tempfile.TemporaryDirectory() as tmp_cache:
            r_art = extract_from_url("https://docs.example.org/ref/", preset="article", cache_dir=tmp_cache, fetch_fn=fetcher)
            self.assertTrue(r_art["ok"])
            self.assertEqual(r_art["exit_code"], 0)
            self.assertEqual(r_art["data"]["title"], "Docs Reference")
            self.assertGreaterEqual(r_art["data"]["word_count"], 5)

            r_links = extract_from_url("https://docs.example.org/ref/", preset="links", cache_dir=tmp_cache, fetch_fn=fetcher)
            self.assertTrue(r_links["ok"])
            self.assertEqual(r_links["data"]["count"], 3)
            self.assertEqual(r_links["data"]["internal_count"], 2)
            self.assertEqual(r_links["data"]["external_count"], 1)

            r_meta = extract_from_url("https://docs.example.org/ref/", preset="metadata", cache_dir=tmp_cache, fetch_fn=fetcher)
            self.assertTrue(r_meta["ok"])
            self.assertEqual(r_meta["data"]["open_graph"]["title"], "Docs Reference OG")

            r_tbl = extract_from_url("https://docs.example.org/ref/", preset="tables", cache_dir=tmp_cache, fetch_fn=fetcher)
            self.assertTrue(r_tbl["ok"])
            self.assertEqual(r_tbl["data"]["count"], 1)
            self.assertEqual(r_tbl["data"]["tables"][0]["headers"], ["Name", "Default"])
            self.assertEqual(r_tbl["data"]["tables"][0]["row_count"], 2)

            r_nav = extract_from_url("https://docs.example.org/ref/", preset="docs-nav", cache_dir=tmp_cache, fetch_fn=fetcher)
            self.assertTrue(r_nav["ok"])
            self.assertEqual(r_nav["data"]["section_count"], 2)
            self.assertEqual(r_nav["data"]["nav_link_count"], 2)

            # All 5 presets ran on ONE underlying network render via blood-browser-guard cache!
            self.assertEqual(counter["renders"], 1)

    def test_schema_validation_pass_and_fail(self) -> None:
        schema = {
            "required": ["title", "items"],
            "types": {"title": "string", "items": "list", "count": "int"},
            "non_empty": ["title"],
            "min_items": {"items": 2},
        }
        ok = validate_data({"title": "Ok", "items": [1, 2], "count": 2}, schema)
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["errors"], [])

        bad = validate_data({"title": "   ", "items": [1], "count": "wrong"}, schema)
        self.assertFalse(bad["valid"])
        rules = {e["rule"] for e in bad["errors"]}
        self.assertEqual(rules, {"non_empty", "min_items", "type"})

    def test_custom_spec_via_real_local_blood_browser_html(self) -> None:
        if resolve_binary() is None:
            self.skipTest("blood-browser binary not found")
        data = run_local_spec(
            SAMPLE_HTML,
            "https://docs.example.org/ref/",
            {"heading": "h1", "sub": "h2", "para": "main p"},
        )
        self.assertEqual(data["heading"], "Docs Reference")
        self.assertEqual(data["sub"], "Quickstart")
        self.assertEqual(data["para"], "Hello docs world.")

        counter = {"renders": 0}
        fetcher = _make_cached_mock_fetch(counter)
        res = extract_from_url(
            "https://docs.example.org/ref/",
            spec={"heading": "h1"},
            schema={"required": ["heading", "missing_field"]},
            no_cache=True,
            fetch_fn=fetcher,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["exit_code"], 1)
        self.assertEqual(res["validation"]["errors"][0]["field"], "missing_field")

    def test_local_spec_rejects_oversized_html_cleanly(self) -> None:
        big_html = "<p>" + ("a" * (MAX_CLI_HTML_BYTES + 10)) + "</p>"
        with self.assertRaises(RuntimeError) as ctx:
            run_local_spec(big_html, "https://example.com/", {"p": "p"})
        self.assertIn("argv limit", str(ctx.exception))

    def test_gate_blocks_private_url(self) -> None:
        counter = {"renders": 0}
        fetcher = _make_cached_mock_fetch(counter)
        res = extract_from_url("http://127.0.0.1:9222/", preset="article", fetch_fn=fetcher)
        self.assertFalse(res["ok"])
        self.assertTrue(res["gate_blocked"])
        self.assertEqual(res["exit_code"], 2)
        self.assertEqual(counter["renders"], 0)

    def test_cli_list_presets(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--list-presets", "--json"])
        self.assertEqual(rc, 0)
        presets = json.loads(buf.getvalue())
        self.assertEqual(set(presets.keys()), {"article", "links", "metadata", "tables", "docs-nav"})


if __name__ == "__main__":
    unittest.main()
