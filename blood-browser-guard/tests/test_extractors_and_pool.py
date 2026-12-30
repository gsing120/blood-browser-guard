"""Unit tests for HTML extractors, real local Blood Browser CLI/ServePool, proxy-unset mode, and CLI commands."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from blood_browser_guard.cli import main as cli_main
from blood_browser_guard.config import resolve_binary, resolve_proxy
from blood_browser_guard.extractors import derive_outputs, extract_headings, extract_links, extract_metadata, extract_tables
from blood_browser_guard.pool import RenderRequest, ServePool, render_via_cli
from blood_browser_guard.runner import fetch_urls

FIXTURE_HTML = """<!doctype html>
<html lang="en-US">
<head>
  <title>  Normalized   Title  </title>
  <meta name="description" content="A clean summary.">
  <meta name="author" content="Blood Team">
  <meta name="robots" content="index,follow">
  <meta property="og:title" content="OG Title">
  <meta name="twitter:card" content="summary">
  <link rel="canonical" href="/canonical-path">
</head>
<body>
  <h1>  Top  Title </h1>
  <h3>Nested   Sub</h3>
  <a href="/guide/intro" rel="next">  Intro   Guide </a>
  <a href="https://external.example/page">External</a>
  <table>
    <tr><th>Col A</th><th>Col B</th></tr>
    <tr><td>Row 1A</td><td>Row 1B</td></tr>
  </table>
</body>
</html>"""


class TestExtractorsPoolAndCLI(unittest.TestCase):
    def test_extractor_normalization(self) -> None:
        links = extract_links(FIXTURE_HTML, "https://docs.example.org/start/")
        self.assertEqual(
            links,
            [
                {
                    "url": "https://docs.example.org/guide/intro",
                    "text": "Intro Guide",
                    "rel": "next",
                    "internal": True,
                },
                {
                    "url": "https://external.example/page",
                    "text": "External",
                    "rel": "",
                    "internal": False,
                },
            ],
        )

        meta = extract_metadata(FIXTURE_HTML, "https://docs.example.org/start/")
        self.assertEqual(meta["title"], "Normalized Title")
        self.assertEqual(meta["description"], "A clean summary.")
        self.assertEqual(meta["canonical"], "https://docs.example.org/canonical-path")
        self.assertEqual(meta["language"], "en-US")
        self.assertEqual(meta["author"], "Blood Team")
        self.assertEqual(meta["robots"], "index,follow")
        self.assertEqual(meta["open_graph"], {"title": "OG Title"})
        self.assertEqual(meta["twitter"], {"card": "summary"})

        tables = extract_tables(FIXTURE_HTML)
        self.assertEqual(tables, [[["Col A", "Col B"], ["Row 1A", "Row 1B"]]])

        headings = extract_headings(FIXTURE_HTML)
        self.assertEqual(
            headings,
            [
                {"level": 1, "text": "Top Title"},
                {"level": 3, "text": "Nested Sub"},
            ],
        )

        derived = derive_outputs(FIXTURE_HTML, "https://docs.example.org/start/", ["links", "metadata", "tables", "headings"])
        self.assertEqual(set(derived.keys()), {"links", "metadata", "tables", "headings"})

    def test_real_blood_browser_literal_html_cli_and_serve_without_proxy(self) -> None:
        bin_path = resolve_binary()
        if bin_path is None:
            self.skipTest("blood-browser binary not present")

        # Verify CLI & serve both work cleanly when proxy env vars are unset
        clean_env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            proxy, no_proxy = resolve_proxy()
            self.assertIsNone(proxy)
            self.assertEqual(no_proxy, [])

            req = RenderRequest(
                url="https://example.com/",
                html=FIXTURE_HTML,
                outputs=("markdown", "html", "text"),
                wait_until="domcontentloaded",
                settle_ms=0,
                timeout_ms=5000,
                proxy=proxy,
                no_proxy=tuple(no_proxy),
            )

            cli_res = render_via_cli(req, binary=bin_path)
            self.assertTrue(cli_res.ok, msg=cli_res.error)
            self.assertEqual(cli_res.backend, "cli")
            self.assertIn("Top Title", cli_res.data.get("markdown", ""))
            self.assertIn("total", cli_res.bb_timings_ms)

            with ServePool(binary=bin_path, workers=1) as pool:
                serve_res = pool.render(req)
                self.assertTrue(serve_res.ok, msg=serve_res.error)
                self.assertEqual(serve_res.backend, "serve")
                self.assertIn("Top Title", serve_res.data.get("markdown", ""))
            # Ensure atexit hook is cleaned up after stop()
            self.assertFalse(pool._atexit_registered)

    def test_serve_daemon_lifecycle(self) -> None:
        bin_path = resolve_binary()
        if bin_path is None:
            self.skipTest("blood-browser binary not present")

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "pool.json"
            started = ServePool.start_daemon(binary=bin_path, workers=1, state_path=state_path)
            try:
                self.assertTrue(started["running"])
                status = ServePool.daemon_status(state_path=state_path)
                self.assertTrue(status["running"])
                self.assertEqual(status["port"], started["port"])
            finally:
                stopped = ServePool.stop_daemon(state_path=state_path)
                self.assertTrue(stopped["stopped"])
            after = ServePool.daemon_status(state_path=state_path)
            self.assertFalse(after["running"])

    def test_serve_fallback_to_cli_when_serve_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = fetch_urls(
                ["https://example.com/"],
                backend="serve",
                retries=0,
                no_cache=True,
                cache_dir=Path(tmp),
                binary=Path("/bin/false"),
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["results"][0]["receipt"]["backend"], "cli")
            self.assertTrue(res["results"][0]["receipt"]["backend_fallback"])

    def test_cli_exit_codes(self) -> None:
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc_help = cli_main(["--help"])
        self.assertEqual(rc_help, 0)

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc_unknown = cli_main(["nonexistent-cmd"])
        self.assertEqual(rc_unknown, 2)

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc_blocked = cli_main(["fetch", "http://127.0.0.1:9222/", "--json"])
        self.assertEqual(rc_blocked, 1)
        payload = json.loads(buf_out.getvalue())
        self.assertTrue(payload["gate_blocked"])

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc_gate_ok = cli_main(["gate", "https://example.com/", "--json"])
        self.assertEqual(rc_gate_ok, 0)

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc_gate_bad = cli_main(["gate", "file:///etc/hosts", "--json"])
        self.assertEqual(rc_gate_bad, 1)

    def test_companion_door_dispatch(self) -> None:
        root = Path(__file__).resolve().parents[2]
        if (root / "blood-browser-extract").is_dir():
            buf_out = io.StringIO()
            with redirect_stdout(buf_out):
                rc = cli_main(["extract", "--list-presets", "--json"])
            self.assertEqual(rc, 0)
            presets = json.loads(buf_out.getvalue())
            self.assertIn("article", presets)

        if (root / "blood-page-diff").is_dir():
            with tempfile.TemporaryDirectory() as tmp:
                buf_out = io.StringIO()
                with redirect_stdout(buf_out):
                    rc = cli_main(["diff", "history", "https://example.com", "--store", tmp, "--json"])
                self.assertEqual(rc, 0)
                h = json.loads(buf_out.getvalue())
                self.assertEqual(h["count"], 0)

        if (root / "blood-browser-benchmark").is_dir():
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = cli_main(["benchmark", "--urls", "http://127.0.0.1:9222/", "--runs", "1"])
            self.assertEqual(rc, 1)
            self.assertIn("safety gate", buf_err.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
