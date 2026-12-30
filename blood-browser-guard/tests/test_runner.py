"""Unit tests for fetch runner: dedupe, cache hit/miss, retry/backoff, adaptive profile, multi-output."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from blood_browser_guard.pool import RenderRequest, RenderResult
from blood_browser_guard.runner import canonicalize_url, fetch_urls

SAMPLE_HTML = """<!doctype html>
<html lang="en">
<head>
  <title>Test Page</title>
  <meta name="description" content="Sample description">
  <meta property="og:title" content="OG Test">
  <link rel="canonical" href="https://example.com/canonical">
</head>
<body>
  <h1>Main Heading</h1>
  <h2>Sub Heading</h2>
  <a href="/docs" rel="noopener">Docs</a>
  <a href="https://other.example/x">External</a>
  <table>
    <tr><th>Name</th><th>Value</th></tr>
    <tr><td>Alpha</td><td>1</td></tr>
  </table>
</body>
</html>"""


class TestRunner(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cache_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_canonicalize_url(self) -> None:
        self.assertEqual(canonicalize_url("HTTPS://Example.COM:443/path#frag"), "https://example.com/path")
        self.assertEqual(canonicalize_url("http://EXAMPLE.com:80"), "http://example.com/")
        self.assertEqual(canonicalize_url("https://example.com/a?b=1#top"), "https://example.com/a?b=1")

    def test_dedupe_and_cache_hit_miss(self) -> None:
        calls: list[RenderRequest] = []

        def fake_render(req: RenderRequest) -> RenderResult:
            calls.append(req)
            return RenderResult(
                ok=True,
                url=req.url,
                status=200,
                title="Test Page",
                data={"markdown": "# Main Heading\n", "html": SAMPLE_HTML, "text": "Main Heading"},
                bb_timings_ms={"total": 12.5},
                backend="cli",
            )

        res1 = fetch_urls(
            [
                "https://example.com/",
                "HTTPS://EXAMPLE.COM/#section",
                "https://example.com:443/",
            ],
            outputs=("markdown", "html", "text", "links", "metadata", "tables", "headings"),
            profile="fast",
            cache_dir=self.cache_dir,
            render_fn=fake_render,
        )
        self.assertTrue(res1["ok"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(res1["summary"]["deduped"], 2)
        self.assertEqual(res1["summary"]["fetched"], 1)
        self.assertEqual(res1["summary"]["cache_hits"], 0)
        self.assertEqual(len(res1["results"]), 3)
        self.assertFalse(res1["results"][0]["receipt"]["deduped"])
        self.assertTrue(res1["results"][1]["receipt"]["deduped"])
        self.assertTrue(res1["results"][2]["receipt"]["deduped"])

        d0 = res1["results"][0]["data"]
        self.assertEqual(len(d0["links"]), 2)
        self.assertEqual(d0["metadata"]["title"], "Test Page")
        self.assertEqual(d0["tables"], [[["Name", "Value"], ["Alpha", "1"]]])
        self.assertEqual(d0["headings"], [{"level": 1, "text": "Main Heading"}, {"level": 2, "text": "Sub Heading"}])

        # Second call hits disk cache (0 additional renders)
        res2 = fetch_urls(
            ["https://example.com/"],
            outputs=("markdown", "links"),
            profile="fast",
            cache_dir=self.cache_dir,
            render_fn=fake_render,
        )
        self.assertTrue(res2["ok"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(res2["summary"]["cache_hits"], 1)
        self.assertTrue(res2["results"][0]["receipt"]["cache_hit"])
        self.assertEqual(res2["results"][0]["receipt"]["backend"], "cache")

        # Changing profile or selector misses cache properly
        res_static = fetch_urls(
            ["https://example.com/"],
            outputs=("markdown",),
            profile="static",
            cache_dir=self.cache_dir,
            render_fn=fake_render,
        )
        self.assertTrue(res_static["ok"])
        self.assertEqual(len(calls), 2)
        self.assertFalse(res_static["results"][0]["receipt"]["cache_hit"])

        # --refresh forces a new render
        res3 = fetch_urls(
            ["https://example.com/"],
            outputs=("markdown", "links"),
            profile="fast",
            refresh=True,
            cache_dir=self.cache_dir,
            render_fn=fake_render,
        )
        self.assertTrue(res3["ok"])
        self.assertEqual(len(calls), 3)
        self.assertFalse(res3["results"][0]["receipt"]["cache_hit"])

    def test_retry_transient_vs_fail_fast_non_retryable(self) -> None:
        transient_calls = 0

        def flaky_render(req: RenderRequest) -> RenderResult:
            nonlocal transient_calls
            transient_calls += 1
            if transient_calls < 3:
                return RenderResult(
                    ok=False,
                    url=req.url,
                    status=504,
                    backend="serve",
                    error_code="http_504",
                    error="gateway timeout",
                    exit_code=5,
                )
            return RenderResult(
                ok=True,
                url=req.url,
                status=200,
                data={"markdown": "ok", "html": "<p>ok</p>"},
                backend="serve",
            )

        res = fetch_urls(
            ["https://example.com/flaky"],
            profile="fast",
            retries=2,
            base_backoff=0.001,
            no_cache=True,
            cache_dir=self.cache_dir,
            render_fn=flaky_render,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(transient_calls, 3)
        self.assertEqual(res["results"][0]["receipt"]["attempts"], 3)

        hard_calls = 0

        def not_found_render(req: RenderRequest) -> RenderResult:
            nonlocal hard_calls
            hard_calls += 1
            return RenderResult(
                ok=False,
                url=req.url,
                status=404,
                backend="cli",
                error_code="http_404",
                error="not found",
                exit_code=4,
            )

        res404 = fetch_urls(
            ["https://example.com/missing"],
            profile="fast",
            retries=2,
            base_backoff=0.001,
            no_cache=True,
            cache_dir=self.cache_dir,
            render_fn=not_found_render,
        )
        self.assertFalse(res404["ok"])
        self.assertEqual(hard_calls, 1)
        self.assertEqual(res404["results"][0]["receipt"]["attempts"], 1)

    def test_adaptive_auto_profile_escalates_to_static(self) -> None:
        seen_no_js: list[bool] = []

        def hanging_then_static(req: RenderRequest) -> RenderResult:
            seen_no_js.append(req.no_js)
            if not req.no_js:
                return RenderResult(
                    ok=False,
                    url=req.url,
                    backend="cli",
                    error_code="timeout",
                    error="cutoff waiting settle other",
                    exit_code=5,
                )
            return RenderResult(
                ok=True,
                url=req.url,
                status=200,
                data={"markdown": "static ok", "html": "<p>static ok</p>"},
                backend="cli",
            )

        res = fetch_urls(
            ["https://example.com/heavy"],
            profile="auto",
            retries=1,
            base_backoff=0.001,
            no_cache=True,
            cache_dir=self.cache_dir,
            render_fn=hanging_then_static,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(seen_no_js, [False, True])
        receipt = res["results"][0]["receipt"]
        self.assertTrue(receipt["profile_escalated"])
        self.assertEqual(receipt["profile"], "static")

    def test_auto_escalation_on_cutoff_note_does_not_return_stale_res_if_static_fails_transiently(self) -> None:
        calls = 0

        def cutoff_then_flaky_static(req: RenderRequest) -> RenderResult:
            nonlocal calls
            calls += 1
            if calls == 1:
                return RenderResult(
                    ok=True,
                    url=req.url,
                    status=200,
                    data={"markdown": "partial", "html": "<p>partial</p>"},
                    notes=["cutoff waiting settle other"],
                    backend="cli",
                )
            if calls == 2:
                return RenderResult(
                    ok=False,
                    url=req.url,
                    status=504,
                    backend="cli",
                    error_code="http_504",
                    error="transient static fail",
                    exit_code=5,
                )
            return RenderResult(
                ok=True,
                url=req.url,
                status=200,
                data={"markdown": "clean static retry", "html": "<p>clean static retry</p>"},
                backend="cli",
            )

        res = fetch_urls(
            ["https://example.com/cutoff"],
            profile="auto",
            retries=1,
            base_backoff=0.001,
            no_cache=True,
            cache_dir=self.cache_dir,
            render_fn=cutoff_then_flaky_static,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(calls, 3)
        self.assertEqual(res["results"][0]["data"]["markdown"], "clean static retry")
        self.assertTrue(res["results"][0]["receipt"]["profile_escalated"])
        self.assertEqual(res["results"][0]["receipt"]["profile"], "static")

    def test_gate_blocks_before_render(self) -> None:
        called = False

        def should_not_run(req: RenderRequest) -> RenderResult:
            nonlocal called
            called = True
            return RenderResult(ok=True, url=req.url)

        res = fetch_urls(
            ["file:///etc/hosts"],
            cache_dir=self.cache_dir,
            render_fn=should_not_run,
        )
        self.assertFalse(res["ok"])
        self.assertTrue(res.get("gate_blocked"))
        self.assertEqual(res["exit_code"], 1)
        self.assertFalse(called)


if __name__ == "__main__":
    unittest.main()
