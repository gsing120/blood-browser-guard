"""Unit tests for standalone blood-browser-benchmark."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from blood_browser_benchmark.cli import main
from blood_browser_benchmark.harness import format_markdown, run_benchmark, validate_report
from blood_browser_benchmark.stats import percentile, summarize_timings


class TestBloodBrowserBenchmark(unittest.TestCase):
    def test_percentile_math(self) -> None:
        self.assertEqual(percentile([], 50), 0.0)
        self.assertEqual(percentile([42.0], 50), 42.0)
        self.assertEqual(percentile([10.0, 20.0], 50), 15.0)
        self.assertEqual(percentile([10.0, 20.0, 30.0, 40.0, 50.0], 50), 30.0)
        self.assertEqual(percentile([10.0, 20.0, 30.0, 40.0, 50.0], 95), 48.0)

    def test_summarize_timings_preserves_raw_and_notes(self) -> None:
        s = summarize_timings(
            [1000.0, 1100.0, 900.0],
            md_bytes_list=[950, 959, 959],
            notes=["returned with 1 request pending", "returned with 1 request pending"],
            errors=[],
            timeouts=0,
        )
        self.assertEqual(s["n"], 3)
        self.assertEqual(s["min_ms"], 900.0)
        self.assertEqual(s["p50_ms"], 1000.0)
        self.assertEqual(s["max_ms"], 1100.0)
        self.assertEqual(s["raw_wall_ms"], [1000.0, 1100.0, 900.0])
        self.assertEqual(s["md_bytes_median"], 959)
        self.assertEqual(s["notes"], ["returned with 1 request pending"])

    def test_validate_report_enforces_non_empty_raw_arrays(self) -> None:
        with self.assertRaises(ValueError):
            validate_report({"rows": []})
        with self.assertRaises(ValueError):
            validate_report({"rows": [{"mode": "x", "url": "https://example.com", "n": 0, "raw_wall_ms": []}]})
        with self.assertRaises(ValueError):
            validate_report({"rows": [{"mode": "x", "url": "https://example.com", "n": 2, "raw_wall_ms": [1.0]}]})

    def test_offline_mock_benchmark_and_markdown_rendering(self) -> None:
        def fake_raw(subcmd: str, url: str, extra: list[str] | None) -> dict:
            return {"ok": True, "wall_ms": 950.0, "timeout": False, "error": "", "md_bytes": 959, "notes": []}

        def fake_serve(url: str) -> dict:
            return {"ok": True, "wall_ms": 900.0, "timeout": False, "error": "", "md_bytes": 959, "notes": []}

        def fake_guard(urls, *, outputs, profile, cache_dir, refresh=False, no_cache=False, allow_private=False):
            is_cached = not refresh and not no_cache
            wall = 3.5 if is_cached else (650.0 if profile == "static" else 880.0)
            md_bytes = 7324 if profile == "static" else 5709
            return {
                "ok": True,
                "results": [
                    {
                        "ok": True,
                        "receipt": {
                            "wall_ms": wall,
                            "profile_escalated": False,
                            "md_bytes": md_bytes,
                            "notes": [],
                        },
                    }
                ],
                "summary": {"wall_ms": wall},
            }

        report = run_benchmark(
            urls=["https://example.com"],
            runs=2,
            profiles=["static", "auto"],
            compare_sprawl=True,
            raw_cli_fn=fake_raw,
            serve_fn=fake_serve,
            guard_fetch_fn=fake_guard,
        )
        modes = [r["mode"] for r in report["rows"]]
        self.assertEqual(
            modes,
            [
                "raw_cli_default",
                "raw_serve_warm",
                "guard_cold_static",
                "guard_cached_static",
                "guard_cold_auto",
                "guard_cached_auto",
            ],
        )
        self.assertEqual(len(report["sprawl"]), 1)
        self.assertGreater(report["sprawl"][0]["speedup_ratio"], 4.0)

        md = format_markdown(report)
        self.assertIn("# blood-browser-benchmark Report", md)
        self.assertIn("`guard_cached_static`", md)
        self.assertIn("Output Sprawl", md)
        self.assertIn("7324", md)

    def test_timeout_error_code_counted_in_guard_cold(self) -> None:
        def fake_raw(subcmd: str, url: str, extra: list[str] | None) -> dict:
            return {"ok": True, "wall_ms": 100.0, "timeout": False, "error": "", "md_bytes": 100, "notes": []}

        def fake_guard(urls, *, outputs, profile, cache_dir, refresh=False, no_cache=False, allow_private=False):
            return {
                "ok": False,
                "results": [
                    {
                        "ok": False,
                        "error_code": "timeout",
                        "receipt": {"wall_ms": 10000.0, "profile_escalated": False, "md_bytes": 0, "notes": []},
                    }
                ],
                "summary": {"wall_ms": 10000.0},
            }

        report = run_benchmark(
            urls=["https://example.com"],
            runs=1,
            profiles=["static"],
            skip_serve=True,
            raw_cli_fn=fake_raw,
            guard_fetch_fn=fake_guard,
        )
        cold_row = [r for r in report["rows"] if r["mode"] == "guard_cold_static"][0]
        self.assertEqual(cold_row["timeouts"], 1)
        self.assertEqual(cold_row["errors"], ["timeout"])

    def test_private_url_blocked_by_default(self) -> None:
        with self.assertRaises(ValueError):
            run_benchmark(urls=["http://127.0.0.1:9222/"], runs=1, raw_cli_fn=lambda *a: {"wall_ms": 1.0})

    def test_cli_json_and_out_file(self) -> None:
        fake_report = {
            "tool": "blood-browser-benchmark",
            "generated_at_utc": "2026-12-30T00:00:00+00:00",
            "host": {
                "platform": "Linux",
                "python": "3.12.3",
                "cpus": 4,
                "blood_browser_version": "0.1.12",
                "proxy_configured": False,
                "blood_browser_guard_available": True,
            },
            "config": {"urls": ["https://example.com"], "runs": 1, "profiles": ["static"], "compare_sprawl": False},
            "rows": [
                {
                    "mode": "raw_cli_default",
                    "url": "https://example.com",
                    "n": 1,
                    "min_ms": 100.0,
                    "p50_ms": 100.0,
                    "p95_ms": 100.0,
                    "max_ms": 100.0,
                    "raw_wall_ms": [100.0],
                    "md_bytes": [959],
                    "md_bytes_median": 959,
                    "timeouts": 0,
                    "errors": [],
                    "notes": [],
                }
            ],
            "sprawl": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "bench.json"
            buf = io.StringIO()
            with mock.patch("blood_browser_benchmark.cli.run_benchmark", return_value=fake_report):
                with redirect_stdout(buf):
                    rc = main(["--urls", "https://example.com", "--runs", "1", "--json", "--out", str(out_file)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.is_file())
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["rows"][0]["p50_ms"], 100.0)


if __name__ == "__main__":
    unittest.main()
