"""Unit tests for blood-page-diff (door into blood-browser-guard)."""

from __future__ import annotations

import hashlib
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

from blood_page_diff.cli import main
from blood_page_diff.store import SnapshotStore, check_url, diff_snapshots, normalize_text, take_snapshot


def _make_mock_fetch(pages: list[dict[str, str]]):
    idx = {"i": 0}

    def _fetch(urls, **kwargs):
        from blood_browser_guard.gate import gate_fetch_request

        gate = gate_fetch_request(
            urls,
            allow_private=kwargs.get("allow_private", False),
            allow_unsafe=kwargs.get("allow_unsafe", False),
        )
        if not gate["passed"]:
            return {"ok": False, "gate_blocked": True, "exit_code": 1, "gate": gate, "results": []}

        cur = pages[min(idx["i"], len(pages) - 1)]
        idx["i"] += 1
        return {
            "ok": True,
            "exit_code": 0,
            "gate": gate,
            "results": [
                {
                    "ok": True,
                    "url": urls[0],
                    "status": 200,
                    "title": cur.get("title", "Example"),
                    "data": {
                        "markdown": cur["markdown"],
                        "html": cur.get("html", "<html><body>" + cur["markdown"] + "</body></html>"),
                        "text": cur.get("text", cur["markdown"]),
                    },
                    "receipt": {
                        "wall_ms": 12.3,
                        "cache_hit": False,
                        "profile": kwargs.get("profile", "auto"),
                        "gate_score": gate["score"],
                    },
                }
            ],
        }

    return _fetch


class TestBloodPageDiff(unittest.TestCase):
    def test_baseline_snapshot_and_provenance_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SnapshotStore(tmp)
            fetch_fn = _make_mock_fetch([{"markdown": "# Hello\nWorld\n", "html": "<h1>Hello</h1>", "text": "Hello World"}])
            res = take_snapshot("https://example.com", store=store, fetch_fn=fetch_fn)
            self.assertTrue(res["ok"])
            snap = res["snapshot"]
            self.assertEqual(snap["markdown_sha256"], hashlib.sha256(b"# Hello\nWorld\n").hexdigest())
            self.assertEqual(snap["html_sha256"], hashlib.sha256(b"<h1>Hello</h1>").hexdigest())
            self.assertEqual(snap["text_sha256"], hashlib.sha256(b"Hello World").hexdigest())
            self.assertEqual(store.read_blob(snap["markdown_sha256"]), "# Hello\nWorld\n")

    def test_check_requires_baseline_unless_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SnapshotStore(tmp)
            fetch_fn = _make_mock_fetch([{"markdown": "v1\n"}])
            r_no_init = check_url("https://example.com", store=store, init=False, fetch_fn=fetch_fn)
            self.assertFalse(r_no_init["ok"])
            self.assertEqual(r_no_init["exit_code"], 2)
            self.assertEqual(r_no_init["status"], "no_baseline")

            r_init = check_url("https://example.com", store=store, init=True, fetch_fn=fetch_fn)
            self.assertTrue(r_init["ok"])
            self.assertEqual(r_init["exit_code"], 0)
            self.assertEqual(r_init["status"], "initialized")

    def test_check_unchanged_and_changed_with_unified_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SnapshotStore(tmp)
            fetch_fn = _make_mock_fetch(
                [
                    {"markdown": "# Pricing\nPlan A: $10\n"},
                    {"markdown": "# Pricing\nPlan A: $10\n"},
                    {"markdown": "# Pricing\nPlan A: $15\n"},
                ]
            )
            r0 = check_url("https://example.com", store=store, init=True, fetch_fn=fetch_fn)
            self.assertEqual(r0["exit_code"], 0)

            r1 = check_url("https://example.com", store=store, fetch_fn=fetch_fn)
            self.assertEqual(r1["exit_code"], 0)
            self.assertFalse(r1["changed"])
            self.assertEqual(r1["status"], "unchanged")

            r2 = check_url("https://example.com", store=store, fetch_fn=fetch_fn)
            self.assertEqual(r2["exit_code"], 1)
            self.assertTrue(r2["changed"])
            self.assertEqual(r2["status"], "changed")
            self.assertIn("-Plan A: $10", r2["diff"]["unified_diff"])
            self.assertIn("+Plan A: $15", r2["diff"]["unified_diff"])
            self.assertNotEqual(r2["diff"]["from_sha256"], r2["diff"]["to_sha256"])

    def test_normalize_suppresses_whitespace_and_timestamp_noise(self) -> None:
        a = "Updated: 2026-12-29T10:00:00Z\n  Hello   world  \n\n"
        b = "Updated: 2026-12-30T14:22:05+00:00\nHello world\n"
        self.assertEqual(normalize_text(a), normalize_text(b))

        with tempfile.TemporaryDirectory() as tmp:
            store = SnapshotStore(tmp)
            fetch_fn = _make_mock_fetch([{"markdown": a}, {"markdown": b}])
            check_url("https://example.com", store=store, init=True, fetch_fn=fetch_fn)
            r_norm = check_url("https://example.com", store=store, normalize=True, fetch_fn=fetch_fn)
            self.assertEqual(r_norm["exit_code"], 0)
            self.assertFalse(r_norm["changed"])

            r_raw = diff_snapshots("https://example.com", store=store, normalize=False)
            self.assertTrue(r_raw["changed"])

    def test_gate_blocks_private_url_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SnapshotStore(tmp)
            fetch_fn = _make_mock_fetch([{"markdown": "should never run"}])
            res = take_snapshot("http://127.0.0.1:9222/", store=store, fetch_fn=fetch_fn)
            self.assertFalse(res["ok"])
            self.assertTrue(res["gate_blocked"])
            self.assertEqual(res["exit_code"], 2)

            res2 = check_url("file:///etc/hosts", store=store, init=True, fetch_fn=fetch_fn)
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["exit_code"], 2)
            self.assertEqual(res2["status"], "gate_blocked")

    def test_cli_history_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SnapshotStore(tmp)
            fetch_fn = _make_mock_fetch([{"markdown": "line 1\n"}, {"markdown": "line 1\nline 2\n"}])
            take_snapshot("https://example.com", store=store, fetch_fn=fetch_fn)
            take_snapshot("https://example.com", store=store, fetch_fn=fetch_fn)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_h = main(["history", "https://example.com", "--store", tmp, "--json"])
            self.assertEqual(rc_h, 0)
            hdata = json.loads(buf.getvalue())
            self.assertEqual(hdata["count"], 2)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_d = main(["diff", "https://example.com", "--store", tmp, "--json"])
            self.assertEqual(rc_d, 1)
            ddata = json.loads(buf2.getvalue())
            self.assertTrue(ddata["changed"])
            self.assertEqual(ddata["lines_added"], 1)


if __name__ == "__main__":
    unittest.main()
