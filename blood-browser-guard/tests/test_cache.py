"""Unit tests for content-addressed disk cache and proxy sanitization invariants."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from blood_browser_guard.cache import DiskCache, make_cache_key
from blood_browser_guard.config import redact_proxy, sanitize_proxy_for_display
from blood_browser_guard.contracts import ContractViolation


class TestCache(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cache_dir = Path(self._tmp.name)
        self.cache = DiskCache(self.cache_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_key_deterministic_and_option_sensitive(self) -> None:
        k1 = make_cache_key("https://example.com/", {"profile": "fast", "raw_outputs": ["html", "markdown"]})
        k2 = make_cache_key("https://example.com/", {"raw_outputs": ["markdown", "html"], "profile": "fast"})
        k3 = make_cache_key("https://example.com/", {"profile": "static", "raw_outputs": ["html", "markdown"]})
        k4 = make_cache_key("https://example.com/", {"profile": "fast", "raw_outputs": ["html", "markdown"], "selector": "main"})
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        self.assertNotEqual(k1, k4)
        self.assertEqual(len(k1), 64)

    def test_proxy_fields_excluded_from_cache_key(self) -> None:
        k1 = make_cache_key(
            "https://example.com/",
            {"profile": "fast", "proxy": "http://alice:supersecret99@proxy.local:3128"},
        )
        k2 = make_cache_key("https://example.com/", {"profile": "fast"})
        self.assertEqual(k1, k2)

    def test_put_get_ttl_and_corrupt_entry(self) -> None:
        key = make_cache_key("https://example.com/", {"profile": "fast"})
        self.assertIsNone(self.cache.get(key))

        path = self.cache.put(key, {"data": {"markdown": "# Hi"}}, meta={"url": "https://example.com/", "profile": "fast"})
        self.assertTrue(path.is_file())

        hit = self.cache.get(key, ttl_seconds=60.0)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["payload"]["data"]["markdown"], "# Hi")

        # Expired TTL returns miss
        data = json.loads(path.read_text(encoding="utf-8"))
        data["created_at"] = time.time() - 120.0
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertIsNone(self.cache.get(key, ttl_seconds=60.0))

        # Corrupted JSON returns miss rather than crashing
        path.write_text("{not valid json", encoding="utf-8")
        self.assertIsNone(self.cache.get(key, ttl_seconds=60.0))

    def test_stats_list_prune_clear(self) -> None:
        k1 = make_cache_key("https://example.com/1", {"profile": "fast"})
        k2 = make_cache_key("https://example.com/2", {"profile": "static"})
        p1 = self.cache.put(k1, {"data": {"markdown": "one"}}, meta={"url": "https://example.com/1", "profile": "fast"})
        self.cache.put(k2, {"data": {"markdown": "two"}}, meta={"url": "https://example.com/2", "profile": "static"})

        stats = self.cache.stats()
        self.assertEqual(stats["entries"], 2)
        self.assertGreater(stats["total_bytes"], 0)
        self.assertEqual(len(self.cache.list_entries()), 2)

        d1 = json.loads(p1.read_text(encoding="utf-8"))
        d1["created_at"] = time.time() - 5000.0
        p1.write_text(json.dumps(d1), encoding="utf-8")

        pruned = self.cache.prune(max_age_seconds=3600.0)
        self.assertEqual(pruned["removed"], 1)
        self.assertEqual(self.cache.stats()["entries"], 1)

        cleared = self.cache.clear()
        self.assertEqual(cleared["removed"], 1)
        self.assertEqual(self.cache.stats()["entries"], 0)

    def test_contract_blocks_proxy_secret_in_cache_write(self) -> None:
        fake_proxy = "http://user123:VerySecretPass42@egress.test:3128"
        with mock.patch.dict(os.environ, {"https_proxy": fake_proxy}, clear=False):
            key = make_cache_key("https://example.com/", {"profile": "fast"})
            with self.assertRaises(ContractViolation):
                self.cache.put(key, {"data": {"markdown": f"leaked {fake_proxy}"}})
            with self.assertRaises(ContractViolation):
                self.cache.put(key, {"data": {"markdown": "leaked VerySecretPass42"}})

            redacted = redact_proxy(f"failed via {fake_proxy} with VerySecretPass42")
            self.assertNotIn("VerySecretPass42", redacted)
            self.assertNotIn("user123", redacted)
            self.assertEqual(sanitize_proxy_for_display(fake_proxy), "http://egress.test:3128")


if __name__ == "__main__":
    unittest.main()
