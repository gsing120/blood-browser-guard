"""Unit and live CDP tests for authenticated ephemeral CDP client & session capture/restore (T4)."""

from __future__ import annotations

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from blood_browser_guard.cdp_client import CDPError, CDPSessionManager, _NO_PROXY_OPENER
from blood_browser_guard.profile_models import CookieRecord, LoginProfile, OriginStorage
from blood_browser_guard.profile_session import (
    capture_profile_from_cdp,
    capture_profile_state,
    navigate_and_check,
    restore_and_fetch,
    restore_profile_in_cdp,
    wait_for_page_ready,
)
from blood_browser_guard.profile_store import ProfileStore
from tests.synthetic_auth_server import SyntheticAuthCluster


class TestCDPAndSession(unittest.TestCase):
    def test_cdp_requires_bearer_token_and_no_plaintext_storage_file(self) -> None:
        with CDPSessionManager(allow_private=True) as cdp:
            # Verify authenticated CDP works
            res = cdp.call("Runtime.evaluate", {"expression": "1 + 1", "returnByValue": True})
            self.assertEqual(res["result"]["value"], 2)

            # Verify unauthenticated /json/list is rejected with 401
            # Extract port from ws_url
            port_str = cdp.ws_url.split("127.0.0.1:", 1)[1].split("/", 1)[0]
            req = urllib.request.Request(f"http://127.0.0.1:{port_str}/json/list", method="GET")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                _NO_PROXY_OPENER.open(req, timeout=2.0)
            self.assertEqual(ctx.exception.code, 401)

    def test_live_oauth_capture_and_spa_early_hydration_restore_across_restart(self) -> None:
        with SyntheticAuthCluster() as cluster, tempfile.TemporaryDirectory() as td:
            store = ProfileStore(Path(td) / "profiles")

            # 1. Capture multi-origin OAuth redirect chain in CDP #1
            profile, cap_receipt = capture_profile_state(
                f"{cluster.app_base_url}/oauth/start",
                "synth-oauth",
                wait_selector="#logged-in",
                allow_private=True,
            )
            self.assertTrue(cap_receipt["ok"])
            cookie_names = {c.name for c in profile.cookies}
            self.assertIn("oauth_app_sid", cookie_names)
            self.assertIn("idp_session", cookie_names)

            # Attach SPA localStorage + sessionStorage tokens for early-hydration test
            profile.origins.append(
                OriginStorage(
                    origin=cluster.app_base_url,
                    local_storage=[{"name": "auth_jwt", "value": "jwt_early_hydration_secret_999"}],
                    session_storage=[{"name": "tab_csrf", "value": "csrf_early_hydration_secret_888"}],
                )
            )
            saved_path = store.save(profile, "test-master-key-1234")
            self.assertNotIn("jwt_early_hydration_secret_999", saved_path.read_text(encoding="utf-8"))

            # 2. Reload from encrypted disk & restore in brand new CDP #2
            reloaded = store.load("synth-oauth", "test-master-key-1234")
            fetch_res = restore_and_fetch(
                [f"{cluster.app_base_url}/dashboard", f"{cluster.app_base_url}/spa-dashboard"],
                reloaded,
                outputs=("html", "text"),
                allow_private=True,
            )
            self.assertTrue(fetch_res["ok"])
            self.assertTrue(fetch_res["no_cache_enforced"])
            self.assertIn("UNAUDITED TLS", fetch_res["tls_warning"])

            # Dashboard authenticated via restored HttpOnly cookie
            dash_html = fetch_res["results"][0]["data"]["html"]
            self.assertIn('id="logged-in"', dash_html)
            self.assertIn("Authenticated as synth_demo_user", dash_html)

            # SPA Dashboard authenticated via early localStorage + sessionStorage hydration BEFORE inline <script>
            spa_html = fetch_res["results"][1]["data"]["html"]
            self.assertIn('id="spa-logged-in"', spa_html)
            self.assertIn('data-early-hydration="yes"', spa_html)

            # Receipts must contain ZERO secret values
            receipt_json = json.dumps([r["receipt"] for r in fetch_res["results"]])
            for sec in reloaded.secret_values():
                if len(sec) >= 4:
                    self.assertNotIn(sec, receipt_json)

            # Verify no blood-storage.json created in temp dir
            self.assertEqual(list(Path(td).rglob("blood-storage.json")), [])

    def test_restore_and_fetch_blocks_private_url_by_default(self) -> None:
        prof = LoginProfile(
            name="gate-test",
            cookies=[CookieRecord(name="c", value="secret_val_1234", domain="127.0.0.1")],
        )
        res = restore_and_fetch(["http://127.0.0.1:9999/dashboard"], prof, allow_private=False)
        self.assertFalse(res["ok"])
        self.assertTrue(res["gate_blocked"])
        self.assertEqual(res["exit_code"], 1)

    def test_navigate_error_text_fails_fast_and_wait_timeout_returns_false(self) -> None:
        class _FakeCDP:
            def __init__(self) -> None:
                self.calls: list[tuple[str, dict | None]] = []

            def call(self, method: str, params: dict | None = None, timeout: float | None = None) -> dict:
                self.calls.append((method, params))
                if method == "Page.navigate":
                    return {"frameId": "1", "errorText": "net::ERR_BLOCKED_BY_CLIENT"}
                if method == "Runtime.evaluate":
                    return {"result": {"value": {"href": "about:blank", "state": "complete"}}}
                return {}

        fake = _FakeCDP()
        with self.assertRaises(CDPError) as ctx:
            navigate_and_check(
                fake,  # type: ignore[arg-type]
                "https://example.com/",
                allow_private=False,
                allow_private_proxy=False,
                proxy="http://127.0.0.1:3128",
            )
        self.assertIn("--allow-private-proxy", str(ctx.exception))

        # wait_for_page_ready must NOT return True when timed out stuck on about:blank
        ok = wait_for_page_ready(
            fake,  # type: ignore[arg-type]
            target_url="https://example.com/",
            settle_ms=0,
            timeout_ms=120,
        )
        self.assertFalse(ok)

    def test_restore_profile_skips_private_origins_when_allow_private_false(self) -> None:
        class _CaptureCDP:
            def __init__(self) -> None:
                self.scripts: list[str] = []

            def call(self, method: str, params: dict | None = None, timeout: float | None = None) -> dict:
                if method == "Page.addScriptToEvaluateOnNewDocument" and params:
                    self.scripts.append(str(params.get("source") or ""))
                return {}

        prof = LoginProfile(
            name="priv-filter",
            cookies=[
                CookieRecord(name="priv_c", value="priv_secret_1111", domain="127.0.0.1"),
                CookieRecord(name="pub_c", value="pub_secret_2222", domain="example.com"),
            ],
            origins=[
                OriginStorage(origin="http://127.0.0.1:8080", local_storage=[{"name": "k", "value": "priv_ls_secret"}]),
                OriginStorage(origin="https://example.com", local_storage=[{"name": "k", "value": "pub_ls_val"}]),
            ],
        )
        fake = _CaptureCDP()
        summary = restore_profile_in_cdp(fake, prof, allow_private=False)  # type: ignore[arg-type]
        self.assertEqual(summary["cookies_restored"], 1)
        self.assertEqual(summary["cookies_skipped_private"], 1)
        self.assertEqual(summary["storage_origins_restored"], 1)
        self.assertEqual(summary["storage_origins_skipped_private"], 1)
        self.assertEqual(len(fake.scripts), 1)
        self.assertNotIn("priv_ls_secret", fake.scripts[0])
        self.assertIn("https://example.com", fake.scripts[0])


if __name__ == "__main__":
    unittest.main()
