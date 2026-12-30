"""Unit and live tests for secret grants, recipe gate, and secret-grant login helper (T5)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from blood_browser_guard.gate import evaluate_login_recipe
from blood_browser_guard.login_helper import (
    LoginRecipe,
    LoginStep,
    LoginVerificationError,
    load_login_recipe,
    run_secret_grant_login,
)
from blood_browser_guard.profile_session import restore_and_fetch
from blood_browser_guard.profile_store import ProfileStore
from blood_browser_guard.secret_grants import (
    OriginGrantViolation,
    SecretGrantError,
    normalize_origin,
    parse_secret_grant,
    resolve_secret_grant,
    verify_origin_matches_grant,
)
from tests.synthetic_auth_server import (
    SYNTH_DEMO_PASS,
    SYNTH_DEMO_USER,
    SyntheticAuthCluster,
)


class TestLoginHelperAndGrants(unittest.TestCase):
    def test_parse_and_resolve_secret_grants(self) -> None:
        g_env = parse_secret_grant("DEMO_PASS=https://Example.COM:443")
        self.assertEqual(g_env.source, "env")
        self.assertEqual(g_env.origin, "https://example.com")
        self.assertEqual(resolve_secret_grant(g_env, env={"DEMO_PASS": "val_999"}), "val_999")

        with self.assertRaises(SecretGrantError):
            resolve_secret_grant(g_env, env={})

        # Secret Service grant
        g_ss = parse_secret_grant("DEMO_PASS=secret-service:service=demo,account=bot@https://app.example.test:8443")
        self.assertEqual(g_ss.source, "secret-service")
        self.assertEqual(g_ss.origin, "https://app.example.test:8443")
        self.assertEqual(g_ss.service_attributes, (("service", "demo"), ("account", "bot")))

        fake_proc = mock.Mock(returncode=0, stdout="ss_secret_value\n")
        with (
            mock.patch("shutil.which", return_value="/usr/bin/secret-tool"),
            mock.patch("subprocess.run", return_value=fake_proc),
        ):
            self.assertEqual(resolve_secret_grant(g_ss), "ss_secret_value")

        with mock.patch("shutil.which", return_value=None):
            with self.assertRaises(SecretGrantError):
                resolve_secret_grant(g_ss)

        # Reject invalid / plaintext attempts
        for bad in (
            "DEMO_PASS=my_plaintext_password",
            "DEMO_PASS=https://example.com/login",
            "DEMO_PASS=https://user:pass@example.com",
            "BAD-NAME=https://example.com",
            "no_equals_sign",
        ):
            with self.assertRaises(SecretGrantError, msg=bad):
                parse_secret_grant(bad)

        # Origin verification
        verify_origin_matches_grant("https://example.com:443", g_env)
        with self.assertRaises(OriginGrantViolation):
            verify_origin_matches_grant("https://evil.example.com", g_env)

    def test_recipe_gate_blocks_plaintext_passwords_and_missing_wait_selector(self) -> None:
        bad_recipe = {
            "login_url": "https://example.com/login",
            "wait_selector": "#logged-in",
            "steps": [
                {"action": "fill_secret", "selector": "#password", "secret": "P", "value": "plaintext123"}
            ],
        }
        res = evaluate_login_recipe(bad_recipe)
        self.assertFalse(res["passed"])
        self.assertTrue(any(f["rule"] == "BG-LOGIN-001" for f in res["findings"]))

        no_wait = {
            "login_url": "https://example.com/login",
            "steps": [],
        }
        res2 = evaluate_login_recipe(no_wait)
        self.assertFalse(res2["passed"])
        self.assertTrue(any(f["rule"] == "BG-LOGIN-002" for f in res2["findings"]))

        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "bad.json"
            fp.write_text(json.dumps(bad_recipe), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_login_recipe(fp)

    def test_live_origin_mismatch_aborts_before_typing_zero_bytes_leaked(self) -> None:
        with SyntheticAuthCluster() as cluster:
            grants = {
                "DEMO_USER": parse_secret_grant(f"DEMO_USER={cluster.app_base_url}"),
                "DEMO_PASS": parse_secret_grant(f"DEMO_PASS={cluster.app_base_url}"),
            }
            recipe = LoginRecipe(
                login_url=f"{cluster.app_base_url}/evil-redirect",
                steps=(
                    LoginStep(action="fill_secret", selector="#username", secret="DEMO_USER"),
                    LoginStep(action="fill_secret", selector="#password", secret="DEMO_PASS"),
                    LoginStep(action="click", selector="#login-btn"),
                ),
                wait_selector="#logged-in",
                timeout_ms=5000,
            )
            with self.assertRaises(OriginGrantViolation):
                run_secret_grant_login(
                    recipe,
                    grants,
                    "evil-test",
                    allow_private=True,
                    env={"DEMO_USER": SYNTH_DEMO_USER, "DEMO_PASS": SYNTH_DEMO_PASS},
                )
            # Zero bytes delivered to untrusted origin
            self.assertEqual(cluster.evil_received_bytes, [])

    def test_live_synthetic_cookie_and_spa_login_save_restart_still_logged_in(self) -> None:
        with SyntheticAuthCluster() as cluster, tempfile.TemporaryDirectory() as td:
            store = ProfileStore(Path(td) / "profiles")
            master_key = "test-master-key-9876"
            grants = {
                "DEMO_USER": parse_secret_grant(f"DEMO_USER={cluster.app_base_url}"),
                "DEMO_PASS": parse_secret_grant(f"DEMO_PASS={cluster.app_base_url}"),
            }
            env = {"DEMO_USER": SYNTH_DEMO_USER, "DEMO_PASS": SYNTH_DEMO_PASS}

            # 1. Cookie form login
            cookie_recipe = LoginRecipe(
                login_url=f"{cluster.app_base_url}/login",
                steps=(
                    LoginStep(action="fill_secret", selector="#username", secret="DEMO_USER"),
                    LoginStep(action="fill_secret", selector="#password", secret="DEMO_PASS"),
                    LoginStep(action="click", selector="#login-btn"),
                ),
                wait_selector="#logged-in",
                probe_url=f"{cluster.app_base_url}/dashboard",
                timeout_ms=8000,
            )
            cookie_prof, cookie_receipt = run_secret_grant_login(
                cookie_recipe, grants, "synth-cookie", allow_private=True, env=env
            )
            self.assertTrue(cookie_receipt["ok"])
            self.assertTrue(any(c.name == "app_sid" and c.http_only for c in cookie_prof.cookies))
            self.assertNotIn(SYNTH_DEMO_PASS, json.dumps(cookie_receipt))

            store.save(cookie_prof, master_key)
            reloaded_cookie = store.load("synth-cookie", master_key)
            fetch_cookie = restore_and_fetch(
                [f"{cluster.app_base_url}/dashboard"],
                reloaded_cookie,
                outputs=("html",),
                allow_private=True,
            )
            self.assertTrue(fetch_cookie["ok"])
            self.assertIn('id="logged-in"', fetch_cookie["results"][0]["data"]["html"])

            # 2. SPA localStorage + sessionStorage login
            spa_recipe = LoginRecipe(
                login_url=f"{cluster.app_base_url}/spa-login",
                steps=(
                    LoginStep(action="fill_secret", selector="#spa-user", secret="DEMO_USER"),
                    LoginStep(action="fill_secret", selector="#spa-pass", secret="DEMO_PASS"),
                    LoginStep(action="click", selector="#spa-btn"),
                ),
                wait_selector="#spa-logged-in",
                probe_url=f"{cluster.app_base_url}/spa-dashboard",
                timeout_ms=8000,
            )
            spa_prof, spa_receipt = run_secret_grant_login(
                spa_recipe, grants, "synth-spa", allow_private=True, env=env
            )
            self.assertTrue(spa_receipt["ok"])
            self.assertTrue(any(o.local_storage and o.session_storage for o in spa_prof.origins))
            store.save(spa_prof, master_key)

            reloaded_spa = store.load("synth-spa", master_key)
            fetch_spa = restore_and_fetch(
                [f"{cluster.app_base_url}/spa-dashboard"],
                reloaded_spa,
                outputs=("html",),
                allow_private=True,
            )
            self.assertTrue(fetch_spa["ok"])
            self.assertIn('id="spa-logged-in"', fetch_spa["results"][0]["data"]["html"])

            # 3. Wrong password fails closed with LoginVerificationError
            with self.assertRaises(LoginVerificationError):
                run_secret_grant_login(
                    cookie_recipe,
                    grants,
                    "synth-bad",
                    allow_private=True,
                    env={"DEMO_USER": SYNTH_DEMO_USER, "DEMO_PASS": "wrong_password_123"},
                )


if __name__ == "__main__":
    unittest.main()
