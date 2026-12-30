"""Unit and live integration tests for session health, CLI, cache isolation, and compat matrix (T6+T7+T8)."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from blood_browser_guard.cache import DiskCache
from blood_browser_guard.cli import main as cli_main
from blood_browser_guard.compat_matrix import format_compat_markdown, run_compat_matrix
from blood_browser_guard.profile_health import audit_profile_expiry, check_profile_health
from blood_browser_guard.profile_models import CookieRecord, LoginProfile, OriginStorage, SessionProbe
from blood_browser_guard.runner import fetch_urls
from tests.synthetic_auth_server import (
    SYNTH_DEMO_PASS,
    SYNTH_DEMO_USER,
    SyntheticAuthCluster,
)


def _run_cli(argv: list[str], env_extra: dict[str, str] | None = None) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with mock.patch.dict(os.environ, env_extra or {}, clear=False):
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = cli_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestProfileHealthCLIAndMatrix(unittest.TestCase):
    def test_offline_expiry_audit_states_and_missing_probe_error(self) -> None:
        now = 1_800_000_000.0
        prof = LoginProfile(
            name="audit-demo",
            cookies=[
                CookieRecord(name="valid_c", value="SECRET_VALID_1234", domain="a.test", expires=now + 7200, session=False),
                CookieRecord(name="soon_c", value="SECRET_SOON_5678", domain="a.test", expires=now + 600, session=False),
                CookieRecord(name="exp_c", value="SECRET_EXP_9012", domain="b.test", expires=now - 60, session=False),
                CookieRecord(name="sess_c", value="SECRET_SESS_3456", domain="b.test", expires=None, session=True),
            ],
            origins=[
                OriginStorage(
                    origin="https://a.test",
                    local_storage=[{"name": "jwt", "value": "SECRET_JWT_ABCDE"}],
                )
            ],
        )
        audit = audit_profile_expiry(prof, now=now, expiring_within_seconds=3600.0)
        self.assertTrue(audit["any_expired"])
        self.assertTrue(audit["any_expiring_soon"])
        self.assertFalse(audit["all_non_session_expired"])
        audit_json = json.dumps(audit)
        for sec in prof.secret_values():
            self.assertNotIn(sec, audit_json)

        # Missing probe config online -> probe_error (exit 2), NO silent pass!
        rep_err = check_profile_health(prof, offline=False)
        self.assertEqual(rep_err.status, "probe_error")
        self.assertEqual(rep_err.exit_code, 2)
        self.assertTrue(rep_err.relogin_needed)

        # Offline expiring_soon -> exit 0 normal, exit 1 strict
        rep_off = check_profile_health(prof, offline=True, expiring_within_seconds=999_999_999.0)
        self.assertEqual(rep_off.status, "expiring_soon")
        self.assertEqual(rep_off.exit_code, 0)
        rep_strict = check_profile_health(prof, offline=True, strict=True, expiring_within_seconds=999_999_999.0)
        self.assertEqual(rep_strict.exit_code, 1)

        # All non-session expired offline -> relogin_required (exit 1)
        expired_prof = LoginProfile(
            name="expired-demo",
            cookies=[CookieRecord(name="old", value="SECRET_OLD_9999", domain="a.test", expires=100.0, session=False)],
        )
        rep_exp = check_profile_health(expired_prof, offline=True)
        self.assertEqual(rep_exp.status, "relogin_required")
        self.assertEqual(rep_exp.exit_code, 1)

        # Empty profile (0 cookies, 0 storage) offline -> relogin_required (exit 1), NOT silent healthy!
        empty_prof = LoginProfile(name="empty-demo")
        rep_empty = check_profile_health(empty_prof, offline=True)
        self.assertEqual(rep_empty.status, "relogin_required")
        self.assertEqual(rep_empty.exit_code, 1)
        self.assertTrue(rep_empty.relogin_needed)

    def test_cli_end_to_end_login_inspect_export_fetch_cache_isolation_and_health(self) -> None:
        with SyntheticAuthCluster() as cluster, tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "profiles"
            cdir = Path(td) / "cache"
            env = {
                "BLOOD_GUARD_PROFILE_KEY": "cli-master-key-1234",
                "BLOOD_GUARD_NEW_KEY": "cli-master-key-5678",
                "DEMO_USER": SYNTH_DEMO_USER,
                "DEMO_PASS": SYNTH_DEMO_PASS,
            }

            # 1. CLI profile login
            rc, out, _ = _run_cli(
                [
                    "profile", "login", "cli-demo",
                    "--url", f"{cluster.app_base_url}/login",
                    "--secret", f"DEMO_USER={cluster.app_base_url}",
                    "--secret", f"DEMO_PASS={cluster.app_base_url}",
                    "--fill-secret", "#username=DEMO_USER",
                    "--fill-secret", "#password=DEMO_PASS",
                    "--submit-selector", "#login-btn",
                    "--wait-selector", "#logged-in",
                    "--probe-url", f"{cluster.app_base_url}/dashboard",
                    "--allow-private",
                    "--profile-dir", str(pdir),
                    "--json",
                ],
                env,
            )
            self.assertEqual(rc, 0, msg=out)
            login_json = json.loads(out)
            self.assertTrue(login_json["ok"])
            self.assertNotIn(SYNTH_DEMO_PASS, out)

            # 2. CLI profile list & inspect
            rc, out, _ = _run_cli(["profile", "list", "--profile-dir", str(pdir), "--json"], env)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["profiles"][0]["mode_octal"], "0o600")

            rc, out, _ = _run_cli(["profile", "inspect", "cli-demo", "--profile-dir", str(pdir), "--json"], env)
            self.assertEqual(rc, 0)
            self.assertNotIn(SYNTH_DEMO_PASS, out)
            self.assertIn("UNAUDITED TLS", out)

            # 3. CLI export fails closed without --allow-plaintext-export
            exp_file = Path(td) / "exported.json"
            rc, _, _ = _run_cli(
                [
                    "profile", "export", "cli-demo",
                    "--to", str(exp_file),
                    "--format", "playwright",
                    "--profile-dir", str(pdir),
                    "--json",
                ],
                env,
            )
            self.assertNotEqual(rc, 0)
            self.assertFalse(exp_file.exists())

            # With opt-in writes 0600
            rc, out, _ = _run_cli(
                [
                    "profile", "export", "cli-demo",
                    "--to", str(exp_file),
                    "--format", "playwright",
                    "--allow-plaintext-export",
                    "--profile-dir", str(pdir),
                    "--json",
                ],
                env,
            )
            self.assertEqual(rc, 0, msg=out)
            self.assertEqual(stat.S_IMODE(exp_file.stat().st_mode), 0o600)

            # 4. Authenticated fetch via runner.fetch_urls enforces no_cache=True (0 entries in DiskCache!)
            with mock.patch.dict(os.environ, env, clear=False):
                fetch_res = fetch_urls(
                    [f"{cluster.app_base_url}/dashboard"],
                    outputs=("html",),
                    cache_dir=cdir,
                    no_cache=False,  # Even when caller passes no_cache=False, --auth-profile MUST force no_cache=True!
                    allow_private=True,
                    auth_profile="cli-demo",
                    profile_dir=pdir,
                )
            self.assertTrue(fetch_res["ok"])
            self.assertTrue(fetch_res["no_cache_enforced"])
            self.assertIn('id="logged-in"', fetch_res["results"][0]["data"]["html"])
            self.assertEqual(DiskCache(cdir).stats()["entries"], 0)

            # 5. Live health check healthy (0) -> revoke -> relogin_required (1)
            rc, out, _ = _run_cli(
                ["profile", "check", "cli-demo", "--allow-private", "--profile-dir", str(pdir), "--json"],
                env,
            )
            self.assertEqual(rc, 0, msg=out)
            self.assertEqual(json.loads(out)["status"], "healthy")

            cluster.revoke_all_sessions()
            rc, out, _ = _run_cli(
                ["profile", "check", "cli-demo", "--allow-private", "--profile-dir", str(pdir), "--json"],
                env,
            )
            self.assertEqual(rc, 1, msg=out)
            self.assertEqual(json.loads(out)["status"], "relogin_required")

            # 6. Rotate key + delete
            rc, out, _ = _run_cli(
                [
                    "profile", "rotate-key", "cli-demo",
                    "--old-key-env", "BLOOD_GUARD_PROFILE_KEY",
                    "--new-key-env", "BLOOD_GUARD_NEW_KEY",
                    "--profile-dir", str(pdir),
                    "--json",
                ],
                env,
            )
            self.assertEqual(rc, 0, msg=out)

            rc, out, _ = _run_cli(
                ["profile", "delete", "cli-demo", "--yes", "--profile-dir", str(pdir), "--json"],
                env,
            )
            self.assertEqual(rc, 0, msg=out)

            # 7. Doctor includes profile crypto backend
            rc, out, _ = _run_cli(["doctor", "--json"], env)
            doc = json.loads(out)
            self.assertIn(doc["profile_crypto_backend"], ("cryptography", "libcrypto"))
            self.assertIn("secret_service_available", doc)

    def test_synthetic_compat_matrix_has_zero_failures_and_zero_secrets(self) -> None:
        report = run_compat_matrix(include_synthetic=True, include_public=False)
        counts = report["summary"]["counts"]
        self.assertEqual(counts["FAIL"], 0, msg=json.dumps(report, indent=2))
        self.assertGreaterEqual(counts["PASS"], 6)
        self.assertGreaterEqual(counts["EXPECTED_UNSUPPORTED"], 4)
        serialized = json.dumps(report)
        self.assertNotIn(SYNTH_DEMO_PASS, serialized)
        self.assertNotIn("matrix-ephemeral-key-9999", serialized)
        md = format_compat_markdown(report)
        self.assertIn("synth_cookie_login_restart", md)
        self.assertIn("EXPECTED_UNSUPPORTED", md)


if __name__ == "__main__":
    unittest.main()
