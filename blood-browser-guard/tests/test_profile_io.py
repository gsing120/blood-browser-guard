"""Unit tests for Playwright, Netscape, and Blood cookie-jar import/export (T3)."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from blood_browser_guard.profile_io import (
    PlaintextExportRefusedError,
    export_blood_cookie_jar,
    export_netscape_cookies,
    export_playwright_storage_state,
    import_blood_cookie_jar,
    import_netscape_cookies,
    import_playwright_storage_state,
    merge_profiles,
    read_import_file,
    write_plaintext_export_file,
)
from blood_browser_guard.profile_models import CookieRecord, LoginProfile, OriginStorage


class TestProfileIO(unittest.TestCase):
    def _sample_profile(self) -> LoginProfile:
        return LoginProfile(
            name="demo",
            cookies=[
                CookieRecord(
                    name="sid",
                    value="tok_cookie_12345",
                    domain="app.example.test",
                    path="/",
                    expires=1893456000.0,
                    http_only=True,
                    secure=True,
                    same_site="Strict",
                    host_only=True,
                    session=False,
                    partition_key={"topLevelSite": "https://app.example.test", "hasCrossSiteAncestor": False},
                    source_scheme="Secure",
                ),
                CookieRecord(
                    name="sub_sess",
                    value="tok_sub_67890",
                    domain=".example.test",
                    path="/api",
                    expires=None,
                    http_only=False,
                    secure=False,
                    same_site="Lax",
                    host_only=False,
                    session=True,
                    source_scheme="NonSecure",
                ),
            ],
            origins=[
                OriginStorage(
                    origin="https://app.example.test",
                    local_storage=[{"name": "jwt", "value": "eyJ_demo_jwt"}],
                    session_storage=[{"name": "tab_token", "value": "tab_secret_99"}],
                )
            ],
        )

    def test_playwright_storage_state_roundtrip(self) -> None:
        prof = self._sample_profile()
        exported, warnings = export_playwright_storage_state(prof, include_session_storage=False)
        self.assertTrue(any("sessionStorage" in w for w in warnings))
        self.assertEqual(len(exported["cookies"]), 2)
        self.assertEqual(exported["cookies"][1]["expires"], -1)
        self.assertNotIn("sessionStorage", exported["origins"][0])

        exported_full, warnings_full = export_playwright_storage_state(prof, include_session_storage=True)
        self.assertEqual(warnings_full, [])
        self.assertEqual(exported_full["origins"][0]["sessionStorage"][0]["value"], "tab_secret_99")

        reimported, _ = import_playwright_storage_state(exported_full, "reimported")
        self.assertEqual(reimported.name, "reimported")
        self.assertEqual(len(reimported.cookies), 2)
        self.assertTrue(reimported.cookies[0].http_only)
        self.assertEqual(reimported.cookies[0].same_site, "Strict")
        self.assertTrue(reimported.cookies[1].session)
        self.assertFalse(reimported.cookies[1].host_only)
        self.assertEqual(reimported.origins[0].local_storage[0]["value"], "eyJ_demo_jwt")
        self.assertEqual(reimported.origins[0].session_storage[0]["value"], "tab_secret_99")

    def test_netscape_roundtrip_with_httponly_and_loss_warnings(self) -> None:
        prof = self._sample_profile()
        text, warnings = export_netscape_cookies(prof)
        self.assertIn("#HttpOnly_app.example.test\tFALSE\t/\tTRUE\t1893456000\tsid\ttok_cookie_12345", text)
        self.assertIn(".example.test\tTRUE\t/api\tFALSE\t0\tsub_sess\ttok_sub_67890", text)
        joined_w = " ".join(warnings)
        self.assertIn("localStorage", joined_w)
        self.assertIn("sessionStorage", joined_w)
        self.assertIn("SameSite", joined_w)
        self.assertIn("Partitioned", joined_w)

        reimported, imp_w = import_netscape_cookies(text, "netscape-demo")
        self.assertEqual(imp_w, [])
        self.assertEqual(len(reimported.cookies), 2)
        self.assertTrue(reimported.cookies[0].http_only)
        self.assertTrue(reimported.cookies[0].host_only)
        self.assertFalse(reimported.cookies[0].session)
        self.assertFalse(reimported.cookies[1].http_only)
        self.assertFalse(reimported.cookies[1].host_only)
        self.assertTrue(reimported.cookies[1].session)

    def test_blood_cookie_jar_roundtrip(self) -> None:
        prof = self._sample_profile()
        jar, warnings = export_blood_cookie_jar(prof)
        self.assertTrue(any("localStorage" in w for w in warnings))
        self.assertEqual(jar[0]["http_only"], True)
        self.assertEqual(jar[0]["same_site"], "Strict")
        self.assertEqual(jar[0]["partition"], "https://app.example.test")
        self.assertIsNone(jar[1]["expires"])

        reimported, _ = import_blood_cookie_jar(jar, "jar-demo")
        self.assertEqual(len(reimported.cookies), 2)
        self.assertEqual(reimported.cookies[0].partition_key["topLevelSite"], "https://app.example.test")
        self.assertTrue(reimported.cookies[1].session)

    def test_export_fail_closed_and_0600_perms(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "exported.json"
            with self.assertRaises(PlaintextExportRefusedError):
                write_plaintext_export_file(out_file, "{}", allow_plaintext_export=False)
            self.assertFalse(out_file.exists())

            # Stdout requires both flags
            with self.assertRaises(PlaintextExportRefusedError):
                write_plaintext_export_file("-", "{}", allow_plaintext_export=True, allow_plaintext_stdout=False)

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                res_stdout = write_plaintext_export_file(
                    "-", '{"ok":true}', allow_plaintext_export=True, allow_plaintext_stdout=True
                )
            self.assertTrue(res_stdout["exported"])
            self.assertEqual(buf.getvalue(), '{"ok":true}')

            res = write_plaintext_export_file(out_file, '{"ok":true}', allow_plaintext_export=True)
            self.assertTrue(res["exported"])
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)

            # Loose permission warning on read_import_file
            os.chmod(out_file, 0o644)
            _, read_warnings = read_import_file(out_file)
            self.assertTrue(any("loose permissions" in w for w in read_warnings))

    def test_merge_profiles(self) -> None:
        p1 = self._sample_profile()
        p2 = LoginProfile(
            name="demo",
            cookies=[CookieRecord(name="extra", value="v2", domain="other.test")],
            origins=[
                OriginStorage(
                    origin="https://app.example.test",
                    local_storage=[{"name": "jwt", "value": "eyJ_updated"}, {"name": "theme", "value": "dark"}],
                )
            ],
        )
        merged = merge_profiles(p1, p2)
        self.assertEqual(len(merged.cookies), 3)
        ls_map = {kv["name"]: kv["value"] for kv in merged.origins[0].local_storage}
        self.assertEqual(ls_map["jwt"], "eyJ_updated")
        self.assertEqual(ls_map["theme"], "dark")


if __name__ == "__main__":
    unittest.main()
