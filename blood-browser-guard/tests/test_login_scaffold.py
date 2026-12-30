"""Scaffold verification tests for persistent login profile architecture & security hygiene."""

from __future__ import annotations

import importlib
import unittest
from pathlib import Path

from blood_browser_guard.compat_matrix import KNOWN_LIMITATIONS
from blood_browser_guard.profile_models import (
    TLS_UNAUDITED_WARNING,
    redact_secret_values,
    validate_profile_name,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

SCAFFOLD_MODULES = (
    "blood_browser_guard.profile_models",
    "blood_browser_guard.profile_crypto",
    "blood_browser_guard.profile_store",
    "blood_browser_guard.profile_io",
    "blood_browser_guard.cdp_client",
    "blood_browser_guard.profile_session",
    "blood_browser_guard.secret_grants",
    "blood_browser_guard.login_helper",
    "blood_browser_guard.profile_health",
    "blood_browser_guard.compat_matrix",
)


class TestLoginProfileScaffold(unittest.TestCase):
    def test_all_scaffold_modules_import_cleanly(self) -> None:
        for mod_name in SCAFFOLD_MODULES:
            mod = importlib.import_module(mod_name)
            self.assertIsNotNone(mod, msg=mod_name)

    def test_validate_profile_name_blocks_traversal_and_invalid_chars(self) -> None:
        for valid in ("demo", "httpbin-test", "ci_profile.1", "A0-b_c"):
            self.assertEqual(validate_profile_name(valid), valid)

        for invalid in ("", ".", "..", "../evil", "a/b", "a\\b", ".hidden", "has space", "x" * 65, "a\x00b"):
            with self.assertRaises(ValueError, msg=f"Should reject {invalid!r}"):
                validate_profile_name(invalid)

    def test_tls_warning_and_secret_redaction(self) -> None:
        self.assertIn("UNAUDITED TLS", TLS_UNAUDITED_WARNING)
        self.assertIn("throwaway", TLS_UNAUDITED_WARNING.lower())

        raw = "auth failed cookie=super_secret_cookie_123 proxy=http://u:pass9999@proxy.test:3128"
        cleaned = redact_secret_values(raw, ("super_secret_cookie_123",))
        self.assertNotIn("super_secret_cookie_123", cleaned)
        self.assertNotIn("pass9999", cleaned)
        self.assertIn("[REDACTED_SECRET]", cleaned)

    def test_gitignore_covers_profile_and_cookie_secret_patterns(self) -> None:
        gi = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        for pattern in ("*.bbprofile.enc", "*storageState*.json", "*cookies*.txt", "blood-storage.json"):
            self.assertIn(pattern, gi)

    def test_login_profile_contract_has_required_sections(self) -> None:
        contract = (REPO_ROOT / "contracts" / "login-profile-secrets.md").read_text(encoding="utf-8")
        for section in ("## Scope", "## Effects", "## Requires", "## Ensures", "## Failure modes", "## Assumptions"):
            self.assertIn(section, contract)

    def test_upstream_issue_drafts_exist_and_marked_draft_only(self) -> None:
        issues_dir = REPO_ROOT / "docs" / "upstream-issues"
        for filename in (
            "01-storage-state-and-encrypted-profiles.md",
            "02-cookie-jar-multi-url-limit.md",
        ):
            text = (issues_dir / filename).read_text(encoding="utf-8")
            self.assertIn("DRAFT ONLY", text)
            self.assertIn("DO NOT FILE WITHOUT GURVIR", text)

    def test_known_limitations_declared_honestly(self) -> None:
        cats = {item["category"] for item in KNOWN_LIMITATIONS}
        self.assertTrue({"webauthn_passkeys", "bot_checks_and_waf_challenges", "indexeddb_and_cache_storage"}.issubset(cats))


if __name__ == "__main__":
    unittest.main()
