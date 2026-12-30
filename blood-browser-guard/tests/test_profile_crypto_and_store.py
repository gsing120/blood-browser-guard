"""Unit tests for AEAD encryption, master-key resolution, and atomic 0600 ProfileStore (T1+T2)."""

from __future__ import annotations

import base64
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from blood_browser_guard import profile_crypto
from blood_browser_guard.profile_crypto import (
    CryptoBackendUnavailableError,
    MasterKeyError,
    ProfileDecryptError,
    decrypt_profile_bytes,
    detect_crypto_backend,
    encrypt_profile_bytes,
    resolve_master_key,
)
from blood_browser_guard.profile_models import CookieRecord, LoginProfile, OriginStorage, SessionProbe
from blood_browser_guard.profile_store import ProfileStore


class TestProfileCryptoAndStore(unittest.TestCase):
    def test_detect_crypto_backend_is_available(self) -> None:
        self.assertIn(detect_crypto_backend(), ("cryptography", "libcrypto"))

    def test_encrypt_decrypt_roundtrip_and_unique_salt_nonce(self) -> None:
        plaintext = b'{"hello":"world","token":"super_secret_jwt_value_999"}'
        ct1 = encrypt_profile_bytes("demo", plaintext, "master-passphrase-123")
        ct2 = encrypt_profile_bytes("demo", plaintext, "master-passphrase-123")

        env1 = json.loads(ct1.decode("utf-8"))
        env2 = json.loads(ct2.decode("utf-8"))
        self.assertNotEqual(env1["salt_b64"], env2["salt_b64"])
        self.assertNotEqual(env1["nonce_b64"], env2["nonce_b64"])
        self.assertNotEqual(env1["ciphertext_b64"], env2["ciphertext_b64"])
        self.assertNotIn(b"super_secret_jwt_value_999", ct1)

        out = decrypt_profile_bytes("demo", ct1, "master-passphrase-123")
        self.assertEqual(out, plaintext)

    def test_decrypt_rejects_wrong_key_tamper_aad_and_kdf_downgrade(self) -> None:
        plaintext = b'{"secret":"alpha-bravo-charlie"}'
        ct = encrypt_profile_bytes("alpha", plaintext, "correct-key-1234")

        with self.assertRaises(ProfileDecryptError):
            decrypt_profile_bytes("alpha", ct, "wrong-key-99999")

        # Profile rename (AAD mismatch)
        with self.assertRaises(ProfileDecryptError):
            decrypt_profile_bytes("beta", ct, "correct-key-1234")

        # Tamper profile field inside envelope to match beta -> AAD tag must still fail
        env = json.loads(ct.decode("utf-8"))
        env_renamed = dict(env)
        env_renamed["profile"] = "beta"
        with self.assertRaises(ProfileDecryptError):
            decrypt_profile_bytes("beta", json.dumps(env_renamed).encode("utf-8"), "correct-key-1234")

        # Flip 1 byte in ciphertext
        raw_ct = bytearray(base64.b64decode(env["ciphertext_b64"]))
        raw_ct[0] ^= 0x01
        env_tampered = dict(env)
        env_tampered["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
        with self.assertRaises(ProfileDecryptError):
            decrypt_profile_bytes("alpha", json.dumps(env_tampered).encode("utf-8"), "correct-key-1234")

        # Flip 1 byte in tag
        raw_tag = bytearray(base64.b64decode(env["tag_b64"]))
        raw_tag[0] ^= 0x80
        env_tag = dict(env)
        env_tag["tag_b64"] = base64.b64encode(bytes(raw_tag)).decode("ascii")
        with self.assertRaises(ProfileDecryptError):
            decrypt_profile_bytes("alpha", json.dumps(env_tag).encode("utf-8"), "correct-key-1234")

        # Downgraded scrypt n
        env_weak = dict(env)
        env_weak["kdf_params"] = {"n": 1024, "r": 8, "p": 1, "dklen": 32}
        with self.assertRaises(ProfileDecryptError):
            decrypt_profile_bytes("alpha", json.dumps(env_weak).encode("utf-8"), "correct-key-1234")

    def test_fail_closed_when_both_crypto_backends_unavailable(self) -> None:
        with (
            mock.patch.object(profile_crypto, "_load_cryptography_aesgcm", return_value=None),
            mock.patch.object(profile_crypto, "_load_libcrypto", return_value=None),
        ):
            self.assertEqual(detect_crypto_backend(), "unavailable")
            with self.assertRaises(CryptoBackendUnavailableError):
                encrypt_profile_bytes("demo", b"{}", "master-passphrase-123")

    def test_resolve_master_key_env_secret_service_and_prompt(self) -> None:
        key = resolve_master_key(key_source="env", env={"BLOOD_GUARD_PROFILE_KEY": "env-secret-key-99"})
        self.assertEqual(key, "env-secret-key-99")

        with self.assertRaises(MasterKeyError):
            resolve_master_key(key_source="env", env={})

        with self.assertRaises(MasterKeyError):
            resolve_master_key(key_source="env", env={"BLOOD_GUARD_PROFILE_KEY": "short"})

        # Non-TTY prompt must fail closed
        with mock.patch("sys.stdin.isatty", return_value=False):
            with self.assertRaises(MasterKeyError):
                resolve_master_key(key_source="prompt")

        # Secret Service mocked lookup
        fake_proc = mock.Mock(returncode=0, stdout="secret-service-master-key\n")
        with (
            mock.patch("shutil.which", return_value="/usr/bin/secret-tool"),
            mock.patch("subprocess.run", return_value=fake_proc),
        ):
            self.assertEqual(
                resolve_master_key(key_source="secret-service"),
                "secret-service-master-key",
            )

    def test_profile_store_0600_redaction_symlinks_loose_perms_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "profiles"
            store = ProfileStore(pdir)
            prof = LoginProfile(
                name="demo-site",
                cookies=[
                    CookieRecord(
                        name="auth_sid",
                        value="COOKIE_SECRET_VALUE_XYZ123",
                        domain="demo.example.test",
                        expires=time.time() + 7200,
                        http_only=True,
                        secure=True,
                        same_site="Lax",
                        session=False,
                    )
                ],
                origins=[
                    OriginStorage(
                        origin="https://demo.example.test",
                        local_storage=[{"name": "jwt", "value": "LS_SECRET_TOKEN_ABC789"}],
                        session_storage=[{"name": "csrf", "value": "SS_SECRET_TOKEN_DEF456"}],
                    )
                ],
                probes=[
                    SessionProbe(
                        origin="https://demo.example.test",
                        url="https://demo.example.test/dashboard",
                        logged_in_selector="#logged-in",
                    )
                ],
            )

            saved_path = store.save(prof, "old-master-key-1234")
            self.assertEqual(stat.S_IMODE(pdir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(saved_path.stat().st_mode), 0o600)

            raw_disk = saved_path.read_text(encoding="utf-8")
            self.assertNotIn("COOKIE_SECRET_VALUE_XYZ123", raw_disk)
            self.assertNotIn("LS_SECRET_TOKEN_ABC789", raw_disk)
            self.assertNotIn("SS_SECRET_TOKEN_DEF456", raw_disk)
            self.assertNotIn("demo.example.test", raw_disk)

            # list_profiles does not decrypt or reveal origins
            listed = store.list_profiles()
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["name"], "demo-site")
            self.assertTrue(listed[0]["perms_ok"])
            self.assertNotIn("demo.example.test", json.dumps(listed))

            # inspect_metadata returns counts/origins with ZERO secret values
            meta = store.inspect_metadata("demo-site", "old-master-key-1234")
            meta_json = json.dumps(meta)
            self.assertEqual(meta["cookie_count"], 1)
            self.assertEqual(meta["storage_counts"][0]["localStorage_keys_count"], 1)
            self.assertEqual(meta["storage_counts"][0]["sessionStorage_keys_count"], 1)
            self.assertIn("UNAUDITED TLS", meta["tls_warning"])
            self.assertNotIn("COOKIE_SECRET_VALUE_XYZ123", meta_json)
            self.assertNotIn("LS_SECRET_TOKEN_ABC789", meta_json)
            self.assertNotIn("SS_SECRET_TOKEN_DEF456", meta_json)

            # Rotate key
            store.rotate_key("demo-site", "old-master-key-1234", "new-master-key-5678")
            with self.assertRaises(ProfileDecryptError):
                store.load("demo-site", "old-master-key-1234")
            loaded = store.load("demo-site", "new-master-key-5678")
            self.assertEqual(loaded.cookies[0].value, "COOKIE_SECRET_VALUE_XYZ123")
            self.assertEqual(loaded.origins[0].local_storage[0]["value"], "LS_SECRET_TOKEN_ABC789")

            # Loose permissions (0o644) rejected on load
            os.chmod(saved_path, 0o644)
            with self.assertRaises(PermissionError):
                store.load("demo-site", "new-master-key-5678")
            os.chmod(saved_path, 0o600)

            # Symlinked profile file rejected
            sym_path = pdir / "symprof.bbprofile.enc"
            sym_path.symlink_to(saved_path)
            with self.assertRaises(PermissionError):
                store.load("symprof", "new-master-key-5678")
            with self.assertRaises(PermissionError):
                store.delete("symprof")
            sym_path.unlink()

            # Symlinked profile dir rejected
            sym_dir = Path(td) / "sym-profiles"
            sym_dir.symlink_to(pdir)
            sym_store = ProfileStore(sym_dir)
            with self.assertRaises(PermissionError):
                sym_store.load("demo-site", "new-master-key-5678")

            # Delete works
            del_res = store.delete("demo-site")
            self.assertTrue(del_res["deleted"])
            self.assertEqual(store.list_profiles(), [])


if __name__ == "__main__":
    unittest.main()
