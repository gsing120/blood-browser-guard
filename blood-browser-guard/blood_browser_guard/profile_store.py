"""Encrypted atomic `0o600` profile store outside the git repository."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from blood_browser_guard.config import default_profile_dir
from blood_browser_guard.contracts import ensures
from blood_browser_guard.profile_crypto import decrypt_profile_bytes, encrypt_profile_bytes
from blood_browser_guard.profile_models import (
    LoginProfile,
    TLS_UNAUDITED_WARNING,
    validate_profile_name,
)

PROFILE_FILE_SUFFIX = ".bbprofile.enc"


def _saved_file_is_0600_and_redacted(result: Path, bound: dict[str, Any]) -> bool:
    if not isinstance(result, Path) or result.is_symlink() or not result.is_file():
        return False
    mode = stat.S_IMODE(result.stat().st_mode)
    if mode != 0o600:
        return False
    profile: LoginProfile = bound["profile"]
    raw_bytes = result.read_bytes()
    for secret in profile.secret_values():
        if len(secret) >= 4 and secret.encode("utf-8") in raw_bytes:
            return False
    return True


def _inspect_result_has_zero_secrets(result: dict[str, Any], bound: dict[str, Any]) -> bool:
    self_store: ProfileStore = bound["self"]
    name: str = bound["name"]
    passphrase: str = bound["passphrase"]
    profile = self_store.load(name, passphrase)
    serialized = json.dumps(result, ensure_ascii=False)
    for secret in profile.secret_values():
        if len(secret) >= 4 and secret in serialized:
            return False
    return True


class ProfileStore:
    """Manages encrypted `<name>.bbprofile.enc` files with strict `0o600` permissions."""

    def __init__(self, profile_dir: Path | str | None = None) -> None:
        self.profile_dir = Path(profile_dir).expanduser() if profile_dir else default_profile_dir()

    def _ensure_safe_dir(self, *, create: bool = True) -> Path:
        if self.profile_dir.is_symlink():
            raise PermissionError(f"Refusing symlinked profile directory: {self.profile_dir}")
        if not self.profile_dir.exists():
            if not create:
                return self.profile_dir
            self.profile_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.profile_dir, 0o700)
        if self.profile_dir.is_symlink() or not self.profile_dir.is_dir():
            raise PermissionError(f"Profile directory path is not a regular directory: {self.profile_dir}")
        mode = stat.S_IMODE(self.profile_dir.stat().st_mode)
        if mode & 0o022:
            raise PermissionError(
                f"Refusing group/world-writable profile directory {self.profile_dir} (mode {oct(mode)})."
            )
        return self.profile_dir

    def profile_path(self, name: str) -> Path:
        safe_name = validate_profile_name(name)
        return self.profile_dir / f"{safe_name}{PROFILE_FILE_SUFFIX}"

    def _assert_safe_existing_file(self, path: Path) -> os.stat_result:
        if path.is_symlink():
            raise PermissionError(f"Refusing symlinked profile file: {path}")
        if not path.exists():
            raise FileNotFoundError(f"Profile file not found: {path.name}")
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Refusing non-regular profile file: {path}")
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise PermissionError(
                f"Refusing profile file with loose permissions {oct(mode)} (expected 0o600): {path}"
            )
        return st

    @ensures(
        _saved_file_is_0600_and_redacted,
        "Saved profile file must have exact 0o600 permissions and contain zero plaintext cookie/storage secrets.",
    )
    def save(self, profile: LoginProfile, passphrase: str) -> Path:
        """Atomically encrypt and persist profile with `0o600` file permissions."""
        safe_name = validate_profile_name(profile.name)
        self._ensure_safe_dir(create=True)
        target = self.profile_path(safe_name)
        if target.is_symlink():
            raise PermissionError(f"Refusing to overwrite symlinked profile file: {target}")

        now = time.time()
        if not profile.created_at:
            profile.created_at = now
        profile.updated_at = now

        plaintext = json.dumps(profile.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        envelope_bytes = encrypt_profile_bytes(safe_name, plaintext, passphrase, updated_at=now)

        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.profile_dir),
            prefix=f".{safe_name}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(envelope_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
            os.chmod(target, 0o600)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        return target

    def load(self, name: str, passphrase: str) -> LoginProfile:
        """Verify symlink/permission safety, decrypt, and return `LoginProfile`."""
        safe_name = validate_profile_name(name)
        self._ensure_safe_dir(create=False)
        target = self.profile_path(safe_name)
        self._assert_safe_existing_file(target)
        envelope_bytes = target.read_bytes()
        plaintext = decrypt_profile_bytes(safe_name, envelope_bytes, passphrase)
        data = json.loads(plaintext.decode("utf-8"))
        return LoginProfile.from_dict(data)

    def list_profiles(self) -> list[dict[str, Any]]:
        """List stored profile envelopes without decrypting or revealing origins/secrets."""
        if not self.profile_dir.exists():
            return []
        self._ensure_safe_dir(create=False)
        entries: list[dict[str, Any]] = []
        for fp in sorted(self.profile_dir.iterdir()):
            if not fp.name.endswith(PROFILE_FILE_SUFFIX):
                continue
            name = fp.name[: -len(PROFILE_FILE_SUFFIX)]
            if fp.is_symlink():
                entries.append(
                    {
                        "name": name,
                        "path": str(fp),
                        "size_bytes": 0,
                        "updated_at": None,
                        "mode_octal": "symlink",
                        "perms_ok": False,
                    }
                )
                continue
            st = fp.lstat()
            mode = stat.S_IMODE(st.st_mode)
            updated_at = st.st_mtime
            try:
                header = json.loads(fp.read_text(encoding="utf-8"))
                if isinstance(header, dict) and isinstance(header.get("updated_at"), (int, float)):
                    updated_at = float(header["updated_at"])
            except Exception:
                pass
            entries.append(
                {
                    "name": name,
                    "path": str(fp),
                    "size_bytes": st.st_size,
                    "updated_at": updated_at,
                    "mode_octal": f"0o{mode:03o}",
                    "perms_ok": mode == 0o600,
                }
            )
        return entries

    @ensures(
        _inspect_result_has_zero_secrets,
        "inspect_metadata output must never contain any cookie or storage secret values.",
    )
    def inspect_metadata(self, name: str, passphrase: str) -> dict[str, Any]:
        """Return redacted profile metadata (origins, counts, expiry) with zero secret values."""
        profile = self.load(name, passphrase)
        now = time.time()
        per_origin_cookies: dict[str, int] = {}
        expired_count = 0
        session_only_count = 0
        for c in profile.cookies:
            dom = c.domain.lstrip(".").lower()
            per_origin_cookies[dom] = per_origin_cookies.get(dom, 0) + 1
            if c.session or c.expires is None:
                session_only_count += 1
            elif c.expires <= now:
                expired_count += 1

        storage_summary: list[dict[str, Any]] = []
        origins_set: set[str] = set()
        for orig in profile.origins:
            origins_set.add(orig.origin)
            storage_summary.append(
                {
                    "origin": orig.origin,
                    "localStorage_keys_count": len(orig.local_storage),
                    "sessionStorage_keys_count": len(orig.session_storage),
                }
            )
        for p in profile.probes:
            origins_set.add(p.origin)
        for dom in per_origin_cookies:
            if not any(urlsplit(o).hostname == dom for o in origins_set):
                origins_set.add(dom)

        return {
            "name": profile.name,
            "path": str(self.profile_path(profile.name)),
            "created_at": profile.created_at,
            "updated_at": profile.updated_at,
            "origins": sorted(origins_set),
            "cookie_count": len(profile.cookies),
            "cookie_session_only_count": session_only_count,
            "cookie_expired_count": expired_count,
            "per_origin_cookie_counts": dict(sorted(per_origin_cookies.items())),
            "storage_counts": storage_summary,
            "probe_count": len(profile.probes),
            "probes": [p.to_dict() for p in profile.probes],
            "notes": list(profile.notes),
            "tls_warning": TLS_UNAUDITED_WARNING,
        }

    def delete(self, name: str) -> dict[str, Any]:
        """Delete an encrypted profile file safely (refuses symlinks/traversal)."""
        safe_name = validate_profile_name(name)
        self._ensure_safe_dir(create=False)
        target = self.profile_path(safe_name)
        if target.is_symlink():
            raise PermissionError(f"Refusing to delete symlinked profile file: {target}")
        if not target.exists():
            raise FileNotFoundError(f"Profile not found: {safe_name}")
        target.unlink()
        return {"deleted": True, "name": safe_name, "path": str(target)}

    def rotate_key(self, name: str, old_passphrase: str, new_passphrase: str) -> Path:
        """Decrypt with old key and atomically re-encrypt with new key, salt, and nonce."""
        profile = self.load(name, old_passphrase)
        return self.save(profile, new_passphrase)
