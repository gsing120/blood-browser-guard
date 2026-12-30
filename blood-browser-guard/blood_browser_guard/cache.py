"""Content-addressed atomic disk cache for Blood Browser renders.

Proxy URLs and credentials are strictly excluded from cache keys and stored files.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from blood_browser_guard.config import resolve_proxy
from blood_browser_guard.contracts import ContractViolation, ensures

FORBIDDEN_KEY_FIELDS = frozenset({"proxy", "no_proxy", "headers", "cookies", "cookie_jar", "cookie_file"})


def _no_proxy_secret_in_string(text: str) -> bool:
    if not text:
        return True
    proxy, _ = resolve_proxy()
    if proxy and proxy in text:
        return False
    if proxy:
        parsed = urlsplit(proxy)
        if parsed.password and len(parsed.password) >= 4 and parsed.password in text:
            return False
    return True


def _cache_key_payload(canonical_url: str, options: dict[str, Any]) -> str:
    clean_opts = {
        k: v
        for k, v in options.items()
        if k not in FORBIDDEN_KEY_FIELDS and v is not None
    }
    if "raw_outputs" in clean_opts and isinstance(clean_opts["raw_outputs"], (list, tuple, set)):
        clean_opts["raw_outputs"] = sorted(str(x) for x in clean_opts["raw_outputs"])
    if "block" in clean_opts and isinstance(clean_opts["block"], (list, tuple, set)):
        clean_opts["block"] = sorted(str(x) for x in clean_opts["block"])
    material = {
        "url": canonical_url,
        "options": clean_opts,
    }
    return json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@ensures(
    lambda result, _bound: isinstance(result, str) and len(result) == 64,
    "Cache key must be a 64-character SHA-256 hex digest.",
)
def make_cache_key(canonical_url: str, options: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 cache key excluding proxy credentials/settings."""
    serialized = _cache_key_payload(canonical_url, options)
    if not _no_proxy_secret_in_string(serialized):
        raise ContractViolation("Proxy URL or credential leaked into cache key material.")
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class DiskCache:
    """Atomic JSON disk cache keyed by SHA-256 content-addressed keys."""

    def __init__(self, cache_dir: Path | str) -> None:
        self.cache_dir = Path(cache_dir).expanduser()
        self.entries_dir = self.cache_dir / "entries"

    def _entry_path(self, key: str) -> Path:
        return self.entries_dir / f"{key}.json"

    def get(self, key: str, *, ttl_seconds: float | None = 3600.0) -> dict[str, Any] | None:
        path = self._entry_path(key)
        if not path.is_file():
            return None
        try:
            with path.open("r", encoding="utf-8") as fh:
                entry = json.load(fh)
        except (OSError, json.JSONDecodeError):
            return None

        created_at = entry.get("created_at")
        if ttl_seconds is not None and ttl_seconds >= 0 and isinstance(created_at, (int, float)):
            age = time.time() - created_at
            if age > ttl_seconds:
                return None
        return entry

    def put(self, key: str, payload: dict[str, Any], meta: dict[str, Any] | None = None) -> Path:
        self.entries_dir.mkdir(parents=True, exist_ok=True)
        safe_meta = {
            k: v
            for k, v in (meta or {}).items()
            if k not in FORBIDDEN_KEY_FIELDS
        }
        record = {
            "key": key,
            "created_at": time.time(),
            "meta": safe_meta,
            "payload": payload,
        }
        serialized = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        if not _no_proxy_secret_in_string(serialized):
            raise ContractViolation("Refusing to write cache entry containing proxy URL or credential.")

        target = self._entry_path(key)
        fd, tmp_name = tempfile.mkstemp(prefix=f".tmp.{os.getpid()}.", suffix=".json", dir=str(self.entries_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(serialized)
                fh.flush()
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return target

    def list_entries(self) -> list[dict[str, Any]]:
        if not self.entries_dir.is_dir():
            return []
        now = time.time()
        items: list[dict[str, Any]] = []
        for path in sorted(self.entries_dir.glob("*.json")):
            try:
                stat = path.stat()
                with path.open("r", encoding="utf-8") as fh:
                    entry = json.load(fh)
                created = float(entry.get("created_at", stat.st_mtime))
                meta = entry.get("meta") or {}
                items.append(
                    {
                        "key": entry.get("key", path.stem),
                        "url": meta.get("url", ""),
                        "profile": meta.get("profile", ""),
                        "created_at": created,
                        "age_seconds": round(max(0.0, now - created), 2),
                        "size_bytes": stat.st_size,
                    }
                )
            except (OSError, json.JSONDecodeError, ValueError):
                continue
        return items

    def stats(self) -> dict[str, Any]:
        entries = self.list_entries()
        total_bytes = sum(e["size_bytes"] for e in entries)
        return {
            "cache_dir": str(self.cache_dir),
            "entries": len(entries),
            "total_bytes": total_bytes,
            "oldest_age_seconds": max((e["age_seconds"] for e in entries), default=0.0),
        }

    def prune(self, *, max_age_seconds: float) -> dict[str, Any]:
        if not self.entries_dir.is_dir():
            return {"removed": 0, "freed_bytes": 0}
        now = time.time()
        removed = 0
        freed = 0
        for path in self.entries_dir.glob("*.json"):
            try:
                stat = path.stat()
                with path.open("r", encoding="utf-8") as fh:
                    entry = json.load(fh)
                created = float(entry.get("created_at", stat.st_mtime))
                if (now - created) > max_age_seconds:
                    path.unlink()
                    removed += 1
                    freed += stat.st_size
            except (OSError, json.JSONDecodeError, ValueError):
                try:
                    freed += path.stat().st_size
                    path.unlink()
                    removed += 1
                except OSError:
                    pass
        return {"removed": removed, "freed_bytes": freed}

    def clear(self) -> dict[str, Any]:
        if not self.entries_dir.is_dir():
            return {"removed": 0, "freed_bytes": 0}
        removed = 0
        freed = 0
        for path in self.entries_dir.glob("*.json"):
            try:
                freed += path.stat().st_size
                path.unlink()
                removed += 1
            except OSError:
                pass
        return {"removed": removed, "freed_bytes": freed}
