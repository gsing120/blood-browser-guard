"""Content-addressed snapshot store, SHA-256 provenance manifests, diff, and check logic."""

from __future__ import annotations

import difflib
import hashlib
import importlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)


def _load_guard_runner() -> Any:
    try:
        return importlib.import_module("blood_browser_guard.runner")
    except ImportError:
        sibling = Path(__file__).resolve().parents[2] / "blood-browser-guard"
        if sibling.is_dir() and (sibling / "blood_browser_guard").is_dir():
            if str(sibling) not in sys.path:
                sys.path.insert(0, str(sibling))
            return importlib.import_module("blood_browser_guard.runner")
        raise RuntimeError(
            "blood-page-diff requires blood-browser-guard (install blood-browser-guard or run from the blood-tools workspace)."
        )


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _url_bucket(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def normalize_text(text: str) -> str:
    """Normalize noisy whitespace and ISO timestamps for stable change detection."""
    replaced = _ISO_TS_RE.sub("<TIMESTAMP>", text)
    lines = [" ".join(line.split()) for line in replaced.splitlines()]
    return "\n".join(line for line in lines if line).strip()


class SnapshotStore:
    """Immutable content-addressed blob + snapshot manifest store."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        self.blobs_dir = self.root / "blobs"
        self.snaps_dir = self.root / "snapshots"

    def _write_blob(self, content: str) -> str:
        digest = _sha256_text(content)
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        target = self.blobs_dir / digest
        if not target.exists():
            tmp = self.blobs_dir / f".tmp.{digest}.{os.getpid()}"
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, target)
        return digest

    def read_blob(self, digest: str) -> str:
        path = self.blobs_dir / digest
        if not path.is_file():
            raise FileNotFoundError(f"Blob not found: {digest}")
        return path.read_text(encoding="utf-8")

    def save_snapshot(
        self,
        *,
        url: str,
        status: int,
        title: str,
        profile: str,
        markdown: str,
        html: str,
        text: str,
        receipt: dict[str, Any],
    ) -> dict[str, Any]:
        md_sha = self._write_blob(markdown)
        html_sha = self._write_blob(html)
        text_sha = self._write_blob(text)

        now = datetime.now(timezone.utc)
        ts_compact = now.strftime("%Y%m%dT%H%M%S%fZ")
        snap_id = f"{ts_compact}_{md_sha[:10]}"

        manifest: dict[str, Any] = {
            "id": snap_id,
            "url": url,
            "fetched_at_utc": now.isoformat(),
            "status": int(status),
            "title": title,
            "profile": profile,
            "markdown_sha256": md_sha,
            "html_sha256": html_sha,
            "text_sha256": text_sha,
            "markdown_bytes": len(markdown.encode("utf-8")),
            "html_bytes": len(html.encode("utf-8")),
            "text_bytes": len(text.encode("utf-8")),
            "receipt": receipt,
        }

        bucket_dir = self.snaps_dir / _url_bucket(url)
        bucket_dir.mkdir(parents=True, exist_ok=True)
        dest = bucket_dir / f"{snap_id}.json"
        tmp = bucket_dir / f".tmp.{snap_id}.{os.getpid()}"
        tmp.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, dest)
        return manifest

    def list_snapshots(self, url: str) -> list[dict[str, Any]]:
        bucket_dir = self.snaps_dir / _url_bucket(url)
        if not bucket_dir.is_dir():
            return []
        snaps: list[dict[str, Any]] = []
        for p in sorted(bucket_dir.glob("*.json")):
            try:
                snaps.append(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
        return snaps

    def get_snapshot(self, url: str, snap_id: str) -> dict[str, Any]:
        for s in self.list_snapshots(url):
            if s.get("id") == snap_id:
                return s
        raise FileNotFoundError(f"Snapshot {snap_id!r} not found for {url}")


# Backwards-compatible alias for callers migrating from WatchStore
WatchStore = SnapshotStore


def _canonical_url(url: str) -> str:
    runner = _load_guard_runner()
    return str(runner.canonicalize_url(url))


def take_snapshot(
    url: str,
    *,
    store: SnapshotStore,
    profile: str = "auto",
    allow_private: bool = False,
    allow_unsafe: bool = False,
    fetch_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Fetch a URL through blood-browser-guard (gated) and store an immutable snapshot."""
    runner = _load_guard_runner()
    fetcher = fetch_fn if fetch_fn is not None else runner.fetch_urls
    res = fetcher(
        [url],
        outputs=("markdown", "html", "text"),
        profile=profile,
        no_cache=True,
        allow_private=allow_private,
        allow_unsafe=allow_unsafe,
    )
    if res.get("gate_blocked"):
        return {
            "ok": False,
            "gate_blocked": True,
            "exit_code": 2,
            "gate": res.get("gate"),
            "error": "Blocked by blood-browser-guard safety gate.",
        }
    results = res.get("results") or []
    if not results or not results[0].get("ok"):
        err = results[0].get("error") if results else res.get("error", "fetch failed")
        return {
            "ok": False,
            "exit_code": 2,
            "error": str(err),
        }

    rec = results[0]
    data = rec.get("data") or {}
    canonical = _canonical_url(url)
    manifest = store.save_snapshot(
        url=canonical,
        status=int(rec.get("status") or 0),
        title=str(rec.get("title") or ""),
        profile=str((rec.get("receipt") or {}).get("profile") or profile),
        markdown=str(data.get("markdown") or ""),
        html=str(data.get("html") or ""),
        text=str(data.get("text") or ""),
        receipt=dict(rec.get("receipt") or {}),
    )
    return {"ok": True, "exit_code": 0, "snapshot": manifest}


def diff_snapshots(
    url: str,
    *,
    store: SnapshotStore,
    from_id: str | None = None,
    to_id: str | None = None,
    field: str = "markdown",
    normalize: bool = False,
) -> dict[str, Any]:
    """Compute unified diff and provenance hashes between two stored snapshots."""
    if field not in ("markdown", "text"):
        raise ValueError(f"Unsupported diff field {field!r}; expected 'markdown' or 'text'.")
    canonical = _canonical_url(url)
    snaps = store.list_snapshots(canonical)
    if len(snaps) < 2 and (from_id is None or to_id is None):
        raise ValueError(f"Need at least 2 snapshots for {canonical} to diff (found {len(snaps)}).")

    snap_a = store.get_snapshot(canonical, from_id) if from_id else snaps[-2]
    snap_b = store.get_snapshot(canonical, to_id) if to_id else snaps[-1]

    sha_key = f"{field}_sha256"
    raw_a = store.read_blob(snap_a[sha_key])
    raw_b = store.read_blob(snap_b[sha_key])

    cmp_a = normalize_text(raw_a) if normalize else raw_a
    cmp_b = normalize_text(raw_b) if normalize else raw_b
    changed = cmp_a != cmp_b

    diff_lines = list(
        difflib.unified_diff(
            cmp_a.splitlines(keepends=True),
            cmp_b.splitlines(keepends=True),
            fromfile=f"{snap_a['id']}:{field}",
            tofile=f"{snap_b['id']}:{field}",
        )
    )
    added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))

    return {
        "ok": True,
        "url": canonical,
        "field": field,
        "normalized": normalize,
        "changed": changed,
        "from_id": snap_a["id"],
        "to_id": snap_b["id"],
        "from_sha256": snap_a[sha_key],
        "to_sha256": snap_b[sha_key],
        "lines_added": added,
        "lines_removed": removed,
        "unified_diff": "".join(diff_lines),
    }


def check_url(
    url: str,
    *,
    store: SnapshotStore,
    profile: str = "auto",
    field: str = "markdown",
    normalize: bool = False,
    init: bool = False,
    allow_private: bool = False,
    allow_unsafe: bool = False,
    fetch_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Take a new snapshot and compare against the latest prior snapshot.

    Exit codes:
      0 = unchanged (or baseline initialized with --init)
      1 = changed (includes unified diff + provenance hashes)
      2 = error / gate-blocked / missing baseline without --init
    """
    canonical = _canonical_url(url)
    prior = store.list_snapshots(canonical)
    if not prior and not init:
        return {
            "ok": False,
            "status": "no_baseline",
            "exit_code": 2,
            "url": canonical,
            "error": "No baseline snapshot found; run `blood-page-diff snapshot` first or pass `--init`.",
        }

    snap_res = take_snapshot(
        url,
        store=store,
        profile=profile,
        allow_private=allow_private,
        allow_unsafe=allow_unsafe,
        fetch_fn=fetch_fn,
    )
    if not snap_res.get("ok"):
        return {
            "ok": False,
            "status": "gate_blocked" if snap_res.get("gate_blocked") else "error",
            "exit_code": 2,
            "url": canonical,
            "error": snap_res.get("error"),
            "gate": snap_res.get("gate"),
        }

    new_snap = snap_res["snapshot"]
    if not prior:
        return {
            "ok": True,
            "status": "initialized",
            "changed": False,
            "exit_code": 0,
            "url": canonical,
            "snapshot": new_snap,
        }

    diff_res = diff_snapshots(
        url,
        store=store,
        from_id=prior[-1]["id"],
        to_id=new_snap["id"],
        field=field,
        normalize=normalize,
    )
    changed = bool(diff_res["changed"])
    return {
        "ok": True,
        "status": "changed" if changed else "unchanged",
        "changed": changed,
        "exit_code": 1 if changed else 0,
        "url": canonical,
        "snapshot": new_snap,
        "diff": diff_res,
    }
