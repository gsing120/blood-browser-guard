"""Unified fetch runner: gate -> dedupe -> cache -> queue -> pool/CLI -> retry -> adaptive profile -> receipts."""

from __future__ import annotations

import hashlib
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from blood_browser_guard.cache import DiskCache, make_cache_key
from blood_browser_guard.config import (
    ALL_OUTPUTS,
    DERIVED_OUTPUTS,
    default_cache_dir,
    get_profile,
    resolve_binary,
    resolve_proxy,
)
from blood_browser_guard.contracts import ensures
from blood_browser_guard.extractors import derive_outputs
from blood_browser_guard.gate import gate_fetch_request
from blood_browser_guard.pool import RenderRequest, RenderResult, ServePool, render_via_cli
from blood_browser_guard.profile_crypto import DEFAULT_KEY_ENV, resolve_master_key
from blood_browser_guard.profile_session import restore_and_fetch
from blood_browser_guard.profile_store import ProfileStore

TRANSIENT_ERROR_CODES = frozenset(
    {
        "dns_failed",
        "connect_failed",
        "proxy_failed",
        "timeout",
        "http_502",
        "http_503",
        "http_504",
        "load_failed",
    }
)


def canonicalize_url(url: str) -> str:
    """Normalize scheme/host case, strip default ports and fragments."""
    raw = url.strip()
    if "://" not in raw and not raw.startswith(("file:", "data:", "javascript:", "mailto:")):
        raw = f"https://{raw}"
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    if ":" in host and not host.startswith("["):
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    netloc = f"{host_fmt}:{port}" if port else host_fmt
    if parts.username is not None:
        userinfo = parts.username if parts.password is None else f"{parts.username}:{parts.password}"
        netloc = f"{userinfo}@{netloc}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def parse_outputs(outputs: list[str] | tuple[str, ...] | str) -> tuple[str, ...]:
    if isinstance(outputs, str):
        raw = [x.strip().lower() for x in outputs.split(",") if x.strip()]
    else:
        raw = [x.strip().lower() for x in outputs if x.strip()]
    if not raw:
        raw = ["markdown"]
    deduped: list[str] = []
    for item in raw:
        if item not in ALL_OUTPUTS:
            raise ValueError(f"Unknown output {item!r}. Valid outputs: {', '.join(ALL_OUTPUTS)}")
        if item not in deduped:
            deduped.append(item)
    return tuple(deduped)


def _compute_raw_outputs(requested: tuple[str, ...]) -> tuple[str, ...]:
    """Always fetch markdown,html,text in one render (+ screenshot only if requested).

    This maximizes cache reuse across any combination of text/markdown/html/links/metadata/tables/headings
    at negligible local serialization cost (<1 ms).
    """
    raw = ["markdown", "html", "text"]
    if "screenshot" in requested:
        raw.append("screenshot")
    return tuple(raw)


def _is_transient_failure(res: RenderResult) -> bool:
    if res.ok:
        return False
    if res.status in (400, 401, 403, 404, 405, 410, 422):
        return False
    if res.exit_code == 2:
        return False
    if res.error_code in TRANSIENT_ERROR_CODES:
        return True
    if res.status in (502, 503, 504):
        return True
    if res.exit_code in (4, 5) and res.error_code not in ("tls_failed", "usage_error"):
        return True
    return False


def _needs_static_escalation(res: RenderResult) -> bool:
    if not res.ok and res.error_code in ("timeout", "load_failed"):
        return True
    if res.ok and res.notes:
        joined = " ".join(res.notes).lower()
        if "gave up waiting" in joined or "cutoff waiting" in joined or "timed out" in joined:
            return True
    return False


def _content_sha256(data: dict[str, Any]) -> str:
    for key in ("markdown", "html", "text"):
        val = data.get(key)
        if isinstance(val, str) and val:
            return hashlib.sha256(val.encode("utf-8")).hexdigest()
    return hashlib.sha256(b"").hexdigest()


def _execute_with_retry_and_profile(
    canonical_url: str,
    *,
    profile_name: str,
    raw_outputs: tuple[str, ...],
    requested_outputs: tuple[str, ...],
    viewport: tuple[int, int] | None,
    main_only: bool,
    selector: str | None,
    proxy: str | None,
    no_proxy: tuple[str, ...],
    retries: int,
    base_backoff: float,
    render_fn: Callable[[RenderRequest], RenderResult],
) -> tuple[RenderResult, str, bool, int]:
    """Run render with transient retry/backoff and adaptive `auto` -> `static` escalation."""
    prof = get_profile(profile_name)
    active_profile = prof
    escalated = False
    attempts = 0

    def _build_req(p: Any) -> RenderRequest:
        return RenderRequest(
            url=canonical_url,
            outputs=raw_outputs,
            wait_until=p.wait_until,
            settle_ms=p.settle_ms,
            timeout_ms=p.timeout_ms,
            no_js=p.no_js,
            block=p.block,
            viewport=viewport,
            main_only=main_only,
            selector=selector,
            proxy=proxy,
            no_proxy=no_proxy,
        )

    last_res = RenderResult(ok=False, url=canonical_url, error_code="unexecuted", error="not run")
    max_attempts = max(1, retries + 1)
    for attempt in range(max_attempts):
        attempts += 1
        res = render_fn(_build_req(active_profile))
        last_res = res

        if profile_name == "auto" and not escalated and _needs_static_escalation(res):
            escalated = True
            active_profile = get_profile("static")
            attempts += 1
            res2 = render_fn(_build_req(active_profile))
            res = res2
            last_res = res2
            if res2.ok:
                return res2, active_profile.name, escalated, attempts
            if not _is_transient_failure(res2):
                return res2, active_profile.name, escalated, attempts

        if res.ok:
            return res, active_profile.name, escalated, attempts

        if not _is_transient_failure(res) or attempt >= max_attempts - 1:
            return res, active_profile.name, escalated, attempts

        delay = base_backoff * (3 ** attempt) + random.uniform(0.0, base_backoff * 0.5)
        if delay > 0:
            time.sleep(delay)

    return last_res, active_profile.name, escalated, attempts


def _auth_fetch_never_uses_cache(result: dict[str, Any], bound: dict[str, Any]) -> bool:
    if not bound.get("auth_profile"):
        return True
    if result.get("no_cache_enforced") is not True:
        return False
    for item in result.get("results") or []:
        if (item.get("receipt") or {}).get("cache_hit") is True:
            return False
    return True


@ensures(
    _auth_fetch_never_uses_cache,
    "Authenticated fetches (--auth-profile) must enforce no_cache=True and never read/write DiskCache.",
)
def fetch_urls(
    urls: list[str],
    *,
    outputs: list[str] | tuple[str, ...] | str = ("markdown",),
    profile: str = "auto",
    backend: str = "auto",
    cache_dir: Path | str | None = None,
    ttl_seconds: float | None = 3600.0,
    no_cache: bool = False,
    refresh: bool = False,
    concurrency: int = 4,
    retries: int = 2,
    base_backoff: float = 0.3,
    viewport: tuple[int, int] | None = None,
    main_only: bool = False,
    selector: str | None = None,
    allow_private: bool = False,
    allow_private_proxy: bool = False,
    allow_unsafe: bool = False,
    fail_under: int = 80,
    binary: Path | None = None,
    render_fn: Callable[[RenderRequest], RenderResult] | None = None,
    auth_profile: str | None = None,
    profile_dir: Path | str | None = None,
    key_source: str = "auto",
    key_env: str = DEFAULT_KEY_ENV,
) -> dict[str, Any]:
    """Fetch one or more URLs through the full blood-browser-guard pipeline."""
    t_total_start = time.perf_counter()
    if not urls:
        return {
            "ok": False,
            "error": "No URLs provided.",
            "exit_code": 2,
            "no_cache_enforced": bool(auth_profile),
            "results": [],
        }

    requested_outputs = parse_outputs(outputs)

    # Authenticated profile dispatch: strictly forces no_cache=True and bypasses DiskCache completely.
    if auth_profile:
        master_key = resolve_master_key(key_source=key_source, key_env=key_env)
        loaded_profile = ProfileStore(profile_dir).load(auth_profile, master_key)
        return restore_and_fetch(
            urls,
            loaded_profile,
            outputs=requested_outputs,
            allow_private=allow_private,
            allow_private_proxy=allow_private_proxy,
            allow_unsafe=allow_unsafe,
            fail_under=fail_under,
            binary=binary,
        )

    raw_outputs = _compute_raw_outputs(requested_outputs)
    prof = get_profile(profile)

    # 1. Default-on safety gate preflight
    gate_res = gate_fetch_request(
        urls,
        allow_private=allow_private,
        allow_unsafe=allow_unsafe,
        fail_under=fail_under,
    )
    if not gate_res["passed"]:
        return {
            "ok": False,
            "gate_blocked": True,
            "exit_code": 1,
            "gate": gate_res,
            "results": [],
            "summary": {
                "total_urls": len(urls),
                "unique_urls": 0,
                "deduped": 0,
                "cache_hits": 0,
                "fetched": 0,
                "failed": len(urls),
                "wall_ms": round((time.perf_counter() - t_total_start) * 1000.0, 2),
            },
        }

    # 2. Canonicalize & deduplicate URLs preserving order
    canonical_list = [canonicalize_url(u) for u in urls]
    unique_urls: list[str] = []
    seen: dict[str, int] = {}
    index_map: list[int] = []
    for cu in canonical_list:
        if cu not in seen:
            seen[cu] = len(unique_urls)
            unique_urls.append(cu)
        index_map.append(seen[cu])
    deduped_count = len(urls) - len(unique_urls)

    # 3. Cache setup & lookup
    cache = DiskCache(cache_dir or default_cache_dir())
    key_opts = {
        "profile": prof.name,
        "raw_outputs": list(raw_outputs),
        "wait_until": prof.wait_until,
        "settle_ms": prof.settle_ms,
        "timeout_ms": prof.timeout_ms,
        "no_js": prof.no_js,
        "block": list(prof.block),
        "viewport": list(viewport) if viewport else None,
        "main_only": main_only,
        "selector": selector,
    }
    cache_keys = [make_cache_key(u, key_opts) for u in unique_urls]

    unique_records: list[dict[str, Any] | None] = [None] * len(unique_urls)
    misses: list[int] = []
    cache_hits = 0

    for idx, (cu, key) in enumerate(zip(unique_urls, cache_keys)):
        if not no_cache and not refresh:
            t_hit_start = time.perf_counter()
            entry = cache.get(key, ttl_seconds=ttl_seconds)
            if entry is not None:
                payload = entry.get("payload") or {}
                meta = entry.get("meta") or {}
                data_all = dict(payload.get("data") or {})
                html_str = data_all.get("html") or ""
                if html_str:
                    missing_derived = [o for o in requested_outputs if o in DERIVED_OUTPUTS and o not in data_all]
                    if missing_derived:
                        data_all.update(derive_outputs(html_str, cu, missing_derived))
                filtered_data = {k: data_all[k] for k in requested_outputs if k in data_all}
                wall_ms = round((time.perf_counter() - t_hit_start) * 1000.0, 3)
                unique_records[idx] = {
                    "ok": True,
                    "url": cu,
                    "status": int(payload.get("status") or 0),
                    "title": str(payload.get("title") or ""),
                    "data": filtered_data,
                    "receipt": {
                        "wall_ms": wall_ms,
                        "cache_hit": True,
                        "cache_key": key,
                        "deduped": False,
                        "attempts": 0,
                        "backend": "cache",
                        "profile": meta.get("profile_used", prof.name),
                        "profile_escalated": bool(meta.get("profile_escalated", False)),
                        "proxy_used": False,
                        "gate_score": gate_res["score"],
                        "bb_timings_ms": {},
                        "content_sha256": meta.get("content_sha256") or _content_sha256(data_all),
                        "md_bytes": len((data_all.get("markdown") or "").encode("utf-8")),
                        "notes": list(payload.get("notes") or []),
                    },
                }
                cache_hits += 1
                continue
        misses.append(idx)

    # 4. Execute cache misses via bounded queue + warm serve pool or CLI fallback
    proxy, no_proxy_list = resolve_proxy()
    no_proxy_tuple = tuple(no_proxy_list)
    backend_fallback = False

    if misses:
        pool_ctx: ServePool | None = None
        active_render_fn: Callable[[RenderRequest], RenderResult]

        if render_fn is not None:
            active_render_fn = render_fn
        else:
            bin_path = binary or resolve_binary()
            daemon_info = ServePool.daemon_status()
            want_serve = backend == "serve" or (
                backend == "auto" and (daemon_info.get("running") or len(misses) >= 2)
            )
            if want_serve:
                try:
                    if daemon_info.get("running"):
                        pool_ctx = ServePool(
                            binary=bin_path,
                            host=str(daemon_info["host"]),
                            port=int(daemon_info["port"]),
                            attach_existing=True,
                        )
                    else:
                        pool_ctx = ServePool(
                            binary=bin_path,
                            workers=min(max(1, concurrency), len(misses), 8),
                        )
                    pool_ctx.start()
                    active_render_fn = pool_ctx.render
                except Exception:
                    backend_fallback = True
                    pool_ctx = None
                    active_render_fn = lambda r: render_via_cli(r, binary=bin_path)
            else:
                active_render_fn = lambda r: render_via_cli(r, binary=bin_path)

        def _worker(miss_idx: int) -> tuple[int, dict[str, Any]]:
            cu = unique_urls[miss_idx]
            key = cache_keys[miss_idx]
            t0 = time.perf_counter()
            res, profile_used, escalated, attempts = _execute_with_retry_and_profile(
                cu,
                profile_name=prof.name,
                raw_outputs=raw_outputs,
                requested_outputs=requested_outputs,
                viewport=viewport,
                main_only=main_only,
                selector=selector,
                proxy=proxy,
                no_proxy=no_proxy_tuple,
                retries=retries,
                base_backoff=base_backoff,
                render_fn=active_render_fn,
            )
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            if not res.ok:
                return miss_idx, {
                    "ok": False,
                    "url": cu,
                    "status": res.status,
                    "error_code": res.error_code,
                    "error": res.error,
                    "exit_code": res.exit_code,
                    "receipt": {
                        "wall_ms": wall_ms,
                        "cache_hit": False,
                        "cache_key": key,
                        "deduped": False,
                        "attempts": attempts,
                        "backend": res.backend,
                        "backend_fallback": backend_fallback,
                        "profile": profile_used,
                        "profile_escalated": escalated,
                        "proxy_used": bool(proxy),
                        "gate_score": gate_res["score"],
                        "bb_timings_ms": res.bb_timings_ms,
                        "content_sha256": "",
                        "md_bytes": 0,
                        "notes": res.notes,
                    },
                }

            full_data = dict(res.data)
            html_str = full_data.get("html") or ""
            if html_str:
                full_data.update(derive_outputs(html_str, cu, requested_outputs))
            sha = _content_sha256(full_data)

            if not no_cache:
                cache.put(
                    key,
                    payload={
                        "url": res.url,
                        "status": res.status,
                        "title": res.title,
                        "data": full_data,
                        "notes": res.notes,
                    },
                    meta={
                        "url": cu,
                        "profile": prof.name,
                        "profile_used": profile_used,
                        "profile_escalated": escalated,
                        "content_sha256": sha,
                    },
                )

            filtered_data = {k: full_data[k] for k in requested_outputs if k in full_data}
            return miss_idx, {
                "ok": True,
                "url": res.url,
                "status": res.status,
                "title": res.title,
                "data": filtered_data,
                "receipt": {
                    "wall_ms": wall_ms,
                    "cache_hit": False,
                    "cache_key": key,
                    "deduped": False,
                    "attempts": attempts,
                    "backend": res.backend,
                    "backend_fallback": backend_fallback,
                    "profile": profile_used,
                    "profile_escalated": escalated,
                    "proxy_used": bool(proxy),
                    "gate_score": gate_res["score"],
                    "bb_timings_ms": res.bb_timings_ms,
                    "content_sha256": sha,
                    "md_bytes": len((full_data.get("markdown") or "").encode("utf-8")),
                    "notes": res.notes,
                },
            }

        max_workers = max(1, min(16, concurrency, len(misses)))
        try:
            if max_workers == 1:
                for m in misses:
                    idx, rec = _worker(m)
                    unique_records[idx] = rec
            else:
                with ThreadPoolExecutor(max_workers=max_workers) as ex:
                    futs = [ex.submit(_worker, m) for m in misses]
                    for fut in as_completed(futs):
                        idx, rec = fut.result()
                        unique_records[idx] = rec
        finally:
            if pool_ctx is not None:
                pool_ctx.stop()

    # 5. Reconstruct ordered output list matching input URLs (marking duplicates)
    final_results: list[dict[str, Any]] = []
    seen_emitted: set[int] = set()
    failed = 0
    for u_idx in index_map:
        base = unique_records[u_idx]
        assert base is not None
        item = dict(base)
        receipt = dict(base["receipt"])
        if u_idx in seen_emitted:
            receipt["deduped"] = True
            receipt["wall_ms"] = 0.0
        else:
            seen_emitted.add(u_idx)
        item["receipt"] = receipt
        if not item.get("ok"):
            failed += 1
        final_results.append(item)

    all_ok = failed == 0
    return {
        "ok": all_ok,
        "exit_code": 0 if all_ok else 4,
        "gate": {
            "passed": True,
            "score": gate_res["score"],
            "verdict": gate_res["verdict"],
            "overrides": gate_res["overrides"],
        },
        "results": final_results,
        "summary": {
            "total_urls": len(urls),
            "unique_urls": len(unique_urls),
            "deduped": deduped_count,
            "cache_hits": cache_hits,
            "fetched": len(misses),
            "failed": failed,
            "wall_ms": round((time.perf_counter() - t_total_start) * 1000.0, 2),
        },
    }
