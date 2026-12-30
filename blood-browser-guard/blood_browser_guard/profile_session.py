"""Multi-origin cookie + localStorage + sessionStorage capture, restore, and authenticated fetch.

Security invariant: authenticated fetches MUST enforce `no_cache=True` and never write
authenticated responses into the shared public `DiskCache`.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from blood_browser_guard.cdp_client import (
    CDPClient,
    CDPError,
    CDPSessionManager,
    proxy_host_is_private,
)
from blood_browser_guard.config import resolve_proxy
from blood_browser_guard.extractors import derive_outputs
from blood_browser_guard.gate import _check_host_private, gate_fetch_request
from blood_browser_guard.profile_models import (
    CookieRecord,
    LoginProfile,
    OriginStorage,
    TLS_UNAUDITED_WARNING,
    normalize_same_site,
    redact_secret_values,
    validate_profile_name,
)


def _normalize_origin_from_url(url: str) -> str:
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if not scheme or not host:
        return ""
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}" if port else f"{scheme}://{host}"


def _build_storage_hydration_script(origins: list[OriginStorage]) -> str:
    origin_map: dict[str, dict[str, list[dict[str, str]]]] = {}
    for orig in origins:
        if orig.local_storage or orig.session_storage:
            origin_map[orig.origin] = {
                "ls": [{"name": kv["name"], "value": kv["value"]} for kv in orig.local_storage],
                "ss": [{"name": kv["name"], "value": kv["value"]} for kv in orig.session_storage],
            }
    encoded = json.dumps(origin_map, separators=(",", ":")).replace("<", "\\u003c")
    return (
        "(() => {"
        f"const STORE = {encoded};"
        "try {"
        "const cur = STORE[window.location.origin];"
        "if (!cur) return;"
        "if (cur.ls && window.localStorage) {"
        "  for (const item of cur.ls) {"
        "    if (window.localStorage.getItem(item.name) === null) {"
        "      window.localStorage.setItem(item.name, item.value);"
        "    }"
        "  }"
        "}"
        "if (cur.ss && window.sessionStorage) {"
        "  for (const item of cur.ss) {"
        "    if (window.sessionStorage.getItem(item.name) === null) {"
        "      window.sessionStorage.setItem(item.name, item.value);"
        "    }"
        "  }"
        "}"
        "} catch (_e) {}"
        "})();"
    )


def restore_profile_in_cdp(
    cdp: CDPClient,
    profile: LoginProfile,
    *,
    allow_private: bool = False,
    include_expired: bool = False,
) -> dict[str, Any]:
    """Restore cookies via `Network.setCookies` and storage via origin-pinned init script."""
    now = time.time()
    cdp_cookies: list[dict[str, Any]] = []
    skipped_expired = 0
    skipped_private = 0

    for c in profile.cookies:
        if not include_expired and not c.session and c.expires is not None and c.expires <= now:
            skipped_expired += 1
            continue
        bare_host = c.domain.lstrip(".")
        if not allow_private:
            is_priv, _ = _check_host_private(bare_host, resolve_dns=False)
            if is_priv:
                skipped_private += 1
                continue

        item: dict[str, Any] = {
            "name": c.name,
            "value": c.value,
            "path": c.path or "/",
            "secure": bool(c.secure),
            "httpOnly": bool(c.http_only),
            "sameSite": normalize_same_site(c.same_site),
        }
        if c.host_only:
            scheme = "https" if c.secure else "http"
            item["url"] = f"{scheme}://{bare_host}{c.path or '/'}"
        else:
            item["domain"] = c.domain if c.domain.startswith(".") else f".{c.domain}"
        if not c.session and c.expires is not None:
            item["expires"] = float(c.expires)
        if c.partition_key and c.partition_key.get("topLevelSite"):
            item["partitionKey"] = dict(c.partition_key)
        cdp_cookies.append(item)

    if cdp_cookies:
        cdp.call("Network.setCookies", {"cookies": cdp_cookies})

    storage_origins_restored = 0
    storage_origins_skipped_private = 0
    eligible_origins: list[OriginStorage] = []
    for orig in profile.origins:
        if not (orig.local_storage or orig.session_storage):
            continue
        if not allow_private:
            orig_host = (urlsplit(orig.origin).hostname or "").strip()
            is_priv, _ = _check_host_private(orig_host, resolve_dns=False)
            if is_priv:
                storage_origins_skipped_private += 1
                continue
        eligible_origins.append(orig)

    if eligible_origins:
        cdp.call("Page.enable")
        script = _build_storage_hydration_script(eligible_origins)
        cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": script})
        storage_origins_restored = len(eligible_origins)

    return {
        "cookies_restored": len(cdp_cookies),
        "cookies_skipped_expired": skipped_expired,
        "cookies_skipped_private": skipped_private,
        "storage_origins_restored": storage_origins_restored,
        "storage_origins_skipped_private": storage_origins_skipped_private,
    }


def _cdp_cookie_to_record(raw: dict[str, Any]) -> CookieRecord | None:
    name = str(raw.get("name") or "")
    domain = str(raw.get("domain") or "").strip()
    if not name or not domain:
        return None
    raw_exp = raw.get("expires")
    is_session = bool(raw.get("session", False))
    if is_session or raw_exp is None or float(raw_exp) <= 0:
        expires: float | None = None
        session = True
    else:
        expires = float(raw_exp)
        session = False

    pk = raw.get("partitionKey")
    if isinstance(pk, str) and pk:
        partition_key: dict[str, Any] | None = {
            "topLevelSite": pk,
            "hasCrossSiteAncestor": False,
        }
    elif isinstance(pk, dict) and pk.get("topLevelSite"):
        partition_key = {
            "topLevelSite": str(pk["topLevelSite"]),
            "hasCrossSiteAncestor": bool(pk.get("hasCrossSiteAncestor", False)),
        }
    else:
        partition_key = None

    return CookieRecord(
        name=name,
        value=str(raw.get("value") if raw.get("value") is not None else ""),
        domain=domain,
        path=str(raw.get("path") or "/"),
        expires=expires,
        http_only=bool(raw.get("httpOnly", False)),
        secure=bool(raw.get("secure", False)),
        same_site=normalize_same_site(raw.get("sameSite", "Lax")),
        host_only=bool(raw.get("hostOnly", not domain.startswith("."))),
        session=session,
        partition_key=partition_key,
        source_scheme=str(raw.get("sourceScheme") or ("Secure" if raw.get("secure") else "NonSecure")),
    )


def _eval_value(cdp: CDPClient, expression: str, *, timeout: float = 10.0) -> Any:
    res = cdp.call(
        "Runtime.evaluate",
        {"expression": expression, "returnByValue": True, "awaitPromise": False},
        timeout=timeout,
    )
    if "exceptionDetails" in res:
        return None
    obj = res.get("result") or {}
    return obj.get("value")


def capture_profile_from_cdp(
    cdp: CDPClient,
    profile_name: str,
    *,
    tracked_origins: tuple[str, ...] = (),
    existing_profile: LoginProfile | None = None,
) -> LoginProfile:
    """Capture all-origin cookies (`Network.getAllCookies`) + localStorage/sessionStorage."""
    safe_name = validate_profile_name(profile_name)
    cookie_resp = cdp.call("Network.getAllCookies")
    cookies: list[CookieRecord] = []
    for raw_c in cookie_resp.get("cookies") or []:
        if isinstance(raw_c, dict):
            rec = _cdp_cookie_to_record(raw_c)
            if rec is not None:
                cookies.append(rec)

    origins_map: dict[str, OriginStorage] = {}
    if existing_profile is not None:
        for orig in existing_profile.origins:
            origins_map[orig.origin] = OriginStorage(
                origin=orig.origin,
                local_storage=list(orig.local_storage),
                session_storage=list(orig.session_storage),
            )

    live_snapshot = _eval_value(
        cdp,
        "(() => {"
        "  try {"
        "    const origin = window.location.origin;"
        "    if (!origin || origin === 'null') return null;"
        "    const ls = [];"
        "    for (let i = 0; i < window.localStorage.length; i++) {"
        "      const k = window.localStorage.key(i);"
        "      ls.push({name: k, value: window.localStorage.getItem(k) || ''});"
        "    }"
        "    const ss = [];"
        "    for (let i = 0; i < window.sessionStorage.length; i++) {"
        "      const k = window.sessionStorage.key(i);"
        "      ss.push({name: k, value: window.sessionStorage.getItem(k) || ''});"
        "    }"
        "    return {origin, ls, ss};"
        "  } catch (_e) { return null; }"
        "})()",
    )
    live_origin = ""
    if isinstance(live_snapshot, dict) and live_snapshot.get("origin"):
        live_origin = str(live_snapshot["origin"])
        ls_items = [
            {"name": str(x["name"]), "value": str(x.get("value", ""))}
            for x in (live_snapshot.get("ls") or [])
            if isinstance(x, dict) and "name" in x
        ]
        ss_items = [
            {"name": str(x["name"]), "value": str(x.get("value", ""))}
            for x in (live_snapshot.get("ss") or [])
            if isinstance(x, dict) and "name" in x
        ]
        if ls_items or ss_items or live_origin in origins_map:
            origins_map[live_origin] = OriginStorage(
                origin=live_origin,
                local_storage=ls_items,
                session_storage=ss_items,
            )

    extra_candidates = list(dict.fromkeys([*tracked_origins, *origins_map.keys()]))
    for orig in extra_candidates:
        norm_orig = _normalize_origin_from_url(orig) if "://" in orig else orig
        if not norm_orig or norm_orig == live_origin:
            continue
        ls_entries: list[dict[str, str]] = []
        ss_entries: list[dict[str, str]] = []
        got_any = False
        for is_ls, target_list in ((True, ls_entries), (False, ss_entries)):
            try:
                resp = cdp.call(
                    "DOMStorage.getDOMStorageItems",
                    {"storageId": {"securityOrigin": norm_orig, "isLocalStorage": is_ls}},
                    timeout=5.0,
                )
                for pair in resp.get("entries") or []:
                    if isinstance(pair, list) and len(pair) >= 2:
                        target_list.append({"name": str(pair[0]), "value": str(pair[1])})
                        got_any = True
            except CDPError:
                continue
        if got_any:
            origins_map[norm_orig] = OriginStorage(
                origin=norm_orig,
                local_storage=ls_entries,
                session_storage=ss_entries,
            )

    now = time.time()
    return LoginProfile(
        name=safe_name,
        created_at=existing_profile.created_at if existing_profile and existing_profile.created_at else now,
        updated_at=now,
        cookies=cookies,
        origins=list(origins_map.values()),
        probes=list(existing_profile.probes) if existing_profile else [],
        notes=list(existing_profile.notes) if existing_profile else [],
    )


def navigate_and_check(
    cdp: CDPClient,
    url: str,
    *,
    allow_private: bool = False,
    allow_private_proxy: bool = False,
    proxy: str | None = None,
) -> dict[str, Any]:
    """Call `Page.navigate` and fail fast on CDP `errorText` instead of timing out on about:blank."""
    nav = cdp.call("Page.navigate", {"url": url})
    err_text = str(nav.get("errorText") or "").strip()
    if err_text:
        if (
            err_text == "net::ERR_BLOCKED_BY_CLIENT"
            and proxy
            and not allow_private
            and not allow_private_proxy
            and proxy_host_is_private(proxy)
        ):
            raise CDPError(
                "CDP navigation failed (net::ERR_BLOCKED_BY_CLIENT): Blood Browser 0.1.12 "
                "`serve --cdp` with BLOOD_BROWSER_TOKEN blocks private-IP egress proxies unless "
                "--allow-private-networks is passed. Pass --allow-private-proxy if you trust "
                "your configured egress proxy (gate URL checks remain strict)."
            )
        raise CDPError(f"CDP Page.navigate failed: {err_text}")
    return nav


def wait_for_page_ready(
    cdp: CDPClient,
    *,
    target_url: str | None = None,
    wait_selector: str | None = None,
    settle_ms: int = 300,
    timeout_ms: int = 15000,
) -> bool:
    """Poll location.href, document.readyState, and optional CSS selector until ready or timeout."""
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    sel_json = json.dumps(wait_selector) if wait_selector else None
    expect_non_blank = bool(target_url and not target_url.startswith("about:"))
    last_href = ""
    last_state = ""
    while time.monotonic() < deadline:
        snap = _eval_value(
            cdp,
            "(() => ({href: window.location.href || '', state: document.readyState || ''}))()",
            timeout=5.0,
        )
        if isinstance(snap, dict):
            last_href = str(snap.get("href") or "")
            last_state = str(snap.get("state") or "")
            if expect_non_blank and (not last_href or last_href == "about:blank"):
                time.sleep(0.08)
                continue
            if last_state in ("complete", "interactive"):
                if sel_json is None:
                    if last_state == "complete":
                        break
                else:
                    found = _eval_value(cdp, f"Boolean(document.querySelector({sel_json}))", timeout=5.0)
                    if found:
                        break
        time.sleep(0.08)
    else:
        if sel_json is not None:
            return False
        if expect_non_blank and (not last_href or last_href == "about:blank"):
            return False
        if last_state != "complete":
            return False

    if settle_ms > 0:
        time.sleep(min(settle_ms, 5000) / 1000.0)
    if sel_json is not None:
        return bool(_eval_value(cdp, f"Boolean(document.querySelector({sel_json}))", timeout=5.0))
    return True


def capture_profile_state(
    url: str,
    profile_name: str,
    *,
    extra_origins: tuple[str, ...] = (),
    wait_selector: str | None = None,
    settle_ms: int = 400,
    timeout_ms: int = 15000,
    existing_profile: LoginProfile | None = None,
    allow_private: bool = False,
    allow_private_proxy: bool = False,
    allow_unsafe: bool = False,
    binary: Path | None = None,
) -> tuple[LoginProfile, dict[str, Any]]:
    """Gate-check URL, open ephemeral CDP (optionally restoring existing), capture profile."""
    safe_name = validate_profile_name(profile_name)
    t0 = time.perf_counter()
    gate_res = gate_fetch_request(
        [url],
        allow_private=allow_private,
        allow_unsafe=allow_unsafe,
    )
    if not gate_res["passed"]:
        raise PermissionError(
            f"Safety gate blocked capture URL (score={gate_res['score']}, verdict={gate_res['verdict']})."
        )

    proxy, no_proxy = resolve_proxy()
    with CDPSessionManager(
        binary=binary,
        allow_private=allow_private,
        allow_private_proxy=allow_private_proxy,
        proxy=proxy,
        no_proxy=tuple(no_proxy),
    ) as cdp:
        restore_summary: dict[str, Any] = {}
        if existing_profile is not None:
            restore_summary = restore_profile_in_cdp(cdp, existing_profile, allow_private=allow_private)
        cdp.call("Page.enable")
        navigate_and_check(
            cdp,
            url,
            allow_private=allow_private,
            allow_private_proxy=allow_private_proxy,
            proxy=proxy,
        )
        ready_ok = wait_for_page_ready(
            cdp,
            target_url=url,
            wait_selector=wait_selector,
            settle_ms=settle_ms,
            timeout_ms=timeout_ms,
        )
        if not ready_ok:
            if wait_selector:
                raise CDPError(f"Timed out waiting for selector {wait_selector!r} during profile capture.")
            raise CDPError(f"Timed out waiting for page load during profile capture ({url}).")
        final_url = str(_eval_value(cdp, "window.location.href", timeout=5.0) or url)
        profile = capture_profile_from_cdp(
            cdp,
            safe_name,
            tracked_origins=(*extra_origins, _normalize_origin_from_url(url), _normalize_origin_from_url(final_url)),
            existing_profile=existing_profile,
        )

    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    receipt = {
        "ok": True,
        "profile": safe_name,
        "url": url,
        "final_url": final_url,
        "cookie_count": len(profile.cookies),
        "origin_count": len(profile.origins),
        "restore_summary": restore_summary,
        "allow_private_proxy": bool(allow_private_proxy),
        "wall_ms": wall_ms,
        "tls_warning": TLS_UNAUDITED_WARNING,
    }
    return profile, receipt


def restore_and_fetch(
    urls: list[str],
    profile: LoginProfile,
    *,
    outputs: tuple[str, ...] = ("markdown",),
    wait_selector: str | None = None,
    settle_ms: int = 300,
    timeout_ms: int = 15000,
    allow_private: bool = False,
    allow_private_proxy: bool = False,
    allow_unsafe: bool = False,
    fail_under: int = 80,
    binary: Path | None = None,
) -> dict[str, Any]:
    """Restore profile in memory via CDP and fetch URLs with `no_cache=True` enforced."""
    t_total = time.perf_counter()
    if not urls:
        return {
            "ok": False,
            "error": "No URLs provided.",
            "exit_code": 2,
            "auth_profile": profile.name,
            "no_cache_enforced": True,
            "tls_warning": TLS_UNAUDITED_WARNING,
            "results": [],
        }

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
            "auth_profile": profile.name,
            "no_cache_enforced": True,
            "tls_warning": TLS_UNAUDITED_WARNING,
            "results": [],
            "summary": {
                "total_urls": len(urls),
                "unique_urls": 0,
                "deduped": 0,
                "cache_hits": 0,
                "fetched": 0,
                "failed": len(urls),
                "wall_ms": round((time.perf_counter() - t_total) * 1000.0, 2),
            },
        }

    proxy, no_proxy = resolve_proxy()
    secrets_for_redaction = profile.secret_values()
    results: list[dict[str, Any]] = []
    failed = 0

    with CDPSessionManager(
        binary=binary,
        allow_private=allow_private,
        allow_private_proxy=allow_private_proxy,
        proxy=proxy,
        no_proxy=tuple(no_proxy),
    ) as cdp:
        restore_summary = restore_profile_in_cdp(cdp, profile, allow_private=allow_private)
        cdp.call("Page.enable")
        for target_url in urls:
            t0 = time.perf_counter()
            try:
                navigate_and_check(
                    cdp,
                    target_url,
                    allow_private=allow_private,
                    allow_private_proxy=allow_private_proxy,
                    proxy=proxy,
                )
                ready_ok = wait_for_page_ready(
                    cdp,
                    target_url=target_url,
                    wait_selector=wait_selector,
                    settle_ms=settle_ms,
                    timeout_ms=timeout_ms,
                )
                if not ready_ok:
                    raise CDPError(f"Timed out waiting for page load ({target_url}).")
                snap = _eval_value(
                    cdp,
                    "(() => ({"
                    "  url: window.location.href || '',"
                    "  title: document.title || '',"
                    "  html: document.documentElement ? document.documentElement.outerHTML : '',"
                    "  text: document.body ? (document.body.innerText || document.body.textContent || '') : ''"
                    "}))()",
                    timeout=10.0,
                )
                if not isinstance(snap, dict):
                    raise CDPError("Failed to extract page DOM over CDP.")

                final_url = str(snap.get("url") or target_url)
                title = str(snap.get("title") or "")
                html_str = str(snap.get("html") or "")
                text_str = str(snap.get("text") or "").strip()

                full_data: dict[str, Any] = {
                    "html": html_str,
                    "text": text_str,
                    "markdown": f"# {title}\n\n{text_str}".strip() if title else text_str,
                }
                if html_str:
                    full_data.update(derive_outputs(html_str, final_url, outputs))
                filtered_data = {k: full_data[k] for k in outputs if k in full_data}
                sha = hashlib.sha256(html_str.encode("utf-8")).hexdigest()
                wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)

                results.append(
                    {
                        "ok": True,
                        "url": final_url,
                        "status": 200,
                        "title": title,
                        "data": filtered_data,
                        "receipt": {
                            "wall_ms": wall_ms,
                            "cache_hit": False,
                            "no_cache_enforced": True,
                            "auth_profile": profile.name,
                            "deduped": False,
                            "attempts": 1,
                            "backend": "cdp_authenticated",
                            "proxy_used": bool(proxy),
                            "allow_private_proxy": bool(allow_private_proxy),
                            "gate_score": gate_res["score"],
                            "restore_summary": restore_summary,
                            "content_sha256": sha,
                            "md_bytes": len((full_data.get("markdown") or "").encode("utf-8")),
                            "notes": [],
                        },
                    }
                )
            except Exception as exc:
                failed += 1
                wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                results.append(
                    {
                        "ok": False,
                        "url": target_url,
                        "status": 0,
                        "error_code": "cdp_fetch_failed",
                        "error": redact_secret_values(str(exc), secrets_for_redaction),
                        "exit_code": 4,
                        "receipt": {
                            "wall_ms": wall_ms,
                            "cache_hit": False,
                            "no_cache_enforced": True,
                            "auth_profile": profile.name,
                            "deduped": False,
                            "attempts": 1,
                            "backend": "cdp_authenticated",
                            "proxy_used": bool(proxy),
                            "allow_private_proxy": bool(allow_private_proxy),
                            "gate_score": gate_res["score"],
                        },
                    }
                )

    return {
        "ok": failed == 0,
        "exit_code": 0 if failed == 0 else 4,
        "auth_profile": profile.name,
        "no_cache_enforced": True,
        "tls_warning": TLS_UNAUDITED_WARNING,
        "gate": {
            "passed": True,
            "score": gate_res["score"],
            "verdict": gate_res["verdict"],
            "overrides": gate_res["overrides"],
        },
        "results": results,
        "summary": {
            "total_urls": len(urls),
            "unique_urls": len(urls),
            "deduped": 0,
            "cache_hits": 0,
            "fetched": len(urls),
            "failed": failed,
            "wall_ms": round((time.perf_counter() - t_total) * 1000.0, 2),
        },
    }
