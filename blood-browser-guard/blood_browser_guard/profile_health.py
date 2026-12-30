"""Session health check: per-origin cookie expiry audit + live CDP logged-in probe.

Guarantees zero silent failures and zero secret values in output/receipts.
"""

from __future__ import annotations

import datetime
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from blood_browser_guard.cdp_client import CDPError, CDPSessionManager
from blood_browser_guard.config import resolve_proxy
from blood_browser_guard.contracts import ensures
from blood_browser_guard.gate import gate_fetch_request
from blood_browser_guard.profile_models import (
    HealthReport,
    LoginProfile,
    TLS_UNAUDITED_WARNING,
    redact_secret_values,
)
from blood_browser_guard.profile_session import (
    _eval_value,
    navigate_and_check,
    restore_profile_in_cdp,
    wait_for_page_ready,
)


def _health_report_has_zero_secrets(result: HealthReport, bound: dict[str, Any]) -> bool:
    profile: LoginProfile = bound["profile"]
    serialized = json.dumps(result.to_dict(), ensure_ascii=False)
    for secret in profile.secret_values():
        if len(secret) >= 4 and secret in serialized:
            return False
    return True


def _iso_utc(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat()


def audit_profile_expiry(
    profile: LoginProfile,
    *,
    now: float | None = None,
    expiring_within_seconds: float = 3600.0,
) -> dict[str, Any]:
    """Compute per-origin cookie expiry status and storage key counts (no values)."""
    ts_now = float(time.time() if now is None else now)

    storage_by_host: dict[str, dict[str, int]] = {}
    origin_label_by_host: dict[str, str] = {}
    for orig in profile.origins:
        host = (urlsplit(orig.origin).hostname or orig.origin).lower()
        origin_label_by_host[host] = orig.origin
        cur = storage_by_host.setdefault(host, {"ls": 0, "ss": 0})
        cur["ls"] += len(orig.local_storage)
        cur["ss"] += len(orig.session_storage)

    buckets: dict[str, list[Any]] = {}
    for c in profile.cookies:
        host = c.domain.lstrip(".").lower()
        buckets.setdefault(host, []).append(c)
    for host in storage_by_host:
        buckets.setdefault(host, [])

    per_origin: list[dict[str, Any]] = []
    any_expired = False
    any_expiring_soon = False
    total_non_session = 0
    total_expired = 0

    for host in sorted(buckets):
        cookies = buckets[host]
        valid = 0
        expiring_soon = 0
        expired = 0
        session_only = 0
        earliest_ts: float | None = None

        for c in cookies:
            if c.session or c.expires is None:
                session_only += 1
                continue
            total_non_session += 1
            ttl = c.expires - ts_now
            if earliest_ts is None or c.expires < earliest_ts:
                earliest_ts = c.expires
            if ttl <= 0:
                expired += 1
                total_expired += 1
                any_expired = True
            elif ttl <= expiring_within_seconds:
                expiring_soon += 1
                any_expiring_soon = True
            else:
                valid += 1

        st_counts = storage_by_host.get(host, {"ls": 0, "ss": 0})
        per_origin.append(
            {
                "origin": origin_label_by_host.get(host, host),
                "domain": host,
                "total": len(cookies),
                "valid": valid,
                "expiring_soon": expiring_soon,
                "expired": expired,
                "session_only": session_only,
                "earliest_expiry_ts": earliest_ts,
                "earliest_expiry_iso": _iso_utc(earliest_ts),
                "min_ttl_seconds": round(earliest_ts - ts_now, 2) if earliest_ts is not None else None,
                "localStorage_keys_count": st_counts["ls"],
                "sessionStorage_keys_count": st_counts["ss"],
            }
        )

    all_non_session_expired = total_non_session > 0 and total_expired == total_non_session
    return {
        "checked_at": ts_now,
        "expiring_within_seconds": expiring_within_seconds,
        "per_origin": per_origin,
        "any_expired": any_expired,
        "all_non_session_expired": all_non_session_expired,
        "any_expiring_soon": any_expiring_soon,
    }


@ensures(
    _health_report_has_zero_secrets,
    "HealthReport must never leak cookie or storage secret values.",
)
def check_profile_health(
    profile: LoginProfile,
    *,
    probe_url: str | None = None,
    logged_in_selector: str | None = None,
    logged_out_selector: str | None = None,
    expected_url_prefix: str | None = None,
    expiring_within_seconds: float = 3600.0,
    offline: bool = False,
    strict: bool = False,
    allow_private: bool = False,
    allow_private_proxy: bool = False,
    allow_unsafe: bool = False,
    timeout_ms: int = 15000,
    binary: Path | None = None,
) -> HealthReport:
    """Audit expiry and (unless `--offline`) execute a live CDP logged-in probe."""
    audit = audit_profile_expiry(profile, expiring_within_seconds=expiring_within_seconds)
    warnings: list[str] = []

    if audit["any_expired"]:
        warnings.append("One or more stored cookies have expired.")
    if audit["any_expiring_soon"]:
        warnings.append(
            f"One or more stored cookies expire within {int(expiring_within_seconds)}s."
        )

    if offline:
        warnings.append(
            "Offline check only: live server-side session probe was skipped; session-only cookies cannot be verified offline."
        )
        probe_info = {"skipped": True, "offline_only_probe_skipped": True}
        has_any_storage = any(o.local_storage or o.session_storage for o in profile.origins)
        if not profile.cookies and not has_any_storage:
            warnings.append("Profile contains no stored cookies or web storage entries.")
            return HealthReport(
                profile=profile.name,
                status="relogin_required",
                exit_code=1,
                relogin_needed=True,
                relogin_recommended=True,
                per_origin=audit["per_origin"],
                probe=probe_info,
                warnings=warnings,
                tls_warning=TLS_UNAUDITED_WARNING,
            )
        if audit["all_non_session_expired"]:
            return HealthReport(
                profile=profile.name,
                status="relogin_required",
                exit_code=1,
                relogin_needed=True,
                relogin_recommended=True,
                per_origin=audit["per_origin"],
                probe=probe_info,
                warnings=warnings,
                tls_warning=TLS_UNAUDITED_WARNING,
            )
        if audit["any_expiring_soon"]:
            return HealthReport(
                profile=profile.name,
                status="expiring_soon",
                exit_code=1 if strict else 0,
                relogin_needed=False,
                relogin_recommended=True,
                per_origin=audit["per_origin"],
                probe=probe_info,
                warnings=warnings,
                tls_warning=TLS_UNAUDITED_WARNING,
            )
        return HealthReport(
            profile=profile.name,
            status="healthy",
            exit_code=0,
            relogin_needed=False,
            relogin_recommended=False,
            per_origin=audit["per_origin"],
            probe=probe_info,
            warnings=warnings,
            tls_warning=TLS_UNAUDITED_WARNING,
        )

    # Resolve probe target from explicit flags or stored profile.probes[0]
    stored_probe = profile.probes[0] if profile.probes else None
    resolved_url = probe_url or (stored_probe.url if stored_probe else None)
    resolved_in_sel = logged_in_selector or (stored_probe.logged_in_selector if stored_probe else None)
    resolved_out_sel = logged_out_selector or (stored_probe.logged_out_selector if stored_probe else None)
    resolved_prefix = expected_url_prefix or (stored_probe.expected_url_prefix if stored_probe else None)

    if not resolved_url or (not resolved_in_sel and not resolved_out_sel and not resolved_prefix):
        return HealthReport(
            profile=profile.name,
            status="probe_error",
            exit_code=2,
            relogin_needed=True,
            relogin_recommended=True,
            per_origin=audit["per_origin"],
            probe={
                "ok": False,
                "error": (
                    "No live probe configured. Pass --probe-url and --logged-in-selector "
                    "(or save a probe via `profile login`, or pass --offline for expiry-only audit)."
                ),
            },
            warnings=warnings,
            tls_warning=TLS_UNAUDITED_WARNING,
        )

    gate_res = gate_fetch_request(
        [resolved_url],
        allow_private=allow_private,
        allow_unsafe=allow_unsafe,
    )
    if not gate_res["passed"]:
        return HealthReport(
            profile=profile.name,
            status="probe_error",
            exit_code=2,
            relogin_needed=True,
            relogin_recommended=True,
            per_origin=audit["per_origin"],
            probe={
                "ok": False,
                "url": resolved_url,
                "gate_blocked": True,
                "gate_score": gate_res["score"],
                "error": f"Safety gate blocked probe URL (verdict={gate_res['verdict']}).",
            },
            warnings=warnings,
            tls_warning=TLS_UNAUDITED_WARNING,
        )

    t0 = time.perf_counter()
    proxy, no_proxy = resolve_proxy()
    secret_vals = profile.secret_values()
    try:
        with CDPSessionManager(
            binary=binary,
            allow_private=allow_private,
            allow_private_proxy=allow_private_proxy,
            proxy=proxy,
            no_proxy=tuple(no_proxy),
        ) as cdp:
            restore_summary = restore_profile_in_cdp(cdp, profile, allow_private=allow_private)
            cdp.call("Page.enable")
            navigate_and_check(
                cdp,
                resolved_url,
                allow_private=allow_private,
                allow_private_proxy=allow_private_proxy,
                proxy=proxy,
            )
            ready_ok = wait_for_page_ready(
                cdp, target_url=resolved_url, settle_ms=300, timeout_ms=timeout_ms
            )
            if not ready_ok:
                raise CDPError(f"Timed out loading probe URL {resolved_url!r}.")

            sel_in_js = json.dumps(resolved_in_sel) if resolved_in_sel else None
            sel_out_js = json.dumps(resolved_out_sel) if resolved_out_sel else None
            snap = _eval_value(
                cdp,
                f"(() => ({{"
                f"  final_url: window.location.href || '',"
                f"  logged_in_found: {f'Boolean(document.querySelector({sel_in_js}))' if sel_in_js else 'null'},"
                f"  logged_out_found: {f'Boolean(document.querySelector({sel_out_js}))' if sel_out_js else 'null'}"
                f"}}))()",
                timeout=10.0,
            )
    except Exception as exc:
        return HealthReport(
            profile=profile.name,
            status="probe_error",
            exit_code=2,
            relogin_needed=True,
            relogin_recommended=True,
            per_origin=audit["per_origin"],
            probe={
                "ok": False,
                "url": resolved_url,
                "error": redact_secret_values(str(exc), secret_vals),
                "wall_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            },
            warnings=warnings,
            tls_warning=TLS_UNAUDITED_WARNING,
        )

    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    final_url = str((snap or {}).get("final_url") or "")
    logged_in_found = (snap or {}).get("logged_in_found")
    logged_out_found = (snap or {}).get("logged_out_found")
    prefix_ok = True if not resolved_prefix else final_url.startswith(resolved_prefix)

    probe_passed = (
        (resolved_in_sel is None or bool(logged_in_found))
        and (resolved_out_sel is None or not bool(logged_out_found))
        and prefix_ok
    )
    probe_result = {
        "ok": probe_passed,
        "url": resolved_url,
        "final_url": final_url,
        "logged_in_selector": resolved_in_sel,
        "logged_in_found": logged_in_found,
        "logged_out_selector": resolved_out_sel,
        "logged_out_found": logged_out_found,
        "expected_url_prefix": resolved_prefix,
        "prefix_matched": prefix_ok,
        "restore_summary": restore_summary,
        "wall_ms": wall_ms,
    }

    if not probe_passed:
        return HealthReport(
            profile=profile.name,
            status="relogin_required",
            exit_code=1,
            relogin_needed=True,
            relogin_recommended=True,
            per_origin=audit["per_origin"],
            probe=probe_result,
            warnings=warnings,
            tls_warning=TLS_UNAUDITED_WARNING,
        )

    if audit["any_expiring_soon"]:
        return HealthReport(
            profile=profile.name,
            status="expiring_soon",
            exit_code=1 if strict else 0,
            relogin_needed=False,
            relogin_recommended=True,
            per_origin=audit["per_origin"],
            probe=probe_result,
            warnings=warnings,
            tls_warning=TLS_UNAUDITED_WARNING,
        )

    return HealthReport(
        profile=profile.name,
        status="healthy",
        exit_code=0,
        relogin_needed=False,
        relogin_recommended=False,
        per_origin=audit["per_origin"],
        probe=probe_result,
        warnings=warnings,
        tls_warning=TLS_UNAUDITED_WARNING,
    )
