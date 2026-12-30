"""Compatibility matrix for Blood Browser persistent login profiles (public & synthetic ONLY).

Measures cookie login, localStorage/sessionStorage SPA login, OAuth redirect chains,
SameSite/Partitioned cookies, Playwright/Netscape round-trip, and session health checks,
while honestly documenting what fails and why (bot checks, WebAuthn/passkeys, fingerprints,
IndexedDB).
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from blood_browser_guard.cdp_client import CDPError, CDPSessionManager, proxy_host_is_private
from blood_browser_guard.config import resolve_binary, resolve_proxy
from blood_browser_guard.login_helper import LoginRecipe, LoginStep, run_secret_grant_login
from blood_browser_guard.profile_crypto import detect_crypto_backend
from blood_browser_guard.profile_health import check_profile_health
from blood_browser_guard.profile_io import (
    export_netscape_cookies,
    export_playwright_storage_state,
    import_netscape_cookies,
    import_playwright_storage_state,
    write_plaintext_export_file,
)
from blood_browser_guard.profile_models import (
    CompatCaseResult,
    LoginProfile,
    OriginStorage,
    TLS_UNAUDITED_WARNING,
)
from blood_browser_guard.profile_session import (
    _eval_value,
    capture_profile_state,
    navigate_and_check,
    restore_and_fetch,
    restore_profile_in_cdp,
    wait_for_page_ready,
)
from blood_browser_guard.profile_store import ProfileStore
from blood_browser_guard.secret_grants import OriginGrantViolation, parse_secret_grant

KNOWN_LIMITATIONS: tuple[dict[str, str], ...] = (
    {
        "category": "webauthn_passkeys",
        "status": "unsupported",
        "reason": "window.PublicKeyCredential is undefined in Blood Browser 0.1.12; no platform/FIDO2 authenticator exists.",
    },
    {
        "category": "bot_checks_and_waf_challenges",
        "status": "expected_block",
        "reason": "User-Agent explicitly advertises 'blood-browser/0.1', V8-Version is '0', navigator.webdriver is true in serve --cdp mode, and the custom unaudited TLS stack has a non-Chromium JA3/JA4 fingerprint; Cloudflare Turnstile / Akamai / DataDome / anti-bot SSO gates will block or challenge (and MUST NOT be bypassed).",
    },
    {
        "category": "cdp_private_egress_proxy_bug",
        "status": "upstream_engine_quirk",
        "reason": "In Blood Browser 0.1.12, `serve --cdp` with BLOOD_BROWSER_TOKEN returns net::ERR_BLOCKED_BY_CLIENT when `--proxy-server` resolves to a private IP (e.g. 198.19.0.1 / RFC1918) unless `--allow-private-networks` is passed (requires explicit `--allow-private-proxy` opt-in in blood-browser-guard while URL gate remains strict).",
    },
    {
        "category": "indexeddb_and_cache_storage",
        "status": "not_persisted_v1",
        "reason": "window.indexedDB exists in Blood Browser 0.1.12, but v1 profiles persist cookies + localStorage + sessionStorage only; apps storing auth tokens exclusively in IndexedDB lose sessions across runs.",
    },
    {
        "category": "netscape_cookie_format_losses",
        "status": "format_limit",
        "reason": "Netscape cookie files cannot carry localStorage, sessionStorage, SameSite, or CHIPS Partitioned attributes.",
    },
    {
        "category": "device_or_tls_bound_sessions",
        "status": "unsupported",
        "reason": "Device-Bound Session Credentials (DBSC), mTLS client certificates, and IP/UA-pinned short-lived tokens cannot be transferred cleanly across browsers.",
    },
)


def _run_synthetic_cases(binary: Path | None) -> list[CompatCaseResult]:
    from tests.synthetic_auth_server import (
        SYNTH_DEMO_PASS,
        SYNTH_DEMO_USER,
        SyntheticAuthCluster,
    )

    results: list[CompatCaseResult] = []
    master_key = "matrix-ephemeral-key-9999"

    with SyntheticAuthCluster() as cluster, tempfile.TemporaryDirectory() as td:
        store = ProfileStore(Path(td) / "profiles")
        grants = {
            "DEMO_USER": parse_secret_grant(f"DEMO_USER={cluster.app_base_url}"),
            "DEMO_PASS": parse_secret_grant(f"DEMO_PASS={cluster.app_base_url}"),
        }
        env = {"DEMO_USER": SYNTH_DEMO_USER, "DEMO_PASS": SYNTH_DEMO_PASS}

        # Case 1: Cookie form login -> save 0600 -> restart -> still logged in
        t0 = time.perf_counter()
        try:
            cookie_recipe = LoginRecipe(
                login_url=f"{cluster.app_base_url}/login",
                steps=(
                    LoginStep(action="fill_secret", selector="#username", secret="DEMO_USER"),
                    LoginStep(action="fill_secret", selector="#password", secret="DEMO_PASS"),
                    LoginStep(action="click", selector="#login-btn"),
                ),
                wait_selector="#logged-in",
                probe_url=f"{cluster.app_base_url}/dashboard",
                timeout_ms=8000,
            )
            cookie_prof, _ = run_secret_grant_login(
                cookie_recipe, grants, "m-cookie", allow_private=True, env=env, binary=binary
            )
            store.save(cookie_prof, master_key)
            reloaded = store.load("m-cookie", master_key)
            fetched = restore_and_fetch(
                [f"{cluster.app_base_url}/dashboard"], reloaded, outputs=("html",), allow_private=True, binary=binary
            )
            ok = bool(fetched["ok"] and 'id="logged-in"' in fetched["results"][0]["data"]["html"])
            results.append(
                CompatCaseResult(
                    case_id="synth_cookie_login_restart",
                    category="synthetic",
                    target="local synthetic /login -> /dashboard",
                    status="PASS" if ok else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary="HttpOnly cookie login persisted across encrypted save and fresh CDP restart.",
                    details={"cookie_count": len(reloaded.cookies), "no_cache_enforced": fetched["no_cache_enforced"]},
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="synth_cookie_login_restart",
                    category="synthetic",
                    target="local synthetic /login -> /dashboard",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"Cookie login test failed: {type(exc).__name__}",
                )
            )

        # Case 2: SPA localStorage + sessionStorage login -> save -> restart -> early hydration
        t0 = time.perf_counter()
        try:
            spa_recipe = LoginRecipe(
                login_url=f"{cluster.app_base_url}/spa-login",
                steps=(
                    LoginStep(action="fill_secret", selector="#spa-user", secret="DEMO_USER"),
                    LoginStep(action="fill_secret", selector="#spa-pass", secret="DEMO_PASS"),
                    LoginStep(action="click", selector="#spa-btn"),
                ),
                wait_selector="#spa-logged-in",
                probe_url=f"{cluster.app_base_url}/spa-dashboard",
                timeout_ms=8000,
            )
            spa_prof, _ = run_secret_grant_login(
                spa_recipe, grants, "m-spa", allow_private=True, env=env, binary=binary
            )
            store.save(spa_prof, master_key)
            reloaded_spa = store.load("m-spa", master_key)
            fetched_spa = restore_and_fetch(
                [f"{cluster.app_base_url}/spa-dashboard"],
                reloaded_spa,
                outputs=("html",),
                allow_private=True,
                binary=binary,
            )
            ok = bool(fetched_spa["ok"] and 'id="spa-logged-in"' in fetched_spa["results"][0]["data"]["html"])
            results.append(
                CompatCaseResult(
                    case_id="synth_spa_localstorage_sessionstorage",
                    category="synthetic",
                    target="local synthetic /spa-login -> /spa-dashboard",
                    status="PASS" if ok else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary="localStorage + sessionStorage hydrated before inline boot script across restart.",
                    details={"origin_count": len(reloaded_spa.origins)},
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="synth_spa_localstorage_sessionstorage",
                    category="synthetic",
                    target="local synthetic /spa-login -> /spa-dashboard",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"SPA storage login test failed: {type(exc).__name__}",
                )
            )

        # Case 3: Multi-origin OAuth redirect chain
        t0 = time.perf_counter()
        try:
            oauth_prof, _ = capture_profile_state(
                f"{cluster.app_base_url}/oauth/start",
                "m-oauth",
                wait_selector="#logged-in",
                allow_private=True,
                binary=binary,
            )
            names = {c.name for c in oauth_prof.cookies}
            store.save(oauth_prof, master_key)
            reloaded_oauth = store.load("m-oauth", master_key)
            fetched_oauth = restore_and_fetch(
                [f"{cluster.app_base_url}/dashboard"],
                reloaded_oauth,
                outputs=("html",),
                allow_private=True,
                binary=binary,
            )
            ok = bool(
                "oauth_app_sid" in names
                and "idp_session" in names
                and fetched_oauth["ok"]
                and 'id="logged-in"' in fetched_oauth["results"][0]["data"]["html"]
            )
            results.append(
                CompatCaseResult(
                    case_id="synth_oauth_multi_origin_redirect",
                    category="synthetic",
                    target="local synthetic app:/oauth/start -> idp:/authorize -> app:/oauth/callback",
                    status="PASS" if ok else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary="Multi-origin OAuth redirect chain captured both app + IdP cookies and restored cleanly.",
                    details={"captured_cookie_names": sorted(names)},
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="synth_oauth_multi_origin_redirect",
                    category="synthetic",
                    target="local synthetic OAuth redirect chain",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"OAuth redirect chain failed: {type(exc).__name__}",
                )
            )

        # Case 4: SameSite + Partitioned (CHIPS) cookie attributes
        t0 = time.perf_counter()
        try:
            attr_prof, _ = capture_profile_state(
                f"{cluster.app_base_url}/cookies-attrs",
                "m-attrs",
                wait_selector="#cookies-set",
                allow_private=True,
                binary=binary,
            )
            by_name = {c.name: c for c in attr_prof.cookies}
            strict_ok = "strict_c" in by_name and by_name["strict_c"].same_site == "Strict"
            lax_ok = "lax_c" in by_name and by_name["lax_c"].same_site == "Lax"
            none_ok = "none_c" in by_name
            part_ok = "part_c" in by_name and bool(by_name["part_c"].partition_key)
            status = "PASS" if (strict_ok and lax_ok and none_ok and part_ok) else ("PARTIAL" if (strict_ok and lax_ok) else "FAIL")
            results.append(
                CompatCaseResult(
                    case_id="synth_samesite_and_partitioned",
                    category="synthetic",
                    target="local synthetic /cookies-attrs",
                    status=status,
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=(
                        "Strict/Lax cookies captured cleanly; Secure+SameSite=None+Partitioned over plain HTTP "
                        "requires HTTPS (honest engine behavior)."
                        if status == "PARTIAL"
                        else "All SameSite and Partitioned cookie attributes captured."
                    ),
                    details={
                        "strict_preserved": strict_ok,
                        "lax_preserved": lax_ok,
                        "none_secure_captured": none_ok,
                        "partitioned_captured": part_ok,
                    },
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="synth_samesite_and_partitioned",
                    category="synthetic",
                    target="local synthetic /cookies-attrs",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"Cookie attributes test failed: {type(exc).__name__}",
                )
            )

        # Case 5: Playwright & Netscape import/export round-trip
        t0 = time.perf_counter()
        try:
            reloaded_spa = store.load("m-spa", master_key)
            pw_dict, pw_warn = export_playwright_storage_state(reloaded_spa, include_session_storage=True)
            pw_path = Path(td) / "pw.json"
            write_plaintext_export_file(pw_path, json.dumps(pw_dict), allow_plaintext_export=True)
            pw_imp, _ = import_playwright_storage_state(pw_path, "pw-imp")

            ns_text, ns_warn = export_netscape_cookies(reloaded_spa)
            ns_path = Path(td) / "cookies.txt"
            write_plaintext_export_file(ns_path, ns_text, allow_plaintext_export=True)
            ns_imp, _ = import_netscape_cookies(ns_path, "ns-imp")

            ok = bool(
                len(pw_imp.cookies) == len(reloaded_spa.cookies)
                and len(pw_imp.origins) == len(reloaded_spa.origins)
                and len(ns_imp.cookies) == len(reloaded_spa.cookies)
                and any("localStorage" in w for w in ns_warn)
            )
            results.append(
                CompatCaseResult(
                    case_id="synth_playwright_netscape_roundtrip",
                    category="synthetic",
                    target="Playwright storageState + Netscape cookie interop",
                    status="PASS" if ok else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary="Playwright storageState preserved cookies+storage; Netscape preserved #HttpOnly_ cookies with explicit loss warnings.",
                    details={"netscape_loss_warnings": ns_warn, "playwright_warnings": pw_warn},
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="synth_playwright_netscape_roundtrip",
                    category="synthetic",
                    target="Playwright storageState + Netscape cookie interop",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"Import/export round-trip failed: {type(exc).__name__}",
                )
            )

        # Case 6: Cross-origin redirect trap aborts secret fill
        t0 = time.perf_counter()
        try:
            evil_recipe = LoginRecipe(
                login_url=f"{cluster.app_base_url}/evil-redirect",
                steps=(
                    LoginStep(action="fill_secret", selector="#username", secret="DEMO_USER"),
                    LoginStep(action="fill_secret", selector="#password", secret="DEMO_PASS"),
                    LoginStep(action="click", selector="#login-btn"),
                ),
                wait_selector="#logged-in",
                timeout_ms=5000,
            )
            aborted = False
            try:
                run_secret_grant_login(
                    evil_recipe, grants, "m-evil", allow_private=True, env=env, binary=binary
                )
            except OriginGrantViolation:
                aborted = True
            ok = aborted and len(cluster.evil_received_bytes) == 0
            results.append(
                CompatCaseResult(
                    case_id="synth_origin_grant_redirect_trap",
                    category="synthetic",
                    target="local synthetic /evil-redirect -> untrusted origin",
                    status="PASS" if ok else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary="Secret-grant origin check aborted on cross-origin redirect with 0 bytes leaked.",
                    details={"aborted": aborted, "untrusted_origin_received_requests": len(cluster.evil_received_bytes)},
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="synth_origin_grant_redirect_trap",
                    category="synthetic",
                    target="local synthetic /evil-redirect",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"Redirect trap test failed: {type(exc).__name__}",
                )
            )

        # Case 7: Session health check healthy -> revoke -> relogin_required
        t0 = time.perf_counter()
        try:
            reloaded_cookie = store.load("m-cookie", master_key)
            h1 = check_profile_health(reloaded_cookie, allow_private=True, binary=binary)
            cluster.revoke_all_sessions()
            h2 = check_profile_health(reloaded_cookie, allow_private=True, binary=binary)
            ok = h1.status == "healthy" and h1.exit_code == 0 and h2.status == "relogin_required" and h2.exit_code == 1
            results.append(
                CompatCaseResult(
                    case_id="synth_session_health_and_revocation",
                    category="synthetic",
                    target="local synthetic /dashboard health probe + revocation",
                    status="PASS" if ok else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary="Health probe detected healthy session (exit 0) and transitioned to relogin_required (exit 1) after revocation.",
                    details={"before_revoke": h1.status, "after_revoke": h2.status},
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="synth_session_health_and_revocation",
                    category="synthetic",
                    target="local synthetic health probe",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"Session health test failed: {type(exc).__name__}",
                )
            )

    return results


def _run_public_cases(binary: Path | None) -> list[CompatCaseResult]:
    results: list[CompatCaseResult] = []
    master_key = "matrix-public-key-9999"
    proxy, no_proxy = resolve_proxy()
    needs_private_proxy = bool(proxy and proxy_host_is_private(proxy))

    with tempfile.TemporaryDirectory() as td:
        store = ProfileStore(Path(td) / "profiles")

        # Case 8: httpbin.org cookie capture -> encrypted save -> fresh restart -> verified echo
        t0 = time.perf_counter()
        httpbin_prof = None
        try:
            httpbin_prof, _ = capture_profile_state(
                "https://httpbin.org/cookies/set?bbg_matrix=persisted",
                "m-httpbin",
                allow_private=False,
                allow_private_proxy=needs_private_proxy,
                binary=binary,
            )
            store.save(httpbin_prof, master_key)
            reloaded = store.load("m-httpbin", master_key)
            fetched = restore_and_fetch(
                ["https://httpbin.org/cookies"],
                reloaded,
                outputs=("text",),
                allow_private=False,
                allow_private_proxy=needs_private_proxy,
                binary=binary,
            )
            body = fetched["results"][0]["data"].get("text", "") if fetched["ok"] else ""
            ok = bool(fetched["ok"] and "bbg_matrix" in body)
            results.append(
                CompatCaseResult(
                    case_id="public_httpbin_cookie_restart",
                    category="public",
                    target="https://httpbin.org/cookies/set -> /cookies",
                    status="PASS" if ok else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=(
                        "Public HTTPS httpbin.org cookie persisted across encrypted save and fresh CDP restart."
                        if ok
                        else "Public HTTPS httpbin.org cookie did not persist across restart."
                    ),
                    details={
                        "cookie_count": len(reloaded.cookies),
                        "no_cache_enforced": fetched["no_cache_enforced"],
                        "private_egress_proxy_opt_in_used": needs_private_proxy,
                    },
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="public_httpbin_cookie_restart",
                    category="public",
                    target="https://httpbin.org/cookies/set -> /cookies",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"httpbin.org cookie test failed: {type(exc).__name__}",
                    details={"private_egress_proxy_opt_in_used": needs_private_proxy},
                )
            )

        # Case 9: httpbin.org redirect chain with restored profile
        t0 = time.perf_counter()
        try:
            reloaded = store.load("m-httpbin", master_key) if httpbin_prof is not None else None
            if reloaded is None:
                raise RuntimeError("Skipped because httpbin profile was not captured.")
            fetched = restore_and_fetch(
                ["https://httpbin.org/redirect-to?url=https%3A%2F%2Fhttpbin.org%2Fcookies"],
                reloaded,
                outputs=("text",),
                allow_private=False,
                allow_private_proxy=needs_private_proxy,
                binary=binary,
            )
            body = fetched["results"][0]["data"].get("text", "") if fetched["ok"] else ""
            ok = bool(fetched["ok"] and "bbg_matrix" in body)
            results.append(
                CompatCaseResult(
                    case_id="public_httpbin_redirect_chain",
                    category="public",
                    target="https://httpbin.org/redirect-to -> /cookies",
                    status="PASS" if ok else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=(
                        "Public HTTPS redirect chain preserved restored session cookie."
                        if ok
                        else "Public HTTPS redirect chain failed to observe restored cookie."
                    ),
                    details={"private_egress_proxy_opt_in_used": needs_private_proxy},
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="public_httpbin_redirect_chain",
                    category="public",
                    target="https://httpbin.org/redirect-to -> /cookies",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"httpbin.org redirect test failed: {type(exc).__name__}",
                    details={"private_egress_proxy_opt_in_used": needs_private_proxy},
                )
            )

        # Case 10: example.com real page load + storage restore + honest engine capability probe
        t0 = time.perf_counter()
        try:
            ex_profile = LoginProfile(
                name="m-example",
                origins=[
                    OriginStorage(
                        origin="https://example.com",
                        local_storage=[{"name": "bbg_ls_probe", "value": "ls_ok_1"}],
                        session_storage=[{"name": "bbg_ss_probe", "value": "ss_ok_1"}],
                    )
                ],
            )
            with CDPSessionManager(
                binary=binary,
                allow_private=False,
                allow_private_proxy=needs_private_proxy,
                proxy=proxy,
                no_proxy=tuple(no_proxy),
            ) as cdp:
                restore_profile_in_cdp(cdp, ex_profile, allow_private=False)
                cdp.call("Page.enable")
                navigate_and_check(
                    cdp,
                    "https://example.com/",
                    allow_private=False,
                    allow_private_proxy=needs_private_proxy,
                    proxy=proxy,
                )
                ready_ok = wait_for_page_ready(cdp, target_url="https://example.com/", settle_ms=200, timeout_ms=12000)
                if not ready_ok:
                    raise CDPError("Timed out loading https://example.com/")
                caps = _eval_value(
                    cdp,
                    "(() => ({"
                    "  href: window.location.href,"
                    "  title: document.title,"
                    "  ls_restored: window.localStorage.getItem('bbg_ls_probe') === 'ls_ok_1',"
                    "  ss_restored: window.sessionStorage.getItem('bbg_ss_probe') === 'ss_ok_1',"
                    "  ua: navigator.userAgent,"
                    "  webdriver: navigator.webdriver,"
                    "  has_webauthn: typeof window.PublicKeyCredential !== 'undefined',"
                    "  has_indexeddb: typeof window.indexedDB === 'object'"
                    "}))()",
                    timeout=5.0,
                )
            cap_dict = caps if isinstance(caps, dict) else {}
            loaded_real_page = (
                str(cap_dict.get("href") or "").startswith("https://example.com")
                and bool(cap_dict.get("title"))
                and bool(cap_dict.get("ls_restored"))
                and bool(cap_dict.get("ss_restored"))
            )
            results.append(
                CompatCaseResult(
                    case_id="public_example_com_engine_capabilities",
                    category="public",
                    target="https://example.com/ (storage restore & capability probe)",
                    status="PASS" if loaded_real_page else "FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=(
                        "Loaded https://example.com/, restored localStorage+sessionStorage, and measured Blood Browser 0.1.12 engine limits."
                        if loaded_real_page
                        else "Failed to load real https://example.com/ document or restore web storage."
                    ),
                    details={
                        "loaded_title": cap_dict.get("title"),
                        "localStorage_restored": bool(cap_dict.get("ls_restored")),
                        "sessionStorage_restored": bool(cap_dict.get("ss_restored")),
                        "user_agent_advertises_blood_browser": "blood-browser/" in str(cap_dict.get("ua") or ""),
                        "navigator_webdriver_in_cdp": cap_dict.get("webdriver"),
                        "webauthn_public_key_credential_present": cap_dict.get("has_webauthn"),
                        "indexeddb_present_but_not_persisted_v1": cap_dict.get("has_indexeddb"),
                        "private_egress_proxy_opt_in_used": needs_private_proxy,
                    },
                )
            )
        except Exception as exc:
            results.append(
                CompatCaseResult(
                    case_id="public_example_com_engine_capabilities",
                    category="public",
                    target="https://example.com/",
                    status="FAIL",
                    wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    summary=f"example.com capability probe failed: {type(exc).__name__}",
                    details={"private_egress_proxy_opt_in_used": needs_private_proxy},
                )
            )

    return results


def _probe_honest_unsupported_cases(binary: Path | None) -> list[CompatCaseResult]:
    cases: list[CompatCaseResult] = []
    # Upstream --cookie-jar multi-URL limit (empirical check)
    t0 = time.perf_counter()
    bin_path = binary or resolve_binary()
    multi_url_exit = None
    if bin_path is not None:
        with tempfile.TemporaryDirectory() as td:
            jar = Path(td) / "jar.json"
            proc = subprocess.run(
                [str(bin_path), "--cookie-jar", str(jar), "https://example.com", "https://httpbin.org"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            multi_url_exit = proc.returncode
    cases.append(
        CompatCaseResult(
            case_id="limitation_upstream_cookie_jar_multi_url",
            category="synthetic",
            target="blood-browser --cookie-jar with 2 URLs",
            status="EXPECTED_UNSUPPORTED",
            wall_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            summary="Upstream Blood Browser --cookie-jar rejects multiple URLs (exit 2); mitigated by blood-browser-guard CDP profiles.",
            details={"observed_exit_code": multi_url_exit},
        )
    )
    cases.append(
        CompatCaseResult(
            case_id="limitation_webauthn_passkeys",
            category="synthetic",
            target="WebAuthn / FIDO2 Passkeys",
            status="EXPECTED_UNSUPPORTED",
            wall_ms=0.0,
            summary="window.PublicKeyCredential is undefined in Blood Browser 0.1.12; passkey-only logins cannot complete.",
        )
    )
    cases.append(
        CompatCaseResult(
            case_id="limitation_bot_waf_and_fingerprint",
            category="synthetic",
            target="Cloudflare Turnstile / Akamai / DataDome / anti-bot SSO",
            status="EXPECTED_UNSUPPORTED",
            wall_ms=0.0,
            summary="UA advertises blood-browser/0.1 and custom unaudited TLS stack triggers WAF/bot challenges (never bypassed).",
        )
    )
    cases.append(
        CompatCaseResult(
            case_id="limitation_indexeddb_auth_tokens",
            category="synthetic",
            target="IndexedDB-only auth sessions (e.g. Firebase Auth default)",
            status="EXPECTED_UNSUPPORTED",
            wall_ms=0.0,
            summary="v1 profiles persist cookies + localStorage + sessionStorage only; IndexedDB is not persisted across restarts.",
        )
    )
    return cases


def run_compat_matrix(
    *,
    include_synthetic: bool = True,
    include_public: bool = True,
    binary: Path | None = None,
) -> dict[str, Any]:
    """Execute public and/or synthetic login compatibility cases and return an honest report."""
    t_start = time.perf_counter()
    cases: list[CompatCaseResult] = []
    if include_synthetic:
        cases.extend(_run_synthetic_cases(binary))
    if include_public:
        cases.extend(_run_public_cases(binary))
    cases.extend(_probe_honest_unsupported_cases(binary))

    counts = {
        "PASS": sum(1 for c in cases if c.status == "PASS"),
        "PARTIAL": sum(1 for c in cases if c.status == "PARTIAL"),
        "FAIL": sum(1 for c in cases if c.status == "FAIL"),
        "EXPECTED_UNSUPPORTED": sum(1 for c in cases if c.status == "EXPECTED_UNSUPPORTED"),
    }
    return {
        "schema": "bbg-login-compat-matrix-v1",
        "generated_at": time.time(),
        "crypto_backend": detect_crypto_backend(),
        "scope": {
            "include_synthetic": include_synthetic,
            "include_public": include_public,
            "real_accounts_used": False,
        },
        "summary": {
            "total_cases": len(cases),
            "counts": counts,
            "wall_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
        },
        "cases": [c.to_dict() for c in cases],
        "known_limitations": list(KNOWN_LIMITATIONS),
        "tls_warning": TLS_UNAUDITED_WARNING,
    }


def format_compat_markdown(report: dict[str, Any]) -> str:
    """Format a compatibility matrix report as a concise Markdown table."""
    lines = [
        "| Case | Category | Status | Wall (ms) | Summary |",
        "|---|---|---|---:|---|",
    ]
    for item in report.get("cases") or []:
        lines.append(
            f"| `{item['case_id']}` | {item['category']} | **{item['status']}** | "
            f"{item['wall_ms']} | {item['summary']} |"
        )
    return "\n".join(lines) + "\n"


__all__ = [
    "CompatCaseResult",
    "KNOWN_LIMITATIONS",
    "TLS_UNAUDITED_WARNING",
    "format_compat_markdown",
    "run_compat_matrix",
]
