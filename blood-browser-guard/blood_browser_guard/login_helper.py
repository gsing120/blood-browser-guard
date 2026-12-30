"""Scripted secret-grant login helper: origin-checked fill, wait-for-selector, save profile."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from blood_browser_guard.cdp_client import CDPClient, CDPError, CDPSessionManager
from blood_browser_guard.config import resolve_proxy
from blood_browser_guard.gate import evaluate_login_recipe, gate_fetch_request
from blood_browser_guard.profile_models import (
    LoginProfile,
    SecretGrant,
    SessionProbe,
    TLS_UNAUDITED_WARNING,
    redact_secret_values,
    validate_profile_name,
)
from blood_browser_guard.profile_session import (
    _eval_value,
    _normalize_origin_from_url,
    capture_profile_from_cdp,
    navigate_and_check,
    wait_for_page_ready,
)
from blood_browser_guard.secret_grants import (
    OriginGrantViolation,
    SecretGrantError,
    resolve_secret_grant,
    verify_origin_matches_grant,
)

VALID_STEP_ACTIONS = frozenset(
    {"fill_secret", "click", "submit", "press", "wait_selector", "wait_ms", "goto"}
)


class LoginVerificationError(RuntimeError):
    """Raised when login fails to reach the required `--wait-selector` state."""


@dataclass(frozen=True)
class LoginStep:
    """Single scripted login action (credential fills use `secret` grant names ONLY)."""

    action: str  # "fill_secret" | "click" | "submit" | "press" | "wait_selector" | "wait_ms" | "goto"
    selector: str | None = None
    secret: str | None = None
    key: str | None = None
    url: str | None = None
    ms: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"action": self.action}
        if self.selector is not None:
            out["selector"] = self.selector
        if self.secret is not None:
            out["secret"] = self.secret
        if self.key is not None:
            out["key"] = self.key
        if self.url is not None:
            out["url"] = self.url
        if self.ms is not None:
            out["ms"] = self.ms
        return out


@dataclass(frozen=True)
class LoginRecipe:
    """Declarative login flow containing ONLY secret grant names (never plaintext secrets)."""

    login_url: str
    steps: tuple[LoginStep, ...]
    wait_selector: str
    wait_not_selector: str | None = None
    wait_url_prefix: str | None = None
    probe_url: str | None = None
    timeout_ms: int = 15000
    extra_origins: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "login_url": self.login_url,
            "steps": [s.to_dict() for s in self.steps],
            "wait_selector": self.wait_selector,
            "wait_not_selector": self.wait_not_selector,
            "wait_url_prefix": self.wait_url_prefix,
            "probe_url": self.probe_url,
            "timeout_ms": self.timeout_ms,
            "extra_origins": list(self.extra_origins),
        }


def load_login_recipe(
    path: Path | str,
    *,
    allow_private: bool = False,
    allow_unsafe: bool = False,
) -> LoginRecipe:
    """Load and structurally validate a login recipe JSON file (rejects plaintext secrets)."""
    p = Path(path).expanduser()
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Login recipe JSON must be an object.")

    gate_res = evaluate_login_recipe(raw, allow_private=allow_private, allow_unsafe=allow_unsafe)
    if not gate_res["passed"]:
        reasons = "; ".join(f"{f['rule']}: {f['message']}" for f in gate_res["findings"])
        raise ValueError(f"Login recipe rejected by safety gate: {reasons}")

    steps: list[LoginStep] = []
    for raw_step in raw.get("steps") or []:
        if not isinstance(raw_step, dict):
            raise ValueError("Each login step must be a JSON object.")
        action = str(raw_step.get("action") or "").strip().lower()
        if action not in VALID_STEP_ACTIONS:
            raise ValueError(
                f"Unsupported login step action {action!r}; valid actions: {sorted(VALID_STEP_ACTIONS)}."
            )
        steps.append(
            LoginStep(
                action=action,
                selector=str(raw_step["selector"]) if raw_step.get("selector") else None,
                secret=str(raw_step["secret"]) if raw_step.get("secret") else None,
                key=str(raw_step["key"]) if raw_step.get("key") else None,
                url=str(raw_step["url"]) if raw_step.get("url") else None,
                ms=int(raw_step["ms"]) if raw_step.get("ms") is not None else None,
            )
        )

    return LoginRecipe(
        login_url=str(raw["login_url"]).strip(),
        steps=tuple(steps),
        wait_selector=str(raw["wait_selector"]).strip(),
        wait_not_selector=str(raw["wait_not_selector"]).strip() if raw.get("wait_not_selector") else None,
        wait_url_prefix=str(raw["wait_url_prefix"]).strip() if raw.get("wait_url_prefix") else None,
        probe_url=str(raw["probe_url"]).strip() if raw.get("probe_url") else None,
        timeout_ms=int(raw.get("timeout_ms") or 15000),
        extra_origins=tuple(str(o) for o in (raw.get("extra_origins") or [])),
    )


def _fill_secret_element(cdp: CDPClient, selector: str, secret_value: str) -> None:
    """Focus element and insert secret via Input.insertText (with non-interpolated fallback)."""
    doc = cdp.call("DOM.getDocument", {"depth": -1})
    root_id = int((doc.get("root") or {}).get("nodeId") or 0)
    if not root_id:
        raise CDPError("DOM.getDocument returned no root nodeId.")

    qres = cdp.call("DOM.querySelector", {"nodeId": root_id, "selector": selector})
    node_id = int(qres.get("nodeId") or 0)
    if not node_id:
        raise CDPError(f"Login input selector not found: {selector!r}")

    resolved = cdp.call("DOM.resolveNode", {"nodeId": node_id})
    obj_id = str((resolved.get("object") or {}).get("objectId") or "")

    # Clear existing value cleanly before typing
    if obj_id:
        cdp.call(
            "Runtime.callFunctionOn",
            {
                "objectId": obj_id,
                "functionDeclaration": "function() { this.value = ''; }",
                "returnByValue": True,
            },
        )

    cdp.call("DOM.focus", {"nodeId": node_id})
    cdp.call("Input.insertText", {"text": secret_value})

    # Verify value length without ever returning the secret value itself
    if obj_id:
        chk = cdp.call(
            "Runtime.callFunctionOn",
            {
                "objectId": obj_id,
                "functionDeclaration": "function() { return (this.value || '').length; }",
                "returnByValue": True,
            },
        )
        cur_len = int((chk.get("result") or {}).get("value") or 0)
        if cur_len == 0:
            cdp.call(
                "Runtime.callFunctionOn",
                {
                    "objectId": obj_id,
                    "functionDeclaration": (
                        "function(val) {"
                        "  this.value = val;"
                        "  this.dispatchEvent(new Event('input', {bubbles: true}));"
                        "  this.dispatchEvent(new Event('change', {bubbles: true}));"
                        "  return (this.value || '').length;"
                        "}"
                    ),
                    "arguments": [{"value": secret_value}],
                    "returnByValue": True,
                },
            )


def _click_element(cdp: CDPClient, selector: str) -> None:
    sel_json = json.dumps(selector)
    clicked = _eval_value(
        cdp,
        f"(() => {{ const el = document.querySelector({sel_json}); if (!el) return false; el.click(); return true; }})()",
        timeout=5.0,
    )
    if not clicked:
        raise CDPError(f"Click target selector not found: {selector!r}")


def _submit_element(cdp: CDPClient, selector: str | None) -> None:
    if selector:
        sel_json = json.dumps(selector)
        ok = _eval_value(
            cdp,
            f"(() => {{ const el = document.querySelector({sel_json}); if (!el) return false; "
            f"if (el.tagName === 'FORM') {{ if (el.requestSubmit) el.requestSubmit(); else el.submit(); return true; }} "
            f"el.click(); return true; }})()",
            timeout=5.0,
        )
        if not ok:
            raise CDPError(f"Submit target selector not found: {selector!r}")
    else:
        _eval_value(
            cdp,
            "(() => { const f = document.querySelector('form'); if (!f) return false; "
            "if (f.requestSubmit) f.requestSubmit(); else f.submit(); return true; })()",
            timeout=5.0,
        )


def _wait_for_login_verified(
    cdp: CDPClient,
    *,
    wait_selector: str,
    wait_not_selector: str | None,
    wait_url_prefix: str | None,
    timeout_ms: int,
) -> tuple[bool, str]:
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    sel_in_json = json.dumps(wait_selector)
    sel_out_json = json.dumps(wait_not_selector) if wait_not_selector else None
    last_url = ""
    while time.monotonic() < deadline:
        snap = _eval_value(
            cdp,
            f"(() => ({{"
            f"  url: window.location.href || '',"
            f"  has_in: Boolean(document.querySelector({sel_in_json})),"
            f"  has_out: {f'Boolean(document.querySelector({sel_out_json}))' if sel_out_json else 'false'}"
            f"}}))()",
            timeout=5.0,
        )
        if isinstance(snap, dict):
            last_url = str(snap.get("url") or "")
            has_in = bool(snap.get("has_in"))
            has_out = bool(snap.get("has_out"))
            prefix_ok = (not wait_url_prefix) or last_url.startswith(wait_url_prefix)
            if has_in and not has_out and prefix_ok:
                return True, last_url
        time.sleep(0.1)
    return False, last_url


def run_secret_grant_login(
    recipe: LoginRecipe,
    grants: dict[str, SecretGrant],
    profile_name: str,
    *,
    allow_private: bool = False,
    allow_private_proxy: bool = False,
    allow_unsafe: bool = False,
    env: dict[str, str] | None = None,
    binary: Path | None = None,
) -> tuple[LoginProfile, dict[str, Any]]:
    """Execute origin-verified secret-grant login over CDP, wait for selector, and capture profile."""
    safe_name = validate_profile_name(profile_name)
    t0 = time.perf_counter()

    # 1. Preflight safety gate on recipe + URLs
    recipe_gate = evaluate_login_recipe(
        recipe.to_dict(),
        grants=grants,
        allow_private=allow_private,
        allow_unsafe=allow_unsafe,
    )
    if not recipe_gate["passed"]:
        reasons = "; ".join(f"{f['rule']}: {f['message']}" for f in recipe_gate["findings"])
        raise PermissionError(f"Login recipe blocked by safety gate: {reasons}")

    urls_to_check = [recipe.login_url]
    if recipe.probe_url:
        urls_to_check.append(recipe.probe_url)
    url_gate = gate_fetch_request(
        urls_to_check,
        allow_private=allow_private,
        allow_unsafe=allow_unsafe,
    )
    if not url_gate["passed"]:
        raise PermissionError(
            f"Safety gate blocked login URL (score={url_gate['score']}, verdict={url_gate['verdict']})."
        )

    # 2. Resolve all referenced secret grants into memory (never logged)
    resolved_secrets: dict[str, str] = {}
    for step in recipe.steps:
        if step.action == "fill_secret":
            if not step.secret or step.secret not in grants:
                raise SecretGrantError(
                    f"Missing --secret grant for {step.secret!r} required by login step."
                )
            if step.secret not in resolved_secrets:
                resolved_secrets[step.secret] = resolve_secret_grant(grants[step.secret], env=env)
    secret_values_tuple = tuple(resolved_secrets.values())

    proxy, no_proxy = resolve_proxy()
    try:
        with CDPSessionManager(
            binary=binary,
            allow_private=allow_private,
            allow_private_proxy=allow_private_proxy,
            proxy=proxy,
            no_proxy=tuple(no_proxy),
        ) as cdp:
            cdp.call("Page.enable")
            cdp.call("DOM.enable")
            navigate_and_check(
                cdp,
                recipe.login_url,
                allow_private=allow_private,
                allow_private_proxy=allow_private_proxy,
                proxy=proxy,
            )
            ready_ok = wait_for_page_ready(
                cdp, target_url=recipe.login_url, settle_ms=250, timeout_ms=recipe.timeout_ms
            )
            if not ready_ok:
                raise CDPError(f"Timed out loading login URL {recipe.login_url!r}.")

            for step in recipe.steps:
                if step.action == "fill_secret":
                    assert step.secret is not None and step.selector is not None
                    grant = grants[step.secret]
                    live_origin = str(_eval_value(cdp, "window.location.origin || ''", timeout=5.0) or "")
                    # STRICT origin check before waiting AND immediately before typing (eliminates TOCTOU)
                    verify_origin_matches_grant(live_origin, grant)
                    wait_for_page_ready(cdp, wait_selector=step.selector, settle_ms=0, timeout_ms=recipe.timeout_ms)
                    live_origin_now = str(_eval_value(cdp, "window.location.origin || ''", timeout=5.0) or "")
                    verify_origin_matches_grant(live_origin_now, grant)
                    _fill_secret_element(cdp, step.selector, resolved_secrets[step.secret])
                elif step.action == "click":
                    assert step.selector is not None
                    _click_element(cdp, step.selector)
                elif step.action == "submit":
                    _submit_element(cdp, step.selector)
                elif step.action == "press":
                    key_name = step.key or "Enter"
                    cdp.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": key_name})
                    cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": key_name})
                elif step.action == "wait_selector":
                    assert step.selector is not None
                    ok = wait_for_page_ready(cdp, wait_selector=step.selector, settle_ms=0, timeout_ms=recipe.timeout_ms)
                    if not ok:
                        raise LoginVerificationError(f"Timed out waiting for step selector {step.selector!r}.")
                elif step.action == "wait_ms":
                    if step.ms and step.ms > 0:
                        time.sleep(min(step.ms, 10000) / 1000.0)
                elif step.action == "goto":
                    assert step.url is not None
                    g_res = gate_fetch_request([step.url], allow_private=allow_private, allow_unsafe=allow_unsafe)
                    if not g_res["passed"]:
                        raise PermissionError(f"Safety gate blocked step goto URL: {step.url}")
                    navigate_and_check(
                        cdp,
                        step.url,
                        allow_private=allow_private,
                        allow_private_proxy=allow_private_proxy,
                        proxy=proxy,
                    )
                    wait_for_page_ready(cdp, target_url=step.url, settle_ms=250, timeout_ms=recipe.timeout_ms)

            verified, final_url = _wait_for_login_verified(
                cdp,
                wait_selector=recipe.wait_selector,
                wait_not_selector=recipe.wait_not_selector,
                wait_url_prefix=recipe.wait_url_prefix,
                timeout_ms=recipe.timeout_ms,
            )
            if not verified:
                raise LoginVerificationError(
                    f"Login verification failed: selector {recipe.wait_selector!r} did not appear "
                    f"within {recipe.timeout_ms}ms (final_url={final_url!r}). Profile was NOT saved."
                )

            # Give cookies/storage a brief settle moment after logged-in selector appears
            time.sleep(0.15)
            tracked = (
                *recipe.extra_origins,
                _normalize_origin_from_url(recipe.login_url),
                _normalize_origin_from_url(final_url),
            )
            profile = capture_profile_from_cdp(cdp, safe_name, tracked_origins=tracked)
            probe_target = recipe.probe_url or final_url
            probe_origin = _normalize_origin_from_url(probe_target) or _normalize_origin_from_url(recipe.login_url)
            profile.probes.append(
                SessionProbe(
                    origin=probe_origin,
                    url=probe_target,
                    logged_in_selector=recipe.wait_selector,
                    logged_out_selector=recipe.wait_not_selector,
                    expected_url_prefix=recipe.wait_url_prefix,
                )
            )
    except (OriginGrantViolation, LoginVerificationError, SecretGrantError, PermissionError):
        raise
    except Exception as exc:
        raise CDPError(redact_secret_values(str(exc), secret_values_tuple)) from exc

    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    receipt = {
        "ok": True,
        "profile": safe_name,
        "login_url": recipe.login_url,
        "final_url": final_url,
        "wait_selector": recipe.wait_selector,
        "cookie_count": len(profile.cookies),
        "origin_count": len(profile.origins),
        "probe_saved": True,
        "wall_ms": wall_ms,
        "tls_warning": TLS_UNAUDITED_WARNING,
    }
    return profile, receipt
