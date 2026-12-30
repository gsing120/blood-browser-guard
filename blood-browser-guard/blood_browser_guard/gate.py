"""Default-on safety gate for URLs, eval scripts, directories, headers, and Blood Browser flags.

Merges the core preflight gate and standalone scanner (with optional `skill-scan` adapter)
into one single source of truth enforced by `@ensures` runtime contracts.
"""

from __future__ import annotations

import importlib
import ipaddress
import os
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from blood_browser_guard.contracts import ensures
from blood_browser_guard.gate_rules import (
    CGNAT_NETWORK,
    HIDDEN_UNICODE_RE,
    LOGIN_SECRET_LITERAL_KEYS,
    LOGIN_SENSITIVE_SELECTOR_RE,
    MAX_SCAN_BYTES,
    PRIVATE_EXACT_HOSTS,
    PRIVATE_HOST_SUFFIXES,
    RISKY_FLAGS,
    SCRIPT_RULES,
    SECRET_QUERY_KEYS,
    SENSITIVE_HEADERS,
    SEVERITY_PENALTIES,
    SKIP_DIRS,
    TEXT_EXTS,
)


@dataclass
class GateFinding:
    rule: str
    severity: str
    target: str
    line: int
    message: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "target": self.target,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
        }


def score_findings(findings: list[GateFinding]) -> tuple[int, str]:
    """Compute 0-100 score and verdict (clean/review/suspicious/dangerous)."""
    score = 100
    for f in findings:
        score -= SEVERITY_PENALTIES.get(f.severity, 10)
    score = max(0, min(100, score))
    if score >= 90:
        verdict = "clean"
    elif score >= 70:
        verdict = "review"
    elif score >= 40:
        verdict = "suspicious"
    else:
        verdict = "dangerous"
    return score, verdict


def _is_private_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_private_ip(addr.ipv4_mapped)
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NETWORK:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _check_host_private(hostname: str, resolve_dns: bool = False) -> tuple[bool, str]:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return True, "empty hostname"
    if host in PRIVATE_EXACT_HOSTS or any(host.endswith(suffix) for suffix in PRIVATE_HOST_SUFFIXES):
        return True, f"private/local hostname {host!r}"

    # Literal IP check (including IPv4-mapped IPv6 and RFC 6598 CGNAT)
    try:
        ip = ipaddress.ip_address(host)
        if _is_private_ip(ip):
            return True, f"non-public IP address {ip}"
        return False, ""
    except ValueError:
        pass

    # Catch non-standard IPv4 notations like 2130706433, 0x7f000001, 0177.0.0.1, 127.1
    try:
        packed = socket.inet_aton(host)
        ip4 = ipaddress.IPv4Address(packed)
        if _is_private_ip(ip4):
            return True, f"non-public IPv4 literal {host!r} ({ip4})"
    except OSError:
        pass

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            for info in infos:
                sockaddr = info[4]
                if not sockaddr:
                    continue
                ip = ipaddress.ip_address(sockaddr[0])
                if _is_private_ip(ip):
                    return True, f"hostname {host!r} resolved to non-public IP {ip}"
        except OSError:
            # DNS may be unavailable behind an egress proxy; do not fail public hostnames on proxy-only DNS.
            pass

    return False, ""


def _url_has_disallowed_scheme_or_secret(url: str) -> bool:
    parsed = urlsplit(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return True
    if parsed.username is not None or parsed.password is not None:
        return True
    for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
        if key.lower() in SECRET_QUERY_KEYS:
            return True
    return False


def _url_targets_private_host(url: str) -> bool:
    parsed = urlsplit(url.strip())
    host = parsed.hostname or ""
    if not host:
        return True
    is_priv, _ = _check_host_private(host, resolve_dns=False)
    return is_priv


def _gate_url_postcondition(result: dict[str, Any], bound: dict[str, Any]) -> bool:
    url = bound["url"]
    allow_private = bound["allow_private"]
    allow_unsafe = bound["allow_unsafe"]
    if not allow_unsafe and _url_has_disallowed_scheme_or_secret(url):
        if result["verdict"] == "clean":
            return False
    if not allow_private and _url_targets_private_host(url):
        if result["verdict"] == "clean":
            return False
    return True


@ensures(
    _gate_url_postcondition,
    "Disallowed schemes, private hosts, and secret-bearing URLs must never receive verdict 'clean' without explicit opt-in.",
)
def evaluate_url(
    url: str,
    *,
    allow_private: bool = False,
    allow_unsafe: bool = False,
    resolve_dns: bool = False,
    line: int = 1,
) -> dict[str, Any]:
    """Evaluate a single URL against default-deny safety rules."""
    findings: list[GateFinding] = []
    raw = url.strip()
    parsed = urlsplit(raw)
    scheme = (parsed.scheme or "").lower()

    if scheme not in ("http", "https"):
        if not allow_unsafe:
            findings.append(
                GateFinding(
                    rule="BG-URL-001",
                    severity="critical",
                    target=raw if scheme != "data" else f"data:...({len(raw)} chars)",
                    line=line,
                    message=f"Disallowed URL scheme {scheme or '<missing>'!r}; only http:// and https:// are permitted by default.",
                    evidence=f"scheme={scheme or '<missing>'}",
                )
            )
    else:
        host = parsed.hostname or ""
        is_priv, reason = _check_host_private(host, resolve_dns=resolve_dns)
        if is_priv and not allow_private:
            findings.append(
                GateFinding(
                    rule="BG-URL-002",
                    severity="critical",
                    target=f"{scheme}://{host}",
                    line=line,
                    message=f"Blocked private/loopback/metadata target: {reason}.",
                    evidence=f"host={host}",
                )
            )

        if (parsed.username is not None or parsed.password is not None) and not allow_unsafe:
            findings.append(
                GateFinding(
                    rule="BG-URL-003",
                    severity="critical",
                    target=f"{scheme}://[REDACTED]@{host}",
                    line=line,
                    message="Embedded credentials in URL userinfo are blocked by default (pre-alpha TLS unaudited).",
                    evidence="userinfo=[REDACTED]",
                )
            )

        for key, _val in parse_qsl(parsed.query, keep_blank_values=True):
            if key.lower() in SECRET_QUERY_KEYS and not allow_unsafe:
                findings.append(
                    GateFinding(
                        rule="BG-URL-004",
                        severity="high",
                        target=f"{scheme}://{host}{parsed.path}",
                        line=line,
                        message=f"Secret-bearing query parameter {key!r} is blocked by default.",
                        evidence=f"query_param={key}=[REDACTED]",
                    )
                )

    score, verdict = score_findings(findings)
    safe_target = (
        f"{scheme}://{parsed.hostname or ''}{parsed.path}"
        if scheme in ("http", "https")
        else raw[:80]
    )
    return {
        "target": safe_target,
        "score": score,
        "verdict": verdict,
        "findings": [f.to_dict() for f in findings],
    }


def evaluate_script(
    source: str,
    *,
    target_name: str = "<script>",
    allow_unsafe: bool = False,
) -> dict[str, Any]:
    """Scan JavaScript / eval / agent script text for risky patterns and hidden Unicode."""
    findings: list[GateFinding] = []
    if not allow_unsafe:
        for lineno, line in enumerate(source.splitlines(), start=1):
            # Ignore a leading UTF-8 BOM on line 1, flag all other invisible/bidi chars
            check_line = line[1:] if (lineno == 1 and line.startswith("\ufeff")) else line
            if HIDDEN_UNICODE_RE.search(check_line):
                findings.append(
                    GateFinding(
                        rule="BG-UNI-001",
                        severity="high",
                        target=target_name,
                        line=lineno,
                        message="Hidden Unicode bidi/zero-width character detected.",
                        evidence=repr(line[:80]),
                    )
                )
            for rule_id, severity, pattern, msg in SCRIPT_RULES:
                if pattern.search(line):
                    findings.append(
                        GateFinding(
                            rule=rule_id,
                            severity=severity,
                            target=target_name,
                            line=lineno,
                            message=msg,
                            evidence=line.strip()[:120],
                        )
                    )
    score, verdict = score_findings(findings)
    return {
        "target": target_name,
        "score": score,
        "verdict": verdict,
        "findings": [f.to_dict() for f in findings],
    }


def _iter_scan_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.suffix.lower() in TEXT_EXTS:
                out.append(p)
    return out


def _run_skill_scan_adapter(path: Path) -> tuple[str, list[GateFinding]]:
    """Optionally invoke `skill_scan.scanner.scan` if installed; return (status, findings)."""
    try:
        mod = importlib.import_module("skill_scan.scanner")
        scan_fn = getattr(mod, "scan", None)
        if not callable(scan_fn):
            return "unavailable", []
    except ImportError:
        return "unavailable", []

    raw = scan_fn(str(path))
    converted: list[GateFinding] = []
    for item in raw.get("findings") or []:
        rule = str(item.get("rule") or "SKILL-SCAN")
        sev = str(item.get("severity") or "medium").lower()
        if sev not in SEVERITY_PENALTIES:
            sev = "medium"
        target_file = str(item.get("file") or path.name)
        converted.append(
            GateFinding(
                rule=f"SS:{rule}",
                severity=sev,
                target=target_file,
                line=int(item.get("line") or 1),
                message=str(item.get("message") or "skill-scan finding"),
                evidence=str(item.get("evidence") or "")[:120],
            )
        )
    return "used", converted


def evaluate_path(
    path: Path | str,
    *,
    allow_unsafe: bool = False,
    with_skill_scan: bool = False,
) -> dict[str, Any]:
    """Scan a local file or directory of scripts/agent tasks."""
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {path}")

    findings: list[GateFinding] = []
    files_scanned = 0
    for fp in _iter_scan_files(root):
        try:
            if fp.stat().st_size > MAX_SCAN_BYTES:
                continue
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        rel = str(fp.relative_to(root)) if root.is_dir() else str(fp)
        res = evaluate_script(text, target_name=rel, allow_unsafe=allow_unsafe)
        for item in res["findings"]:
            findings.append(GateFinding(**item))

    adapter_status = "not_requested"
    if with_skill_scan and not allow_unsafe:
        adapter_status, ss_findings = _run_skill_scan_adapter(root)
        findings.extend(ss_findings)

    score, verdict = score_findings(findings)
    return {
        "target": str(root),
        "files_scanned": files_scanned,
        "skill_scan_adapter": adapter_status,
        "score": score,
        "verdict": verdict,
        "findings": [f.to_dict() for f in findings],
    }


def evaluate_headers(
    headers: list[str] | dict[str, str] | None,
    *,
    allow_unsafe: bool = False,
) -> list[GateFinding]:
    """Check HTTP headers for auth/cookie credentials."""
    if not headers or allow_unsafe:
        return []
    findings: list[GateFinding] = []
    items: list[tuple[str, str]] = []
    if isinstance(headers, dict):
        items = list(headers.items())
    else:
        for raw in headers:
            if ":" in raw:
                k, v = raw.split(":", 1)
                items.append((k.strip(), v.strip()))
    for name, _val in items:
        if name.lower() in SENSITIVE_HEADERS:
            findings.append(
                GateFinding(
                    rule="BG-HDR-001",
                    severity="high",
                    target="headers",
                    line=1,
                    message=f"Sensitive authentication header {name!r} is blocked by default on pre-alpha Blood Browser.",
                    evidence=f"{name}: [REDACTED]",
                )
            )
    return findings


def evaluate_command_args(
    args: list[str],
    *,
    allow_private: bool = False,
    allow_unsafe: bool = False,
    resolve_dns: bool = False,
) -> dict[str, Any]:
    """Inspect Blood Browser CLI arguments for unsafe flags and embedded URLs."""
    findings: list[GateFinding] = []
    for idx, arg in enumerate(args, start=1):
        flag = arg.split("=", 1)[0]
        if flag in RISKY_FLAGS:
            rule_id, severity, msg = RISKY_FLAGS[flag]
            if flag == "--allow-private-networks" and allow_private:
                continue
            if flag != "--allow-private-networks" and allow_unsafe:
                continue
            findings.append(
                GateFinding(
                    rule=rule_id,
                    severity=severity,
                    target="cmd-args",
                    line=idx,
                    message=msg,
                    evidence=flag,
                )
            )
        elif "://" in arg or arg.startswith(("file:", "javascript:", "data:")):
            res = evaluate_url(
                arg,
                allow_private=allow_private,
                allow_unsafe=allow_unsafe,
                resolve_dns=resolve_dns,
                line=idx,
            )
            for item in res["findings"]:
                findings.append(GateFinding(**item))

    score, verdict = score_findings(findings)
    return {
        "target": "cmd-args",
        "score": score,
        "verdict": verdict,
        "findings": [f.to_dict() for f in findings],
    }


def scan_targets(
    *,
    urls: list[str] | None = None,
    paths: list[Path | str] | None = None,
    headers: list[str] | dict[str, str] | None = None,
    cmd_args: list[str] | None = None,
    allow_private: bool = False,
    allow_unsafe: bool = False,
    resolve_dns: bool = False,
    with_skill_scan: bool = False,
    fail_under: int = 80,
) -> dict[str, Any]:
    """Run unified safety gate scan across URLs, local paths, headers, and CLI args."""
    findings: list[GateFinding] = []
    files_scanned = 0
    adapter_status = "not_requested"

    for url in urls or []:
        res = evaluate_url(
            url,
            allow_private=allow_private,
            allow_unsafe=allow_unsafe,
            resolve_dns=resolve_dns,
        )
        for item in res["findings"]:
            findings.append(GateFinding(**item))

    for p in paths or []:
        pres = evaluate_path(p, allow_unsafe=allow_unsafe, with_skill_scan=with_skill_scan)
        files_scanned += pres["files_scanned"]
        if with_skill_scan:
            adapter_status = pres["skill_scan_adapter"]
        for item in pres["findings"]:
            findings.append(GateFinding(**item))

    findings.extend(evaluate_headers(headers, allow_unsafe=allow_unsafe))

    if cmd_args:
        cres = evaluate_command_args(
            cmd_args,
            allow_private=allow_private,
            allow_unsafe=allow_unsafe,
            resolve_dns=resolve_dns,
        )
        for item in cres["findings"]:
            findings.append(GateFinding(**item))

    if with_skill_scan and not paths:
        try:
            importlib.import_module("skill_scan.scanner")
            adapter_status = "available_no_paths"
        except ImportError:
            adapter_status = "unavailable"

    score, verdict = score_findings(findings)
    passed = score >= fail_under and len(findings) == 0 if fail_under >= 90 else score >= fail_under
    return {
        "passed": passed,
        "score": score,
        "verdict": verdict,
        "fail_under": fail_under,
        "urls_scanned": len(urls or []),
        "files_scanned": files_scanned,
        "skill_scan_adapter": adapter_status,
        "overrides": {
            "allow_private": allow_private,
            "allow_unsafe": allow_unsafe,
        },
        "findings": [f.to_dict() for f in findings],
    }


def gate_fetch_request(
    urls: list[str],
    *,
    headers: list[str] | dict[str, str] | None = None,
    script: str | None = None,
    extra_args: list[str] | None = None,
    allow_private: bool = False,
    allow_unsafe: bool = False,
    fail_under: int = 80,
    resolve_dns: bool = False,
) -> dict[str, Any]:
    """Run full preflight gate over URLs, headers, optional inline script, and CLI args."""
    all_findings: list[GateFinding] = []
    for url in urls:
        res = evaluate_url(
            url,
            allow_private=allow_private,
            allow_unsafe=allow_unsafe,
            resolve_dns=resolve_dns,
        )
        for item in res["findings"]:
            all_findings.append(GateFinding(**item))

    all_findings.extend(evaluate_headers(headers, allow_unsafe=allow_unsafe))

    if script:
        sres = evaluate_script(script, target_name="--script", allow_unsafe=allow_unsafe)
        for item in sres["findings"]:
            all_findings.append(GateFinding(**item))

    if extra_args:
        ares = evaluate_command_args(
            extra_args,
            allow_private=allow_private,
            allow_unsafe=allow_unsafe,
            resolve_dns=resolve_dns,
        )
        for item in ares["findings"]:
            all_findings.append(GateFinding(**item))

    score, verdict = score_findings(all_findings)
    passed = score >= fail_under and len(all_findings) == 0 if fail_under >= 90 else score >= fail_under
    return {
        "passed": passed,
        "score": score,
        "verdict": verdict,
        "fail_under": fail_under,
        "overrides": {
            "allow_private": allow_private,
            "allow_unsafe": allow_unsafe,
        },
        "findings": [f.to_dict() for f in all_findings],
    }


def evaluate_login_recipe(
    recipe: dict[str, Any],
    *,
    grants: dict[str, Any] | None = None,
    allow_private: bool = False,
    allow_unsafe: bool = False,
    fail_under: int = 80,
) -> dict[str, Any]:
    """Validate a login recipe against secret-literal, wait-selector, grant, and URL rules."""
    findings: list[GateFinding] = []
    if not isinstance(recipe, dict):
        findings.append(
            GateFinding(
                rule="BG-LOGIN-004",
                severity="critical",
                target="recipe",
                line=1,
                message="Login recipe must be a JSON object.",
                evidence="type_error",
            )
        )
        score, verdict = score_findings(findings)
        return {"passed": False, "score": score, "verdict": verdict, "findings": [f.to_dict() for f in findings]}

    # Check top-level secret literal keys
    for key in recipe:
        if str(key).lower() in LOGIN_SECRET_LITERAL_KEYS:
            findings.append(
                GateFinding(
                    rule="BG-LOGIN-001",
                    severity="critical",
                    target="recipe",
                    line=1,
                    message=f"Plaintext secret key {key!r} is forbidden in login recipes; use --secret grants.",
                    evidence=f"key={key}",
                )
            )

    login_url = str(recipe.get("login_url") or "").strip()
    if not login_url:
        findings.append(
            GateFinding(
                rule="BG-LOGIN-004",
                severity="critical",
                target="recipe.login_url",
                line=1,
                message="Login recipe requires a non-empty 'login_url'.",
                evidence="missing login_url",
            )
        )
    else:
        url_res = evaluate_url(login_url, allow_private=allow_private, allow_unsafe=allow_unsafe)
        for item in url_res["findings"]:
            findings.append(GateFinding(**item))

    probe_url = str(recipe.get("probe_url") or "").strip()
    if probe_url:
        p_res = evaluate_url(probe_url, allow_private=allow_private, allow_unsafe=allow_unsafe)
        for item in p_res["findings"]:
            findings.append(GateFinding(**item))

    wait_selector = str(recipe.get("wait_selector") or "").strip()
    if not wait_selector:
        findings.append(
            GateFinding(
                rule="BG-LOGIN-002",
                severity="high",
                target="recipe.wait_selector",
                line=1,
                message="Login recipe requires 'wait_selector' to verify authenticated state before saving profile.",
                evidence="missing wait_selector",
            )
        )

    steps = recipe.get("steps") or []
    if not isinstance(steps, list):
        findings.append(
            GateFinding(
                rule="BG-LOGIN-004",
                severity="critical",
                target="recipe.steps",
                line=1,
                message="Login recipe 'steps' must be a list.",
                evidence="invalid steps",
            )
        )
    else:
        for idx, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                continue
            for skey in step:
                if str(skey).lower() in LOGIN_SECRET_LITERAL_KEYS:
                    findings.append(
                        GateFinding(
                            rule="BG-LOGIN-001",
                            severity="critical",
                            target=f"recipe.steps[{idx}]",
                            line=idx,
                            message=f"Plaintext secret key {skey!r} is forbidden in login step; use 'secret' grant name.",
                            evidence=f"step={idx}, key={skey}",
                        )
                    )
            action = str(step.get("action") or "").strip().lower()
            if action == "fill_secret":
                if "value" in step:
                    findings.append(
                        GateFinding(
                            rule="BG-LOGIN-001",
                            severity="critical",
                            target=f"recipe.steps[{idx}]",
                            line=idx,
                            message="Literal 'value' is forbidden in fill_secret step; use 'secret' grant name.",
                            evidence=f"step={idx}, action=fill_secret",
                        )
                    )
                grant_name = str(step.get("secret") or "").strip()
                if not grant_name or (grants is not None and grant_name not in grants):
                    findings.append(
                        GateFinding(
                            rule="BG-LOGIN-003",
                            severity="critical",
                            target=f"recipe.steps[{idx}]",
                            line=idx,
                            message=f"fill_secret step references ungranted secret {grant_name!r}; pass --secret {grant_name}=https://origin.",
                            evidence=f"secret={grant_name or '<missing>'}",
                        )
                    )
            elif action in ("fill", "fill_text", "type"):
                sel = str(step.get("selector") or "")
                if "value" in step and LOGIN_SENSITIVE_SELECTOR_RE.search(sel):
                    findings.append(
                        GateFinding(
                            rule="BG-LOGIN-001",
                            severity="critical",
                            target=f"recipe.steps[{idx}]",
                            line=idx,
                            message="Literal value on sensitive credential selector is forbidden; use fill_secret + --secret grant.",
                            evidence=f"selector={sel}",
                        )
                    )
            elif action == "goto":
                gurl = str(step.get("url") or "").strip()
                if gurl:
                    g_res = evaluate_url(gurl, allow_private=allow_private, allow_unsafe=allow_unsafe, line=idx)
                    for item in g_res["findings"]:
                        findings.append(GateFinding(**item))

    score, verdict = score_findings(findings)
    passed = score >= fail_under and len(findings) == 0 if fail_under >= 90 else score >= fail_under
    return {
        "passed": passed,
        "score": score,
        "verdict": verdict,
        "fail_under": fail_under,
        "findings": [f.to_dict() for f in findings],
    }
