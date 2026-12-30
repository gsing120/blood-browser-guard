"""Bidirectional import/export for Playwright storageState, Netscape cookies, and Blood cookie-jar."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from blood_browser_guard.profile_models import (
    CookieRecord,
    LoginProfile,
    OriginStorage,
    normalize_same_site,
    validate_profile_name,
)

VALID_IO_FORMATS = ("playwright", "netscape", "blood-jar")


class PlaintextExportRefusedError(PermissionError):
    """Raised when plaintext export is attempted without explicit opt-in flags."""


def merge_profiles(existing: LoginProfile, incoming: LoginProfile) -> LoginProfile:
    """Merge incoming cookies, origins, and probes into an existing profile."""
    cookie_map: dict[tuple[str, str, str, str], CookieRecord] = {}
    for c in existing.cookies:
        pk = (c.partition_key or {}).get("topLevelSite", "") if c.partition_key else ""
        cookie_map[(c.domain.lower(), c.path, c.name, str(pk))] = c
    for c in incoming.cookies:
        pk = (c.partition_key or {}).get("topLevelSite", "") if c.partition_key else ""
        cookie_map[(c.domain.lower(), c.path, c.name, str(pk))] = c

    origin_map: dict[str, OriginStorage] = {}
    for orig in existing.origins:
        origin_map[orig.origin] = OriginStorage(
            origin=orig.origin,
            local_storage=list(orig.local_storage),
            session_storage=list(orig.session_storage),
        )
    for orig in incoming.origins:
        if orig.origin not in origin_map:
            origin_map[orig.origin] = OriginStorage(
                origin=orig.origin,
                local_storage=list(orig.local_storage),
                session_storage=list(orig.session_storage),
            )
        else:
            cur = origin_map[orig.origin]
            ls = {item["name"]: item["value"] for item in cur.local_storage}
            for item in orig.local_storage:
                ls[item["name"]] = item["value"]
            ss = {item["name"]: item["value"] for item in cur.session_storage}
            for item in orig.session_storage:
                ss[item["name"]] = item["value"]
            cur.local_storage = [{"name": k, "value": v} for k, v in sorted(ls.items())]
            cur.session_storage = [{"name": k, "value": v} for k, v in sorted(ss.items())]

    probe_map = {(p.origin, p.url): p for p in existing.probes}
    for p in incoming.probes:
        probe_map[(p.origin, p.url)] = p

    now = time.time()
    return LoginProfile(
        name=existing.name,
        created_at=existing.created_at or now,
        updated_at=now,
        cookies=list(cookie_map.values()),
        origins=list(origin_map.values()),
        probes=list(probe_map.values()),
        notes=list(dict.fromkeys([*existing.notes, *incoming.notes])),
    )


def _load_json_source(source: Any) -> tuple[Any, list[str]]:
    warnings: list[str] = []
    if isinstance(source, Path):
        text, w = read_import_file(source)
        warnings.extend(w)
        return json.loads(text), warnings
    if isinstance(source, str):
        stripped = source.lstrip()
        if stripped.startswith(("{", "[")):
            return json.loads(source), warnings
        text, w = read_import_file(Path(source))
        warnings.extend(w)
        return json.loads(text), warnings
    return source, warnings


def import_playwright_storage_state(
    source: dict[str, Any] | str | Path,
    profile_name: str,
) -> tuple[LoginProfile, list[str]]:
    """Parse Playwright `storageState` JSON into a canonical `LoginProfile`."""
    safe_name = validate_profile_name(profile_name)
    data, warnings = _load_json_source(source)
    if not isinstance(data, dict):
        raise ValueError("Playwright storageState must be a JSON object with 'cookies' and 'origins'.")

    cookies: list[CookieRecord] = []
    for raw in data.get("cookies") or []:
        if not isinstance(raw, dict):
            continue
        domain = str(raw.get("domain") or "").strip()
        if not domain or not raw.get("name"):
            continue
        raw_exp = raw.get("expires")
        if raw_exp is None or float(raw_exp) < 0:
            expires: float | None = None
            session = True
        else:
            expires = float(raw_exp)
            session = False
        host_only = bool(raw.get("hostOnly", not domain.startswith(".")))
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

        cookies.append(
            CookieRecord(
                name=str(raw["name"]),
                value=str(raw.get("value") if raw.get("value") is not None else ""),
                domain=domain,
                path=str(raw.get("path") or "/"),
                expires=expires,
                http_only=bool(raw.get("httpOnly", False)),
                secure=bool(raw.get("secure", False)),
                same_site=normalize_same_site(raw.get("sameSite", "Lax")),
                host_only=host_only,
                session=session,
                partition_key=partition_key,
                source_scheme="Secure" if raw.get("secure") else "NonSecure",
            )
        )

    origins: list[OriginStorage] = []
    for raw_orig in data.get("origins") or []:
        if not isinstance(raw_orig, dict) or not raw_orig.get("origin"):
            continue
        origins.append(OriginStorage.from_dict(raw_orig))

    now = time.time()
    profile = LoginProfile(
        name=safe_name,
        created_at=now,
        updated_at=now,
        cookies=cookies,
        origins=origins,
    )
    return profile, warnings


def export_playwright_storage_state(
    profile: LoginProfile,
    *,
    include_session_storage: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Convert a `LoginProfile` into Playwright `storageState` JSON dict + warnings."""
    warnings: list[str] = []
    cookies_out: list[dict[str, Any]] = []
    for c in profile.cookies:
        domain = c.domain
        if not c.host_only and not domain.startswith("."):
            domain = f".{domain}"
        item: dict[str, Any] = {
            "name": c.name,
            "value": c.value,
            "domain": domain,
            "path": c.path or "/",
            "expires": -1 if (c.session or c.expires is None) else float(c.expires),
            "httpOnly": bool(c.http_only),
            "secure": bool(c.secure),
            "sameSite": normalize_same_site(c.same_site),
        }
        if c.partition_key and c.partition_key.get("topLevelSite"):
            item["partitionKey"] = dict(c.partition_key)
        cookies_out.append(item)

    origins_out: list[dict[str, Any]] = []
    omitted_session_storage = False
    for orig in profile.origins:
        entry: dict[str, Any] = {
            "origin": orig.origin,
            "localStorage": [
                {"name": str(kv["name"]), "value": str(kv["value"])}
                for kv in orig.local_storage
            ],
        }
        if include_session_storage:
            entry["sessionStorage"] = [
                {"name": str(kv["name"]), "value": str(kv["value"])}
                for kv in orig.session_storage
            ]
        elif orig.session_storage:
            omitted_session_storage = True
        origins_out.append(entry)

    if omitted_session_storage:
        warnings.append(
            "Standard Playwright storageState omits sessionStorage; pass --include-session-storage to include it."
        )
    return {"cookies": cookies_out, "origins": origins_out}, warnings


def import_netscape_cookies(
    source: str | Path,
    profile_name: str,
) -> tuple[LoginProfile, list[str]]:
    """Parse Netscape HTTP Cookie File (including `#HttpOnly_` prefix) into `LoginProfile`."""
    safe_name = validate_profile_name(profile_name)
    warnings: list[str] = []
    if isinstance(source, Path):
        text, w = read_import_file(source)
        warnings.extend(w)
    else:
        text = source

    cookies: list[CookieRecord] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip("\r\n")
        if not line.strip():
            continue
        http_only = False
        if line.startswith("#HttpOnly_"):
            http_only = True
            line = line[len("#HttpOnly_") :]
        elif line.lstrip().startswith("#"):
            continue

        parts = line.split("\t")
        if len(parts) < 7:
            warnings.append(f"Skipped malformed Netscape cookie line {lineno} (expected 7 tab fields).")
            continue

        raw_domain, include_subdomains, path, secure_flag, exp_raw, name, value = parts[:7]
        include_sub = include_subdomains.strip().upper() == "TRUE"
        host_only = not include_sub
        domain = raw_domain.strip()
        if not domain or not name:
            continue
        if not host_only and not domain.startswith("."):
            domain = f".{domain}"
        secure = secure_flag.strip().upper() == "TRUE"
        try:
            exp_int = int(float(exp_raw.strip() or "0"))
        except ValueError:
            exp_int = 0
        if exp_int <= 0:
            expires: float | None = None
            session = True
        else:
            expires = float(exp_int)
            session = False

        cookies.append(
            CookieRecord(
                name=name,
                value=value,
                domain=domain,
                path=path or "/",
                expires=expires,
                http_only=http_only,
                secure=secure,
                same_site="Lax",
                host_only=host_only,
                session=session,
                partition_key=None,
                source_scheme="Secure" if secure else "NonSecure",
            )
        )

    now = time.time()
    return LoginProfile(
        name=safe_name,
        created_at=now,
        updated_at=now,
        cookies=cookies,
        origins=[],
    ), warnings


def export_netscape_cookies(profile: LoginProfile) -> tuple[str, list[str]]:
    """Convert `LoginProfile` cookies to Netscape format with explicit loss warnings."""
    warnings: list[str] = []
    if any(o.local_storage for o in profile.origins):
        warnings.append("Netscape cookie format drops localStorage entries.")
    if any(o.session_storage for o in profile.origins):
        warnings.append("Netscape cookie format drops sessionStorage entries.")
    if any(normalize_same_site(c.same_site) != "Lax" for c in profile.cookies):
        warnings.append("Netscape cookie format drops SameSite attributes.")
    if any(c.partition_key for c in profile.cookies):
        warnings.append("Netscape cookie format drops CHIPS Partitioned cookie attributes.")

    lines = [
        "# Netscape HTTP Cookie File",
        "# Exported by blood-browser-guard (treat as secret credential material)",
    ]
    for c in profile.cookies:
        for field_name, field_val in (("name", c.name), ("value", c.value), ("domain", c.domain), ("path", c.path)):
            if any(ch in field_val for ch in ("\t", "\r", "\n")):
                raise ValueError(
                    f"Cookie {c.name!r} has control characters in {field_name}; cannot export to Netscape format."
                )
        domain = c.domain
        if not c.host_only and not domain.startswith("."):
            domain = f".{domain}"
        if c.http_only:
            domain = f"#HttpOnly_{domain}"
        include_sub = "FALSE" if c.host_only else "TRUE"
        secure = "TRUE" if c.secure else "FALSE"
        exp = "0" if (c.session or c.expires is None) else str(int(c.expires))
        lines.append("\t".join((domain, include_sub, c.path or "/", secure, exp, c.name, c.value)))

    return "\n".join(lines) + "\n", warnings


def import_blood_cookie_jar(
    source: list[dict[str, Any]] | str | Path,
    profile_name: str,
) -> tuple[LoginProfile, list[str]]:
    """Parse Blood Browser 0.1.12 `--cookie-jar` JSON array into `LoginProfile`."""
    safe_name = validate_profile_name(profile_name)
    data, warnings = _load_json_source(source)
    if not isinstance(data, list):
        raise ValueError("Blood Browser --cookie-jar JSON must be a JSON array.")

    cookies: list[CookieRecord] = []
    for raw in data:
        if not isinstance(raw, dict) or not raw.get("name") or not raw.get("domain"):
            continue
        raw_exp = raw.get("expires")
        if raw_exp is None:
            expires: float | None = None
            session = True
        else:
            exp_val = float(raw_exp)
            expires = None if exp_val <= 0 else exp_val
            session = expires is None

        part = raw.get("partition")
        if isinstance(part, str) and part:
            partition_key: dict[str, Any] | None = {
                "topLevelSite": part,
                "hasCrossSiteAncestor": bool(raw.get("cross_site_ancestor", False)),
            }
        else:
            partition_key = None

        cookies.append(
            CookieRecord(
                name=str(raw["name"]),
                value=str(raw.get("value") if raw.get("value") is not None else ""),
                domain=str(raw["domain"]),
                path=str(raw.get("path") or "/"),
                expires=expires,
                http_only=bool(raw.get("http_only", False)),
                secure=bool(raw.get("secure", False)),
                same_site=normalize_same_site(raw.get("same_site", "Lax")),
                host_only=bool(raw.get("host_only", not str(raw["domain"]).startswith("."))),
                session=session,
                partition_key=partition_key,
                source_scheme=str(raw.get("source_scheme") or ("Secure" if raw.get("secure") else "NonSecure")),
            )
        )

    now = time.time()
    return LoginProfile(
        name=safe_name,
        created_at=now,
        updated_at=now,
        cookies=cookies,
        origins=[],
    ), warnings


def export_blood_cookie_jar(profile: LoginProfile) -> tuple[list[dict[str, Any]], list[str]]:
    """Convert `LoginProfile` cookies to Blood Browser 0.1.12 `--cookie-jar` JSON array."""
    warnings: list[str] = []
    if any(o.local_storage for o in profile.origins):
        warnings.append("Blood Browser --cookie-jar JSON drops localStorage entries.")
    if any(o.session_storage for o in profile.origins):
        warnings.append("Blood Browser --cookie-jar JSON drops sessionStorage entries.")

    jar: list[dict[str, Any]] = []
    for c in profile.cookies:
        pk = c.partition_key or {}
        jar.append(
            {
                "partition": pk.get("topLevelSite") or None,
                "cross_site_ancestor": bool(pk.get("hasCrossSiteAncestor", False)),
                "source_scheme": c.source_scheme or ("Secure" if c.secure else "NonSecure"),
                "name": c.name,
                "value": c.value,
                "domain": c.domain,
                "host_only": bool(c.host_only),
                "path": c.path or "/",
                "expires": None if (c.session or c.expires is None) else int(c.expires),
                "secure": bool(c.secure),
                "http_only": bool(c.http_only),
                "same_site": normalize_same_site(c.same_site),
            }
        )
    return jar, warnings


def read_import_file(path: Path | str) -> tuple[str, list[str]]:
    """Read an external import file and emit warnings if permissions are loose."""
    p = Path(path).expanduser()
    if p.is_symlink():
        raise PermissionError(f"Refusing symlinked import file: {p}")
    if not p.is_file():
        raise FileNotFoundError(f"Import file not found: {p}")
    warnings: list[str] = []
    mode = stat.S_IMODE(p.lstat().st_mode)
    if mode & 0o077:
        warnings.append(
            f"Import source file {p} has loose permissions ({oct(mode)}); consider chmod 0600 or --shred-source."
        )
    return p.read_text(encoding="utf-8"), warnings


def write_plaintext_export_file(
    target: Path | str,
    content: str,
    *,
    allow_plaintext_export: bool = False,
    allow_plaintext_stdout: bool = False,
) -> dict[str, Any]:
    """Fail-closed plaintext export writer (requires opt-in, writes `0o600` atomically)."""
    if not allow_plaintext_export:
        raise PlaintextExportRefusedError(
            "Plaintext export refused by default: pass --allow-plaintext-export to export decrypted session credentials."
        )

    target_str = str(target)
    if target_str == "-":
        if not allow_plaintext_stdout:
            raise PlaintextExportRefusedError(
                "Plaintext stdout export refused by default: pass --allow-plaintext-stdout in addition to --allow-plaintext-export."
            )
        sys.stdout.write(content)
        sys.stdout.flush()
        return {"exported": True, "target": "-", "bytes": len(content.encode("utf-8")), "mode_octal": "stdout"}

    out_path = Path(target_str).expanduser()
    if out_path.is_symlink():
        raise PermissionError(f"Refusing to export to symlink: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.parent.is_symlink():
        raise PermissionError(f"Refusing to export into symlinked directory: {out_path.parent}")

    encoded = content.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(out_path.parent), prefix=".bbg-export-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, out_path)
        os.chmod(out_path, 0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return {
        "exported": True,
        "target": str(out_path),
        "bytes": len(encoded),
        "mode_octal": f"0o{stat.S_IMODE(out_path.stat().st_mode):03o}",
    }
