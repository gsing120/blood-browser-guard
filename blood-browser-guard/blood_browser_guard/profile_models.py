"""Canonical data models, profile-name validation, TLS warning, and secret redaction."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

from blood_browser_guard.config import redact_proxy

PROFILE_ENVELOPE_FORMAT = "bbg-profile-v1"
PROFILE_PAYLOAD_SCHEMA = "bbg-profile-payload-v1"

TLS_UNAUDITED_WARNING = (
    "WARNING: Blood Browser 0.1.12 is pre-alpha software with an UNAUDITED TLS stack. "
    "Session cookies and storage tokens are credentials — use throwaway or low-value "
    "test accounts only until upstream completes a TLS security audit."
)

_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VALID_SAME_SITE = {"strict": "Strict", "lax": "Lax", "none": "None"}


def validate_profile_name(name: str) -> str:
    """Validate and return a safe profile name (blocks path traversal and special chars)."""
    if not isinstance(name, str) or not name:
        raise ValueError("Profile name must be a non-empty string.")
    if ".." in name or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError(f"Invalid profile name {name!r}: path separators and '..' are forbidden.")
    if not _PROFILE_NAME_RE.match(name):
        raise ValueError(
            f"Invalid profile name {name!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$."
        )
    return name


def normalize_same_site(raw: Any) -> str:
    if not raw:
        return "Lax"
    key = str(raw).strip().lower()
    return _VALID_SAME_SITE.get(key, "Lax")


def redact_secret_values(text: str, secret_values: Iterable[str] = ()) -> str:
    """Redact proxy credentials and any supplied secret/cookie/token values from text."""
    redacted = redact_proxy(text)
    if not redacted:
        return redacted
    # Redact longest values first so substrings do not leave fragments exposed.
    unique_secrets = sorted(
        {s for s in secret_values if isinstance(s, str) and len(s) >= 4},
        key=len,
        reverse=True,
    )
    for secret in unique_secrets:
        redacted = redacted.replace(secret, "[REDACTED_SECRET]")
    return redacted


@dataclass
class CookieRecord:
    """Canonical multi-origin browser cookie record."""

    name: str
    value: str
    domain: str
    path: str = "/"
    expires: float | None = None
    http_only: bool = False
    secure: bool = False
    same_site: str = "Lax"
    host_only: bool = True
    session: bool = True
    partition_key: dict[str, Any] | None = None
    source_scheme: str = "Secure"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value,
            "domain": self.domain,
            "path": self.path,
            "expires": self.expires,
            "httpOnly": self.http_only,
            "secure": self.secure,
            "sameSite": self.same_site,
            "hostOnly": self.host_only,
            "session": self.session,
            "partitionKey": self.partition_key,
            "sourceScheme": self.source_scheme,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CookieRecord:
        if not isinstance(data, dict):
            raise ValueError("CookieRecord must be a mapping.")
        name = str(data.get("name") or "")
        if not name:
            raise ValueError("CookieRecord requires a non-empty 'name'.")
        value = str(data.get("value") if data.get("value") is not None else "")
        domain = str(data.get("domain") or "").strip()
        if not domain:
            raise ValueError(f"CookieRecord {name!r} requires a non-empty 'domain'.")
        path = str(data.get("path") or "/")

        raw_expires = data.get("expires")
        expires: float | None
        if raw_expires is None or raw_expires == "" or raw_expires == -1:
            expires = None
        else:
            exp_val = float(raw_expires)
            expires = None if exp_val <= 0 else exp_val

        if "session" in data and data["session"] is not None:
            session = bool(data["session"])
            if session:
                expires = None
        else:
            session = expires is None

        http_only = bool(data.get("httpOnly", data.get("http_only", False)))
        secure = bool(data.get("secure", False))
        same_site = normalize_same_site(data.get("sameSite", data.get("same_site", "Lax")))

        if "hostOnly" in data or "host_only" in data:
            host_only = bool(data.get("hostOnly", data.get("host_only")))
        else:
            host_only = not domain.startswith(".")

        pk = data.get("partitionKey", data.get("partition_key"))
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

        source_scheme = str(
            data.get("sourceScheme", data.get("source_scheme"))
            or ("Secure" if secure else "NonSecure")
        )
        return cls(
            name=name,
            value=value,
            domain=domain,
            path=path,
            expires=expires,
            http_only=http_only,
            secure=secure,
            same_site=same_site,
            host_only=host_only,
            session=session,
            partition_key=partition_key,
            source_scheme=source_scheme,
        )


@dataclass
class OriginStorage:
    """Per-origin localStorage and sessionStorage key/value snapshots."""

    origin: str
    local_storage: list[dict[str, str]] = field(default_factory=list)
    session_storage: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "localStorage": list(self.local_storage),
            "sessionStorage": list(self.session_storage),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OriginStorage:
        if not isinstance(data, dict):
            raise ValueError("OriginStorage must be a mapping.")
        origin = str(data.get("origin") or "").strip()
        if not origin:
            raise ValueError("OriginStorage requires a non-empty 'origin'.")

        def _norm_items(raw: Any) -> list[dict[str, str]]:
            if not raw:
                return []
            items: list[dict[str, str]] = []
            if isinstance(raw, dict):
                for k, v in raw.items():
                    items.append({"name": str(k), "value": str(v)})
            elif isinstance(raw, list):
                for entry in raw:
                    if isinstance(entry, dict) and "name" in entry:
                        items.append(
                            {
                                "name": str(entry["name"]),
                                "value": str(entry.get("value") if entry.get("value") is not None else ""),
                            }
                        )
            return items

        ls = _norm_items(data.get("localStorage", data.get("local_storage")))
        ss = _norm_items(data.get("sessionStorage", data.get("session_storage")))
        return cls(origin=origin, local_storage=ls, session_storage=ss)


@dataclass
class SessionProbe:
    """Saved logged-in health check specification for an origin."""

    origin: str
    url: str
    logged_in_selector: str | None = None
    logged_out_selector: str | None = None
    expected_url_prefix: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "url": self.url,
            "logged_in_selector": self.logged_in_selector,
            "logged_out_selector": self.logged_out_selector,
            "expected_url_prefix": self.expected_url_prefix,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionProbe:
        if not isinstance(data, dict):
            raise ValueError("SessionProbe must be a mapping.")
        origin = str(data.get("origin") or "").strip()
        url = str(data.get("url") or "").strip()
        if not origin or not url:
            raise ValueError("SessionProbe requires non-empty 'origin' and 'url'.")
        return cls(
            origin=origin,
            url=url,
            logged_in_selector=(str(data["logged_in_selector"]) if data.get("logged_in_selector") else None),
            logged_out_selector=(str(data["logged_out_selector"]) if data.get("logged_out_selector") else None),
            expected_url_prefix=(str(data["expected_url_prefix"]) if data.get("expected_url_prefix") else None),
        )


@dataclass
class LoginProfile:
    """Canonical decrypted login profile payload (stored only inside AEAD ciphertext)."""

    name: str
    created_at: float = 0.0
    updated_at: float = 0.0
    cookies: list[CookieRecord] = field(default_factory=list)
    origins: list[OriginStorage] = field(default_factory=list)
    probes: list[SessionProbe] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def secret_values(self) -> tuple[str, ...]:
        """Return all credential strings held in memory strictly for redaction."""
        vals: list[str] = [c.value for c in self.cookies if c.value]
        for orig in self.origins:
            vals.extend(item.get("value", "") for item in orig.local_storage if item.get("value"))
            vals.extend(item.get("value", "") for item in orig.session_storage if item.get("value"))
        return tuple(vals)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": PROFILE_PAYLOAD_SCHEMA,
            "name": validate_profile_name(self.name),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "cookies": [c.to_dict() for c in self.cookies],
            "origins": [o.to_dict() for o in self.origins],
            "probes": [p.to_dict() for p in self.probes],
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LoginProfile:
        if not isinstance(data, dict):
            raise ValueError("LoginProfile payload must be a mapping.")
        schema = data.get("schema")
        if schema and schema != PROFILE_PAYLOAD_SCHEMA:
            raise ValueError(f"Unsupported profile payload schema: {schema!r}")
        name = validate_profile_name(str(data.get("name") or ""))
        now = time.time()
        created_at = float(data.get("created_at") or now)
        updated_at = float(data.get("updated_at") or created_at)
        cookies = [CookieRecord.from_dict(c) for c in (data.get("cookies") or [])]
        origins = [OriginStorage.from_dict(o) for o in (data.get("origins") or [])]
        probes = [SessionProbe.from_dict(p) for p in (data.get("probes") or [])]
        notes = [str(n) for n in (data.get("notes") or [])]
        return cls(
            name=name,
            created_at=created_at,
            updated_at=updated_at,
            cookies=cookies,
            origins=origins,
            probes=probes,
            notes=notes,
        )


@dataclass(frozen=True)
class SecretGrant:
    """Origin-pinned secret grant resolved exclusively from env or Secret Service."""

    name: str
    source: str  # "env" | "secret-service"
    origin: str
    lookup_key: str = ""
    service_attributes: tuple[tuple[str, str], ...] = ()


@dataclass
class HealthReport:
    """Redacted session health check result (never contains cookie or storage values)."""

    profile: str
    status: str  # "healthy" | "expiring_soon" | "relogin_required" | "probe_error"
    exit_code: int
    relogin_needed: bool
    relogin_recommended: bool
    per_origin: list[dict[str, Any]] = field(default_factory=list)
    probe: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    tls_warning: str = TLS_UNAUDITED_WARNING

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "status": self.status,
            "exit_code": self.exit_code,
            "relogin_needed": self.relogin_needed,
            "relogin_recommended": self.relogin_recommended,
            "per_origin": list(self.per_origin),
            "probe": dict(self.probe),
            "warnings": list(self.warnings),
            "tls_warning": self.tls_warning,
        }


@dataclass
class CompatCaseResult:
    """Single compatibility matrix measurement record (synthetic or public test site only)."""

    case_id: str
    category: str  # "synthetic" | "public"
    target: str
    status: str  # "PASS" | "PARTIAL" | "FAIL" | "EXPECTED_UNSUPPORTED"
    wall_ms: float
    summary: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "category": self.category,
            "target": self.target,
            "status": self.status,
            "wall_ms": self.wall_ms,
            "summary": self.summary,
            "details": dict(self.details),
        }
