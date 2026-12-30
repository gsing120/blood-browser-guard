"""Origin-pinned secret grant parsing and resolution (env and Secret Service ONLY).

Security invariant: secrets are NEVER read from plaintext recipe files, CLI value flags,
or interactive prompts; every grant binds strictly to an exact `scheme://host[:port]` origin.
"""

from __future__ import annotations

import hmac
import os
import re
import shutil
import subprocess
from urllib.parse import urlsplit

from blood_browser_guard.profile_models import SecretGrant

_GRANT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class SecretGrantError(RuntimeError):
    """Raised when a secret grant spec is invalid or cannot be resolved."""


class OriginGrantViolation(PermissionError):
    """Raised when the live page origin does not exactly match a secret grant's origin."""


def normalize_origin(url_or_origin: str) -> str:
    """Normalize an HTTP(S) origin to lowercase `scheme://host[:non-default-port]`."""
    raw = (url_or_origin or "").strip()
    if not raw:
        raise SecretGrantError("Origin must not be empty.")
    parsed = urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SecretGrantError(
            f"Secret grant origin must use http:// or https:// (got {raw!r})."
        )
    if parsed.username is not None or parsed.password is not None:
        raise SecretGrantError("Secret grant origin must not contain embedded userinfo credentials.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise SecretGrantError(
            f"Secret grant origin must be scheme://host[:port] with no path/query/fragment (got {raw!r})."
        )
    host = (parsed.hostname or "").lower()
    if not host:
        raise SecretGrantError(f"Secret grant origin is missing a hostname: {raw!r}")
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}" if port else f"{scheme}://{host}"


def parse_secret_grant(spec: str) -> SecretGrant:
    """Parse `NAME=https://origin` or `NAME=secret-service:k=v,...@https://origin`."""
    if not isinstance(spec, str) or "=" not in spec:
        raise SecretGrantError(
            "Invalid --secret grant format. Expected NAME=https://origin or "
            "NAME=secret-service:k=v,...@https://origin."
        )
    name, rhs = spec.split("=", 1)
    name = name.strip()
    rhs = rhs.strip()
    if not _GRANT_NAME_RE.match(name):
        raise SecretGrantError(
            f"Invalid secret grant name {name!r}: must match ^[A-Za-z_][A-Za-z0-9_]{{0,63}}$."
        )

    if rhs.startswith("secret-service:"):
        body = rhs[len("secret-service:") :]
        if "@" not in body:
            raise SecretGrantError(
                f"Secret Service grant {name!r} must include '@https://origin'."
            )
        attrs_raw, origin_raw = body.rsplit("@", 1)
        origin = normalize_origin(origin_raw)
        attrs: list[tuple[str, str]] = []
        for pair in attrs_raw.split(","):
            pair = pair.strip()
            if not pair or "=" not in pair:
                raise SecretGrantError(
                    f"Invalid Secret Service attribute {pair!r} in grant {name!r}; expected key=value."
                )
            k, v = pair.split("=", 1)
            k, v = k.strip(), v.strip()
            if not k or not v:
                raise SecretGrantError(
                    f"Empty Secret Service attribute key/value in grant {name!r}."
                )
            attrs.append((k, v))
        if not attrs:
            raise SecretGrantError(f"Secret Service grant {name!r} requires at least one key=value attribute.")
        return SecretGrant(
            name=name,
            source="secret-service",
            origin=origin,
            lookup_key="",
            service_attributes=tuple(attrs),
        )

    if not rhs.startswith(("http://", "https://")):
        raise SecretGrantError(
            f"Secret grant {name!r} must bind to an http(s):// origin (never pass plaintext passwords on CLI)."
        )
    origin = normalize_origin(rhs)
    return SecretGrant(
        name=name,
        source="env",
        origin=origin,
        lookup_key=name,
    )


def secret_service_available() -> bool:
    """Return True when Freedesktop `secret-tool` binary is available on PATH."""
    return bool(shutil.which("secret-tool"))


def resolve_secret_grant(grant: SecretGrant, *, env: dict[str, str] | None = None) -> str:
    """Resolve granted secret from environment variable or `secret-tool` Secret Service."""
    if grant.source == "env":
        env_map = os.environ if env is None else env
        val = env_map.get(grant.lookup_key)
        if val is None or val == "":
            raise SecretGrantError(
                f"Environment variable {grant.lookup_key!r} for secret grant {grant.name!r} is unset or empty."
            )
        return val

    if grant.source == "secret-service":
        tool = shutil.which("secret-tool")
        if not tool:
            raise SecretGrantError(
                f"Secret Service grant {grant.name!r} requested, but 'secret-tool' is not installed on PATH."
            )
        cmd = [tool, "lookup"]
        for k, v in grant.service_attributes:
            cmd.extend([k, v])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode != 0:
            raise SecretGrantError(
                f"Secret Service lookup failed for grant {grant.name!r} (exit {proc.returncode})."
            )
        val = proc.stdout.rstrip("\r\n")
        if not val:
            raise SecretGrantError(f"Secret Service returned empty value for grant {grant.name!r}.")
        return val

    raise SecretGrantError(f"Unsupported secret grant source: {grant.source!r}")


def verify_origin_matches_grant(current_origin: str, grant: SecretGrant) -> None:
    """Verify exact origin match before filling a secret; raises `OriginGrantViolation` on mismatch."""
    try:
        norm_current = normalize_origin(current_origin)
    except SecretGrantError as exc:
        raise OriginGrantViolation(
            f"Refusing to fill secret {grant.name!r} on invalid/opaque origin {current_origin!r}."
        ) from exc

    if not hmac.compare_digest(norm_current, grant.origin):
        raise OriginGrantViolation(
            f"Origin mismatch for secret grant {grant.name!r}: live page origin "
            f"{norm_current!r} does not match granted origin {grant.origin!r}."
        )
