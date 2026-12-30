"""Configuration, binary discovery, proxy hygiene, and fetch profiles."""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

DEFAULT_BINARY_PATH = Path.home() / "workspace" / "tools" / "blood-browser" / "bin" / "blood-browser"
DEFAULT_WRAPPER_PATH = Path.home() / "workspace" / "tools" / "blood-browser" / "blood-browser.sh"

_USERINFO_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@")


@dataclass(frozen=True)
class FetchProfile:
    """Explicit Blood Browser render profile with documented trade-offs."""

    name: str
    wait_until: str
    settle_ms: int
    timeout_ms: int
    no_js: bool
    block: tuple[str, ...] = field(default_factory=tuple)
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "wait_until": self.wait_until,
            "settle_ms": self.settle_ms,
            "timeout_ms": self.timeout_ms,
            "no_js": self.no_js,
            "block": list(self.block),
        }


PROFILES: dict[str, FetchProfile] = {
    "static": FetchProfile(
        name="static",
        wait_until="domcontentloaded",
        settle_ms=0,
        timeout_ms=10000,
        no_js=True,
        block=("image", "font", "media", "style"),
        description="Fastest and hang-proof on static docs/articles; skips JS and CSS filtering.",
    ),
    "fast": FetchProfile(
        name="fast",
        wait_until="domcontentloaded",
        settle_ms=500,
        timeout_ms=12000,
        no_js=False,
        block=("image", "font", "media"),
        description="Runs JS + CSS while dropping heavy assets and long settle waits.",
    ),
    "balanced": FetchProfile(
        name="balanced",
        wait_until="load",
        settle_ms=1500,
        timeout_ms=15000,
        no_js=False,
        block=("media", "font"),
        description="Full load + images while avoiding the 30s default hang.",
    ),
    "full": FetchProfile(
        name="full",
        wait_until="settled",
        settle_ms=5000,
        timeout_ms=30000,
        no_js=False,
        block=(),
        description="Exact upstream Blood Browser defaults (screenshots or heavy SPAs).",
    ),
    "auto": FetchProfile(
        name="auto",
        wait_until="domcontentloaded",
        settle_ms=500,
        timeout_ms=10000,
        no_js=False,
        block=("image", "font", "media"),
        description="Starts with fast (10s timeout) and falls back to static on timeout/load-hang.",
    ),
}

VALID_PROFILES = tuple(PROFILES.keys())
RAW_RENDER_OUTPUTS = ("screenshot", "markdown", "html", "text", "data")
DERIVED_OUTPUTS = ("links", "metadata", "tables", "headings")
ALL_OUTPUTS = ("markdown", "html", "text", "links", "metadata", "tables", "headings", "screenshot")


def get_profile(name: str) -> FetchProfile:
    key = name.strip().lower()
    if key not in PROFILES:
        raise ValueError(f"Unknown profile {name!r}. Valid profiles: {', '.join(VALID_PROFILES)}")
    return PROFILES[key]


def resolve_binary(override: str | None = None) -> Path | None:
    """Resolve the Blood Browser native binary path.

    Preference order:
    1. Explicit override argument
    2. BLOOD_BROWSER_BIN environment variable
    3. ~/workspace/tools/blood-browser/bin/blood-browser
    4. `blood-browser` on PATH
    """
    candidates: list[str] = []
    if override:
        candidates.append(override)
    env_bin = os.environ.get("BLOOD_BROWSER_BIN")
    if env_bin:
        candidates.append(env_bin)
    candidates.append(str(DEFAULT_BINARY_PATH))
    which_bin = shutil.which("blood-browser")
    if which_bin:
        candidates.append(which_bin)

    for candidate in candidates:
        p = Path(candidate).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p.resolve()
    return None


def resolve_wrapper(override: str | None = None) -> Path | None:
    """Resolve the blood-browser.sh wrapper path for reference/diagnostics."""
    candidates: list[str] = []
    if override:
        candidates.append(override)
    env_wrap = os.environ.get("BLOOD_BROWSER_WRAPPER")
    if env_wrap:
        candidates.append(env_wrap)
    candidates.append(str(DEFAULT_WRAPPER_PATH))
    for candidate in candidates:
        p = Path(candidate).expanduser()
        if p.is_file():
            return p.resolve()
    return None


def resolve_proxy(env: dict[str, str] | None = None) -> tuple[str | None, list[str]]:
    """Read egress proxy and no_proxy list from environment variables."""
    source = os.environ if env is None else env
    proxy = (
        source.get("https_proxy")
        or source.get("HTTPS_PROXY")
        or source.get("http_proxy")
        or source.get("HTTP_PROXY")
        or ""
    ).strip()
    no_proxy_raw = (source.get("no_proxy") or source.get("NO_PROXY") or "").strip()
    no_proxy = [item.strip() for item in no_proxy_raw.split(",") if item.strip()]
    return (proxy or None, no_proxy)


def redact_proxy(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Strip embedded credentials (`user:pass@`) from URLs and redact configured proxy secrets."""
    if not text:
        return text
    redacted = _USERINFO_URL_RE.sub(r"\1[REDACTED]@", text)
    env_proxy, _ = resolve_proxy()
    secrets = list(extra_secrets)
    if env_proxy:
        secrets.append(env_proxy)
        parsed = urlsplit(env_proxy)
        if parsed.password:
            secrets.append(parsed.password)
        if parsed.username and parsed.password:
            secrets.append(f"{parsed.username}:{parsed.password}")
    for secret in secrets:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "[REDACTED_PROXY]")
    return redacted


def sanitize_proxy_for_display(proxy: str | None) -> str | None:
    """Return a safe scheme://host:port representation of a proxy URL with no credentials."""
    if not proxy:
        return None
    parsed = urlsplit(proxy)
    if not parsed.scheme or not parsed.hostname:
        return "[REDACTED_PROXY]"
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return urlunsplit((parsed.scheme, netloc, "", "", ""))


def default_cache_dir() -> Path:
    env_dir = os.environ.get("BLOOD_GUARD_CACHE_DIR") or os.environ.get("BLOOD_CACHE_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return Path(xdg).expanduser() / "blood-browser-guard"
    return Path.home() / ".cache" / "blood-browser-guard"


def default_pool_state_path() -> Path:
    env_path = os.environ.get("BLOOD_GUARD_POOL_STATE") or os.environ.get("BLOOD_POOL_STATE")
    if env_path:
        return Path(env_path).expanduser()
    return default_cache_dir() / "pool.json"


def default_profile_dir() -> Path:
    """Resolve default out-of-repo encrypted profile directory (0o700)."""
    env_dir = os.environ.get("BLOOD_GUARD_PROFILE_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        return Path(xdg_data).expanduser() / "blood-browser-guard" / "profiles"
    return Path.home() / ".local" / "share" / "blood-browser-guard" / "profiles"
