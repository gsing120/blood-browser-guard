"""Rule tables and severity weights for blood-browser-guard's default-on safety gate.

Aligned with skill-scan's 0-100 scoring and structured finding format.
"""

from __future__ import annotations

import ipaddress
import re

SEVERITY_PENALTIES: dict[str, int] = {
    "critical": 45,
    "high": 30,
    "medium": 15,
    "low": 5,
}

SECRET_QUERY_KEYS = frozenset(
    {
        "token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "password",
        "passwd",
        "auth",
        "access_token",
        "session",
        "session_id",
        "sessionid",
        "jwt",
        "bearer",
        "client_secret",
        "private_key",
    }
)

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "x-api-key",
        "proxy-authorization",
        "x-auth-token",
    }
)

RISKY_FLAGS: dict[str, tuple[str, str, str]] = {
    "--insecure": ("BG-FLAG-001", "high", "Disables TLS certificate verification on an unaudited pre-alpha engine."),
    "--allow-private-networks": ("BG-FLAG-002", "critical", "Allows fetching loopback/RFC1918/metadata private network targets."),
    "--allow-actions": ("BG-FLAG-003", "high", "Enables interactive browser actions (clicks/typing/form submission)."),
    "--secret": ("BG-FLAG-004", "critical", "Injects secrets into an unaudited pre-alpha browser."),
    "--cookie": ("BG-FLAG-005", "high", "Passes session cookies into an unaudited pre-alpha browser."),
    "-b": ("BG-FLAG-005", "high", "Passes session cookies into an unaudited pre-alpha browser."),
    "--cookie-file": ("BG-FLAG-006", "high", "Loads cookie file into an unaudited pre-alpha browser."),
    "--cookie-jar": ("BG-FLAG-007", "high", "Persists session cookies to disk."),
}

SCRIPT_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    ("BG-JS-001", "critical", re.compile(r"\bdocument\.cookie\b"), "Reads or writes document.cookie."),
    ("BG-JS-002", "high", re.compile(r"\b(?:localStorage|sessionStorage)\b"), "Accesses browser localStorage/sessionStorage."),
    ("BG-JS-003", "high", re.compile(r"\bfetch\s*\("), "Performs network fetch() from page script."),
    ("BG-JS-004", "high", re.compile(r"\bXMLHttpRequest\b"), "Uses XMLHttpRequest for network exfiltration/calls."),
    ("BG-JS-005", "high", re.compile(r"\bWebSocket\b"), "Opens a WebSocket connection from page script."),
    ("BG-JS-006", "high", re.compile(r"\bnavigator\.sendBeacon\b"), "Sends data via navigator.sendBeacon."),
    ("BG-JS-007", "high", re.compile(r"\bprocess\.env\b"), "References process.env secrets."),
    (
        "BG-JS-008",
        "medium",
        re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|access[_-]?token|bearer\s+[a-z0-9._-]+)\b"),
        "References password or credential terms in script.",
    ),
    (
        "BG-JS-009",
        "high",
        re.compile(r"\b(?:eval|Function)\s*\("),
        "Dynamic code execution via eval() or Function() in script.",
    ),
)

# Bidi override / zero-width / invisible control characters often used to hide payloads
HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

PRIVATE_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa")
PRIVATE_EXACT_HOSTS = frozenset(
    {"localhost", "ip6-localhost", "ip6-loopback", "metadata.google.internal", "metadata"}
)

# RFC 6598 Shared Address Space (Carrier-Grade NAT)
CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")

TEXT_EXTS = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".md",
        ".txt",
        ".html",
        ".htm",
    }
)
SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"})
MAX_SCAN_BYTES = 2_000_000

LOGIN_SECRET_LITERAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret_value",
        "plaintext",
        "token",
        "api_key",
        "apikey",
        "access_token",
    }
)
LOGIN_SENSITIVE_SELECTOR_RE = re.compile(r"(?i)(?:password|passwd|secret|token|otp|pin|passphrase)")
