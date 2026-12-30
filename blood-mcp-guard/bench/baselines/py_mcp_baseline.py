#!/usr/bin/env python3
"""Zero-dependency Python 3.12 dual-protocol MCP stdio baseline.

Implements the exact same 6 generic tools as `blood-mcp-guard --preset bench`
and speaks both `2026-07-28` stateless (`server/discover`) and legacy
`2024-11-05` (`initialize` -> `notifications/initialized` -> `ping`).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import sys
import urllib.parse

SERVER_INFO = {"name": "py-mcp-baseline", "version": "0.1.0"}
MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "noop",
        "description": "Protocol-floor no-op tool.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "echo",
        "description": "Small-payload echo tool.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "echo_large",
        "description": "1 MiB payload echo tool.",
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {"type": "string"}},
            "required": ["payload"],
            "additionalProperties": False,
        },
    },
    {
        "name": "hash_sha256",
        "description": "SHA-256 digest tool.",
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {"type": "string"}},
            "required": ["payload"],
            "additionalProperties": False,
        },
    },
    {
        "name": "guard_check",
        "description": "Default-deny URL/SSRF/secret/JS safety gate.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "script": {"type": "string"},
                "allow_private": {"type": "boolean"},
                "allow_unsafe": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "batch_call",
        "description": "Deduplicated batch tool runner.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "calls": {"type": "array"},
                "dedupe": {"type": "boolean"},
            },
            "required": ["calls"],
            "additionalProperties": False,
        },
    },
]

SECRET_PARAMS = {
    "token", "api_key", "apikey", "key", "secret", "password", "passwd",
    "auth", "access_token", "refresh_token", "session", "session_id",
    "sessionid", "jwt", "bearer", "client_secret", "private_key", "sig",
}


def is_private_host(host: str) -> bool:
    h = host.strip("[]").lower()
    if not h or h in ("localhost", "localhost.", "ip6-localhost", "ip6-loopback"):
        return True
    if h.endswith((".local", ".internal", ".localhost", ".lan", ".home.arpa")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def eval_guard(args: dict) -> dict:
    findings = []
    url = args.get("url")
    allow_private = bool(args.get("allow_private", False))
    allow_unsafe = bool(args.get("allow_unsafe", False))
    if isinstance(url, str):
        p = urllib.parse.urlparse(url)
        if p.scheme not in ("http", "https"):
            findings.append({"rule": "BG-URL-001", "severity": "critical"})
        if not allow_private and is_private_host(p.hostname or ""):
            findings.append({"rule": "BG-URL-002", "severity": "critical"})
        if p.username or p.password:
            findings.append({"rule": "BG-URL-003", "severity": "critical"})
        for k, _ in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
            if k.lower() in SECRET_PARAMS:
                findings.append({"rule": "BG-URL-004", "severity": "high"})
    script = args.get("script")
    if isinstance(script, str):
        lo = script.lower()
        if "document.cookie" in lo:
            findings.append({"rule": "BG-JS-001", "severity": "critical"})
        if "fetch(" in lo:
            findings.append({"rule": "BG-JS-003", "severity": "high"})
    score = 100
    for f in findings:
        score = max(0, score - (45 if f["severity"] == "critical" else 30))
    allowed = True if allow_unsafe else len(findings) == 0
    return {"allowed": allowed, "score": score, "findings": findings}


def run_tool(name: str, args: dict) -> tuple[str, bool]:
    if name == "noop":
        return '{"ok":true}', False
    if name == "echo":
        return json.dumps({"text": args["text"]}, separators=(",", ":")), False
    if name == "echo_large":
        payload = args["payload"]
        return json.dumps(
            {"bytes": len(payload.encode("utf-8")), "zero_copy_scan": False, "payload": payload},
            separators=(",", ":"),
        ), False
    if name == "hash_sha256":
        payload = args["payload"]
        b = payload.encode("utf-8")
        return json.dumps(
            {"bytes": len(b), "zero_copy_scan": False, "sha256": hashlib.sha256(b).hexdigest()},
            separators=(",", ":"),
        ), False
    if name == "guard_check":
        return json.dumps(eval_guard(args), separators=(",", ":")), False
    if name == "batch_call":
        calls = args.get("calls", [])
        dedupe = bool(args.get("dedupe", True))
        seen: dict[str, tuple[str, bool]] = {}
        results = []
        executed = 0
        deduped = 0
        failed = 0
        for idx, item in enumerate(calls):
            tname = item["tool"]
            targs = item.get("arguments", {})
            key = hashlib.sha256(
                (tname + "\0" + json.dumps(targs, sort_keys=True, separators=(",", ":"))).encode("utf-8")
            ).hexdigest() if dedupe else str(idx)
            if key in seen:
                out_text, is_err = seen[key]
                deduped += 1
                is_dup = True
            else:
                out_text, is_err = run_tool(tname, targs)
                seen[key] = (out_text, is_err)
                executed += 1
                is_dup = False
            if is_err:
                failed += 1
            results.append({
                "index": idx,
                "tool": tname,
                "ok": not is_err,
                "deduped": is_dup,
                "cached": is_dup,
                "output": out_text,
            })
        return json.dumps(
            {"total": len(calls), "executed": executed, "deduped": deduped, "failed": failed, "results": results},
            separators=(",", ":"),
        ), False
    return f"unknown tool '{name}'", True


def is_modern(params: dict) -> bool:
    meta = params.get("_meta")
    if isinstance(meta, dict):
        return meta.get("io.modelcontextprotocol/protocolVersion") == MODERN_VERSION
    return False


def main() -> int:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            stdout.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
            stdout.flush()
            continue

        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}
        if req_id is None:
            continue

        modern = is_modern(params)
        if method == "server/discover":
            result = {
                "resultType": "complete",
                "supportedVersions": [MODERN_VERSION],
                "capabilities": {"tools": {}},
                "ttlMs": 60000,
                "cacheScope": "private",
                "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO},
            }
            resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
        elif method == "initialize":
            result = {
                "protocolVersion": LEGACY_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            }
            resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
        elif method == "ping":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        elif method == "tools/list":
            result = {"tools": TOOLS}
            if modern:
                result["resultType"] = "complete"
                result["ttlMs"] = 60000
                result["cacheScope"] = "private"
                result["_meta"] = {"io.modelcontextprotocol/serverInfo": SERVER_INFO}
            resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
        elif method == "tools/call":
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            text, is_err = run_tool(tname, targs)
            result = {"content": [{"type": "text", "text": text}], "isError": is_err}
            if modern:
                result["resultType"] = "complete"
                result["_meta"] = {"io.modelcontextprotocol/serverInfo": SERVER_INFO}
            resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

        stdout.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
        stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
