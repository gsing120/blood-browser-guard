#!/usr/bin/env python3
"""Worked MCP client handshake example against compiled `bin/blood-mcp-guard`.

Demonstrates both protocol eras over stdio:
1. Modern stateless (`2026-07-28`): `server/discover` -> `tools/list` -> `tools/call`
   (`echo`, `guard_check`, `batch_call` with `progressToken` + dedupe) -> `blood/capabilities`
   -> `receipt_verify` (offline hash-chain verification of returned provenance receipts).
2. Legacy handshake (`2024-11-05`): `initialize` -> `notifications/initialized` -> `ping`
   -> `tools/list` -> `tools/call` (`noop`), confirming plain MCP compatibility.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "bin" / "blood-mcp-guard"

MODERN_META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}


def send(proc: subprocess.Popen, msg: dict) -> None:
    assert proc.stdin is not None
    proc.stdin.write((json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8"))
    proc.stdin.flush()


def recv(proc: subprocess.Popen) -> dict:
    assert proc.stdout is not None
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("unexpected EOF from blood-mcp-guard")
    return json.loads(line.decode("utf-8"))


def demo_modern() -> None:
    print("=== 1. Modern Stateless Handshake (2026-07-28) ===")
    proc = subprocess.Popen(
        [str(BIN), "--preset", "all"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        # server/discover (no initialize required)
        send(proc, {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": MODERN_META}})
        disc = recv(proc)["result"]
        assert disc["resultType"] == "complete"
        assert "2026-07-28" in disc["supportedVersions"]
        assert "blood.mcp.guard/v1" in disc["capabilities"].get("extensions", {})
        print(f"  discover: supportedVersions={disc['supportedVersions']} ttlMs={disc['ttlMs']} extensions={list(disc['capabilities']['extensions'].keys())}")

        # tools/list
        send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": MODERN_META}})
        tools = recv(proc)["result"]["tools"]
        print(f"  tools/list: {len(tools)} tools ({', '.join(t['name'] for t in tools)})")

        # tools/call echo
        receipts = []
        send(proc, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "hello from MCP client"}, "_meta": MODERN_META},
        })
        r_echo = recv(proc)["result"]
        receipts.append(r_echo["_meta"]["io.blood-mcp-guard/receipt"])
        print(f"  echo: {r_echo['content'][0]['text']} (receipt seq={receipts[-1]['seq']}, hash={receipts[-1]['receipt_sha256'][:12]}...)")

        # tools/call guard_check (blocking SSRF + secret param)
        send(proc, {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "guard_check",
                "arguments": {"url": "http://169.254.169.254/latest/meta-data/?api_key=sk_secret_demo"},
                "_meta": MODERN_META,
            },
        })
        r_guard = recv(proc)["result"]
        receipts.append(r_guard["_meta"]["io.blood-mcp-guard/receipt"])
        g_body = json.loads(r_guard["content"][0]["text"])
        assert g_body["allowed"] is False
        assert "sk_secret_demo" not in r_guard["content"][0]["text"]
        print(f"  guard_check: allowed={g_body['allowed']} score={g_body['score']} rules={[f['rule'] for f in g_body['findings']]}")

        # tools/call batch_call with progressToken + dedupe
        meta_prog = dict(MODERN_META, progressToken="demo-batch-1")
        send(proc, {
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "batch_call",
                "arguments": {
                    "calls": [
                        {"tool": "echo", "arguments": {"text": "dup"}},
                        {"tool": "echo", "arguments": {"text": "dup"}},
                        {"tool": "noop", "arguments": {}},
                    ],
                    "dedupe": True,
                },
                "_meta": meta_prog,
            },
        })
        progress_events = []
        while True:
            msg = recv(proc)
            if msg.get("method") == "notifications/progress":
                progress_events.append(msg["params"])
            else:
                r_batch = msg["result"]
                break
        receipts.append(r_batch["_meta"]["io.blood-mcp-guard/receipt"])
        b_body = json.loads(r_batch["content"][0]["text"])
        assert b_body["executed"] == 2 and b_body["deduped"] == 1
        print(f"  batch_call: total={b_body['total']} executed={b_body['executed']} deduped={b_body['deduped']} progress_frames={len(progress_events)}")

        # blood/capabilities extension
        send(proc, {"jsonrpc": "2.0", "id": 6, "method": "blood/capabilities", "params": {"_meta": MODERN_META}})
        caps = recv(proc)["result"]
        print(f"  blood/capabilities: allow_effects={caps['allow_effects']} tools={len(caps['tools'])}")

        # receipt_verify offline chain check
        send(proc, {
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "receipt_verify", "arguments": {"receipts": receipts}, "_meta": MODERN_META},
        })
        r_ver = recv(proc)["result"]
        v_body = json.loads(r_ver["content"][0]["text"])
        assert v_body["valid"] is True and v_body["checked"] == 3
        print(f"  receipt_verify: valid={v_body['valid']} checked={v_body['checked']} reason={v_body['reason']}")
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=5)


def demo_legacy() -> None:
    print("\n=== 2. Legacy Handshake (2024-11-05) ===")
    proc = subprocess.Popen(
        [str(BIN), "--preset", "bench"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        send(proc, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1.0"}},
        })
        init_res = recv(proc)["result"]
        assert "resultType" not in init_res
        print(f"  initialize: negotiated={init_res['protocolVersion']} server={init_res['serverInfo']['name']}")

        send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        send(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        ping_res = recv(proc)
        assert ping_res["id"] == 2 and "result" in ping_res
        print("  ping: ok")

        send(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        list_res = recv(proc)["result"]
        assert "ttlMs" not in list_res
        print(f"  tools/list: {len(list_res['tools'])} tools")

        send(proc, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "noop", "arguments": {}}})
        call_res = recv(proc)["result"]
        assert call_res["content"][0]["text"] == '{"ok":true}'
        print(f"  noop: {call_res['content'][0]['text']}")
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=5)


if __name__ == "__main__":
    if not BIN.exists():
        print(f"error: compiled binary not found at {BIN}", file=sys.stderr)
        sys.exit(1)
    demo_modern()
    demo_legacy()
    print("\nALL HANDSHAKE CHECKS PASSED.")
