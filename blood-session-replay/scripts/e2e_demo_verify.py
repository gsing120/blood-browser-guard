#!/usr/bin/env python3
"""End-to-end verification for blood-session-replay (Stage 09 & Stage 10).

Proves:
1. Live `bin/blood-session-replay serve` on localhost with fresh temp data-dir.
2. Consent gate: 0 beacons / 0 sessions before Accept; POST /v1/ingest with consent!=granted -> 403.
3. Real headless browser (`blood-browser run`) against `http://127.0.0.1:<port>/demo`:
   - Grants consent, types synthetic password/email/card, toggles pricing (DOM mut),
     clicks Add to Cart (`click_cta`), clicks broken button 4x rapidly (rage + dead click),
     scrolls, and flushes.
4. Masking proof: zero secret password/email/card substrings anywhere in API JSON or raw `.bsr` files.
5. Heatmaps, frustration, funnels, gzip ingest, replay player sandbox check, GDPR DELETE -> 404.
6. Live `bin/blood-session-replay mcp` dual-protocol (`2026-07-28` + `2024-11-05`) queries.
"""
import gzip
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin", "blood-session-replay")
WEB_DIR = os.path.join(ROOT, "web")
BLOOD_BROWSER = "/home/hatch/workspace/tools/blood-browser/bin/blood-browser"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def clean_local_env() -> dict:
    return {
        k: v for k, v in os.environ.items()
        if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")
    }


def http_req(url: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with OPENER.open(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def wait_health(base: str, timeout: float = 10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            code, data = http_req(base + "/health")
            if code == 200:
                return json.loads(data.decode("utf-8"))
        except Exception:
            pass
        time.sleep(0.05)
    raise RuntimeError("Server did not become healthy in time")


def main() -> int:
    if not os.path.exists(BIN):
        print(f"FAIL: binary not found at {BIN}", file=sys.stderr)
        return 1

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    tmpdir = tempfile.mkdtemp(prefix="bsr_e2e_")
    data_dir = os.path.join(tmpdir, "data")

    proc = subprocess.Popen(
        [BIN, "serve", "--host", "127.0.0.1", "--port", str(port),
         "--data-dir", data_dir, "--assets-dir", WEB_DIR, "--codec", "zstd"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        health = wait_health(base)
        assert health["status"] == "ok" and health["retention"] == "forever", f"bad health: {health}"
        print(f"[1/7] Health OK on {base} (retention={health['retention']}, codec={health['codec']})")

        # Verify player HTML has strict iframe sandbox (no allow-scripts)
        code, player_html = http_req(base + "/")
        assert code == 200
        player_txt = player_html.decode("utf-8")
        assert '<iframe id="replay-frame" sandbox="allow-same-origin"' in player_txt
        for line in player_txt.splitlines():
            if "<iframe" in line:
                assert "allow-scripts" not in line and "allow-forms" not in line and "allow-top-navigation" not in line
        print("[2/7] Replay player HTML verified (strict sandbox=\"allow-same-origin\", no allow-scripts)")

        # Verify server-side consent gate (403) and path-traversal rejection (400)
        pending_payload = json.dumps({
            "v": 1, "project": "demo", "session_id": "s_pending_e2e",
            "consent": "pending", "events": []
        }).encode("utf-8")
        code, _ = http_req(base + "/v1/ingest", "POST", pending_payload, {"Content-Type": "application/json"})
        assert code == 403, f"expected 403 for pending consent, got {code}"

        bad_id_payload = json.dumps({
            "v": 1, "project": "demo", "session_id": "../escape",
            "consent": "granted", "events": []
        }).encode("utf-8")
        code, _ = http_req(base + "/v1/ingest", "POST", bad_id_payload, {"Content-Type": "application/json"})
        assert code == 400, f"expected 400 for traversal session_id, got {code}"
        print("[3/7] Server-side consent gate (403) & ID traversal gate (400) verified")

        # Real headless browser test via blood-browser run
        secret_pwd = "MyUltraSecretPwd99"
        secret_email = "synthetic.user@example.org"
        secret_card = "4111-2222-3333-4444"

        bb_script = os.path.join(tmpdir, "e2e_browser.js")
        with open(bb_script, "w", encoding="utf-8") as f:
            f.write(f"""
await page.goto("{base}/demo");
await page.wait({{ ms: 250 }});

// 1. Before consent: must be pending, not active, zero sessionStorage key, zero cookies, zero server sessions
const preState = await page.evaluate(async () => {{
  const r = await fetch("/v1/sessions");
  const j = await r.json();
  return {{
    st: window.bsr ? window.bsr("state") : null,
    sid: window.sessionStorage.getItem("bsr_sid"),
    cookies: document.cookie,
    serverSessions: j.count
  }};
}});

// 2. Grant consent
await page.click("#btn-accept");
await page.wait({{ ms: 150 }});

// 3. Type sensitive synthetic values into masked form (fires real DOM input events)
await page.fill("#inp-email", "{secret_email}");
await page.fill("#inp-card", "{secret_card}");
await page.evaluate(() => {{
  const pw = document.getElementById("inp-pass");
  pw.value = "{secret_pwd}";
  pw.dispatchEvent(new Event("input", {{ bubbles: true }}));
}});
await page.wait({{ ms: 100 }});

// 4. Trigger DOM mutations & custom funnel events
await page.click("#btn-annual");
await page.click("#btn-add-cart");
await page.click("#btn-faq-1");
await page.wait({{ ms: 100 }});

// 5. Trigger rage click + dead click (4 rapid clicks on broken button, then wait >1s dead_wait_ms)
for (let i = 0; i < 4; i++) {{
  await page.click("#broken-cta");
  await page.wait({{ ms: 80 }});
}}
await page.wait({{ ms: 1150 }});

// 6. Scroll down page and wait for settle
await page.evaluate(() => {{
  window.scrollTo(0, 1200);
  window.dispatchEvent(new Event("scroll"));
}});
await page.wait({{ ms: 300 }});

// 7. Flush buffered events and capture session ID
const postState = await page.evaluate(() => {{
  window.bsr("flush");
  return window.bsr("state");
}});
await page.wait({{ ms: 400 }});

// 8. Revoke consent: must stop recording and clear sessionStorage
await page.click("#btn-revoke");
await page.wait({{ ms: 100 }});
const revokeState = await page.evaluate(() => ({{
  st: window.bsr ? window.bsr("state") : null,
  sid: window.sessionStorage.getItem("bsr_sid"),
  cookies: document.cookie
}}));
return {{ preState, postState, revokeState }};
""")

        bb_res = subprocess.run(
            [BLOOD_BROWSER, "run", bb_script, "--allow-private-networks"],
            capture_output=True, text=True, timeout=45, env=clean_local_env(),
        )
        assert bb_res.returncode == 0, f"blood-browser failed:\nSTDOUT:\n{bb_res.stdout}\nSTDERR:\n{bb_res.stderr}"

        bb_out = json.loads(bb_res.stdout.strip())
        pre_state = bb_out.get("preState")
        post_state = bb_out.get("postState")
        revoke_state = bb_out.get("revokeState")
        assert pre_state and pre_state["st"]["consent"] == "pending" and pre_state["st"]["active"] is False and pre_state["sid"] is None and pre_state["cookies"] == "" and pre_state["serverSessions"] == 0, f"bad pre_state: {pre_state}"
        assert post_state and post_state["consent"] == "granted" and post_state["active"] is True and post_state["session_id"], f"bad post_state: {post_state}"
        assert revoke_state and revoke_state["st"]["consent"] == "denied" and revoke_state["st"]["active"] is False and revoke_state["sid"] is None and revoke_state["cookies"] == "", f"bad revoke_state: {revoke_state}"
        live_sid = post_state["session_id"]
        print(f"[4/7] Real blood-browser E2E capture + consent revoke OK (session_id={live_sid})")

        # Verify session stored, masked, and frustration detected
        code, det_bytes = http_req(f"{base}/v1/sessions/{live_sid}")
        assert code == 200, f"expected 200 for live session {live_sid}, got {code}"
        det_str = det_bytes.decode("utf-8")
        det = json.loads(det_str)
        assert det["summary"]["rage_clicks"] >= 1, f"expected rage_clicks >= 1, got {det['summary']}"
        assert det["summary"]["dead_clicks"] >= 1, f"expected dead_clicks >= 1, got {det['summary']}"
        assert det["summary"]["max_scroll_depth_pct"] > 30, f"expected scroll depth > 30%, got {det['summary']}"

        # Strict masking check across API JSON AND raw .bsr bytes on disk
        for secret in (secret_pwd, secret_email, secret_card, "4111-1111-1111-1111"):
            assert secret not in det_str, f"LEAK in API JSON: {secret}"
        bsr_path = os.path.join(data_dir, "sessions", f"{live_sid}.bsr")
        with open(bsr_path, "rb") as bf:
            raw_disk = bf.read()
        for secret in (secret_pwd, secret_email, secret_card):
            assert secret.encode("utf-8") not in raw_disk, f"LEAK in raw .bsr: {secret}"
        print(f"[5/7] Masking & frustration proof OK (events={det['summary']['event_count']}, rage={det['summary']['rage_clicks']}, dead={det['summary']['dead_clicks']}, zero PII leaked)")

        # Verify gzip-compressed ingest + heatmaps + funnel
        gz_batch = {
            "v": 1, "project": "demo", "session_id": "s_gzip_e2e_01",
            "page_id": "p_gz01", "seq": 1, "sent_at_ms": int(time.time() * 1000),
            "url_path": "/demo?api_key=sk_secret_999",
            "viewport": {"w": 1280, "h": 720, "dpr": 1.0},
            "doc": {"w": 1280, "h": 2400},
            "consent": "granted", "mask_mode": "balanced", "synthetic": True,
            "events": [
                {"t": 0, "k": "scroll", "scroll_y": 1400, "depth_pct": 88, "doc_h": 2400, "vp_h": 720},
                {"t": 100, "k": "custom", "name": "view_pricing"},
                {"t": 200, "k": "click", "x": 400, "y": 300, "nx": 3125, "ny": 1250, "page_y": 300, "doc_h": 2400, "target_id": 9, "tag": "button", "selector": "button#btn-add-cart", "interactive": True},
                {"t": 250, "k": "custom", "name": "click_cta"},
            ]
        }
        gz_body = gzip.compress(json.dumps(gz_batch).encode("utf-8"))
        code, _ = http_req(base + "/v1/ingest", "POST", gz_body, {
            "Content-Type": "application/json", "Content-Encoding": "gzip"
        })
        assert code == 202, f"expected 202 for gzip ingest, got {code}"

        _, chm_b = http_req(base + "/v1/heatmaps/click?path=/demo&grid=48")
        chm = json.loads(chm_b.decode("utf-8"))
        assert chm["total_clicks"] >= 4 and chm["sessions_counted"] >= 2

        _, shm_b = http_req(base + "/v1/heatmaps/scroll?path=/demo")
        shm = json.loads(shm_b.decode("utf-8"))
        assert shm["sessions_counted"] >= 2 and len(shm["reach_pct"]) == 101

        _, fun_b = http_req(base + "/v1/funnels", "POST", json.dumps({
            "steps": ["/demo", "custom:view_pricing", "custom:click_cta"]
        }).encode("utf-8"), {"Content-Type": "application/json"})
        fun = json.loads(fun_b.decode("utf-8"))
        assert fun["steps"][2]["sessions"] >= 2
        print(f"[6/7] Gzip ingest, click heatmap ({chm['total_clicks']} clicks), scroll heatmap ({shm['sessions_counted']} sessions), and funnel OK")

        # Verify live dual-protocol Blood MCP over stdio against data_dir
        # 1) Modern 2026-07-28 stateless server/discover + tools/list + tools/call
        modern_meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
        mcp_modern_reqs = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": modern_meta}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": modern_meta}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "storage_stats", "arguments": {}, "_meta": modern_meta}}),
        ]) + "\n"
        mcp_mod = subprocess.run(
            [BIN, "mcp", "--data-dir", data_dir],
            input=mcp_modern_reqs, capture_output=True, text=True, timeout=10,
        )
        assert mcp_mod.returncode == 0, f"Modern MCP failed: {mcp_mod.stderr}"
        mod_lines = [json.loads(l) for l in mcp_mod.stdout.splitlines() if l.strip()]
        assert len(mod_lines) == 3 and "2026-07-28" in mcp_mod.stdout and "list_sessions" in mcp_mod.stdout and "forever" in mcp_mod.stdout, f"bad modern MCP: {mcp_mod.stdout}"

        # 2) Legacy 2024-11-05 initialize + tools/call
        mcp_reqs = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_sessions", "arguments": {"path": "/demo"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_click_heatmap", "arguments": {"path": "/demo"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "list_frustration", "arguments": {"path": "/demo", "kind": "rage"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "query_funnel", "arguments": {"steps": ["/demo", "custom:view_pricing", "custom:click_cta"]}}}),
            json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "storage_stats", "arguments": {}}}),
        ]) + "\n"
        mcp_res = subprocess.run(
            [BIN, "mcp", "--data-dir", data_dir],
            input=mcp_reqs, capture_output=True, text=True, timeout=10,
        )
        assert mcp_res.returncode == 0, f"Legacy MCP failed: {mcp_res.stderr}"
        mcp_lines = [json.loads(l) for l in mcp_res.stdout.splitlines() if l.strip()]
        assert len(mcp_lines) == 6, f"expected 6 legacy MCP responses, got {len(mcp_lines)}: {mcp_res.stdout}"
        assert "button#broken-cta" in mcp_res.stdout and "forever" in mcp_res.stdout
        assert secret_pwd not in mcp_res.stdout and secret_email not in mcp_res.stdout and secret_card not in mcp_res.stdout

        # Verify GDPR DELETE erases live_sid and returns 404
        code, _ = http_req(f"{base}/v1/sessions/{live_sid}", "DELETE")
        assert code == 200
        code, _ = http_req(f"{base}/v1/sessions/{live_sid}", "GET")
        assert code == 404
        assert not os.path.exists(bsr_path), ".bsr file still on disk after GDPR DELETE!"
        print("[7/7] Live Blood MCP dual-protocol queries + GDPR DELETE erasure verified OK")
        print("E2E_DEMO_VERIFY: ALL PASSED")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
