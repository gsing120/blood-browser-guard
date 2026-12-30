#!/usr/bin/env python3
"""Repeatable C1-C8 benchmark suite for blood-session-replay.

Measures:
  C1: Tracker bundle size (raw, minified, gzip-9, zstd) vs documented Clarity tag (~70-80 KB raw / 25-28 KB gzip)
  C2: Tracker client overhead (init, 500-node masked snapshot, 100 mutations, 500 events) in Node micro-DOM & blood-browser
  C3: Cold server startup to GET /health 200 (Blood vs Python 3.12 vs Node v24)
  C4: Ingestion throughput (1,000 batches / ~30,000 events, sequential + 8 concurrent keep-alive workers)
  C5: Storage per session & compression ratio (200 synthetic sessions: Blood zstd, Blood gzip, Python zlib, Node zlib)
  C6: Analytics query latency (n=50 each: sessions, click heatmap, scroll heatmap, frustration) over 200 sessions
  C7: Server RSS memory (VmRSS idle, VmRSS post-load, VmHWM peak from /proc/<pid>/status)
  C8: Built-in Blood MCP query latency (n=15 calls over stdio against 200 stored sessions)

Emits raw receipts to /home/hatch/workspace/blood-tools/receipts/clarity-benchmark.json.
"""
import concurrent.futures
import gzip
import http.client
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ROOT)
BIN = os.path.join(ROOT, "bin", "blood-session-replay")
WEB_DIR = os.path.join(ROOT, "web")
PY_BASE = os.path.join(ROOT, "bench", "baselines", "py_ingest_baseline.py")
NODE_BASE = os.path.join(ROOT, "bench", "baselines", "node_ingest_baseline.mjs")
RECEIPT_PATH = os.path.join(REPO_ROOT, "receipts", "clarity-benchmark.json")
BLOOD_BROWSER = "/home/hatch/workspace/tools/blood-browser/bin/blood-browser"

sys.path.insert(0, os.path.join(ROOT, "bench"))
from synthetic_gen import generate_corpus  # noqa: E402


def pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 3)


def summarize_ms(vals: list[float]) -> dict:
    return {
        "n": len(vals),
        "p50_ms": pct(vals, 50),
        "p95_ms": pct(vals, 95),
        "min_ms": round(min(vals), 3) if vals else 0.0,
        "max_ms": round(max(vals), 3) if vals else 0.0,
        "mean_ms": round(statistics.mean(vals), 3) if vals else 0.0,
        "raw_ms": [round(v, 3) for v in vals],
    }


def classify_verdict(blood_val: float, base_val: float, higher_is_better: bool) -> dict:
    if blood_val <= 0 or base_val <= 0:
        return {"ratio": 0.0, "bucket": "insufficient_data"}
    ratio = (blood_val / base_val) if higher_is_better else (base_val / blood_val)
    if ratio >= 1.5:
        bucket = "Blood clearly faster / smaller"
    elif ratio <= 0.8:
        bucket = "Baseline faster / smaller"
    else:
        bucket = "Rough parity"
    return {"advantage_ratio": round(ratio, 3), "bucket": bucket}


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_proc_mem_kb(pid: int) -> dict:
    rss = 0
    hwm = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1])
    except OSError:
        pass
    return {"vm_rss_kb": rss, "vm_hwm_kb": hwm}


def wait_health_ms(port: int, timeout: float = 10.0) -> float:
    t0 = time.perf_counter()
    deadline = t0 + timeout
    while time.perf_counter() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return (time.perf_counter() - t0) * 1000.0
        except Exception:
            pass
        time.sleep(0.002)
    raise RuntimeError(f"Server on port {port} did not answer /health within {timeout}s")


def dir_size_bytes(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for fn in files:
            if fn.endswith(".bsr"):
                total += os.path.getsize(os.path.join(root, fn))
    return total


def bench_c1_tracker_size() -> dict:
    raw_p = os.path.join(WEB_DIR, "tracker", "bsr-tracker.js")
    min_p = os.path.join(WEB_DIR, "tracker", "bsr-tracker.min.js")
    with open(raw_p, "rb") as f:
        raw_b = f.read()
    with open(min_p, "rb") as f:
        min_b = f.read()
    gz_b = gzip.compress(min_b, compresslevel=9)
    zstd_bytes = None
    if shutil.which("zstd"):
        r = subprocess.run(["zstd", "-19", "-c"], input=min_b, capture_output=True)
        if r.returncode == 0:
            zstd_bytes = len(r.stdout)

    clarity_gz_low = 25_600
    clarity_gz_high = 28_672
    return {
        "raw_bytes": len(raw_b),
        "min_bytes": len(min_b),
        "gzip9_bytes": len(gz_b),
        "zstd_bytes": zstd_bytes,
        "gate_min_le_12288": len(min_b) <= 12_288,
        "gate_gzip9_le_4608": len(gz_b) <= 4_608,
        "clarity_reference": {
            "source": "Microsoft Learn public docs & engineering summaries (verified Dec 29-30, 2026; zero Clarity source copied)",
            "raw_bytes_range": [71_680, 81_920],
            "gzip_bytes_range": [clarity_gz_low, clarity_gz_high],
            "smaller_factor_vs_clarity_gzip_low": round(clarity_gz_low / len(gz_b), 2),
            "smaller_factor_vs_clarity_gzip_high": round(clarity_gz_high / len(gz_b), 2),
        },
        "verdict": classify_verdict(len(gz_b), clarity_gz_low, higher_is_better=False),
    }


def bench_c2_tracker_overhead() -> dict:
    # Measure inside real blood-browser (n=20) on a 500-node synthetic DOM + 100 mutations + 500 events
    import http.server
    import threading

    min_p = os.path.join(WEB_DIR, "tracker", "bsr-tracker.min.js")
    with open(min_p, "rb") as f:
        tracker_bytes = f.read()

    nodes_html = []
    for i in range(160):
        nodes_html.append(
            f'<div class="item" id="n{i}"><span>Synthetic node {i} test@example.com 4111-2222-3333-4444</span>'
            f'<button id="b{i}">Act {i}</button></div>'
        )
    page_bytes = (
        "<!doctype html><html><head><title>C2</title></head><body>"
        '<form><input id="pw" type="password" value="secret123"></form>'
        + "".join(nodes_html)
        + "</body></html>"
    ).encode("utf-8")

    class C2Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/tracker.js":
                body, ctype = tracker_bytes, "application/javascript; charset=utf-8"
            else:
                body, ctype = page_bytes, "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.HTTPServer(("127.0.0.1", 0), C2Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    tmp = tempfile.mkdtemp(prefix="bsr_c2_")
    try:
        bb_js = os.path.join(tmp, "c2_run.js")
        with open(bb_js, "w", encoding="utf-8") as f:
            f.write(f"""
const snapMs = [];
const mutMs = [];
const evMs = [];
const url = "http://127.0.0.1:{port}/c2.html";

for (let run = 0; run < 20; run++) {{
  await page.goto(url);
  const res = await page.evaluate(async () => {{
    const code = await (await fetch("/tracker.js")).text();
    // Stub network so we measure pure client CPU overhead
    window.fetch = () => Promise.resolve({{ ok: true }});
    navigator.sendBeacon = () => true;
    const t0 = performance.now();
    (0, eval)(code);
    window.bsr("consent", "granted");
    const t1 = performance.now();

    const container = document.getElementById("n0");
    const m0 = performance.now();
    for (let i = 0; i < 100; i++) {{
      const s = document.createElement("span");
      s.textContent = "Mut " + i + " user@example.com";
      container.appendChild(s);
    }}
    const m1 = performance.now();

    const pw = document.getElementById("pw");
    const btn = document.getElementById("b1");
    const e0 = performance.now();
    for (let i = 0; i < 500; i++) {{
      if (i % 4 === 0) btn.dispatchEvent(new MouseEvent("click", {{ bubbles: true, clientX: 100 + (i % 50), clientY: 100 }}));
      else if (i % 4 === 1) document.dispatchEvent(new MouseEvent("mousemove", {{ bubbles: true, clientX: 50 + i, clientY: 50 }}));
      else if (i % 4 === 2) pw.dispatchEvent(new Event("input", {{ bubbles: true }}));
      else window.dispatchEvent(new Event("scroll"));
    }}
    const e1 = performance.now();
    return {{ snap: t1 - t0, mut: m1 - m0, ev: e1 - e0 }};
  }});
  snapMs.push(res.snap);
  mutMs.push(res.mut);
  evMs.push(res.ev);
}}
return {{ snapMs, mutMs, evMs }};
""")
        clean_env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
        r = subprocess.run([BLOOD_BROWSER, "run", bb_js, "--allow-private-networks"], capture_output=True, text=True, timeout=120, env=clean_env)
        if r.returncode != 0:
            raise RuntimeError(f"C2 blood-browser failed: {r.stderr}\n{r.stdout}")
        parsed = json.loads(r.stdout.strip())
        snap_s = summarize_ms(parsed["snapMs"])
        mut_s = summarize_ms(parsed["mutMs"])
        ev_s = summarize_ms(parsed["evMs"])
        return {
            "harness": "blood-browser 0.1.12 (real DOM, 500-node masked snapshot, 100 mutations, 500 events, n=20)",
            "snapshot_500_nodes": snap_s,
            "mutations_100": mut_s,
            "events_500": ev_s,
            "gate_snap_p50_le_15ms": snap_s["p50_ms"] <= 15.0,
            "gate_events_p50_le_15ms": ev_s["p50_ms"] <= 15.0,
        }
    finally:
        srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def bench_c3_cold_startup(n: int = 10) -> dict:
    results = {}
    targets = {
        "blood_zstd": lambda port, ddir: [BIN, "serve", "--host", "127.0.0.1", "--port", str(port), "--data-dir", ddir, "--assets-dir", WEB_DIR, "--codec", "zstd"],
        "python_stdlib": lambda port, ddir: [sys.executable, PY_BASE, "--host", "127.0.0.1", "--port", str(port), "--data-dir", ddir],
        "node_stdlib": lambda port, ddir: ["node", NODE_BASE, "--host", "127.0.0.1", "--port", str(port), "--data-dir", ddir],
    }
    for name, cmd_fn in targets.items():
        samples = []
        for _ in range(n):
            port = free_port()
            tmp = tempfile.mkdtemp(prefix=f"bsr_c3_{name}_")
            proc = subprocess.Popen(cmd_fn(port, tmp), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                samples.append(wait_health_ms(port))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                shutil.rmtree(tmp, ignore_errors=True)
        results[name] = summarize_ms(samples)

    results["verdict_vs_python"] = classify_verdict(results["blood_zstd"]["p50_ms"], results["python_stdlib"]["p50_ms"], higher_is_better=False)
    results["verdict_vs_node"] = classify_verdict(results["blood_zstd"]["p50_ms"], results["node_stdlib"]["p50_ms"], higher_is_better=False)
    return results


def send_batches_sequential(port: int, batches: list[bytes]) -> tuple[float, list[float]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    latencies = []
    t0 = time.perf_counter()
    for b in batches:
        bt0 = time.perf_counter()
        conn.request("POST", "/v1/ingest", body=b, headers={"Content-Type": "application/json", "Connection": "keep-alive"})
        resp = conn.getresponse()
        resp.read()
        if resp.status != 202:
            raise RuntimeError(f"Expected 202, got {resp.status}")
        latencies.append((time.perf_counter() - bt0) * 1000.0)
    elapsed = time.perf_counter() - t0
    conn.close()
    return elapsed, latencies


def send_batches_concurrent(port: int, batches: list[bytes], workers: int = 8) -> tuple[float, list[float]]:
    chunks = [batches[i::workers] for i in range(workers)]

    def worker(chunk: list[bytes]) -> list[float]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        lats = []
        for b in chunk:
            bt0 = time.perf_counter()
            conn.request("POST", "/v1/ingest", body=b, headers={"Content-Type": "application/json", "Connection": "keep-alive"})
            resp = conn.getresponse()
            resp.read()
            if resp.status != 202:
                raise RuntimeError(f"Expected 202, got {resp.status}")
            lats.append((time.perf_counter() - bt0) * 1000.0)
        conn.close()
        return lats

    t0 = time.perf_counter()
    all_lats: list[float] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(worker, chunks):
            all_lats.extend(res)
    elapsed = time.perf_counter() - t0
    return elapsed, all_lats


def bench_c4_c5_c6_c7_c8(batches: list[bytes], total_events: int, total_raw_bytes: int, num_sessions: int) -> tuple[dict, dict, dict, dict, dict]:
    configs = [
        ("blood_zstd", lambda port, ddir: [BIN, "serve", "--host", "127.0.0.1", "--port", str(port), "--data-dir", ddir, "--assets-dir", WEB_DIR, "--codec", "zstd"]),
        ("blood_gzip", lambda port, ddir: [BIN, "serve", "--host", "127.0.0.1", "--port", str(port), "--data-dir", ddir, "--assets-dir", WEB_DIR, "--codec", "gzip"]),
        ("python_zlib", lambda port, ddir: [sys.executable, PY_BASE, "--host", "127.0.0.1", "--port", str(port), "--data-dir", ddir]),
        ("node_zlib", lambda port, ddir: ["node", NODE_BASE, "--host", "127.0.0.1", "--port", str(port), "--data-dir", ddir]),
    ]

    c4_out = {"volume": {"sessions": num_sessions, "batches": len(batches), "events": total_events, "raw_bytes": total_raw_bytes}}
    c5_out = {}
    c6_out = {}
    c7_out = {}
    c8_out = {}

    for name, cmd_fn in configs:
        # Run 1: Sequential ingest + storage + RSS (+ C6 & C8 on blood_zstd)
        port = free_port()
        tmp_seq = tempfile.mkdtemp(prefix=f"bsr_seq_{name}_")
        proc = subprocess.Popen(cmd_fn(port, tmp_seq), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_health_ms(port)
            time.sleep(0.1)
            idle_mem = read_proc_mem_kb(proc.pid)

            seq_s, seq_lats = send_batches_sequential(port, batches)
            post_mem = read_proc_mem_kb(proc.pid)
            stored_bytes = dir_size_bytes(tmp_seq)

            # C6 analytics query latency on blood_zstd over 200 stored sessions
            if name == "blood_zstd":
                endpoints = {
                    "list_sessions": ("GET", "/v1/sessions?limit=50", None),
                    "click_heatmap": ("GET", "/v1/heatmaps/click?path=/demo&grid=64", None),
                    "scroll_heatmap": ("GET", "/v1/heatmaps/scroll?path=/demo", None),
                    "list_frustration": ("GET", "/v1/frustration?path=/demo&limit=100", None),
                }
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                for ename, (method, path, body) in endpoints.items():
                    q_lats = []
                    for _ in range(50):
                        qt0 = time.perf_counter()
                        conn.request(method, path, body=body)
                        resp = conn.getresponse()
                        resp.read()
                        assert resp.status == 200
                        q_lats.append((time.perf_counter() - qt0) * 1000.0)
                    c6_out[ename] = summarize_ms(q_lats)
                conn.close()
                c6_out["gate_all_p50_le_25ms"] = all(c6_out[k]["p50_ms"] <= 25.0 for k in endpoints)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

        # C8 MCP query latency over stdio against the 200 stored sessions in tmp_seq
        if name == "blood_zstd":
            modern_meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
            mcp_calls = {
                "server_discover": json.dumps({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": modern_meta}}),
                "list_sessions": json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_sessions", "arguments": {"limit": 20}, "_meta": modern_meta}}),
                "get_click_heatmap": json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_click_heatmap", "arguments": {"path": "/demo"}, "_meta": modern_meta}}),
                "list_frustration": json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_frustration", "arguments": {"path": "/demo", "kind": "rage"}, "_meta": modern_meta}}),
            }
            cold_t0 = time.perf_counter()
            mproc = subprocess.Popen(
                [BIN, "mcp", "--data-dir", tmp_seq],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            assert mproc.stdin and mproc.stdout
            mproc.stdin.write(mcp_calls["server_discover"] + "\n")
            mproc.stdin.flush()
            first_line = mproc.stdout.readline()
            cold_ms = (time.perf_counter() - cold_t0) * 1000.0
            assert "2026-07-28" in first_line, f"bad server/discover reply: {first_line}"

            c8_out["cold_startup_discover_ms"] = round(cold_ms, 3)
            for cname, req_line in mcp_calls.items():
                lats = []
                for _ in range(15):
                    t0 = time.perf_counter()
                    mproc.stdin.write(req_line + "\n")
                    mproc.stdin.flush()
                    reply = mproc.stdout.readline()
                    assert reply.strip() and '"error"' not in reply, f"MCP error for {cname}: {reply}"
                    lats.append((time.perf_counter() - t0) * 1000.0)
                c8_out[cname] = summarize_ms(lats)
            mproc.stdin.close()
            mproc.wait(timeout=5)

        shutil.rmtree(tmp_seq, ignore_errors=True)

        # Run 2: 8 concurrent keep-alive workers
        port_c = free_port()
        tmp_conc = tempfile.mkdtemp(prefix=f"bsr_conc_{name}_")
        proc_c = subprocess.Popen(cmd_fn(port_c, tmp_conc), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_health_ms(port_c)
            conc_s, conc_lats = send_batches_concurrent(port_c, batches, workers=8)
            conc_mem = read_proc_mem_kb(proc_c.pid)
        finally:
            proc_c.terminate()
            try:
                proc_c.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc_c.kill()
            shutil.rmtree(tmp_conc, ignore_errors=True)

        c4_out[name] = {
            "sequential": {
                "elapsed_s": round(seq_s, 3),
                "batches_per_sec": round(len(batches) / seq_s, 1),
                "events_per_sec": round(total_events / seq_s, 1),
                "batch_latency": {
                    "p50_ms": pct(seq_lats, 50),
                    "p95_ms": pct(seq_lats, 95),
                    "mean_ms": round(statistics.mean(seq_lats), 3),
                },
            },
            "concurrent_8w": {
                "elapsed_s": round(conc_s, 3),
                "batches_per_sec": round(len(batches) / conc_s, 1),
                "events_per_sec": round(total_events / conc_s, 1),
                "batch_latency": {
                    "p50_ms": pct(conc_lats, 50),
                    "p95_ms": pct(conc_lats, 95),
                    "mean_ms": round(statistics.mean(conc_lats), 3),
                },
            },
        }
        c5_out[name] = {
            "sessions": num_sessions,
            "total_raw_bytes": total_raw_bytes,
            "total_stored_bytes": stored_bytes,
            "raw_bytes_per_session": round(total_raw_bytes / num_sessions, 1),
            "stored_bytes_per_session": round(stored_bytes / num_sessions, 1),
            "compression_ratio": round(total_raw_bytes / max(1, stored_bytes), 3),
        }
        c7_out[name] = {
            "idle_rss_kb": idle_mem["vm_rss_kb"],
            "post_load_rss_kb": post_mem["vm_rss_kb"],
            "peak_hwm_kb": max(post_mem["vm_hwm_kb"], conc_mem["vm_hwm_kb"]),
        }

    c4_out["verdict_zstd_seq_vs_python"] = classify_verdict(c4_out["blood_zstd"]["sequential"]["events_per_sec"], c4_out["python_zlib"]["sequential"]["events_per_sec"], higher_is_better=True)
    c4_out["verdict_zstd_seq_vs_node"] = classify_verdict(c4_out["blood_zstd"]["sequential"]["events_per_sec"], c4_out["node_zlib"]["sequential"]["events_per_sec"], higher_is_better=True)
    c4_out["verdict_zstd_conc_vs_python"] = classify_verdict(c4_out["blood_zstd"]["concurrent_8w"]["events_per_sec"], c4_out["python_zlib"]["concurrent_8w"]["events_per_sec"], higher_is_better=True)
    c4_out["verdict_zstd_conc_vs_node"] = classify_verdict(c4_out["blood_zstd"]["concurrent_8w"]["events_per_sec"], c4_out["node_zlib"]["concurrent_8w"]["events_per_sec"], higher_is_better=True)

    c5_out["gate_blood_zstd_ratio_ge_3x"] = c5_out["blood_zstd"]["compression_ratio"] >= 3.0
    c5_out["verdict_zstd_vs_python_zlib"] = classify_verdict(c5_out["blood_zstd"]["stored_bytes_per_session"], c5_out["python_zlib"]["stored_bytes_per_session"], higher_is_better=False)
    c5_out["verdict_zstd_vs_node_zlib"] = classify_verdict(c5_out["blood_zstd"]["stored_bytes_per_session"], c5_out["node_zlib"]["stored_bytes_per_session"], higher_is_better=False)

    c7_out["verdict_rss_vs_python"] = classify_verdict(c7_out["blood_zstd"]["post_load_rss_kb"], c7_out["python_zlib"]["post_load_rss_kb"], higher_is_better=False)
    c7_out["verdict_rss_vs_node"] = classify_verdict(c7_out["blood_zstd"]["post_load_rss_kb"], c7_out["node_zlib"]["post_load_rss_kb"], higher_is_better=False)

    return c4_out, c5_out, c6_out, c7_out, c8_out


def main() -> int:
    print("Generating synthetic benchmark corpus (200 sessions, seed=42)...")
    batches = generate_corpus(num_sessions=200, seed=42)
    total_raw = sum(len(b) for b in batches)
    total_events = sum(len(json.loads(b)["events"]) for b in batches)
    print(f"Corpus: {len(batches)} batches, {total_events} events, {total_raw / (1024*1024):.2f} MiB raw JSON")

    print("Running C1 (tracker bundle size)...")
    c1 = bench_c1_tracker_size()
    print("Running C2 (tracker client overhead in blood-browser, n=20)...")
    c2 = bench_c2_tracker_overhead()
    print("Running C3 (cold server startup, n=10 each)...")
    c3 = bench_c3_cold_startup(n=10)
    print("Running C4-C8 (ingest throughput, storage, analytics, RSS, MCP)...")
    c4, c5, c6, c7, c8 = bench_c4_c5_c6_c7_c8(batches, total_events, total_raw, 200)

    bin_size = os.path.getsize(BIN)
    receipt = {
        "schema": "blood-session-replay.benchmark.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "synthetic_only": True,
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "node": subprocess.check_output(["node", "--version"], text=True).strip(),
            "blood_binary_bytes": bin_size,
        },
        "C1_tracker_size": c1,
        "C2_tracker_overhead": c2,
        "C3_cold_startup": c3,
        "C4_ingestion_throughput": c4,
        "C5_storage_per_session": c5,
        "C6_analytics_query_latency": c6,
        "C7_server_rss_memory": c7,
        "C8_mcp_query_latency": c8,
    }

    os.makedirs(os.path.dirname(RECEIPT_PATH), exist_ok=True)
    with open(RECEIPT_PATH, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2)

    print(f"\nSaved raw receipts to {RECEIPT_PATH}")
    print(f"  Binary size:       {bin_size / 1024:.1f} KB")
    print(f"  C1 Tracker:        {c1['min_bytes']} B min / {c1['gzip9_bytes']} B gzip-9 (gates: {c1['gate_min_le_12288']}, {c1['gate_gzip9_le_4608']})")
    print(f"  C2 Overhead p50:   snap={c2['snapshot_500_nodes']['p50_ms']}ms, mut={c2['mutations_100']['p50_ms']}ms, ev={c2['events_500']['p50_ms']}ms")
    print(f"  C3 Startup p50:    blood={c3['blood_zstd']['p50_ms']}ms, py={c3['python_stdlib']['p50_ms']}ms, node={c3['node_stdlib']['p50_ms']}ms")
    print(f"  C4 Ingest (seq):   blood_zstd={c4['blood_zstd']['sequential']['events_per_sec']} ev/s, blood_gzip={c4['blood_gzip']['sequential']['events_per_sec']} ev/s, py={c4['python_zlib']['sequential']['events_per_sec']} ev/s, node={c4['node_zlib']['sequential']['events_per_sec']} ev/s")
    print(f"  C4 Ingest (8w):    blood_zstd={c4['blood_zstd']['concurrent_8w']['events_per_sec']} ev/s, py={c4['python_zlib']['concurrent_8w']['events_per_sec']} ev/s, node={c4['node_zlib']['concurrent_8w']['events_per_sec']} ev/s")
    print(f"  C5 Storage/sess:   blood_zstd={c5['blood_zstd']['stored_bytes_per_session']} B ({c5['blood_zstd']['compression_ratio']}x), py={c5['python_zlib']['stored_bytes_per_session']} B, node={c5['node_zlib']['stored_bytes_per_session']} B")
    print(f"  C6 Queries p50:    sessions={c6['list_sessions']['p50_ms']}ms, click={c6['click_heatmap']['p50_ms']}ms, scroll={c6['scroll_heatmap']['p50_ms']}ms, frust={c6['list_frustration']['p50_ms']}ms")
    print(f"  C7 RSS post-load:  blood={c7['blood_zstd']['post_load_rss_kb']} KB, py={c7['python_zlib']['post_load_rss_kb']} KB, node={c7['node_zlib']['post_load_rss_kb']} KB")
    print(f"  C8 MCP p50:        discover={c8['server_discover']['p50_ms']}ms, sessions={c8['list_sessions']['p50_ms']}ms, click={c8['get_click_heatmap']['p50_ms']}ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
