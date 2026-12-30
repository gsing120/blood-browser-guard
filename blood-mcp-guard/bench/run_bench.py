#!/usr/bin/env python3
"""Repeatable MCP benchmark suite: `blood-mcp-guard` vs Python & Node baselines.

Measures B1-B10 on the same machine with the exact same 6 generic tools:
- `blood_mcp_guard` (--release native binary, --preset bench)
- `blood_mcp_guard_no_receipts` (--release native binary, --preset bench --no-receipts)
- `py_mcp_baseline` (Python 3.12 zero-dep dual-protocol baseline)
- `node_mcp_baseline` (Node v24 zero-dep dual-protocol baseline)
- Real production Python anchors (`rattle-kit mcp`, `sf mcp`) where installed locally.

Saves raw sample arrays, p50/p95/min/max, RSS/HWM, and honest verdicts to
`receipts/mcp-benchmark.json`.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import pathlib
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone

BENCH_DIR = pathlib.Path(__file__).resolve().parent
REPO_DIR = BENCH_DIR.parent
WORKSPACE_DIR = REPO_DIR.parent
BLOOD_BIN = REPO_DIR / "bin" / "blood-mcp-guard"
PY_BASELINE = BENCH_DIR / "baselines" / "py_mcp_baseline.py"
NODE_BASELINE = BENCH_DIR / "baselines" / "node_mcp_baseline.mjs"
RECEIPT_OUT = WORKSPACE_DIR / "receipts" / "mcp-benchmark.json"

MODERN_META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}

DISCOVER_REQ = json.dumps(
    {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": MODERN_META}},
    separators=(",", ":"),
).encode("utf-8") + b"\n"

INIT_REQ = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1.0"}},
    },
    separators=(",", ":"),
).encode("utf-8") + b"\n"

INITIALIZED_NOTIF = b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'

TOOLS_LIST_REQ = json.dumps(
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": MODERN_META}},
    separators=(",", ":"),
).encode("utf-8") + b"\n"


def read_proc_mem_kb(pid: int) -> dict[str, int]:
    rss = 0
    hwm = 0
    rss_anon = 0
    pss = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1])
                elif line.startswith("RssAnon:"):
                    rss_anon = int(line.split()[1])
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/smaps_rollup", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("Pss:"):
                    pss = int(line.split()[1])
                    break
    except OSError:
        pass
    return {"rss_kb": rss, "hwm_kb": hwm, "rss_anon_kb": rss_anon, "pss_kb": pss}


def read_mem_available_kb() -> int:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def pct(samples: list[float], p: float) -> float:
    if not samples:
        return 0.0
    s = sorted(samples)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 4)


def summarize(samples: list[float], extra: dict | None = None) -> dict:
    out = {
        "n": len(samples),
        "min_ms": round(min(samples), 4) if samples else 0.0,
        "p50_ms": pct(samples, 50),
        "p95_ms": pct(samples, 95),
        "max_ms": round(max(samples), 4) if samples else 0.0,
        "mean_ms": round(statistics.fmean(samples), 4) if samples else 0.0,
        "samples_ms": [round(x, 4) for x in samples],
    }
    if extra:
        out.update(extra)
    return out


def classify_verdict(blood_ms: float, baseline_ms: float) -> dict:
    if blood_ms <= 0 or baseline_ms <= 0:
        return {"speedup_x": 0.0, "verdict": "unmeasured"}
    ratio = baseline_ms / blood_ms
    if ratio >= 1.5:
        verdict = "blood_clearly_faster"
    elif ratio <= 0.8:
        verdict = "baseline_faster"
    else:
        verdict = "rough_parity"
    return {"speedup_x": round(ratio, 2), "verdict": verdict}


def bench_cold_single(cmd: list[str], env: dict[str, str], req_bytes: bytes, n: int, extra_after: bytes = b"") -> dict:
    samples = []
    rss_samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        assert proc.stdin and proc.stdout
        proc.stdin.write(req_bytes)
        if extra_after:
            proc.stdin.write(extra_after)
        proc.stdin.flush()
        line = proc.stdout.readline()
        dt = (time.perf_counter() - t0) * 1000.0
        mem = read_proc_mem_kb(proc.pid)
        proc.stdin.close()
        proc.wait(timeout=5)
        if not line:
            raise RuntimeError(f"empty reply from {cmd}")
        samples.append(dt)
        if mem["rss_kb"] > 0:
            rss_samples.append(mem["rss_kb"])
    return summarize(samples, {"rss_kb_p50": int(pct([float(x) for x in rss_samples], 50)) if rss_samples else 0})


def bench_warm_calls(cmd: list[str], env: dict[str, str], make_req, n: int, warmup: int = 5) -> dict:
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    assert proc.stdin and proc.stdout
    try:
        # Warmup discover + calls
        proc.stdin.write(DISCOVER_REQ)
        proc.stdin.flush()
        proc.stdout.readline()
        for i in range(warmup):
            proc.stdin.write(make_req(10 + i))
            proc.stdin.flush()
            proc.stdout.readline()

        samples = []
        t_all0 = time.perf_counter()
        for i in range(n):
            req = make_req(1000 + i)
            t0 = time.perf_counter()
            proc.stdin.write(req)
            proc.stdin.flush()
            line = proc.stdout.readline()
            dt = (time.perf_counter() - t0) * 1000.0
            if not line:
                raise RuntimeError(f"EOF during warm call on {cmd}")
            samples.append(dt)
        total_s = time.perf_counter() - t_all0
        mem = read_proc_mem_kb(proc.pid)
    finally:
        proc.stdin.close()
        proc.wait(timeout=5)
    ops = round(n / total_s, 1) if total_s > 0 else 0.0
    return summarize(samples, {"ops_per_sec": ops, "rss_kb": mem["rss_kb"], "hwm_kb": mem["hwm_kb"]})


def bench_100_concurrent(cmd: list[str], env: dict[str, str], n_clients: int = 100, rounds: int = 3) -> dict:
    echo_reqs = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 10 + j,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {"text": f"client-msg-{j}"}, "_meta": MODERN_META},
            },
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        for j in range(5)
    ]

    # Guard against OOM-killing small-RAM hosts: probe 1 proc's private anon RSS first.
    probe = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    assert probe.stdin and probe.stdout
    probe.stdin.write(DISCOVER_REQ)
    probe.stdin.flush()
    probe.stdout.readline()
    probe_mem = read_proc_mem_kb(probe.pid)
    probe.stdin.close()
    probe.wait(timeout=5)
    avail_kb = read_mem_available_kb()
    est_private_kb = probe_mem["rss_anon_kb"] * n_clients
    simultaneous_clients = n_clients
    oom_guard_note = ""
    if avail_kb > 0 and est_private_kb > int(avail_kb * 0.70):
        # Cap simultaneous live processes safely to <= 50% of MemAvailable, and report honestly.
        safe_n = max(10, min(n_clients, int((avail_kb * 0.50) // max(1, probe_mem["rss_anon_kb"]))))
        simultaneous_clients = safe_n
        oom_guard_note = (
            f"OOM guard: 100 simultaneous procs estimated {est_private_kb // 1024} MB private RAM "
            f"> 70% of host MemAvailable ({avail_kb // 1024} MB); measured {safe_n} simultaneous live procs "
            f"plus 100-client bounded-batch wall time."
        )

    round_walls = []
    all_client_ms = []
    agg_rss_mb_rounds = []
    agg_pss_mb_rounds = []
    agg_anon_mb_rounds = []

    def run_one(p: subprocess.Popen) -> float:
        assert p.stdin and p.stdout
        c0 = time.perf_counter()
        p.stdin.write(DISCOVER_REQ)
        p.stdin.write(TOOLS_LIST_REQ)
        for er in echo_reqs:
            p.stdin.write(er)
        p.stdin.flush()
        for _ in range(7):
            line = p.stdout.readline()
            if not line:
                raise RuntimeError("EOF in concurrent client")
        return (time.perf_counter() - c0) * 1000.0

    for _ in range(rounds):
        procs: list[subprocess.Popen] = []
        t0 = time.perf_counter()
        for _ in range(simultaneous_clients):
            procs.append(subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env))

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, simultaneous_clients)) as ex:
            futs = [ex.submit(run_one, p) for p in procs]
            results = [f.result() for f in futs]

        # Sample aggregate live VmRSS, true physical PSS, and private RssAnon while all procs are alive.
        mems = [read_proc_mem_kb(p.pid) for p in procs]
        live_rss_kb = sum(m["rss_kb"] for m in mems)
        live_pss_kb = sum(m["pss_kb"] for m in mems)
        live_anon_kb = sum(m["rss_anon_kb"] for m in mems)
        for p in procs:
            if p.stdin:
                p.stdin.close()
        for p in procs:
            p.wait(timeout=15)
        wall_ms = (time.perf_counter() - t0) * 1000.0
        round_walls.append(wall_ms)
        all_client_ms.extend(results)
        agg_rss_mb_rounds.append(round(live_rss_kb / 1024.0, 2))
        agg_pss_mb_rounds.append(round(live_pss_kb / 1024.0, 2))
        agg_anon_mb_rounds.append(round(live_anon_kb / 1024.0, 2))

    res: dict = {
        "requested_clients": n_clients,
        "simultaneous_live_clients": simultaneous_clients,
        "rounds": rounds,
        "wall_ms_p50": pct(round_walls, 50),
        "wall_ms_samples": [round(x, 2) for x in round_walls],
        "per_client_p50_ms": pct(all_client_ms, 50),
        "per_client_p95_ms": pct(all_client_ms, 95),
        "aggregate_live_rss_mb_p50": pct(agg_rss_mb_rounds, 50),
        "aggregate_live_rss_mb_samples": agg_rss_mb_rounds,
        "aggregate_live_pss_mb_p50": pct(agg_pss_mb_rounds, 50),
        "aggregate_live_pss_mb_samples": agg_pss_mb_rounds,
        "aggregate_live_anon_mb_p50": pct(agg_anon_mb_rounds, 50),
        "aggregate_live_anon_mb_samples": agg_anon_mb_rounds,
        "host_mem_available_mb_before": round(avail_kb / 1024.0, 1),
    }
    if oom_guard_note:
        res["oom_guard_note"] = oom_guard_note
        # Also measure 100 total clients completing with bounded concurrency (16 concurrent)
        def run_client_full(_idx: int) -> float:
            c0 = time.perf_counter()
            p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            assert p.stdin and p.stdout
            p.stdin.write(DISCOVER_REQ)
            p.stdin.write(TOOLS_LIST_REQ)
            for er in echo_reqs:
                p.stdin.write(er)
            p.stdin.flush()
            for _ in range(7):
                if not p.stdout.readline():
                    raise RuntimeError("EOF in bounded 100-client run")
            p.stdin.close()
            p.wait(timeout=15)
            return (time.perf_counter() - c0) * 1000.0

        t100 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            lat100 = list(ex.map(run_client_full, range(n_clients)))
        res["bounded_100_clients_wall_ms"] = round((time.perf_counter() - t100) * 1000.0, 2)
        res["bounded_100_clients_per_client_p50_ms"] = pct(lat100, 50)
        res["bounded_100_clients_per_client_p95_ms"] = pct(lat100, 95)
    return res


def bench_burst_and_dedupe(cmd: list[str], env: dict[str, str], bursts: int = 10) -> dict:
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    assert proc.stdin and proc.stdout
    try:
        proc.stdin.write(DISCOVER_REQ)
        proc.stdin.flush()
        proc.stdout.readline()

        # 64 pipelined guard_check calls per burst
        pipe_samples = []
        for b in range(bursts):
            payload = b"".join(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": b * 100 + i + 1,
                        "method": "tools/call",
                        "params": {
                            "name": "guard_check",
                            "arguments": {"url": f"https://example.com/page/{i % 10}"},
                            "_meta": MODERN_META,
                        },
                    },
                    separators=(",", ":"),
                ).encode("utf-8") + b"\n"
                for i in range(64)
            )
            t0 = time.perf_counter()
            proc.stdin.write(payload)
            proc.stdin.flush()
            for _ in range(64):
                proc.stdout.readline()
            pipe_samples.append((time.perf_counter() - t0) * 1000.0)

        # 100-call batch_call with 50% duplicates
        calls = [
            {"tool": "guard_check", "arguments": {"url": f"https://example.com/item/{i % 50}"}}
            for i in range(100)
        ]
        batch_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 99999,
                "method": "tools/call",
                "params": {"name": "batch_call", "arguments": {"calls": calls, "dedupe": True}, "_meta": MODERN_META},
            },
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        batch_samples = []
        dedupe_info = {}
        for _ in range(bursts):
            t0 = time.perf_counter()
            proc.stdin.write(batch_req)
            proc.stdin.flush()
            line = proc.stdout.readline()
            batch_samples.append((time.perf_counter() - t0) * 1000.0)
            resp = json.loads(line)
            body = json.loads(resp["result"]["content"][0]["text"])
            dedupe_info = {"total": body["total"], "executed": body["executed"], "deduped": body["deduped"]}
    finally:
        proc.stdin.close()
        proc.wait(timeout=5)

    pipe_p50 = pct(pipe_samples, 50)
    return {
        "pipelined_64_guard_check": summarize(
            pipe_samples, {"req_per_sec": round(64.0 / (pipe_p50 / 1000.0), 1) if pipe_p50 > 0 else 0.0}
        ),
        "batch_100_50pct_dup": summarize(batch_samples, dedupe_info),
    }


def bench_idle_and_peak_rss(cmd: list[str], env: dict[str, str], n: int = 5) -> dict:
    idle_rss = []
    idle_pss = []
    idle_anon = []
    peak_hwm = []
    payload_1mb = "A" * 1_048_576
    req_1mb = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {"name": "echo_large", "arguments": {"payload": payload_1mb}, "_meta": MODERN_META},
        },
        separators=(",", ":"),
    ).encode("utf-8") + b"\n"
    for _ in range(n):
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        assert proc.stdin and proc.stdout
        proc.stdin.write(DISCOVER_REQ)
        proc.stdin.flush()
        proc.stdout.readline()
        m0 = read_proc_mem_kb(proc.pid)
        idle_rss.append(m0["rss_kb"])
        idle_pss.append(m0["pss_kb"])
        idle_anon.append(m0["rss_anon_kb"])
        proc.stdin.write(req_1mb)
        proc.stdin.flush()
        proc.stdout.readline()
        peak_hwm.append(read_proc_mem_kb(proc.pid)["hwm_kb"])
        proc.stdin.close()
        proc.wait(timeout=5)
    return {
        "idle_rss_kb_p50": int(pct([float(x) for x in idle_rss], 50)),
        "idle_rss_kb_samples": idle_rss,
        "idle_pss_kb_p50": int(pct([float(x) for x in idle_pss], 50)),
        "idle_anon_kb_p50": int(pct([float(x) for x in idle_anon], 50)),
        "post_1mb_hwm_kb_p50": int(pct([float(x) for x in peak_hwm], 50)),
        "post_1mb_hwm_kb_samples": peak_hwm,
    }


def bench_browser_guard_example(env: dict[str, str]) -> dict:
    proc = subprocess.Popen(
        [str(BLOOD_BIN), "--preset", "browser-guard"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdin and proc.stdout
    out: dict = {}
    try:
        # 1. Verify guard blocks dangerous targets with zero network
        blocked_checks = {}
        for idx, (label, url) in enumerate([
            ("file_etc_hosts", "file:///etc/hosts"),
            ("loopback", "http://127.0.0.1:9222/"),
            ("cloud_metadata", "http://169.254.169.254/latest/meta-data/"),
            ("secret_query", "https://example.com/?api_key=sk_test_123"),
        ]):
            req = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 100 + idx,
                    "method": "tools/call",
                    "params": {"name": "browser_fetch", "arguments": {"url": url}, "_meta": MODERN_META},
                },
                separators=(",", ":"),
            ).encode("utf-8") + b"\n"
            t0 = time.perf_counter()
            proc.stdin.write(req)
            proc.stdin.flush()
            resp = json.loads(proc.stdout.readline())
            dt = round((time.perf_counter() - t0) * 1000.0, 3)
            txt = resp["result"]["content"][0]["text"]
            blocked_checks[label] = {
                "is_error": resp["result"].get("isError", False),
                "elapsed_ms": dt,
                "secret_leaked": "sk_test_123" in txt,
            }
        out["guard_blocks"] = blocked_checks

        # 2. Cold fetches (3x with no_cache=True) on https://example.com
        cold_samples = []
        cold_ok = 0
        for i in range(3):
            req = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 200 + i,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_fetch",
                        "arguments": {"url": "https://example.com", "profile": "static", "no_cache": True},
                        "_meta": MODERN_META,
                    },
                },
                separators=(",", ":"),
            ).encode("utf-8") + b"\n"
            t0 = time.perf_counter()
            proc.stdin.write(req)
            proc.stdin.flush()
            resp = json.loads(proc.stdout.readline())
            dt = (time.perf_counter() - t0) * 1000.0
            if not resp["result"].get("isError", False):
                cold_ok += 1
            cold_samples.append(dt)
        out["cold_example_com"] = summarize(cold_samples, {"ok_count": cold_ok})

        # 3. Prime cache once, then 10x cached hits
        prime_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 300,
                "method": "tools/call",
                "params": {
                    "name": "browser_fetch",
                    "arguments": {"url": "https://example.com", "profile": "static"},
                    "_meta": MODERN_META,
                },
            },
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        proc.stdin.write(prime_req)
        proc.stdin.flush()
        proc.stdout.readline()

        cached_samples = []
        cache_hits = 0
        for i in range(10):
            req = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 310 + i,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_fetch",
                        "arguments": {"url": "https://example.com", "profile": "static"},
                        "_meta": MODERN_META,
                    },
                },
                separators=(",", ":"),
            ).encode("utf-8") + b"\n"
            t0 = time.perf_counter()
            proc.stdin.write(req)
            proc.stdin.flush()
            resp = json.loads(proc.stdout.readline())
            dt = (time.perf_counter() - t0) * 1000.0
            body = json.loads(resp["result"]["content"][0]["text"])
            if body.get("cached") is True:
                cache_hits += 1
            cached_samples.append(dt)
        out["cached_example_com"] = summarize(cached_samples, {"cache_hits": cache_hits})

        # 4. Batch dedupe (3x duplicate URLs -> 1 fetch)
        batch_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 400,
                "method": "tools/call",
                "params": {
                    "name": "browser_batch",
                    "arguments": {
                        "urls": [
                            "https://docs.python.org/3/",
                            "https://docs.python.org/3/#top",
                            "https://DOCS.PYTHON.ORG:443/3/",
                        ],
                        "profile": "static",
                    },
                    "_meta": MODERN_META,
                },
            },
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        t0 = time.perf_counter()
        proc.stdin.write(batch_req)
        proc.stdin.flush()
        resp = json.loads(proc.stdout.readline())
        dt = round((time.perf_counter() - t0) * 1000.0, 2)
        body = json.loads(resp["result"]["content"][0]["text"])
        out["batch_3x_dup_docs_python"] = {
            "elapsed_ms": dt,
            "total": body["total"],
            "executed": body["executed"],
            "deduped": body["deduped"],
            "failed": body["failed"],
        }
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
    return out


def main() -> int:
    if not BLOOD_BIN.exists():
        print(f"error: {BLOOD_BIN} not found; build release binary first", file=sys.stderr)
        return 1

    base_env = dict(os.environ)
    servers: dict[str, tuple[list[str], dict[str, str]]] = {
        "blood_mcp_guard": ([str(BLOOD_BIN), "--preset", "bench"], base_env),
        "blood_mcp_guard_no_receipts": ([str(BLOOD_BIN), "--preset", "bench", "--no-receipts"], base_env),
        "py_mcp_baseline": ([sys.executable, str(PY_BASELINE)], base_env),
        "node_mcp_baseline": (["node", str(NODE_BASELINE)], base_env),
    }

    anchors: dict[str, tuple[list[str], dict[str, str]]] = {}
    rk_dir = pathlib.Path.home() / "workspace" / "rattle-kit"
    if rk_dir.exists():
        rk_env = dict(base_env, PYTHONPATH=str(rk_dir))
        anchors["rattle_kit_mcp"] = ([sys.executable, "-m", "rattle_kit.mcp.server"], rk_env)
    sf_dir = pathlib.Path.home() / "workspace" / "software-factory"
    if sf_dir.exists():
        sf_env = dict(base_env, PYTHONPATH=str(sf_dir))
        anchors["sf_mcp"] = ([sys.executable, "-m", "software_factory", "mcp"], sf_env)

    payload_1mb = "A" * 1_048_576
    echo_text = "x" * 64

    report: dict = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "node": subprocess.check_output(["node", "--version"], text=True).strip(),
            "blood_bin": str(BLOOD_BIN),
        },
        "servers": {},
        "anchors": {},
        "browser_guard_example": {},
        "verdicts": {},
    }

    for name, (cmd, env) in servers.items():
        print(f"[bench] running {name}...", flush=True)
        sres: dict = {}
        sres["B1_cold_discover"] = bench_cold_single(cmd, env, DISCOVER_REQ, n=15)
        sres["B2_cold_legacy_init"] = bench_cold_single(cmd, env, INIT_REQ, n=15, extra_after=INITIALIZED_NOTIF)
        sres["B3_warm_tools_list"] = bench_warm_calls(
            cmd,
            env,
            lambda i: json.dumps(
                {"jsonrpc": "2.0", "id": i, "method": "tools/list", "params": {"_meta": MODERN_META}},
                separators=(",", ":"),
            ).encode("utf-8") + b"\n",
            n=100,
        )
        sres["B4_warm_noop"] = bench_warm_calls(
            cmd,
            env,
            lambda i: json.dumps(
                {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "noop", "arguments": {}, "_meta": MODERN_META}},
                separators=(",", ":"),
            ).encode("utf-8") + b"\n",
            n=200,
        )
        sres["B5_warm_echo_64b"] = bench_warm_calls(
            cmd,
            env,
            lambda i: json.dumps(
                {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": echo_text}, "_meta": MODERN_META}},
                separators=(",", ":"),
            ).encode("utf-8") + b"\n",
            n=200,
        )
        sres["B6_warm_1mb_echo_large"] = bench_warm_calls(
            cmd,
            env,
            lambda i: json.dumps(
                {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "echo_large", "arguments": {"payload": payload_1mb}, "_meta": MODERN_META}},
                separators=(",", ":"),
            ).encode("utf-8") + b"\n",
            n=25,
            warmup=2,
        )
        sres["B6_warm_1mb_hash_sha256"] = bench_warm_calls(
            cmd,
            env,
            lambda i: json.dumps(
                {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "hash_sha256", "arguments": {"payload": payload_1mb}, "_meta": MODERN_META}},
                separators=(",", ":"),
            ).encode("utf-8") + b"\n",
            n=25,
            warmup=2,
        )
        if name != "blood_mcp_guard_no_receipts":
            sres["B7_100_concurrent_clients"] = bench_100_concurrent(cmd, env, n_clients=100, rounds=3)
            sres["B8_burst_and_dedupe"] = bench_burst_and_dedupe(cmd, env, bursts=10)
            sres["B9_idle_and_peak_rss"] = bench_idle_and_peak_rss(cmd, env, n=5)
        report["servers"][name] = sres

    for aname, (cmd, env) in anchors.items():
        print(f"[bench] running anchor {aname}...", flush=True)
        try:
            ares: dict = {}
            ares["B1_cold_discover"] = bench_cold_single(cmd, env, DISCOVER_REQ, n=5)
            ares["B2_cold_legacy_init"] = bench_cold_single(cmd, env, INIT_REQ, n=5, extra_after=INITIALIZED_NOTIF)
            ares["B3_warm_tools_list"] = bench_warm_calls(
                cmd,
                env,
                lambda i: json.dumps(
                    {"jsonrpc": "2.0", "id": i, "method": "tools/list", "params": {"_meta": MODERN_META}},
                    separators=(",", ":"),
                ).encode("utf-8") + b"\n",
                n=20,
                warmup=2,
            )
            report["anchors"][aname] = ares
        except Exception as exc:
            report["anchors"][aname] = {"error": str(exc)}

    print("[bench] running B10 browser-guard example...", flush=True)
    report["browser_guard_example"] = bench_browser_guard_example(base_env)

    # Honest verdict table comparing blood_mcp_guard vs py_mcp_baseline and node_mcp_baseline
    b = report["servers"]["blood_mcp_guard"]
    py = report["servers"]["py_mcp_baseline"]
    nd = report["servers"]["node_mcp_baseline"]
    for key in [
        "B1_cold_discover",
        "B2_cold_legacy_init",
        "B3_warm_tools_list",
        "B4_warm_noop",
        "B5_warm_echo_64b",
        "B6_warm_1mb_echo_large",
        "B6_warm_1mb_hash_sha256",
    ]:
        report["verdicts"][key] = {
            "vs_python": classify_verdict(b[key]["p50_ms"], py[key]["p50_ms"]),
            "vs_node": classify_verdict(b[key]["p50_ms"], nd[key]["p50_ms"]),
        }
    report["verdicts"]["B7_100_concurrent_wall"] = {
        "vs_python": classify_verdict(b["B7_100_concurrent_clients"]["wall_ms_p50"], py["B7_100_concurrent_clients"]["wall_ms_p50"]),
        "vs_node": classify_verdict(
            b["B7_100_concurrent_clients"]["wall_ms_p50"],
            nd["B7_100_concurrent_clients"].get("bounded_100_clients_wall_ms", nd["B7_100_concurrent_clients"]["wall_ms_p50"]),
        ),
    }
    report["verdicts"]["B7_100_concurrent_pss"] = {
        "vs_python": classify_verdict(b["B7_100_concurrent_clients"]["aggregate_live_pss_mb_p50"], py["B7_100_concurrent_clients"]["aggregate_live_pss_mb_p50"]),
        "vs_node_per_client": classify_verdict(
            b["B7_100_concurrent_clients"]["aggregate_live_pss_mb_p50"] / max(1, b["B7_100_concurrent_clients"]["simultaneous_live_clients"]),
            nd["B7_100_concurrent_clients"]["aggregate_live_pss_mb_p50"] / max(1, nd["B7_100_concurrent_clients"]["simultaneous_live_clients"]),
        ),
    }
    report["verdicts"]["B8_pipelined_64_guard_check"] = {
        "vs_python": classify_verdict(
            b["B8_burst_and_dedupe"]["pipelined_64_guard_check"]["p50_ms"],
            py["B8_burst_and_dedupe"]["pipelined_64_guard_check"]["p50_ms"],
        ),
        "vs_node": classify_verdict(
            b["B8_burst_and_dedupe"]["pipelined_64_guard_check"]["p50_ms"],
            nd["B8_burst_and_dedupe"]["pipelined_64_guard_check"]["p50_ms"],
        ),
    }
    report["verdicts"]["B8_batch_100_50pct_dup"] = {
        "vs_python": classify_verdict(
            b["B8_burst_and_dedupe"]["batch_100_50pct_dup"]["p50_ms"],
            py["B8_burst_and_dedupe"]["batch_100_50pct_dup"]["p50_ms"],
        ),
        "vs_node": classify_verdict(
            b["B8_burst_and_dedupe"]["batch_100_50pct_dup"]["p50_ms"],
            nd["B8_burst_and_dedupe"]["batch_100_50pct_dup"]["p50_ms"],
        ),
    }
    report["verdicts"]["B9_idle_rss"] = {
        "vs_python": classify_verdict(b["B9_idle_and_peak_rss"]["idle_rss_kb_p50"], py["B9_idle_and_peak_rss"]["idle_rss_kb_p50"]),
        "vs_node": classify_verdict(b["B9_idle_and_peak_rss"]["idle_rss_kb_p50"], nd["B9_idle_and_peak_rss"]["idle_rss_kb_p50"]),
    }
    report["verdicts"]["B9_post_1mb_hwm"] = {
        "vs_python": classify_verdict(b["B9_idle_and_peak_rss"]["post_1mb_hwm_kb_p50"], py["B9_idle_and_peak_rss"]["post_1mb_hwm_kb_p50"]),
        "vs_node": classify_verdict(b["B9_idle_and_peak_rss"]["post_1mb_hwm_kb_p50"], nd["B9_idle_and_peak_rss"]["post_1mb_hwm_kb_p50"]),
    }

    RECEIPT_OUT.parent.mkdir(parents=True, exist_ok=True)
    RECEIPT_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"[bench] wrote {RECEIPT_OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
