# Benchmark Suite (`blood-session-replay`) — Stage 08 Scaffold

Stage 09 populates:

- `bench/baselines/py_ingest_baseline.py` — Minimal stdlib Python `3.12` HTTP ingestion + `zlib` append-only storage server speaking the identical `bsr/v1` protocol.
- `bench/baselines/node_ingest_baseline.mjs` — Minimal zero-dep Node `v24` HTTP ingestion + `node:zlib` append-only storage server speaking the identical `bsr/v1` protocol.
- `bench/synthetic_gen.py` — Deterministic synthetic session generator (realistic DOM snapshots, mutations, clicks, rage/dead clicks, scrolls, masked inputs — zero real-user data).
- `bench/run_bench.py` — Repeatable same-machine benchmark harness emitting raw sample arrays, `p50`/`p95`, storage bytes/session, RSS (`VmRSS`/`VmHWM`), tracker size/overhead vs Clarity tag documented baseline, and Blood MCP query latency into `../receipts/clarity-benchmark.json`.
