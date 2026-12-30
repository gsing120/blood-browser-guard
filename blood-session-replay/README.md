# `blood-session-replay` — Free Session Replay and Heatmaps You Own

**One tiny self-hosted Blood binary (`1.89 MiB`, `7.6 MB` RSS): `4.0 KB` gzipped tracker (`6.3x–7.1x` smaller than Microsoft Clarity), `4.4x` local zstd compression (`5.4 KB`/session), `<2 ms` heatmap queries, unlimited Blood MCP queries, retention forever on your disk.**

> **Demo / Synthetic Data & Pre-Alpha Policy:** Version 1 is verified exclusively on **local demo pages and synthetic session data** — do **not** record real end users in this build. Masking (`balanced` + mandatory zero-keystroke input masking) and GDPR/EEA opt-in consent gating (`pending` -> 0 bytes sent, 0 storage) are enabled by default. Blood `0.0.27` (`std.crypto`, `pkg/tls`) is pre-alpha and unaudited; the server binds plain HTTP to `127.0.0.1` by default — place a reverse proxy (Caddy/nginx) in front for TLS termination if ever exposed beyond localhost. **Local workspace only — nothing published, posted, or pushed without approval.**

---

## Why `blood-session-replay` (Wedge vs Microsoft Clarity)

Microsoft Clarity is free forever — so `blood-session-replay` competes on **ownership, retention, privacy, and agent-readability**, never on price:

| Dimension | Microsoft Clarity *(public docs, Dec 2026)* | `blood-session-replay` *(v1, independently measured)* |
|---|---|---|
| **Hosting & Data Ownership** | Cloud-only; telemetry sent to Microsoft | **Single self-hosted Blood binary (`1.89 MiB`)**; binds `127.0.0.1`; data never leaves your disk |
| **Session Recording Retention** | Hard-deleted after **30 days** (heatmaps 9 mo / 100k pageviews) | **Forever by default** (`--retention-days 0`), append-only `.bsr` logs (`5.38 KB`/session -> ~538 MB per 100k sessions) |
| **Privacy, Masking & Consent** | Cloud tag; third-party processing | **First-party only**, zero cookies, GDPR opt-in gate default (`pending` = 0 beacons / 0 storage), GPC respected, zero keystroke capture, **two-layer enforcement** (client tracker + compiler-isolated `caps: []` Blood scrubber with `ensures` contracts), replay isolated inside `<iframe sandbox="allow-same-origin">` (no `allow-scripts`) |
| **Agent / API Query Access** | Export API capped at **10 requests/project/day** | **Built-in dual-protocol Blood MCP stdio server** (`blood-session-replay mcp`, `2026-07-28` + legacy `2024-11-05`) + local HTTP JSON API with **unlimited queries** (`0.6–0.9 ms` p50 warm) |
| **Tracker Wire Size** | ~70–80 KB raw / **~25–28 KB gzipped** (`clarity.js`) | **`11.0 KB` minified / `4.04 KB` gzip-9** (`3.99 KB` zstd-19) — **`6.34x–7.10x` smaller** |

---

## What's Inside

- **`core/` (`blood_replay_core`, `caps: []`)**: Compiler-verified zero-capability pure Blood core (proven via `tests/effect_proof/` compile-fail test). Implements `bsr/v1` wire schemas (`@std.Json(deny_unknown_fields: true)`), server-side defense-in-depth privacy scrubber with Blood `ensures` postconditions, checksummed `BSR1` zstd/gzip/none frame codec (8 MiB decompression bomb cap + crash-truncated tail recovery), deterministic burst-deduplicated rage-click & dead-click detection, normalized click heatmap & 101-point scroll-depth aggregator, and ordered multi-step funnel evaluator.
- **`server/` (`blood_replay_server`)**: Single native binary serving `POST /v1/ingest` (raw & `Content-Encoding: gzip`), session list/search/detail/GDPR `DELETE`, click/scroll heatmap & frustration/funnel JSON APIs, static first-party web UI with strict CSP/`nosniff`, and built-in read-only `blood-session-replay mcp` stdio server (7 typed `@derive(std.JsonSchema)` tools).
- **`web/`**: Clean-room zero-dependency JS tracker (`bsr-tracker.js` / `bsr-tracker.min.js`), sandboxed Replay Player + Click/Scroll Heatmap + Funnel dashboard (`web/player/`), and interactive local synthetic demo page (`web/demo/index.html`).
- **`contracts/`**: Plain-English Rattle-compatible trust-boundary contracts (`rattle-kit lint`: 0 diagnostics).
- **`scripts/` & `bench/`**: Live headless-browser E2E verifier (`scripts/e2e_demo_verify.py` using `blood-browser`), local JS minifier with size budget assertions, deterministic 200-session synthetic generator, Python 3.12 & Node v24 baselines, and repeatable C1–C8 benchmark suite.

---

## Quickstart (Local Synthetic Demo Only)

```sh
export BLOOD_HOME="$PWD/../.toolchain/blood"
export PATH="$BLOOD_HOME/bin:$PATH"
export BLOOD_TOOLCHAIN=local
export BLOOD_CACHE_DIR="$PWD/../.toolchain/cache"

# Check, lint, test (12/12 passing), and build single release binary
blood check --frozen
blood lint --frozen
blood test --frozen
blood build --release --frozen blood_replay_server.main -o bin/blood-session-replay

# Start local server (plain HTTP on 127.0.0.1:8089, retention=forever, zstd)
./bin/blood-session-replay serve --host 127.0.0.1 --port 8089 --data-dir ./tmp-data --assets-dir ./web
# Open http://127.0.0.1:8089/demo  -> accept consent, test masked form & broken button
# Open http://127.0.0.1:8089/      -> replay sessions, click/scroll heatmaps, funnels, GDPR delete

# Query stored sessions via built-in Blood MCP (unlimited local queries)
./bin/blood-session-replay mcp --data-dir ./tmp-data

# Run automated end-to-end demo proof (with real headless blood-browser)
python3 scripts/e2e_demo_verify.py
```

---

## Measured Benchmark Summary (Independently Verified)

Full raw arrays and per-workload receipts are preserved in [`../receipts/clarity-benchmark.json`](../receipts/clarity-benchmark.json).  
Host: `Linux-7.0.0-58-generic-x86_64`, Blood `0.0.27`, Python `3.12.3`, Node `v24.22.1`, Blood Browser `0.1.12`. Corpus: 200 synthetic sessions (`seed=42`, 994 HTTP batches, 24,823 events, `4.51 MiB` raw JSON).

| Benchmark | `blood-session-replay` (Blood `0.0.27`) | Baseline Comparison | Honest Verdict |
|---|---|---|---|
| **C1: Tracker size** | `11,026 B` min / **`4,036 B` gzip-9** (`3,989 B` zstd) | Clarity `clarity.js` ~25–28 KB gzipped | **Blood clearly smaller (`6.34x–7.10x`)** — Gate **PASS** (`<=12 KB` / `<=4.5 KB`) |
| **C2: Client overhead** *(real `blood-browser 0.1.12`, 500-node DOM, n=20)* | Snap `p50=101.2 ms`, 100 muts `p50=0.3 ms`, 500 events `p50=107.2 ms` | Target gate `<= 15 ms` | **Gate MISSED** *(non-JIT browser JS engine + per-event layout reads under host CPU load; tracked as v1.1 optimization)* |
| **C3: Cold startup (`/health` 200, n=10)** | **`5.72 ms`** p50 (`0.83 ms` min) | Python `579.3 ms` p50; Node `721.9 ms` p50 | **Blood clearly faster** (`101x` vs Python, `126x` vs Node) |
| **C4: Ingestion (seq / 8 workers)** | `zstd`: **`8,039` / `9,586` ev/s** (`gzip`: `8,882` / `10,391` ev/s) | Python `233` / `2,055` ev/s; Node `6,699` / `8,357` ev/s | **Clearly faster vs Python (`34.5x` seq / `4.7x` 8w); Rough parity vs Node (`1.15x–1.20x` faster while also running full privacy scrubbing + frustration detection)** |
| **C5: Storage / session (200 sessions)** | `zstd`: **`5,382 B`/sess (`4.39x`)**; `gzip`: `5,488 B` (`4.31x`) | Python `zlib`: `5,043 B` (`4.69x`); Node `zlib`: `5,063 B` (`4.67x`) | **Rough parity (`0.94x`)** — Gate **PASS** (`>= 3.0x`) |
| **C6: Analytics query latency (n=50)** | Sessions `1.01 ms`, Click HM `1.32 ms`, Scroll HM `1.99 ms`, Frustration `0.57 ms` p50 | Target gate `<= 25 ms` | **Gate PASS** (`<2 ms` p50 across all 4 endpoints) |
| **C7: Server RSS memory** | **`3.2 MB` idle / `7.6 MB` post-load** (`7.65 MB` peak HWM) | Python `14.9 MB` post-load (`22.4 MB` peak); Node `93.1 MB` (`99.9 MB` peak) | **Blood clearly smaller** (`1.95x` vs Python, `12.19x` vs Node) |
| **C8: Blood MCP query latency (200 sessions)** | Cold `.bsr` load + discover `390 ms`; warm discover `0.018 ms`, sessions `0.72 ms`, click HM `0.89 ms`, frustration `0.61 ms` p50 | Clarity Export API: **10 requests/day** | **Unlimited local agent queries (`<1 ms` warm)** |

---

## Honest Gaps & Known Limitations (v1)

1. **Client tracker C2 overhead gate missed in `blood-browser 0.1.12`:** 500-node masked snapshot (`101.2 ms` p50) and 500 synchronous events (`107.2 ms` p50) exceeded the `<= 15 ms` target in `blood-browser`'s non-JIT JS engine under host CPU load (though 100 mutations were `0.3 ms` p50). Caching `docSize()` between resizes and combining regex masking into a single pass is the top v1.1 optimization.
2. **Replay fidelity limits:** v1 replays DOM structure, attributes, text mutations, cursor, clicks, scroll, and masked-input badges inside a scriptless sandboxed iframe, but does not inline external cross-origin stylesheets/webfonts, `<canvas>` pixels, or open Shadow DOM (tracked in [`GOOD-FIRST-ISSUES.md`](GOOD-FIRST-ISSUES.md)).
3. **No automatic retention pruning CLI yet:** Retention defaults to forever (`--retention-days 0`); a manual `prune --older-than-days N` subcommand is tracked as Good First Issue #2.
4. **Unaudited pre-alpha TLS & synthetic-only v1:** Plain HTTP localhost binding only; real-user production deployment requires an external TLS reverse proxy (Caddy/nginx) plus security review.
5. **Single-writer local store:** `serve` owns writes to `--data-dir`; `mcp` reads committed frames at startup (no live cross-process tailing while `serve` appends).

---

## Licence

MIT — see [`LICENSE`](LICENSE) (`Copyright (c) 2026 Gurvir Singh`). Clean-room implementation; zero code copied from Microsoft Clarity, rrweb, OpenReplay, or PostHog. Not affiliated with Microsoft or `anomalyco/blood`.
