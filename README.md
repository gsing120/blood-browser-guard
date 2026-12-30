# blood-browser-guard

**Blood Browser, safe and cached by default.** Blocks `file://`, SSRF and secret
leaks, caches repeat pages, kills 30-second settle hangs, and keeps you logged in.

[Blood Browser](https://github.com/context-dot-dev/blood-browser) is a fast headless
browser written from scratch in [Blood](https://github.com/anomalyco/blood). It is
also pre-alpha: out of the box it will read `file:///etc/hosts`, fetch loopback and
cloud-metadata addresses, hang 30 seconds on pages whose document finished in 1.2s,
and re-fetch the same URL every time. This monorepo is the layer that fixes that,
measured, with receipts.

## Measured, same machine, same pages

| Case | Raw Blood Browser | With guard | Result |
|---|---|---|---|
| example.com repeat fetch | 1,098 ms p50 | **0.5 ms cached** | cache hit |
| docs.python.org cold | 3,065 ms p50 | 804 ms | **3.8x faster** (static profile) |
| Wikipedia /wiki/HTTP cold | 4,885 ms p50 | 1,845 ms | **2.7x faster**, no 30s hang |
| 5 outputs (md/html/text/links/metadata) | 5 fetches | 1 render | **4.3–4.9x faster** |
| MCP cold start (blood-mcp-guard) | 82 ms Node / 40 ms Python | **1.3 ms** | **63x / 31x faster** |
| MCP 100 concurrent clients | 2,994 ms Node wall | **116 ms** | **26x faster** |

Honest limits: cold network round-trips cannot be removed by a wrapper, warm small
MCP calls are near parity, and Blood Browser's TLS is pre-alpha and unaudited, so
use public pages and throwaway accounts only until upstream completes a TLS audit.

## Packages

- **`blood-browser-guard/`** — flagship. Default-on safety gate (file://, loopback,
  RFC1918, CGNAT, metadata IPs, secret-bearing URLs), content-addressed cache,
  adaptive settle profiles, one-render multi-output, URL dedupe, bounded
  concurrency, proxy handling with credential redaction, and encrypted persistent
  login profiles (AES-256-GCM, Playwright/Netscape import-export, session health).
- **`blood-mcp-guard/`** — MCP rewritten in Blood: a general MCP server framework,
  dual-era wire compatible, capability ceilings, record/replay, hash-chained
  receipts. The browser guard is its first example workload. 1.7 MB binary, 3.2 MB idle.
- **`blood-session-replay/`** — free session replay and heatmaps you own.
  Self-hosted single Blood binary, consent-gated masked tracker (4 KB gzipped),
  data never leaves your machine, kept as long as you want. A Microsoft Clarity
  alternative for people who want ownership over free.
- **`blood-browser-benchmark/`** — repeatable benchmark harness with raw receipts.
- **`blood-page-diff/`** — snapshot, diff and alert on page changes.
- **`blood-browser-extract/`** — extraction presets with validation.

## Install

```bash
pip install blood-browser-guard   # flagship CLI
blood-browser-guard fetch https://example.com --outputs markdown,links,metadata
blood-browser-guard fetch https://example.com   # second run: cache hit, ~0.5 ms
```

Requires the `blood-browser` binary on PATH (see upstream releases).

## Safety

The gate is on by default and fails closed. Session cookies are credentials:
login profiles are encrypted at rest with owner-only permissions, secrets are
never logged, and exports refuse plaintext. Blood Browser TLS is unaudited
upstream; do not use real passwords or valuable accounts yet.

## Licence

MIT. Not affiliated with Context.dev, Anomaly, or Microsoft.
