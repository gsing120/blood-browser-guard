# `blood-mcp-guard` — MCP, Rewritten in Blood

> **Status:** Stage 05 scaffold (compiler-verified Blood `0.0.27` workspace & manifest; server implementation and benchmarks execute in Stage 06 per [`../MCP-PLAN.md`](../MCP-PLAN.md)).
>
> **Security & Pre-Alpha Warning:** Both the Blood `0.0.27` toolchain (`std.crypto`, `pkg/tls`) and Blood Browser `0.1.12` (TLS) are **pre-alpha and unaudited**. Use for local development and **public pages only** — never pass passwords, sign-ins, session cookies, or production secrets. Local workspace only; nothing is published, posted, or pushed without approval.

**`blood-mcp-guard`** is a general-purpose, zero-`unsafe` Model Context Protocol (MCP) server framework written in [Blood](https://github.com/anomalyco/blood), with a **Blood Browser Guard** MCP server shipped as its first example workload.

## Why Rewrite MCP in Blood?

Traditional Python and Node/TypeScript MCP stacks give every tool ambient host authority, validate schemas only at runtime, and pay hundreds of milliseconds of cold startup plus ~20–60 MB RSS per stdio process.

`blood-mcp-guard` tests — with honest, same-machine benchmarks against Python (`rattle-kit mcp`, `sf mcp`, and a generic stdlib Python MCP baseline) and Node (`v24`) — where a native Blood MCP server actually wins (startup, RSS memory, 100 concurrent clients, high-frequency calls, 1 MiB payloads) and where network latency dominates (cold remote browser fetches), while adding capabilities traditional stacks cannot easily enforce:

1. **Compile-time typed tool schemas** — `@derive(std.Json, std.JsonSchema)` + `@std.Json(deny_unknown_fields: true)` generates `tools/list` `inputSchema` from the exact Blood struct decoded at runtime.
2. **Compiler-checked declared effects** — pure tools live in `blood_mcp_core` (`caps: []`) with empty `needs {}`; the Blood compiler statically refuses any hidden `Fs`, `Net`, `Process`, `Env`, or `Clock` access.
3. **Capability proofs before run** — `--allow-effects pure|clock|fs|process` enforces a runtime capability ceiling in addition to Blood's package-level `caps: [...]` ceiling.
4. **Per-tool time, byte, and allocation budgets** — bounded input/output bytes, wall-clock budgets, and Blood `@budget(max_heap_allocs: ...)` checks on hot pure paths.
5. **Deterministic record/replay** — `--record` / `--replay` JSONL session tapes replayed under `std.sys.Clock.Fixed` + `std.sys.MemFs` with zero network I/O.
6. **Hash-chained provenance receipts** — SHA-256 (and optional HMAC-SHA256 via `std.Redacted<str>` key) receipt per tool call, verifiable offline via `receipt_verify`.
7. **Wire-compatible dual-era protocol + graceful fallback** — `2026-07-28` stateless `server/discover` + legacy `2024-11-05`/`2025-11-25` `initialize` over stdio, with optional `blood.mcp.guard/v1` extensions (`blood/batch`, `blood/capabilities`, `blood/replay`, `blood/receipt/verify`) that never break plain MCP clients.
8. **Backpressure, streaming progress, batch/dedupe & zero-copy parsing** — bounded `max_in_flight` / `max_outbound_bytes`, `notifications/progress` partial results, `std.SecureMap` HashDoS-safe cache, request deduplication, and `std.json.Cursor` large-payload scanning.

## First Example Workload: Blood Browser Guard MCP

Using the framework, `blood-mcp-guard --preset browser-guard` wraps Blood Browser (`render` proxy-safe mode + `blood-browser mcp` stdio proxy mode) with:
- Default-deny safety gate (`file://`, loopback, RFC1918, CGNAT, cloud metadata `169.254.169.254`, URL userinfo, secret query params, dangerous `evaluate` JS, hidden Unicode).
- Content-addressed SHA-256 cache (excluding proxy credentials via `std.Redacted<str>`).
- Canonical URL deduplication and serialized/batched execution (eliminating `blood-browser mcp`'s `"Browser busy; await the previous call."` rejections).
- Adaptive settle profiles (`static`, `fast`, `balanced`, `full`, `auto`).

## Workspace Layout

```text
blood-mcp-guard/
├── workspace.blood              # 2-member capability-isolated Blood workspace (toolchain 0.0.27)
├── package.lock                 # Offline-locked Blood first-party deps (mcp, mcp.stdio, mcp.client, mcp.process)
├── core/                        # blood_mcp_core (caps: [] — ZERO host capabilities!)
│   ├── package.blood
│   └── src/core.blood
├── server/                      # blood_mcp_guard (caps: [.Stdio, .Clock, .Fs, .Env, .Process, .Random])
│   ├── package.blood
│   └── src/main.blood
├── contracts/                   # Plain-English Rattle-compatible trust-boundary contracts
├── bench/                       # Apples-to-apples Python/Node/Blood MCP benchmark suite (Stage 06)
├── examples/                    # Framework usage & Blood Browser Guard example docs
└── tests/effect_proof/          # Negative compile-fail proof of compiler-checked effects (Stage 06)
```

## Building & Testing Locally

Use the local Blood `0.0.27` toolchain installed in `../.toolchain/blood`:

```sh
export BLOOD_HOME="$PWD/../.toolchain/blood"
export PATH="$BLOOD_HOME/bin:$PATH"
export BLOOD_TOOLCHAIN=local
export BLOOD_CACHE_DIR="$PWD/../.toolchain/cache"

blood check
blood test
blood lint
```

## Licence

MIT — see [`LICENSE`](LICENSE). Not affiliated with `anomalyco/blood` or `context-dot-dev/blood-browser`.
