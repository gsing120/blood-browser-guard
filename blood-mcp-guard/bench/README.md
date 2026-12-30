# `blood-mcp-guard` Benchmark Suite (Scaffold)

Stage 06 implements the benchmark harness (`run_bench.py`) and identical-tool baselines here, saving raw measurements to `../receipts/mcp-benchmark.json`:

- `baselines/py_mcp_baseline.py` — Dependency-free dual-protocol Python 3.12 stdio MCP server (modeled directly on `rattle-kit/rattle_kit/mcp/server.py`) implementing the exact 6 generic tools (`noop`, `echo`, `echo_large`, `hash_sha256`, `guard_check`, `batch_call`).
- `baselines/node_mcp_baseline.mjs` — Zero-dependency dual-protocol Node `v24` stdio MCP server implementing the exact same 6 generic tools.
- Reference probes against live `rattle-kit mcp` and `sf mcp` on the same machine.
- Compiled `--release` `blood-mcp-guard --preset bench` and `--preset browser-guard`.

See [`../MCP-PLAN.md`](../MCP-PLAN.md) §4 for the full matrix, sample counts, and honest reporting gates.
