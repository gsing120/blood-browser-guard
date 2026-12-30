# Good First Issues — `blood-mcp-guard`

1. **Streamable HTTP transport (`mcp.http` workspace member):** Add an optional `http-server/` workspace member layered on Blood `0.0.27`'s `pkg/mcp/http` behind a feature flag (keeping the core `stdio` binary free of `.Net`/`.Scheduler` capabilities), and add a 100-concurrent-HTTP-connection benchmark row alongside stdio concurrency.
2. **Conditional HTTP cache revalidation (`ETag` / `If-None-Match`):** Extend `server/src/cache.blood` so expired browser cache entries can send conditional revalidation metadata when supported by the backend instead of re-downloading unchanged public pages.
3. **Custom `@derive` tool macro helper:** Add a small ergonomic registration macro/helper in `blood_mcp_core` that bundles `Args: std.Json + std.JsonSchema`, `Output: std.Json + std.JsonSchema`, `ToolEffect`, and `ToolBudget` into a single declarative tool descriptor.
4. **JSONL replay diff viewer (`--replay-diff`):** Add a CLI subcommand that diffs a newly recorded session tape against a golden tape, reporting changed tool results, latency deltas, and the first diverging provenance hash.
5. **Upstream Blood Browser MCP proxy flag PR:** Track and integrate `--proxy` support in `blood-browser mcp` once upstream `context-dot-dev/blood-browser` supports proxy configuration in MCP mode.
