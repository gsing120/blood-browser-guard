# Examples (Scaffold)

`blood-mcp-guard` is a general Blood MCP server framework first; Blood Browser Guard is its first example workload.

1. **Generic MCP server (`--preset bench`):** Demonstrates compile-time `@derive(std.Json, std.JsonSchema)` schemas, `caps: []` pure tools (`noop`, `echo`, `echo_large`, `hash_sha256`, `guard_check`, `receipt_verify`), budgets, deterministic record/replay, and hash-chained provenance receipts.
2. **Blood Browser Guard MCP (`--preset browser-guard`):** Demonstrates guarded browser tools (`browser_fetch`, `browser_batch`, `browser_mcp_call`) layered on top of the framework's safety gate, content-addressed cache, URL dedupe, adaptive settle profiles, and `std.Redacted<str>` proxy hygiene.

Worked client handshake examples (`2026-07-28` stateless `server/discover` and legacy `2024-11-05` `initialize`) are added and verified in Stage 06.
