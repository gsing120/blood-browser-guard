# Contract: Append-Only Local Storage, Retention, and Blood MCP Query Boundary

## Scope
`blood_replay_core.codec` (`BSR1` zstd/gzip framing), `blood_replay_core.frustration`, `blood_replay_core.heatmap`, `blood_replay_core.funnel`, `blood_replay_server.store`, and `blood_replay_server.mcp_server`.

## Effects
- effects: none in `blood_replay_core` (`caps: []`).
- effects: `std.sys.Fs`, `std.sys.Clock`, `std.sys.Stdio`, `std.sys.Random` in `blood_replay_server.store` and `blood_replay_server.mcp_server` (no outbound `.Net` calls during storage or MCP query execution).

## Requires
- Every `session_id` and `project` identifier MUST match ASCII `[A-Za-z0-9_-]{4,64}` before constructing any filesystem path under `--data-dir`.
- Every stored session chunk MUST be encoded in a length-prefixed, checksummed `BSR1` frame with bounded decompression (`max_out <= 8 MiB` per frame) to prevent zip/zstd bomb exhaustion.
- Every MCP tool registered in `blood-session-replay mcp` MUST derive its JSON Schema at compile time via `@derive(std.Json, std.JsonSchema)` and operate read-only against `--data-dir` (no arbitrary filesystem reads or network egress).

## Ensures
- Only validated ASCII `[A-Za-z0-9_-]{4,64}` `session_id` and `project` identifiers ever construct paths under `--data-dir`, blocking traversal and arbitrary filesystem reads or writes.
- Session storage is strictly local and append-only (`sessions/<session_id>.bsr`); retention defaults to forever (`retention_days == 0`), never silently expiring recordings after 30 days.
- Every `BSR1` frame is checksummed and decoded with bounded decompression (`max_out <= 8 MiB`) to defeat zip/zstd bomb exhaustion; truncated or corrupt trailing frames from an unclean shutdown are detected via magic/length/SHA-256 prefix verification and skipped cleanly without corrupting previously committed frames.
- `DELETE /v1/sessions/:id` removes the target session's `.bsr` log and marks it deleted in the index/memory state, returning `404` on subsequent lookups.
- Click heatmaps, scroll-depth curves, rage/dead-click detection, and funnel evaluations are deterministic pure functions in `blood_replay_core` producing identical output for identical event streams.
- `blood-session-replay mcp` registers only compile-time `@derive(std.Json, std.JsonSchema)` read-only tools scoped strictly against `--data-dir` (zero arbitrary filesystem reads or network egress), supporting both `2026-07-28` stateless `server/discover` and legacy `2024-11-05`/`2025-11-25` `initialize` handshakes over stdio with zero daily request quota caps.

## Failure modes
- Path traversal attempts (`..`, `/`, `\`, NUL bytes, or overlong IDs) fail closed with HTTP `400` or MCP `isError: true` before any `std.sys.Fs` call.
- Corrupted compressed payloads or decompression exceeding `max_out` fail cleanly with structured `CodecError` without crashing the server.

## Assumptions
- Single-writer local disk ownership per `--data-dir` during `serve`; `mcp` reads committed frames from `--data-dir` without mutating session logs.
- Version 1 benchmarks and E2E demos use synthetic data on loopback only.
