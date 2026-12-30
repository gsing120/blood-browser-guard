# Contract: Compiler-Checked Effects, Budgets, Replay, and Provenance Receipts

## Scope
`blood_mcp_core` (`ToolEffect`, `ToolBudget`, `ProvenanceReceipt`, `schema_for`, `receipt_verify`) and `blood_mcp_guard` (`framework`, `cache`, `replay`, `batch`, `main`).

## Effects
- effects: none for `blood_mcp_core` (`caps: []`); io, fs (`Stdio`, `Clock`, `Fs`, `Env`, `Process`, `Random` bounded explicitly in `server/package.blood`; direct `Net` omitted).

## Requires
- Every registered MCP tool declares a compile-time `@derive(std.Json, std.JsonSchema)` input struct, an explicit `ToolEffect` matching its Blood function's `needs { ... }` row, and a finite `ToolBudget` (`max_wall_ms`, `max_input_bytes`, `max_output_bytes`).
- Before executing any tool call, the framework verifies the active `--allow-effects` capability ceiling permits the tool's declared `ToolEffect` and checks inbound payload size against `max_input_bytes`.
- Replay mode (`--replay FILE`) loads recorded tool outcomes from the JSONL tape without invoking `std.sys.Process` or remote network backends.

## Ensures
- Pure tools live in `blood_mcp_core` (`caps: []`) with empty `needs {}`, so the Blood compiler statically rejects any attempt to access `Fs`, `Net`, `Process`, `Env`, or `Clock`.
- Every tool's advertised `inputSchema` is derived from the same Blood struct decoded by `call.decode<Args>()`, preventing schema-parser drift.
- Every tool call emits a hash-chained `ProvenanceReceipt` linking `seq`, `prev_hash`, `tool`, `args_sha256`, `result_sha256`, `effect`, `guard_score`, `cache_hit`, and `timestamp_ns`; `receipt_verify` rejects any mutated field or broken chain link.
- Replaying a recorded session tape under a fixed clock produces bit-for-bit identical tool results and provenance hashes without external side effects.
- Plain MCP clients (`2024-11-05` / `2025-11-25` handshake and `2026-07-28` stateless) operate without requiring any `blood/*` extension negotiation.

## Failure modes
- A tool call exceeding `--allow-effects` returns a structured refusal before tool code runs.
- A tool call exceeding `max_input_bytes`, `max_output_bytes`, or `max_wall_ms` returns a structured budget-exceeded error (`isError: true`) with elapsed/byte measurements.
- Oversized JSON-RPC frames (`> max_message_bytes`) or in-flight overflow (`> max_in_flight`) fail cleanly with JSON-RPC error responses without crashing the server.

## Assumptions
- Blood `0.0.27` `std.crypto` (SHA-256 / HMAC-SHA256) is pre-alpha and unaudited; provenance receipts provide deterministic integrity and audit trails for development/testing, not production cryptographic assurance.
- Host wall-clock timing outside fixed-clock replay tests is subject to OS scheduling jitter.
