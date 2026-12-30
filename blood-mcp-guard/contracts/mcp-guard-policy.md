# Contract: Blood MCP Guard Default-Deny Safety Policy

## Scope
`blood_mcp_core.guard` (`evaluate_url`, `evaluate_script`, `evaluate_flags`, `evaluate_headers`) and `blood_mcp_guard.browser` (`browser_fetch`, `browser_batch`, `browser_mcp_call`).

## Effects
- effects: none (`blood_mcp_core` is compiled with `caps: []` — zero host filesystem, network, process, environment, or clock authority).

## Requires
- Every URL, JS evaluation expression, header map, and Blood Browser argument vector submitted to any browser-backed MCP tool or `guard_check` is evaluated by `blood_mcp_core.guard` before any cache lookup, disk access, or child-process spawn.
- Any override of private-network or unsafe-flag rules requires explicit opt-in flags (`allow_private: true` or `allow_unsafe: true`), which are recorded in the call's provenance receipt.

## Ensures
- Non-`http`/`https` schemes (`file://`, `data:`, `javascript:`, `ftp:`) never receive verdict `Clean` and are blocked by default (`BG-URL-001`).
- Loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`, `localhost`), RFC1918 private ranges, RFC6598 CGNAT (`100.64.0.0/10`), link-local / cloud metadata IPs (`169.254.0.0/16`, `fe80::/10`), unspecified addresses (`0.0.0.0`, `::`), non-standard IPv4 literals (`2130706433`, `0x7f000001`, `0177.0.0.1`), and private host suffixes (`.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa`) never receive verdict `Clean` unless `allow_private` is explicitly enabled (`BG-URL-002`).
- Embedded URL credentials (`user:pass@host`) and secret-bearing query parameters (`token`, `api_key`, `apikey`, `key`, `secret`, `password`, `passwd`, `auth`, `access_token`, `session`, `session_id`, `jwt`, `bearer`, `client_secret`, `private_key`) never receive verdict `Clean` by default, and secret values are replaced with `[REDACTED]` in all findings and receipts (`BG-URL-003`, `BG-URL-004`).
- Risky JS/eval patterns (`BG-JS-001..009`), hidden Unicode/bidi control characters (`BG-UNI-001`), sensitive auth headers (`BG-HDR-001`), and risky Blood Browser flags (`BG-FLAG-001..007`) produce scored findings with rule ID, severity, target, line, message, and redacted evidence.
- Proxy credentials read from environment variables are stored solely inside `std.Redacted<str>` and never appear in cache keys, cache files, provenance receipts, or JSON-RPC replies.

## Failure modes
- Blocked tool calls return an MCP tool result with `isError: true`, structured guard findings, and a provenance receipt recording the denial; zero child processes or network fetches execute.
- A Blood `requires`/`ensures` contract violation traps fail-closed rather than passing an unguarded URL to the browser backend.

## Assumptions
- Blood Browser `0.1.12` and Blood `0.0.27` crypto/TLS are pre-alpha and unaudited; this MCP framework and browser guard example are for public pages and local development only, never passwords, sign-ins, or production secrets.
- Static preflight URL checks cannot intercept post-preflight HTTP 302 redirects to private targets or DNS rebinding inside upstream `blood-browser`; OS egress firewalls remain the backstop for untrusted domains.
