# Contract: Blood Browser Guard Default-Deny Policy

## Scope
`blood_browser_guard.gate.evaluate_url`, `blood_browser_guard.gate.evaluate_script`, `blood_browser_guard.gate.evaluate_path`, `blood_browser_guard.gate.evaluate_command_args`, `blood_browser_guard.gate.scan_targets`, and `blood_browser_guard.gate.gate_fetch_request`.

## Effects
- effects: fs (when scanning local files/directories via `evaluate_path`), network (only when `--resolve-dns` is explicitly opted in; default preflight is pure/no-network).

## Requires
- Every URL passed into `blood-browser-guard fetch` is evaluated by `blood_browser_guard.gate` before any network request, cache lookup, or Blood Browser subprocess/HTTP call executes.
- Callers requesting bypass of private-network or unsafe-flag rules must pass explicit opt-in flags (`allow_private=True` or `allow_unsafe=True`), which are recorded in the JSON timing receipt.

## Ensures
- Non-`http`/`https` schemes (`file://`, `data:`, `javascript:`, `ftp:`) NEVER receive verdict `clean` and are blocked by default.
- Loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`, `localhost`), RFC1918 private networks, RFC6598 CGNAT (`100.64.0.0/10`), link-local / cloud metadata IPs (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), non-standard IPv4 notations (`2130706433`, `0x7f000001`), and `.local`/`.internal` hosts NEVER receive verdict `clean` unless `allow_private=True` is explicitly set.
- URLs containing embedded userinfo (`user:pass@host`) or secret-bearing query parameters (`token`, `api_key`, `secret`, `password`, `auth`, `access_token`, `session`, `jwt`, `bearer`) NEVER receive verdict `clean` by default, and secret values are redacted in finding evidence.
- Risky Blood Browser flags (`--insecure`, `--allow-private-networks`, `--allow-actions`, `--secret`, `--cookie`, `--cookie-file`, `--cookie-jar`), risky JS/eval patterns (`BG-JS-001..009`), hidden Unicode (`BG-UNI-001`), and sensitive auth headers (`Authorization`, `Cookie`, `X-API-Key`) are flagged unless explicitly allowed.
- Every finding includes structured evidence (`rule`, `severity`, `target`, `line`, `message`, `evidence`).

## Failure modes
- Gate refusal returns exit code `1` with JSON findings and performs zero network fetches.
- A runtime invariant breach raises `ContractViolation` and fails closed.

## Assumptions
- Blood Browser `0.1.12` is pre-alpha with unaudited TLS; `blood-browser-guard` is intended for public pages only, never passwords, sign-ins, or secrets.
- Static hostname/IP inspection cannot prevent HTTP 302 redirects to private targets or time-of-check/time-of-use DNS rebinding after preflight; host-level egress controls remain the backstop for untrusted domains.
