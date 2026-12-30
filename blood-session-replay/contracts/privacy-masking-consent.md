# Contract: Session Replay Privacy, Masking, and Consent Defaults

## Scope
`web/tracker/bsr-tracker.js`, `blood_replay_core.privacy` (`scrub_batch`, `scrub_vnode`, `scrub_text`, `scrub_path`), and `blood_replay_server.http_api` (`POST /v1/ingest`).

## Effects
- effects: none in `blood_replay_core` (`caps: []` enforced by the Blood compiler — zero host filesystem, network, process, environment, or clock authority).
- effects: `std.sys.Fs`, `std.sys.Clock`, `std.sys.Net` in `blood_replay_server` solely after pure privacy validation passes.

## Requires
- Tracker defaults MUST initialize with `consentRequired: true` (`ConsentState.Pending`), `maskMode: "balanced"`, `maskAllInputs: true`, first-party same-origin endpoint only, and zero third-party cookies.
- Every incoming `POST /v1/ingest` batch MUST pass through `blood_replay_core.privacy.scrub_batch` before any compression, disk write, index update, or heatmap aggregation.
- Version 1 demos and test harnesses MUST operate exclusively on local demo pages and synthetic session payloads (`synthetic: true`); real-user recording is prohibited in this build.

## Ensures
- When consent is `Pending` or `Denied` (or when `navigator.globalPrivacyControl === true` without explicit user grant), the tracker sends zero network beacons, writes zero `sessionStorage`/`localStorage`/cookies, and records zero DOM events.
- Any `POST /v1/ingest` payload whose `consent` field is not `Granted` is rejected with HTTP `403` and writes zero bytes to disk or memory indexes.
- Raw keystroke characters and input/textarea/select/contenteditable values are never transmitted by the tracker and are unconditionally stripped/replaced with `"***"` by `blood_replay_core.privacy` regardless of `MaskMode`.
- In `Balanced` mode (default), email addresses, credit-card-like 13-19 digit sequences, SSN-like patterns, and `>= 4`-digit tokens in DOM text nodes are masked before storage; in `Strict` mode, all non-whitespace text nodes are masked.
- URL query parameters and secret-bearing tokens (`token`, `api_key`, `key`, `secret`, `password`, `auth`, `session`, `email`) are stripped to path-only before transmission and re-stripped server-side.
- Inline `<script>`, `<iframe>`, `on*` event-handler attributes, `srcdoc`, and `javascript:`/`data:text/html` URLs are stripped from all DOM snapshots and mutations prior to storage, and the replay player renders snapshots exclusively inside `<iframe sandbox="allow-same-origin">` without `allow-scripts`.

## Failure modes
- Malformed JSON, oversized batches exceeding `max_body_bytes`, unknown JSON fields (`deny_unknown_fields: true`), or invalid `session_id`/`project` identifiers fail closed with HTTP `400`/`413` and zero disk writes.
- A Blood `ensures` contract violation in `blood_replay_core.privacy` traps fail-closed rather than persisting unmasked or script-bearing content.

## Assumptions
- Blood `0.0.27` crypto/TLS packages are pre-alpha and unaudited; the server binds `127.0.0.1` plain HTTP by default and relies on an external reverse proxy (Caddy/nginx) for TLS termination if ever exposed beyond localhost.
- Server-side regex-free pattern scrubbing catches standard PII shapes (emails, card numbers, SSNs, secret query keys, all form inputs), while free-form sensitive prose requires `data-bsr-mask` or `Strict` mode.
