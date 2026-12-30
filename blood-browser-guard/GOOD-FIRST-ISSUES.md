# Good First Issues — `blood-browser-guard`

Each issue below is scoped to a single PR using Python 3.9+ stdlib only and `unittest` coverage.

## 1. Conditional Cache Revalidation (`ETag` / `Last-Modified` Metadata)
- **Context:** `blood_browser_guard/cache.py` expires entries strictly by wall-clock TTL (`--ttl`).
- **Task:** Record `etag` and `last_modified` metadata when available, add `--max-stale` to `fetch`, and include `cache_age_seconds` in the JSON receipt.
- **Tests:** Add offline tests in `tests/test_cache.py`.

## 2. Per-Host Concurrency & Rate-Limit Governor
- **Context:** `blood_browser_guard/runner.py` bounds total concurrency (`-j`), but workers can hit the same origin host concurrently.
- **Task:** Add `--per-host-concurrency N` (default `2`) semaphore map keyed by canonical hostname in `runner.py`.
- **Tests:** Add deterministic concurrency tests in `tests/test_runner.py`.

## 3. URL List Input (`--urls-from FILE` / stdin `-`) for `fetch`
- **Context:** `gate` supports `--urls-from`, while `fetch` currently accepts positional URLs only.
- **Task:** Add `--urls-from PATH` (supporting `-` for stdin, skipping blank lines and `#` comments) in `blood_browser_guard/cli.py`.
- **Tests:** Add CLI tests in `tests/test_extractors_and_pool.py`.

## 4. SARIF 2.1.0 Output for `gate --sarif`
- **Context:** `blood-browser-guard gate` emits human text and JSON (`--json`).
- **Task:** Add `--sarif` output in `blood_browser_guard/cli.py` so gate findings appear inline in GitHub Code Scanning PR checks.
- **Tests:** Add SARIF schema/snapshot tests in `tests/test_gate.py`.

## 5. Custom Policy Allowlist/Denylist File (`gate --policy policy.json`)
- **Context:** Teams sometimes want project-specific public domain allowlists or extra secret query-parameter names.
- **Task:** Support `--policy FILE` in `gate.py` without allowing weakening of default-deny `file://` or private-IP blocks unless explicitly opted in.
- **Tests:** Add unit tests in `tests/test_gate.py`.

## 6. `blood-browser-guard cache inspect <KEY_OR_URL>` Subcommand
- **Context:** `cache` supports `stats`, `list`, `prune`, and `clear`, but not single-entry inspection.
- **Task:** Add `cache inspect <key-prefix-or-url> [--json]` printing metadata, age, output keys, and `content_sha256`.
- **Tests:** Add unit tests in `tests/test_cache.py`.
