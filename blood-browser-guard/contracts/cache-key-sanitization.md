# Contract: Cache Key and Receipt Sanitization

## Scope
`blood_browser_guard.config.redact_proxy`, `blood_browser_guard.cache.make_cache_key`, `blood_browser_guard.cache.DiskCache.put`, and `blood_browser_guard.runner.fetch_urls`.

## Effects
- effects: fs (atomic local disk cache reads/writes in `DiskCache`; `make_cache_key` and `redact_proxy` have no side effects).

## Requires
- Proxy configuration is read from environment variables (`https_proxy`, `HTTPS_PROXY`, `http_proxy`, `HTTP_PROXY`, `no_proxy`, `NO_PROXY`) or explicit config, and passed only to Blood Browser execution (CLI `--proxy` or `serve` JSON payload).
- Cache key inputs consist solely of canonical URL and deterministic render options (profile, outputs, wait_until, settle_ms, timeout_ms, no_js, block, viewport, main_only, selector).

## Ensures
- Proxy URLs, proxy hostnames, and proxy credentials (`user:pass@`) NEVER appear in cache key inputs, cache metadata, cache files on disk, receipts, or error messages.
- Cache writes are atomic (write to temporary `0o600` file in the same directory followed by `os.replace`) so concurrent readers never observe partial JSON.
- Identical canonical URL + render options map to the same SHA-256 key regardless of proxy configuration or input ordering.

## Failure modes
- Attempting to persist proxy credentials or unredacted proxy URLs in cache metadata raises `ContractViolation`.
- Corrupted cache entries on disk are treated as cache misses rather than crashing the fetch pipeline.

## Assumptions
- Cache directories reside on a local POSIX filesystem where `os.replace` within the same directory is atomic.
- Cache files are created with user-scoped permissions and store public page content only.
