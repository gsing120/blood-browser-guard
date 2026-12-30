<!-- DRAFT ONLY — DO NOT FILE WITHOUT GURVIR'S EXPLICIT APPROVAL -->

# Upstream Issue Draft #2: Lift `--cookie-jar` One-URL Limit for Sequential Multi-Page / Multi-Origin Sessions

- **Target repository:** `context-dot-dev/blood-browser`
- **Status:** **LOCAL DRAFT ONLY — NOT FILED** (requires Gurvir's explicit approval before submission)
- **Measured on:** Blood Browser `0.1.12` (`Linux x86_64`)

---

## Title

`feat: allow --cookie-jar with multiple URLs (sequential shared jar mode)`

## Summary

In Blood Browser `0.1.12`, passing `--cookie-jar FILE` with more than one URL immediately fails with exit code `2`:

```text
blood-browser: use a separate cookie jar path with one URL (see --help)
```

This makes sense for parallel concurrency (`-j > 1`) where concurrent writers could race on the same jar file, but it blocks common single-process workflows:
- Visiting a login/cookie-setting URL followed by an authenticated target URL in one command
- Crawling multiple authenticated pages sequentially (`-j 1`) while propagating refreshed/rotated `Set-Cookie` headers across pages
- Following multi-origin redirect/OAuth chains across multiple explicitly requested URLs

## Minimal Reproduction (Blood Browser `0.1.12`)

```bash
blood-browser --cookie-jar /tmp/jar.json https://example.com https://httpbin.org
# Verified exit code: 2
# Verified stderr: blood-browser: use a separate cookie jar path with one URL (see --help)
```

## Proposed Upstream Fix

1. Permit `--cookie-jar FILE` with multiple URLs when `-j 1` (or with an explicit `--cookie-jar-mode shared`) by executing URLs sequentially against one in-memory cookie jar and flushing atomically (`0o600`) on completion.
2. Keep the current refusal when `-j > 1` unless shared-jar serialization is explicitly enabled, avoiding silent concurrent overwrite races.
3. Also document/expose cookie jar persistence for `serve` sessions (`session` field in `POST /v1/render`) or an exportable jar endpoint behind `BLOOD_BROWSER_TOKEN`.
