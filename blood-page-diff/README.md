# blood-page-diff

Fetch, snapshot with immutable SHA-256 provenance, diff, and alert on public web page changes via [`blood-browser-guard`](../blood-browser-guard/).

Every fetch inherits `blood-browser-guard`'s default-on safety gate, proxy credential redaction, adaptive profiles, and structured timing receipts. Available standalone as `blood-page-diff` and through `blood-browser-guard diff`.

## Commands & Exit Codes

- `blood-page-diff snapshot URL --store DIR [--profile auto] [--json]` — fetch fresh page and store content-addressed blobs (`markdown`, `html`, `text`) + SHA-256 provenance manifest.
- `blood-page-diff diff URL --store DIR [--from ID] [--to ID] [--field markdown|text] [--normalize] [--json]` — unified diff between two snapshots (`0` unchanged, `1` changed, `2` error).
- `blood-page-diff check URL --store DIR [--init] [--normalize] [--json]` — take a new snapshot and compare against the latest prior snapshot (`0` unchanged or baseline initialized with `--init`, `1` changed with diff + hashes, `2` gate-blocked / error / missing baseline).
- `blood-page-diff history URL --store DIR [--json]` — list snapshots with timestamps and SHA-256 hashes.

## Worked Example (Public Page)

```bash
# 1. Initialize baseline snapshot on https://example.com
PYTHONPATH=blood-page-diff:blood-browser-guard python3 -m blood_page_diff check \
  https://example.com --store /tmp/page-diff-demo --init --json

# 2. Check again (exit 0 when unchanged)
PYTHONPATH=blood-page-diff:blood-browser-guard python3 -m blood_page_diff check \
  https://example.com --store /tmp/page-diff-demo --json

# 3. Inspect snapshot history (also works as `blood-browser-guard diff history ...`)
PYTHONPATH=blood-browser-guard:blood-page-diff python3 -m blood_browser_guard diff history \
  https://example.com --store /tmp/page-diff-demo --json
```

## Honest Limits

- `--normalize` collapses whitespace and ISO-8601 timestamps, which helps suppress noisy churn, but pages with dynamic ad/session copy or non-ISO dates may still produce diffs unless scoped or post-processed.
- Pre-alpha Blood Browser TLS is unaudited: monitor public pages only (private/loopback/secret URLs are blocked by default via `blood-browser-guard`).

## Tests

```bash
cd blood-page-diff && python3 -m unittest discover -s tests -v
```

## Contributing

See [`GOOD-FIRST-ISSUES.md`](GOOD-FIRST-ISSUES.md).

## Licence

MIT. See [`LICENSE`](LICENSE).
